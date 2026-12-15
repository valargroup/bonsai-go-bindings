// Package ffi is the only package in this module that uses cgo. It links the static
// library that `make dist` builds, through pkg-config, and applies the conventions of
// valar_bindings.h to every call: it locks the OS thread across a call and its error
// read, turns return codes into errors, copies and frees library buffers, and guards
// each handle so that no call uses it after Close.
package ffi

/*
#cgo pkg-config: valar-bindings
#include <valar_bindings.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// abiVersion is the ABI this package was written against.
const abiVersion = 2

// ErrABIMismatch reports that the header or the linked library has another ABI version
// than this package. Every call returns it until the versions match.
var ErrABIMismatch = errors.New("valar-bindings: ABI version mismatch")

// Errors that a library error matches with errors.Is, by its code.
var (
	// ErrInvalidArgument reports an argument that is malformed or the wrong length.
	ErrInvalidArgument = errors.New("valar-bindings: invalid argument")
	// ErrRefused reports a request that a rule refused: a policy check, a signing rule,
	// or a check against the funding transactions.
	ErrRefused = errors.New("valar-bindings: refused")
	// ErrPanic reports a panic in the library, which it caught.
	ErrPanic = errors.New("valar-bindings: library panicked")
	// ErrClosed reports a call on a handle after Close.
	ErrClosed = errors.New("valar-bindings: handle is closed")
)

var abiErr = checkABI()

func checkABI() error {
	header := uint32(C.VB_ABI_VERSION)
	library := uint32(C.vb_abi_version())
	if header != abiVersion || library != abiVersion {
		return fmt.Errorf("%w: package %d, header %d, library %d",
			ErrABIMismatch, abiVersion, header, library)
	}
	return nil
}

// Error is an error that the library returned.
type Error struct {
	Code    int32
	Message string
}

func (e *Error) Error() string {
	return "valar-bindings: " + e.Message
}

// Is matches ErrInvalidArgument, ErrRefused and ErrPanic by code.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrInvalidArgument:
		return e.Code == C.VB_ERR_INVALID_ARGUMENT
	case ErrRefused:
		return e.Code == C.VB_ERR_REFUSED
	case ErrPanic:
		return e.Code == C.VB_ERR_PANIC
	}
	return false
}

// call runs f on a locked OS thread and reads the error message on the same thread.
func call(f func() C.int32_t) error {
	if abiErr != nil {
		return abiErr
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if rc := f(); rc != C.VB_OK {
		return &Error{Code: int32(rc), Message: C.GoString(C.vb_last_error())}
	}
	return nil
}

// take copies a library buffer into Go memory and frees it.
func take(b C.vb_buffer) []byte {
	defer C.vb_buffer_free(b)
	if b.len == 0 {
		return []byte{}
	}
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(b.ptr)), b.len)...)
}

// bytesPtr points C at the bytes of b, or is nil for an empty slice.
func bytesPtr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b)))
}

// list is a list of byte strings as the library reads it: one buffer and the lengths.
type list struct {
	data []byte
	lens []C.size_t
}

func newList(items [][]byte) list {
	l := list{lens: make([]C.size_t, len(items))}
	for i, item := range items {
		l.data = append(l.data, item...)
		l.lens[i] = C.size_t(len(item))
	}
	return l
}

func (l list) dataPtr() *C.uint8_t { return bytesPtr(l.data) }

func (l list) lensPtr() *C.size_t {
	if len(l.lens) == 0 {
		return nil
	}
	return unsafe.SliceData(l.lens)
}

func (l list) count() C.size_t { return C.size_t(len(l.lens)) }

// handle guards a library handle. Calls share it; close waits for them and frees it.
type handle struct {
	mu   sync.RWMutex
	ptr  unsafe.Pointer
	free func(unsafe.Pointer)
}

// newHandle wraps ptr, which free releases once close runs or owner becomes
// unreachable.
func newHandle[T any](owner *T, ptr unsafe.Pointer, free func(unsafe.Pointer)) *handle {
	h := &handle{ptr: ptr, free: free}
	runtime.AddCleanup(owner, (*handle).close, h)
	return h
}

// with runs f with the pointer, which stays valid until f returns.
func (h *handle) with(f func(unsafe.Pointer) error) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ptr == nil {
		return ErrClosed
	}
	return f(h.ptr)
}

func (h *handle) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ptr != nil {
		h.free(h.ptr)
		h.ptr = nil
	}
}

// Version returns the library's version: the crate version, the commit and the version
// of each upstream crate.
func Version() (string, error) {
	var b C.vb_buffer
	if err := call(func() C.int32_t { return C.vb_version(&b) }); err != nil {
		return "", err
	}
	return string(take(b)), nil
}

// Bridges let one public package reach the handle inside another public package's
// type. Package threshold sets them in its init function.
var (
	PolicyOf   func(any) *Policy
	GuardianOf func(any) *Guardian
)
