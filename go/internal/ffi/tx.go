package ffi

/*
#include <valar_bindings.h>
*/
import "C"

// ParseTransaction returns the library's JSON description of a raw transaction.
func ParseTransaction(network uint8, height uint32, raw []byte) ([]byte, error) {
	var b C.vb_buffer
	err := call(func() C.int32_t {
		return C.vb_transaction_parse(C.uint8_t(network), C.uint32_t(height), bytesPtr(raw), C.size_t(len(raw)), &b)
	})
	if err != nil {
		return nil, err
	}
	return take(b), nil
}
