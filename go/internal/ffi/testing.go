//go:build vbtesting

package ffi

/*
#define VB_TESTING 1
#include <valar_bindings.h>
*/
import "C"

import "unsafe"

// FundingOutput is a PQ output of a test funding transaction.
type FundingOutput struct {
	Commitment [32]byte
	Value      uint64
}

// TestingFunding builds a fake v7 funding transaction that pays outputs. It needs a
// library built with the testing feature, which `make test-go` links.
func TestingFunding(network uint8, target, nonce uint32, outputs []FundingOutput) ([]byte, [32]byte, error) {
	commitments := make([]byte, 0, 32*len(outputs))
	values := make([]C.uint64_t, len(outputs))
	for i, output := range outputs {
		commitments = append(commitments, output.Commitment[:]...)
		values[i] = C.uint64_t(output.Value)
	}
	var valuesPtr *C.uint64_t
	if len(values) > 0 {
		valuesPtr = unsafe.SliceData(values)
	}
	var b C.vb_buffer
	var txid [32]byte
	err := call(func() C.int32_t {
		return C.vb_testing_funding(C.uint8_t(network), C.uint32_t(target), C.uint32_t(nonce),
			bytesPtr(commitments), valuesPtr, C.size_t(len(outputs)), &b,
			(*C.uint8_t)(unsafe.Pointer(&txid[0])))
	})
	if err != nil {
		return nil, txid, err
	}
	return take(b), txid, nil
}
