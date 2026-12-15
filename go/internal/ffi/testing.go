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
	cOutputs := make([]C.vb_funding_output, len(outputs))
	for i, output := range outputs {
		*(*[32]byte)(unsafe.Pointer(&cOutputs[i].commitment)) = output.Commitment
		cOutputs[i].value = C.uint64_t(output.Value)
	}
	var outputsPtr *C.vb_funding_output
	if len(cOutputs) > 0 {
		outputsPtr = unsafe.SliceData(cOutputs)
	}
	var b C.vb_buffer
	var txid [32]byte
	err := call(func() C.int32_t {
		return C.vb_testing_funding(C.uint8_t(network), C.uint32_t(target), C.uint32_t(nonce),
			outputsPtr, C.size_t(len(cOutputs)), &b, (*[32]C.uint8_t)(unsafe.Pointer(&txid)))
	})
	if err != nil {
		return nil, txid, err
	}
	return take(b), txid, nil
}
