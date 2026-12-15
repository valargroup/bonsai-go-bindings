package ffi

/*
#include <valar_bindings.h>
*/
import "C"

import "unsafe"

// Coin is a coin that a withdrawal spends.
type Coin struct {
	TxID        [32]byte
	Value       uint64
	Output      uint32
	PolicyIndex uint32
}

// Planned is a signature that a guardian plans to make.
type Planned struct {
	PublicKey   [PublicKeyBytes]byte
	Digest      [32]byte
	Input       uint32
	PolicyIndex uint32
}

// NewWithdrawal builds the coordinator's PCZT.
func NewWithdrawal(policy *Policy, target uint32, coins []Coin, addresses []string,
	amounts []uint64, change uint32) ([]byte, error) {
	cCoins := make([]C.vb_coin, len(coins))
	for i, coin := range coins {
		*(*[32]byte)(unsafe.Pointer(&cCoins[i].txid)) = coin.TxID
		cCoins[i].value = C.uint64_t(coin.Value)
		cCoins[i].output = C.uint32_t(coin.Output)
		cCoins[i].policy_index = C.uint32_t(coin.PolicyIndex)
	}
	items := make([][]byte, len(addresses))
	for i, address := range addresses {
		items[i] = []byte(address)
	}
	l := newList(items)
	cAmounts := make([]C.uint64_t, len(amounts))
	for i, amount := range amounts {
		cAmounts[i] = C.uint64_t(amount)
	}
	var coinsPtr *C.vb_coin
	if len(cCoins) > 0 {
		coinsPtr = unsafe.SliceData(cCoins)
	}
	var amountsPtr *C.uint64_t
	if len(cAmounts) > 0 {
		amountsPtr = unsafe.SliceData(cAmounts)
	}
	return policy.buffer(func(p *C.vb_policy, b *C.vb_buffer) C.int32_t {
		return C.vb_withdrawal_new(p, C.uint32_t(target), coinsPtr, C.size_t(len(cCoins)),
			l.dataPtr(), l.lensPtr(), amountsPtr, l.count(), C.uint32_t(change), b)
	})
}

// Prepared is a guardian's validated PCZT.
type Prepared struct{ h *handle }

// Prepare validates pczt for guardian against funding and plans its signatures.
func Prepare(guardian *Guardian, target uint32, pczt []byte, funding [][]byte) (*Prepared, error) {
	l := newList(funding)
	var out *C.vb_prepared
	err := guardian.do(func(g *C.vb_guardian) C.int32_t {
		return C.vb_prepare(g, C.uint32_t(target), bytesPtr(pczt), C.size_t(len(pczt)),
			l.dataPtr(), l.lensPtr(), l.count(), &out)
	})
	if err != nil {
		return nil, err
	}
	p := &Prepared{}
	p.h = newHandle(p, unsafe.Pointer(out), func(ptr unsafe.Pointer) { C.vb_prepared_free((*C.vb_prepared)(ptr)) })
	return p, nil
}

func (p *Prepared) do(f func(*C.vb_prepared) C.int32_t) error {
	return p.h.with(func(ptr unsafe.Pointer) error {
		return call(func() C.int32_t { return f((*C.vb_prepared)(ptr)) })
	})
}

// Review returns the review as JSON.
func (p *Prepared) Review() ([]byte, error) {
	var b C.vb_buffer
	if err := p.do(func(ptr *C.vb_prepared) C.int32_t { return C.vb_prepared_review(ptr, &b) }); err != nil {
		return nil, err
	}
	return take(b), nil
}

// Sign releases the approved planned signatures and returns the signed PCZT.
func (p *Prepared) Sign(approved []Planned) ([]byte, error) {
	cApproved := make([]C.vb_planned, len(approved))
	for i, a := range approved {
		*(*[PublicKeyBytes]byte)(unsafe.Pointer(&cApproved[i].public_key)) = a.PublicKey
		*(*[32]byte)(unsafe.Pointer(&cApproved[i].digest)) = a.Digest
		cApproved[i].input = C.uint32_t(a.Input)
		cApproved[i].policy_index = C.uint32_t(a.PolicyIndex)
	}
	var approvedPtr *C.vb_planned
	if len(cApproved) > 0 {
		approvedPtr = unsafe.SliceData(cApproved)
	}
	var b C.vb_buffer
	err := p.do(func(ptr *C.vb_prepared) C.int32_t {
		return C.vb_prepared_sign(ptr, approvedPtr, C.size_t(len(cApproved)), &b)
	})
	if err != nil {
		return nil, err
	}
	return take(b), nil
}

// Close frees the prepared handle.
func (p *Prepared) Close() { p.h.close() }

// Combine merges the signatures of copies of one PCZT.
func Combine(network uint8, pczts [][]byte) ([]byte, error) {
	l := newList(pczts)
	var b C.vb_buffer
	err := call(func() C.int32_t {
		return C.vb_pczt_combine(C.uint8_t(network), l.dataPtr(), l.lensPtr(), l.count(), &b)
	})
	if err != nil {
		return nil, err
	}
	return take(b), nil
}

// Finalize assembles, verifies and extracts the transaction.
func Finalize(network uint8, target uint32, pczt []byte, funding [][]byte) ([]byte, [32]byte, error) {
	l := newList(funding)
	var b C.vb_buffer
	var txid [32]byte
	err := call(func() C.int32_t {
		return C.vb_pczt_finalize(C.uint8_t(network), C.uint32_t(target), bytesPtr(pczt),
			C.size_t(len(pczt)), l.dataPtr(), l.lensPtr(), l.count(), &b,
			(*[32]C.uint8_t)(unsafe.Pointer(&txid)))
	})
	if err != nil {
		return nil, txid, err
	}
	return take(b), txid, nil
}
