package ffi

/*
#include <valar_bindings.h>
*/
import "C"

import "unsafe"

// Seed is a guardian's seed held by the library.
type Seed struct{ h *handle }

func newSeed(p *C.vb_seed) *Seed {
	s := &Seed{}
	s.h = newHandle(s, unsafe.Pointer(p), func(p unsafe.Pointer) { C.vb_seed_free((*C.vb_seed)(p)) })
	return s
}

// ImportSeed imports seed and wipes it.
func ImportSeed(seed []byte) (*Seed, error) {
	var p *C.vb_seed
	if err := call(func() C.int32_t { return C.vb_seed_import(bytesPtr(seed), C.size_t(len(seed)), &p) }); err != nil {
		return nil, err
	}
	return newSeed(p), nil
}

// GenerateSeed makes a seed from the operating system's randomness.
func GenerateSeed() (*Seed, error) {
	var p *C.vb_seed
	if err := call(func() C.int32_t { return C.vb_seed_generate(&p) }); err != nil {
		return nil, err
	}
	return newSeed(p), nil
}

func (s *Seed) do(f func(*C.vb_seed) C.int32_t) error {
	return s.h.with(func(p unsafe.Pointer) error {
		return call(func() C.int32_t { return f((*C.vb_seed)(p)) })
	})
}

// Export returns the seed's bytes.
func (s *Seed) Export() ([]byte, error) {
	var b C.vb_buffer
	if err := s.do(func(p *C.vb_seed) C.int32_t { return C.vb_seed_export(p, &b) }); err != nil {
		return nil, err
	}
	return take(b), nil
}

// Fingerprint returns the seed's ZIP 32 fingerprint.
func (s *Seed) Fingerprint() ([32]byte, error) {
	var fp [32]byte
	err := s.do(func(p *C.vb_seed) C.int32_t {
		return C.vb_seed_fingerprint(p, (*[32]C.uint8_t)(unsafe.Pointer(&fp)))
	})
	return fp, err
}

// ExportBatch returns the key batch of count keys from start.
func (s *Seed) ExportBatch(network uint8, account uint32, profile uint8, start, count uint32) ([]byte, error) {
	var b C.vb_buffer
	err := s.do(func(p *C.vb_seed) C.int32_t {
		return C.vb_seed_export_batch(p, C.uint8_t(network), C.uint32_t(account),
			C.uint8_t(profile), C.uint32_t(start), C.uint32_t(count), &b)
	})
	if err != nil {
		return nil, err
	}
	return take(b), nil
}

// Close frees the seed handle.
func (s *Seed) Close() { s.h.close() }

// BatchInfo is what a key batch holds, without its keys.
type BatchInfo struct {
	SeedFingerprint [32]byte
	Account         uint32
	Start           uint32
	Count           uint32
	Profile         uint8
}

// DescribeBatch decodes a key batch for network.
func DescribeBatch(network uint8, batch []byte) (BatchInfo, error) {
	var info C.vb_batch_info
	err := call(func() C.int32_t {
		return C.vb_batch_describe(C.uint8_t(network), bytesPtr(batch), C.size_t(len(batch)), &info)
	})
	if err != nil {
		return BatchInfo{}, err
	}
	return BatchInfo{
		SeedFingerprint: *(*[32]byte)(unsafe.Pointer(&info.seed_fingerprint)),
		Account:         uint32(info.account),
		Start:           uint32(info.start),
		Count:           uint32(info.count),
		Profile:         uint8(info.profile),
	}, nil
}

// Policy is a threshold policy held by the library.
type Policy struct{ h *handle }

func newPolicy(p *C.vb_policy) *Policy {
	policy := &Policy{}
	policy.h = newHandle(policy, unsafe.Pointer(p), func(p unsafe.Pointer) { C.vb_policy_free((*C.vb_policy)(p)) })
	return policy
}

// NewPolicy combines threshold and one batch per guardian into a policy.
func NewPolicy(network, threshold uint8, batches [][]byte) (*Policy, error) {
	l := newList(batches)
	var p *C.vb_policy
	err := call(func() C.int32_t {
		return C.vb_policy_new(C.uint8_t(network), C.uint8_t(threshold), l.dataPtr(), l.lensPtr(), l.count(), &p)
	})
	if err != nil {
		return nil, err
	}
	return newPolicy(p), nil
}

// DecodePolicy decodes an encoded policy for network.
func DecodePolicy(network uint8, encoded []byte) (*Policy, error) {
	var p *C.vb_policy
	err := call(func() C.int32_t {
		return C.vb_policy_decode(C.uint8_t(network), bytesPtr(encoded), C.size_t(len(encoded)), &p)
	})
	if err != nil {
		return nil, err
	}
	return newPolicy(p), nil
}

func (p *Policy) do(f func(*C.vb_policy) C.int32_t) error {
	return p.h.with(func(ptr unsafe.Pointer) error {
		return call(func() C.int32_t { return f((*C.vb_policy)(ptr)) })
	})
}

func (p *Policy) buffer(f func(*C.vb_policy, *C.vb_buffer) C.int32_t) ([]byte, error) {
	var b C.vb_buffer
	if err := p.do(func(ptr *C.vb_policy) C.int32_t { return f(ptr, &b) }); err != nil {
		return nil, err
	}
	return take(b), nil
}

// Encode returns the policy's encoding.
func (p *Policy) Encode() ([]byte, error) {
	return p.buffer(func(ptr *C.vb_policy, b *C.vb_buffer) C.int32_t { return C.vb_policy_encode(ptr, b) })
}

// Hash returns the policy hash.
func (p *Policy) Hash() ([32]byte, error) {
	var hash [32]byte
	err := p.do(func(ptr *C.vb_policy) C.int32_t {
		return C.vb_policy_hash(ptr, (*[32]C.uint8_t)(unsafe.Pointer(&hash)))
	})
	return hash, err
}

// PolicyInfo is what a policy holds, without its keys.
type PolicyInfo struct {
	Threshold    uint8
	Network      uint8
	Cosigners    uint32
	DefinedStart uint32
	DefinedEnd   uint32
}

// Describe returns what the policy holds.
func (p *Policy) Describe() (PolicyInfo, error) {
	var info C.vb_policy_info
	if err := p.do(func(ptr *C.vb_policy) C.int32_t { return C.vb_policy_describe(ptr, &info) }); err != nil {
		return PolicyInfo{}, err
	}
	return PolicyInfo{
		Threshold:    uint8(info.threshold),
		Network:      uint8(info.network),
		Cosigners:    uint32(info.cosigners),
		DefinedStart: uint32(info.defined_start),
		DefinedEnd:   uint32(info.defined_end),
	}, nil
}

// Batch returns the key batch of the guardian at position cosigner.
func (p *Policy) Batch(cosigner uint32) ([]byte, error) {
	return p.buffer(func(ptr *C.vb_policy, b *C.vb_buffer) C.int32_t {
		return C.vb_policy_batch(ptr, C.uint32_t(cosigner), b)
	})
}

// Body returns the threshold body at index.
func (p *Policy) Body(index uint32) ([]byte, error) {
	return p.buffer(func(ptr *C.vb_policy, b *C.vb_buffer) C.int32_t {
		return C.vb_policy_body(ptr, C.uint32_t(index), b)
	})
}

// Commitment returns the commitment to the body at index.
func (p *Policy) Commitment(index uint32) ([32]byte, error) {
	var c [32]byte
	err := p.do(func(ptr *C.vb_policy) C.int32_t {
		return C.vb_policy_commitment(ptr, C.uint32_t(index), (*[32]C.uint8_t)(unsafe.Pointer(&c)))
	})
	return c, err
}

// Address returns the tu address at index.
func (p *Policy) Address(index uint32) (string, error) {
	b, err := p.buffer(func(ptr *C.vb_policy, b *C.vb_buffer) C.int32_t {
		return C.vb_policy_address(ptr, C.uint32_t(index), b)
	})
	return string(b), err
}

// Update returns the encoded update that appends batches.
func (p *Policy) Update(batches [][]byte) ([]byte, error) {
	l := newList(batches)
	return p.buffer(func(ptr *C.vb_policy, b *C.vb_buffer) C.int32_t {
		return C.vb_policy_update(ptr, l.dataPtr(), l.lensPtr(), l.count(), b)
	})
}

// ApplyUpdate returns the policy with update applied, checked without a seed.
func (p *Policy) ApplyUpdate(update []byte) (*Policy, error) {
	var out *C.vb_policy
	err := p.do(func(ptr *C.vb_policy) C.int32_t {
		return C.vb_policy_apply_update(ptr, bytesPtr(update), C.size_t(len(update)), &out)
	})
	if err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// Close frees the policy handle.
func (p *Policy) Close() { p.h.close() }

// Guardian is a seed together with a policy it accepted.
type Guardian struct{ h *handle }

func newGuardian(p *C.vb_guardian) *Guardian {
	g := &Guardian{}
	g.h = newHandle(g, unsafe.Pointer(p), func(p unsafe.Pointer) { C.vb_guardian_free((*C.vb_guardian)(p)) })
	return g
}

// Accept accepts policy with seed.
func Accept(seed *Seed, policy *Policy) (*Guardian, error) {
	var out *C.vb_guardian
	err := seed.h.with(func(s unsafe.Pointer) error {
		return policy.h.with(func(p unsafe.Pointer) error {
			return call(func() C.int32_t {
				return C.vb_guardian_accept((*C.vb_seed)(s), (*C.vb_policy)(p), &out)
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return newGuardian(out), nil
}

func (g *Guardian) do(f func(*C.vb_guardian) C.int32_t) error {
	return g.h.with(func(p unsafe.Pointer) error {
		return call(func() C.int32_t { return f((*C.vb_guardian)(p)) })
	})
}

// AcceptUpdate accepts an update of the guardian's policy.
func (g *Guardian) AcceptUpdate(update []byte) (*Guardian, error) {
	var out *C.vb_guardian
	err := g.do(func(p *C.vb_guardian) C.int32_t {
		return C.vb_guardian_accept_update(p, bytesPtr(update), C.size_t(len(update)), &out)
	})
	if err != nil {
		return nil, err
	}
	return newGuardian(out), nil
}

// Policy returns the guardian's accepted policy.
func (g *Guardian) Policy() (*Policy, error) {
	var out *C.vb_policy
	if err := g.do(func(p *C.vb_guardian) C.int32_t { return C.vb_guardian_policy(p, &out) }); err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// Position returns the guardian's position among the cosigners.
func (g *Guardian) Position() (uint32, error) {
	var position C.uint32_t
	err := g.do(func(p *C.vb_guardian) C.int32_t { return C.vb_guardian_position(p, &position) })
	return uint32(position), err
}

// Close frees the guardian handle.
func (g *Guardian) Close() { g.h.close() }

// ParseAddress returns the scheme and commitment of a tu address with one PQ receiver.
func ParseAddress(network uint8, address string) (uint8, [32]byte, error) {
	var scheme C.uint8_t
	var commitment [32]byte
	b := []byte(address)
	err := call(func() C.int32_t {
		return C.vb_address_parse(C.uint8_t(network), bytesPtr(b), C.size_t(len(b)), &scheme,
			(*[32]C.uint8_t)(unsafe.Pointer(&commitment)))
	})
	return uint8(scheme), commitment, err
}
