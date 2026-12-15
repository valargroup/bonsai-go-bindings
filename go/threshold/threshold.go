// Package threshold exposes ZIP 48 Revision 1 threshold policies: guardian seeds, key
// batches, policies and their updates, and the threshold bodies, commitments and
// addresses that a policy defines.
//
// Key batches, policies and updates use the encodings of zcash/zips#1579, which is a
// draft. The library implements them in one provisional module until wallet-libraries
// ships them. ZIP 48 Revision 1 is not final, so the library refuses Mainnet keys.
package threshold

import (
	"errors"
	"fmt"

	"github.com/valargroup/bindings/go/internal/ffi"
)

// Errors that this package's functions return, matched with errors.Is. Each is the same
// value in every package of this module.
var (
	ErrInvalidArgument = ffi.ErrInvalidArgument
	ErrRefused         = ffi.ErrRefused
	ErrPanic           = ffi.ErrPanic
	ErrClosed          = ffi.ErrClosed
	ErrABIMismatch     = ffi.ErrABIMismatch
)

func init() {
	ffi.PolicyOf = func(v any) *ffi.Policy { return v.(*Policy).p }
	ffi.GuardianOf = func(v any) *ffi.Guardian { return v.(*Guardian).g }
}

// Network is a Zcash network.
type Network uint8

// Networks.
const (
	Mainnet Network = 0
	Testnet Network = 1
	// Regtest activates every network upgrade at height 1.
	Regtest Network = 2
)

func (n Network) String() string {
	switch n {
	case Mainnet:
		return "mainnet"
	case Testnet:
		return "testnet"
	case Regtest:
		return "regtest"
	}
	return fmt.Sprintf("Network(%d)", uint8(n))
}

// Profile is a key profile: it fixes the Bonsai mode of every key of an account.
type Profile uint8

// Profiles.
const (
	// Regular keys use the Bonsai regular mode.
	Regular Profile = 0
	// HighVolume keys use the Bonsai custody mode, which allows more signatures per key.
	HighVolume Profile = 1
)

// Account names a guardian's keys: a network, a ZIP 32 account number and a profile.
type Account struct {
	Network Network
	Number  uint32
	Profile Profile
}

// Seed is a guardian's seed, held in Rust.
type Seed struct {
	s           *ffi.Seed
	fingerprint [32]byte
}

func newSeed(s *ffi.Seed, err error) (*Seed, error) {
	if err != nil {
		return nil, err
	}
	fp, err := s.Fingerprint()
	if err != nil {
		s.Close()
		return nil, err
	}
	return &Seed{s: s, fingerprint: fp}, nil
}

// ImportSeed imports a seed of 32 to 252 bytes and wipes seed. Go may hold other copies
// of the bytes, so the wipe is best effort.
func ImportSeed(seed []byte) (*Seed, error) { return newSeed(ffi.SeedImport(seed)) }

// GenerateSeed makes a 32-byte seed from the operating system's randomness, in Rust.
func GenerateSeed() (*Seed, error) { return newSeed(ffi.SeedGenerate()) }

// Export returns the seed's bytes, for the caller's encrypted backup only.
func (s *Seed) Export() ([]byte, error) { return s.s.Export() }

// Fingerprint returns the seed's ZIP 32 fingerprint, which names it in key batches.
func (s *Seed) Fingerprint() [32]byte { return s.fingerprint }

// ExportBatch derives the keys at indices start to start+count-1 of account and returns
// them as an encoded key batch. A guardian's first batch starts at 0, and each later
// batch starts where the previous one ended. It refuses Mainnet with ErrRefused.
func (s *Seed) ExportBatch(a Account, start, count uint32) ([]byte, error) {
	return s.s.ExportBatch(uint8(a.Network), a.Number, uint8(a.Profile), start, count)
}

// Accept checks that policy holds exactly one batch of this seed, that the batch holds
// this seed's keys, and that the policy is valid. It returns the guardian that signs
// for the policy.
func (s *Seed) Accept(policy *Policy) (*Guardian, error) {
	if policy == nil {
		return nil, errors.Join(ErrInvalidArgument, errors.New("threshold: nil policy"))
	}
	g, err := ffi.GuardianAccept(s.s, policy.p)
	if err != nil {
		return nil, err
	}
	return newGuardian(g)
}

// Close frees the seed. Calls after Close return ErrClosed.
func (s *Seed) Close() { s.s.Close() }

// BatchInfo is what a key batch holds, without its keys.
type BatchInfo struct {
	SeedFingerprint [32]byte
	Account         Account
	// Start is the index of the batch's first key.
	Start uint32
	// Count is the number of keys in the batch.
	Count uint32
}

// DescribeBatch decodes a key batch for network.
func DescribeBatch(network Network, batch []byte) (BatchInfo, error) {
	info, err := ffi.BatchDescribe(uint8(network), batch)
	if err != nil {
		return BatchInfo{}, err
	}
	return BatchInfo{
		SeedFingerprint: info.SeedFingerprint,
		Account:         Account{Network: network, Number: info.Account, Profile: Profile(info.Profile)},
		Start:           info.Start,
		Count:           info.Count,
	}, nil
}

// Policy is a threshold policy: a threshold and one key batch per guardian, in guardian
// order. Index i of the policy defines the body that requires the threshold of the
// guardians' keys at index i.
type Policy struct {
	p    *ffi.Policy
	info ffi.PolicyInfo
}

func newPolicy(p *ffi.Policy, err error) (*Policy, error) {
	if err != nil {
		return nil, err
	}
	info, err := p.Describe()
	if err != nil {
		p.Close()
		return nil, err
	}
	return &Policy{p: p, info: info}, nil
}

// NewPolicy is the coordinator's step: it combines required and one key batch per
// guardian into a policy for network. Each batch starts at index 0. A policy has 2 to 20
// guardians, and required is between 1 and the number of guardians.
func NewPolicy(network Network, required uint8, batches [][]byte) (*Policy, error) {
	return newPolicy(ffi.PolicyNew(uint8(network), required, batches))
}

// DecodePolicy decodes an encoded policy for network.
func DecodePolicy(network Network, encoded []byte) (*Policy, error) {
	return newPolicy(ffi.PolicyDecode(uint8(network), encoded))
}

// Encode returns the policy's encoding.
func (p *Policy) Encode() ([]byte, error) { return p.p.Encode() }

// Hash returns the policy hash: BLAKE2b-256 of the encoding, personalized with
// "Zcash_PQ48Policy". Guardians compare it out of band before they accept a policy.
func (p *Policy) Hash() ([32]byte, error) { return p.p.Hash() }

// Network returns the policy's network.
func (p *Policy) Network() Network { return Network(p.info.Network) }

// Required returns the number of guardians that must sign.
func (p *Policy) Required() uint8 { return p.info.Threshold }

// Guardians returns the number of guardians.
func (p *Policy) Guardians() int { return int(p.info.Cosigners) }

// DefinedIndices returns the indices that the policy defines: start to end-1.
func (p *Policy) DefinedIndices() (start, end uint32) {
	return p.info.DefinedStart, p.info.DefinedEnd
}

// Batch returns the whole key batch of the guardian at position guardian.
func (p *Policy) Batch(guardian int) ([]byte, error) {
	if guardian < 0 {
		return nil, errors.Join(ErrInvalidArgument, fmt.Errorf("threshold: guardian %d", guardian))
	}
	return p.p.Batch(uint32(guardian))
}

// Body returns the threshold body at index: the script that a spend of the address at
// index reveals.
func (p *Policy) Body(index uint32) ([]byte, error) { return p.p.Body(index) }

// Commitment returns the 32-byte commitment to the body at index, which a PQ output
// pays.
func (p *Policy) Commitment(index uint32) ([32]byte, error) { return p.p.Commitment(index) }

// Address returns the address at index: a Unified Address with one PQ receiver, which
// starts with "tu" on Testnet. It refuses Mainnet with ErrRefused.
func (p *Policy) Address(index uint32) (string, error) {
	address, err := p.p.Address(index)
	return string(address), err
}

// Update is the coordinator's step that extends the policy: it takes each guardian's
// next key batch, in guardian order, and returns the encoded update.
func (p *Policy) Update(nextBatches [][]byte) ([]byte, error) { return p.p.Update(nextBatches) }

// ApplyUpdate returns the policy with update applied. It checks the update without a
// seed. A guardian uses Guardian.AcceptUpdate instead, which also checks its own keys.
func (p *Policy) ApplyUpdate(update []byte) (*Policy, error) {
	return newPolicy(p.p.ApplyUpdate(update))
}

// Close frees the policy. Calls after Close return ErrClosed.
func (p *Policy) Close() { p.p.Close() }

// Guardian is a seed together with the policy it accepted. It signs only for that
// policy.
type Guardian struct {
	g        *ffi.Guardian
	position int
}

func newGuardian(g *ffi.Guardian) (*Guardian, error) {
	position, err := g.Position()
	if err != nil {
		g.Close()
		return nil, err
	}
	return &Guardian{g: g, position: int(position)}, nil
}

// AcceptUpdate checks update against the accepted policy and this guardian's own keys,
// and returns the guardian for the extended policy. The receiver stays valid.
func (g *Guardian) AcceptUpdate(update []byte) (*Guardian, error) {
	next, err := g.g.AcceptUpdate(update)
	if err != nil {
		return nil, err
	}
	return newGuardian(next)
}

// Policy returns the accepted policy.
func (g *Guardian) Policy() (*Policy, error) { return newPolicy(g.g.Policy()) }

// Position returns the guardian's position in the policy's guardian order.
func (g *Guardian) Position() int { return g.position }

// Close frees the guardian. It does not close the seed. Calls after Close return
// ErrClosed.
func (g *Guardian) Close() { g.g.Close() }

// Scheme is the signature scheme of a PQ receiver.
type Scheme uint8

// Schemes.
const (
	Bonsai Scheme = 1
)

// ParseAddress returns the scheme and commitment of an address with one PQ receiver,
// such as Policy.Address returns.
func ParseAddress(network Network, address string) (Scheme, [32]byte, error) {
	scheme, commitment, err := ffi.AddressParse(uint8(network), []byte(address))
	return Scheme(scheme), commitment, err
}
