// Package pczt builds, reviews, signs, combines and finalizes withdrawals from threshold
// addresses as PCZT v3 (ZIP 374). It treats each PCZT as opaque bytes: the library's
// PCZT roles parse it, and Common's PQ signer computes every digest it signs.
//
// The flow of one withdrawal:
//
//  1. The coordinator builds the PCZT with NewWithdrawal and sends it to the guardians.
//  2. Each guardian fetches the funding transactions of the spent coins from its own
//     node, calls Prepare, checks the Review against its own rules, records the
//     planned signatures that it approves durably, and calls Prepared.Sign.
//  3. The coordinator merges the signed copies with Combine and calls Finalize, which
//     returns the raw transaction to broadcast.
package pczt

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/valargroup/bindings/go/internal/ffi"
	"github.com/valargroup/bindings/go/threshold"
	"github.com/valargroup/bindings/go/zcashtx"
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

// TxID is a transaction ID in internal byte order. It is zcashtx.TxID.
type TxID = zcashtx.TxID

// ParseTxID parses an ID in display order, as node RPCs show it.
func ParseTxID(s string) (TxID, error) { return zcashtx.ParseTxID(s) }

// Coin is a coin that a withdrawal spends: output Output of transaction TxID, which pays
// Value to the policy's address at PolicyIndex.
type Coin struct {
	TxID        TxID
	Output      uint32
	Value       uint64
	PolicyIndex uint32
}

// Payment pays Value zatoshis to Address. Address is a transparent address, or a Unified
// Address, which receives the payment at its Bonsai PQ receiver if it has one and at its
// transparent receiver otherwise.
type Payment struct {
	Address string
	Value   uint64
}

// NewWithdrawal is the coordinator's Constructor and Updater. It builds a PCZT that
// spends coins, makes payments, and pays change to the policy's address at changeIndex.
// ZIP 48 Revision 1 allows change only to an address that the transaction spends from,
// so changeIndex must be the PolicyIndex of a coin. The fee follows ZIP 317 at
// targetHeight. Each input carries its body and every guardian's key origin.
func NewWithdrawal(policy *threshold.Policy, targetHeight uint32, coins []Coin,
	payments []Payment, changeIndex uint32) ([]byte, error) {
	if policy == nil {
		return nil, errors.Join(ErrInvalidArgument, errors.New("pczt: nil policy"))
	}
	ffiCoins := make([]ffi.Coin, len(coins))
	for i, c := range coins {
		ffiCoins[i] = ffi.Coin{TxID: c.TxID, Value: c.Value, Output: c.Output, PolicyIndex: c.PolicyIndex}
	}
	addresses := make([]string, len(payments))
	amounts := make([]uint64, len(payments))
	for i, p := range payments {
		addresses[i], amounts[i] = p.Address, p.Value
	}
	return ffi.NewWithdrawal(ffi.PolicyOf(policy), targetHeight, ffiCoins, addresses, amounts, changeIndex)
}

// OutputKind is the kind of a transaction output.
type OutputKind string

// Output kinds.
const (
	Transparent OutputKind = "transparent"
	PQ          OutputKind = "pq"
	Shielded    OutputKind = "shielded"
)

// Output is an output of the reviewed transaction.
type Output struct {
	Kind  OutputKind
	Value uint64
	// Address is the address the output pays, if it has one.
	Address string
	// Commitment is a PQ output's commitment.
	Commitment [32]byte
	// Pool is a shielded output's pool: "sapling", "orchard" or "ironwood".
	Pool string
	// PolicyIndex is the policy index whose address the output pays, or nil.
	PolicyIndex *uint32
	// Change reports whether the output is change under ZIP 48 Revision 1: it pays the
	// policy's address at PolicyIndex, which the transaction also spends from.
	Change bool
}

// InputKind is the kind of a transaction input.
type InputKind string

// Input kinds.
const (
	Legacy  InputKind = "legacy"
	PQInput InputKind = "pq"
)

// Input is an input of the reviewed transaction. Prepare checked its value against the
// funding transactions.
type Input struct {
	Kind   InputKind
	TxID   TxID
	Output uint32
	Value  uint64
	// PolicyIndex is the policy index whose address the coin pays, or nil.
	PolicyIndex *uint32
}

// PlannedSignature is a signature that the guardian plans to make. A guardian that
// counts signatures per key keys its records by Digest: a retry of one digest costs
// nothing.
type PlannedSignature struct {
	Input       uint32
	PolicyIndex uint32
	PublicKey   [40]byte
	Digest      [32]byte
}

func (p PlannedSignature) ffi() ffi.Planned {
	return ffi.Planned{PublicKey: p.PublicKey, Digest: p.Digest, Input: p.Input, PolicyIndex: p.PolicyIndex}
}

// Review is what a guardian checks before it signs.
type Review struct {
	Outputs                []Output
	Inputs                 []Input
	InputTotal             uint64
	Fee                    uint64
	RemovedFromCirculation uint64
	// ShieldedActivity names the shielded pools that the transaction touches. Sign
	// refuses a transaction that touches any.
	ShieldedActivity []string
	ExpiryHeight     uint32
	Planned          []PlannedSignature
}

type reviewJSON struct {
	Outputs []struct {
		Kind        OutputKind `json:"kind"`
		Value       uint64     `json:"value"`
		Address     *string    `json:"address"`
		Commitment  *string    `json:"commitment"`
		Pool        *string    `json:"pool"`
		Change      bool       `json:"change"`
		PolicyIndex *uint32    `json:"policy_index"`
	} `json:"outputs"`
	Inputs []struct {
		Kind        InputKind `json:"kind"`
		TxID        string    `json:"txid"`
		Output      uint32    `json:"output"`
		Value       uint64    `json:"value"`
		PolicyIndex *uint32   `json:"policy_index"`
	} `json:"inputs"`
	InputTotal             uint64   `json:"input_total"`
	Fee                    uint64   `json:"fee"`
	RemovedFromCirculation uint64   `json:"removed_from_circulation"`
	ShieldedActivity       []string `json:"shielded_activity"`
	ExpiryHeight           uint32   `json:"expiry_height"`
	Planned                []struct {
		Input       uint32 `json:"input"`
		PolicyIndex uint32 `json:"policy_index"`
		PublicKey   string `json:"public_key"`
		Digest      string `json:"digest"`
	} `json:"planned"`
}

func decodeHex(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return fmt.Errorf("pczt: the review holds %q, not %d hex bytes", s, len(dst))
	}
	copy(dst, b)
	return nil
}

func value[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

func decodeReview(raw []byte) (Review, error) {
	var j reviewJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return Review{}, fmt.Errorf("pczt: decode review: %w", err)
	}
	r := Review{
		InputTotal:             j.InputTotal,
		Fee:                    j.Fee,
		RemovedFromCirculation: j.RemovedFromCirculation,
		ShieldedActivity:       j.ShieldedActivity,
		ExpiryHeight:           j.ExpiryHeight,
	}
	for _, o := range j.Outputs {
		out := Output{
			Kind:        o.Kind,
			Value:       o.Value,
			Address:     value(o.Address),
			Pool:        value(o.Pool),
			PolicyIndex: o.PolicyIndex,
			Change:      o.Change,
		}
		if o.Commitment != nil {
			if err := decodeHex(out.Commitment[:], *o.Commitment); err != nil {
				return Review{}, err
			}
		}
		r.Outputs = append(r.Outputs, out)
	}
	for _, i := range j.Inputs {
		in := Input{Kind: i.Kind, Output: i.Output, Value: i.Value, PolicyIndex: i.PolicyIndex}
		if err := decodeHex(in.TxID[:], i.TxID); err != nil {
			return Review{}, err
		}
		r.Inputs = append(r.Inputs, in)
	}
	for _, p := range j.Planned {
		planned := PlannedSignature{Input: p.Input, PolicyIndex: p.PolicyIndex}
		if err := decodeHex(planned.PublicKey[:], p.PublicKey); err != nil {
			return Review{}, err
		}
		if err := decodeHex(planned.Digest[:], p.Digest); err != nil {
			return Review{}, err
		}
		r.Planned = append(r.Planned, planned)
	}
	return r, nil
}

// Prepared is a guardian's validated PCZT. Review and Sign use the same handle, so a
// guardian signs exactly the bytes that it reviewed.
type Prepared struct {
	p      *ffi.Prepared
	review []byte
}

// Prepare is a guardian's first step. It parses pczt for the guardian's network at
// targetHeight, and checks every coin that the PCZT claims against funding: the raw
// transactions that created the coins, which the guardian fetched from its own node. It
// then runs the PCZT signer for the guardian's seed without signing, to list the payment
// summary and every planned signature.
//
// It refuses, with ErrRefused, a PCZT whose claimed coins differ from funding, and a
// PCZT that asks the guardian's seed to sign for a key other than its own key at a
// defined index of its accepted policy, or for an input that does not spend the policy's
// address at that index. Outside Regtest, it refuses a PCZT that spends a coinbase
// output, which no node would accept.
func Prepare(guardian *threshold.Guardian, pczt []byte, funding [][]byte, targetHeight uint32) (*Prepared, error) {
	if guardian == nil {
		return nil, errors.Join(ErrInvalidArgument, errors.New("pczt: nil guardian"))
	}
	p, err := ffi.Prepare(ffi.GuardianOf(guardian), targetHeight, pczt, funding)
	if err != nil {
		return nil, err
	}
	raw, err := p.Review()
	if err != nil {
		p.Close()
		return nil, err
	}
	if _, err := decodeReview(raw); err != nil {
		p.Close()
		return nil, err
	}
	return &Prepared{p: p, review: raw}, nil
}

// Review returns what the guardian checks before it signs. Each call returns a new copy.
func (p *Prepared) Review() Review {
	r, err := decodeReview(p.review)
	if err != nil {
		panic(err) // Prepare decoded the same bytes.
	}
	return r
}

// Sign repeats the signing call of Prepare on the same PCZT and releases only the
// planned signatures in approved, which the guardian recorded durably first. It refuses
// a signature that Prepare did not plan, and a transaction with shielded activity. It
// returns the PCZT with the new signatures.
func (p *Prepared) Sign(approved []PlannedSignature) ([]byte, error) {
	planned := make([]ffi.Planned, len(approved))
	for i, a := range approved {
		planned[i] = a.ffi()
	}
	return p.p.Sign(planned)
}

// Close frees the prepared PCZT. Calls after Close return ErrClosed.
func (p *Prepared) Close() { p.p.Close() }

// Combine is the coordinator's step that merges the signatures of copies of one PCZT
// for network. It refuses copies of different transactions.
func Combine(network threshold.Network, pczts ...[]byte) ([]byte, error) {
	return ffi.Combine(uint8(network), pczts)
}

// Finalize is the coordinator's last step. It parses pczt for network at targetHeight,
// checks its claimed coins against funding, assembles each input script from the
// signatures, verifies every spend, and returns the raw transaction and its ID.
func Finalize(network threshold.Network, targetHeight uint32, pczt []byte, funding [][]byte) ([]byte, TxID, error) {
	raw, txid, err := ffi.Finalize(uint8(network), targetHeight, pczt, funding)
	return raw, txid, err
}
