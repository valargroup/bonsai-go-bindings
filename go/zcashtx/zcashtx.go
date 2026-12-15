// Package zcashtx parses raw Zcash transactions of every version through v7 with Common's
// decoder. It is for an indexer that reads raw blocks instead of a node's RPC: it reports
// the outpoints that each input spends and each output with the outpoint index that a
// later spend names, including PQ outputs and their addresses.
package zcashtx

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/valargroup/bindings/go/internal/ffi"
	"github.com/valargroup/bindings/go/threshold"
)

// Errors that this package's functions return, matched with errors.Is. Each is the same
// value in every package of this module.
var (
	ErrInvalidArgument = ffi.ErrInvalidArgument
	ErrPanic           = ffi.ErrPanic
	ErrABIMismatch     = ffi.ErrABIMismatch
)

// TxID is a transaction ID in internal byte order, as transactions and PCZTs store it.
// Node RPCs and block explorers display it reversed.
type TxID [32]byte

// String returns the ID in display order, as node RPCs show it.
func (id TxID) String() string {
	reversed := id
	slices.Reverse(reversed[:])
	return hex.EncodeToString(reversed[:])
}

// ParseTxID parses an ID in display order, as node RPCs show it.
func ParseTxID(s string) (TxID, error) {
	var id TxID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, errors.Join(ErrInvalidArgument, fmt.Errorf("zcashtx: %q is not a 32-byte hex transaction ID", s))
	}
	copy(id[:], b)
	slices.Reverse(id[:])
	return id, nil
}

// OutPoint names an output of an earlier transaction.
type OutPoint struct {
	TxID   TxID
	Output uint32
}

// LegacyOutput is a transparent output with a script.
type LegacyOutput struct {
	// Index is the outpoint index that a spend of the output names.
	Index  uint32
	Value  uint64
	Script []byte
	// Address is the P2PKH or P2SH address that the script pays, or empty.
	Address string
}

// PqOutput is a post-quantum transparent output: a value and a commitment to the script
// that a spend reveals.
type PqOutput struct {
	// Index is the outpoint index that a spend of the output names: the number of legacy
	// outputs plus the PQ output's position.
	Index      uint32
	Value      uint64
	Format     uint8
	Scheme     threshold.Scheme
	Commitment [32]byte
	// Address is the address with this one PQ receiver, or empty for an unknown scheme.
	Address string
}

// Transaction is what an indexer needs from a transaction.
type Transaction struct {
	TxID         TxID
	Version      uint32
	LockTime     uint32
	ExpiryHeight uint32
	Coinbase     bool
	// LegacyInputs and PqInputs are the outpoints that the inputs spend. A coinbase has
	// none.
	LegacyInputs  []OutPoint
	PqInputs      []OutPoint
	LegacyOutputs []LegacyOutput
	PqOutputs     []PqOutput
	// Shielded names the shielded pools that the transaction touches.
	Shielded []string
}

func outpoints(in []spentJSON) []OutPoint {
	out := make([]OutPoint, len(in))
	for i, s := range in {
		out[i] = OutPoint{TxID: TxID(s.TxID), Output: s.Output}
	}
	return out
}

// Parse parses raw, a transaction of network in the block at height. The height selects
// the consensus branch of a transaction older than v5. Parse refuses trailing bytes.
func Parse(network threshold.Network, height uint32, raw []byte) (Transaction, error) {
	description, err := ffi.TransactionParse(uint8(network), height, raw)
	if err != nil {
		return Transaction{}, err
	}
	var j parsedJSON
	if err := decodeJSON(description, &j); err != nil {
		return Transaction{}, fmt.Errorf("zcashtx: decode description: %w", err)
	}
	tx := Transaction{
		TxID:         TxID(j.TxID),
		Version:      j.Version,
		LockTime:     j.LockTime,
		ExpiryHeight: j.ExpiryHeight,
		Coinbase:     j.Coinbase,
		LegacyInputs: outpoints(j.LegacyInputs),
		PqInputs:     outpoints(j.PqInputs),
		Shielded:     j.Shielded,
	}
	for _, o := range j.LegacyOutputs {
		out := LegacyOutput{Index: o.Index, Value: o.Value, Script: o.Script}
		if o.Address != nil {
			out.Address = *o.Address
		}
		tx.LegacyOutputs = append(tx.LegacyOutputs, out)
	}
	for _, o := range j.PqOutputs {
		out := PqOutput{Index: o.Index, Value: o.Value, Format: o.Format, Scheme: threshold.Scheme(o.Scheme),
			Commitment: o.Commitment}
		if o.Address != nil {
			out.Address = *o.Address
		}
		tx.PqOutputs = append(tx.PqOutputs, out)
	}
	return tx, nil
}
