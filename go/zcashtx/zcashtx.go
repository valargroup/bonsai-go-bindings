// Package zcashtx parses raw Zcash transactions of every version through v7 with Common's
// decoder. It is for an indexer that reads raw blocks instead of a node's RPC: it reports
// the outpoints that each input spends and each output with the outpoint index that a
// later spend names, including PQ outputs and their addresses.
package zcashtx

import (
	"encoding/hex"
	"encoding/json"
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

type spentJSON struct {
	TxID   string `json:"txid"`
	Output uint32 `json:"output"`
}

type transactionJSON struct {
	TxID          string      `json:"txid"`
	Version       uint32      `json:"version"`
	LockTime      uint32      `json:"lock_time"`
	ExpiryHeight  uint32      `json:"expiry_height"`
	Coinbase      bool        `json:"coinbase"`
	LegacyInputs  []spentJSON `json:"legacy_inputs"`
	PqInputs      []spentJSON `json:"pq_inputs"`
	LegacyOutputs []struct {
		Index   uint32  `json:"index"`
		Value   uint64  `json:"value"`
		Script  string  `json:"script"`
		Address *string `json:"address"`
	} `json:"legacy_outputs"`
	PqOutputs []struct {
		Index      uint32  `json:"index"`
		Value      uint64  `json:"value"`
		Format     uint8   `json:"format"`
		Scheme     uint8   `json:"scheme"`
		Commitment string  `json:"commitment"`
		Address    *string `json:"address"`
	} `json:"pq_outputs"`
	Shielded []string `json:"shielded"`
}

func fixed(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return fmt.Errorf("zcashtx: the description holds %q, not %d hex bytes", s, len(dst))
	}
	copy(dst, b)
	return nil
}

func outpoints(in []spentJSON) ([]OutPoint, error) {
	out := make([]OutPoint, len(in))
	for i, s := range in {
		if err := fixed(out[i].TxID[:], s.TxID); err != nil {
			return nil, err
		}
		out[i].Output = s.Output
	}
	return out, nil
}

// Parse parses raw, a transaction of network in the block at height. The height selects
// the consensus branch of a transaction older than v5. Parse refuses trailing bytes.
func Parse(network threshold.Network, height uint32, raw []byte) (Transaction, error) {
	description, err := ffi.TransactionParse(uint8(network), height, raw)
	if err != nil {
		return Transaction{}, err
	}
	var j transactionJSON
	if err := json.Unmarshal(description, &j); err != nil {
		return Transaction{}, fmt.Errorf("zcashtx: decode description: %w", err)
	}
	tx := Transaction{
		Version:      j.Version,
		LockTime:     j.LockTime,
		ExpiryHeight: j.ExpiryHeight,
		Coinbase:     j.Coinbase,
		Shielded:     j.Shielded,
	}
	if err := fixed(tx.TxID[:], j.TxID); err != nil {
		return Transaction{}, err
	}
	if tx.LegacyInputs, err = outpoints(j.LegacyInputs); err != nil {
		return Transaction{}, err
	}
	if tx.PqInputs, err = outpoints(j.PqInputs); err != nil {
		return Transaction{}, err
	}
	for _, o := range j.LegacyOutputs {
		script, err := hex.DecodeString(o.Script)
		if err != nil {
			return Transaction{}, fmt.Errorf("zcashtx: decode script: %w", err)
		}
		out := LegacyOutput{Index: o.Index, Value: o.Value, Script: script}
		if o.Address != nil {
			out.Address = *o.Address
		}
		tx.LegacyOutputs = append(tx.LegacyOutputs, out)
	}
	for _, o := range j.PqOutputs {
		out := PqOutput{Index: o.Index, Value: o.Value, Format: o.Format, Scheme: threshold.Scheme(o.Scheme)}
		if err := fixed(out.Commitment[:], o.Commitment); err != nil {
			return Transaction{}, err
		}
		if o.Address != nil {
			out.Address = *o.Address
		}
		tx.PqOutputs = append(tx.PqOutputs, out)
	}
	return tx, nil
}
