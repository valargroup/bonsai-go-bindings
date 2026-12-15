//go:build vbtesting

package zcashtx

import (
	"errors"
	"strings"
	"testing"

	"github.com/valargroup/bindings/go/internal/ffi"
	"github.com/valargroup/bindings/go/threshold"
)

func TestParsesPqOutputs(t *testing.T) {
	outputs := []ffi.FundingOutput{{Commitment: [32]byte{7}, Value: 5_000}, {Commitment: [32]byte{9}, Value: 6_000}}
	raw, txid, err := ffi.TestingFunding(uint8(threshold.Testnet), 4_726_100, 1, outputs)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := Parse(threshold.Testnet, 4_726_100, raw)
	if err != nil {
		t.Fatal(err)
	}
	if tx.TxID != txid || tx.Version != 7 || tx.Coinbase || len(tx.LegacyInputs) != 1 || len(tx.PqInputs) != 0 {
		t.Fatalf("parsed %+v", tx)
	}
	if len(tx.PqOutputs) != 2 || len(tx.LegacyOutputs) != 0 {
		t.Fatalf("outputs %+v %+v", tx.LegacyOutputs, tx.PqOutputs)
	}
	for j, o := range tx.PqOutputs {
		if o.Index != uint32(j) || o.Value != outputs[j].Value || o.Commitment != outputs[j].Commitment ||
			o.Scheme != threshold.Bonsai || !strings.HasPrefix(o.Address, "tu") {
			t.Fatalf("output %d = %+v", j, o)
		}
		scheme, commitment, err := threshold.ParseAddress(threshold.Testnet, o.Address)
		if err != nil || scheme != threshold.Bonsai || commitment != o.Commitment {
			t.Fatalf("output %d address parses to %d, %x, %v", j, scheme, commitment, err)
		}
	}
	if _, err := Parse(threshold.Testnet, 4_726_100, append(raw, 0)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("trailing bytes: %v", err)
	}
	if _, err := Parse(threshold.Testnet, 4_726_100, raw[:len(raw)/2]); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a cut transaction: %v", err)
	}
}

func TestTxIDDisplayOrder(t *testing.T) {
	var id TxID
	id[0] = 0xab
	if s := id.String(); s[len(s)-2:] != "ab" {
		t.Fatalf("String() = %s", s)
	}
	if parsed, err := ParseTxID(id.String()); err != nil || parsed != id {
		t.Fatalf("ParseTxID(String()) = %x, %v", parsed, err)
	}
}
