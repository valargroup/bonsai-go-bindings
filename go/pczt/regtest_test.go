//go:build vbregtest && vbtesting

package pczt

// TestRegtestWithdrawal runs a 2-of-3 withdrawal against a real Zakura node on Regtest:
// the node mines to a policy address, the indexer path finds the coin through
// getaddressutxos, and the node accepts and mines the withdrawal. `make test-regtest`
// runs it with VB_ZAKURAD set to a zakurad binary.

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/valargroup/bindings/go/internal/regtest"
	"github.com/valargroup/bindings/go/threshold"
	"github.com/valargroup/bindings/go/zcashtx"
)

func TestRegtestWithdrawal(t *testing.T) {
	const net = threshold.Regtest
	seeds := []*threshold.Seed{seed(t, 1), seed(t, 2), seed(t, 3)}
	var batches [][]byte
	for _, s := range seeds {
		b, err := s.ExportBatch(threshold.Account{Network: net}, 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, b)
	}
	policy, err := threshold.NewPolicy(net, 2, batches)
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	var guardians []*threshold.Guardian
	for _, s := range seeds[:2] {
		g, err := s.Accept(policy)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		guardians = append(guardians, g)
	}
	deposit, err := policy.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	payee, err := policy.Address(1)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("deposit address %s", deposit)

	n := regtest.StartMiningTo(t, t.TempDir(), deposit)
	coins := n.UTXOs(deposit)
	if len(coins) == 0 {
		n.Fail(fmt.Errorf("getaddressutxos found no coin at %s", deposit))
	}
	first := coins[0]
	for _, c := range coins {
		if c.Height < first.Height {
			first = c
		}
	}
	t.Logf("spending %d zatoshis from %s:%d at height %d", first.Satoshis, first.TxID, first.OutputIndex, first.Height)
	txid, err := ParseTxID(first.TxID)
	if err != nil {
		t.Fatal(err)
	}
	var fundingHex string
	n.Must(&fundingHex, "getrawtransaction", first.TxID, 0)
	funding, err := hex.DecodeString(fundingHex)
	if err != nil {
		t.Fatal(err)
	}
	// The parser must name the coin by the outpoint index that the node reports.
	coinbase, err := zcashtx.Parse(net, first.Height, funding)
	if err != nil {
		t.Fatal(err)
	}
	if !coinbase.Coinbase || coinbase.TxID != txid {
		t.Fatalf("the funding transaction parses as %+v", coinbase)
	}
	paid := false
	for _, o := range coinbase.PqOutputs {
		paid = paid || (o.Index == first.OutputIndex && o.Address == deposit && o.Value == first.Satoshis)
	}
	if !paid {
		t.Fatalf("the parsed coinbase has no output %d paying %d to the deposit address: %+v", first.OutputIndex, first.Satoshis, coinbase.PqOutputs)
	}
	var tip uint32
	n.Must(&tip, "getblockcount")
	target := tip + 1

	pay := first.Satoshis / 2
	p, err := NewWithdrawal(policy, target, []Coin{{TxID: txid, Output: first.OutputIndex, Value: first.Satoshis, PolicyIndex: 0}},
		[]Payment{{Address: payee, Value: pay}, {Address: regtest.TransparentMiner, Value: 10_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var signed [][]byte
	for _, g := range guardians {
		prepared, err := Prepare(g, p, [][]byte{funding}, target)
		if err != nil {
			t.Fatal(err)
		}
		review := prepared.Review()
		t.Logf("guardian %d reviews %d outputs and a fee of %d", g.Position(), len(review.Outputs), review.Fee)
		s, err := prepared.Sign(review.Planned)
		prepared.Close()
		if err != nil {
			t.Fatal(err)
		}
		signed = append(signed, s)
	}
	combined, err := Combine(net, signed...)
	if err != nil {
		t.Fatal(err)
	}
	raw, wantID, err := Finalize(net, target, combined, [][]byte{funding})
	if err != nil {
		t.Fatal(err)
	}

	var sent string
	n.Must(&sent, "sendrawtransaction", hex.EncodeToString(raw))
	if sent != wantID.String() {
		t.Fatalf("sendrawtransaction returned %s, want %s", sent, wantID)
	}
	n.Must(nil, "generate", 1)
	var mined struct {
		Height        uint32 `json:"height"`
		Confirmations uint32 `json:"confirmations"`
	}
	n.Must(&mined, "getrawtransaction", sent, 1)
	if mined.Confirmations == 0 {
		n.Fail(fmt.Errorf("the withdrawal %s is not in a block", sent))
	}
	t.Logf("withdrawal %s mined at height %d (%d bytes)", sent, mined.Height, len(raw))
	withdrawal, err := zcashtx.Parse(net, mined.Height, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(withdrawal.PqInputs) != 1 || withdrawal.PqInputs[0] != (zcashtx.OutPoint{TxID: txid, Output: first.OutputIndex}) {
		t.Fatalf("the withdrawal spends %+v", withdrawal.PqInputs)
	}

	found := false
	for _, c := range n.UTXOs(payee) {
		found = found || (c.TxID == sent && c.Satoshis == pay)
	}
	if !found {
		n.Fail(fmt.Errorf("getaddressutxos does not show the payment of %d to %s", pay, payee))
	}
	found = false
	for _, c := range n.UTXOs(regtest.TransparentMiner) {
		found = found || (c.TxID == sent && c.Satoshis == 10_000)
	}
	if !found {
		n.Fail(fmt.Errorf("getaddressutxos does not show the payment to %s", regtest.TransparentMiner))
	}
	for _, c := range n.UTXOs(deposit) {
		if c.TxID == first.TxID && c.OutputIndex == first.OutputIndex {
			n.Fail(fmt.Errorf("the spent coin is still unspent"))
		}
	}
}
