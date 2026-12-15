//go:build vbregtest

package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/valargroup/bindings/go/internal/regtest"
)

// TestRegtestPilot runs the pilot's commands against a Zakura node on Regtest, as the
// Testnet pilot runs them against a Testnet node. `make test-regtest` runs it.
func TestRegtestPilot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pilot")
	pilot := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args[:1:1], append([]string{"-dir", dir}, args[1:]...)...), &out)
		t.Logf("pilot %s:\n%s", strings.Join(args, " "), out.String())
		return strings.TrimSpace(out.String()), err
	}
	if _, err := pilot("setup", "-network", "regtest", "-indices", "3"); err != nil {
		t.Fatal(err)
	}
	if _, err := pilot("setup", "-network", "regtest"); err == nil {
		t.Fatal("a second setup overwrote the seeds")
	}
	deposit, err := pilot("address", "-index", "0")
	if err != nil {
		t.Fatal(err)
	}

	n := regtest.StartMiningTo(t, t.TempDir(), deposit)
	// Blocks 2 and 3 have matured at height 102.
	out, err := pilot("balance", "-rpc", n.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "2 spendable coins") {
		t.Fatalf("balance: %s", out)
	}

	const amount = "10000"
	if _, err := pilot("withdraw", "-rpc", n.URL, "-to", regtest.TransparentMiner, "-amount", amount, "-max-fee", "1"); err == nil ||
		!strings.Contains(err.Error(), "declines") {
		t.Fatalf("a guardian approved a fee above its limit: %v", err)
	}
	if _, err := pilot("withdraw", "-rpc", n.URL, "-to", regtest.TransparentMiner, "-amount", amount, "-signers", "1,1"); err == nil {
		t.Fatal("one guardian signed twice")
	}
	out, err = pilot("withdraw", "-rpc", n.URL, "-to", regtest.TransparentMiner, "-amount", amount, "-signers", "1,2")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	sent := strings.Fields(lines[len(lines)-1])[2]

	n.Must(nil, "generate", 1)
	found := false
	for _, c := range n.UTXOs(regtest.TransparentMiner) {
		found = found || (c.TxID == sent && c.Satoshis == 10_000)
	}
	if !found {
		n.Fail(fmt.Errorf("getaddressutxos does not show the payment of %s in %s", amount, sent))
	}
	// The change went back to a policy index, so balance lists it.
	if out, err = pilot("balance", "-rpc", n.URL); err != nil || !strings.Contains(out, sent) {
		t.Fatalf("balance after the withdrawal: %s, %v", out, err)
	}
}
