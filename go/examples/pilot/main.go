// Command pilot runs a 2-of-3 threshold deposit and withdrawal against a Zakura node,
// for the Testnet pilot (bindings-6) and as an example of the Go API. One process plays
// the coordinator and all three guardians, and it keeps the three seeds unencrypted in
// one directory. It is for Testnet and Regtest only; the library refuses Mainnet
// threshold keys.
//
//	pilot setup    -dir D -network testnet [-indices 10]
//	pilot address  -dir D [-index 0]
//	pilot balance  -dir D -rpc URL [-cookie FILE]
//	pilot withdraw -dir D -rpc URL [-cookie FILE] -to ADDRESS -amount ZATOSHIS [-signers 0,1] [-dry-run]
//
// setup makes three seeds, exports a key batch from each, builds the policy, and has
// each guardian accept it. address prints the deposit address of an index. balance
// lists the policy's coins that the node knows. withdraw builds a withdrawal that pays
// -amount to -to, has the -signers guardians review and sign it, finalizes it and sends
// it to the node.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/valargroup/bindings/go/pczt"
	"github.com/valargroup/bindings/go/threshold"
	"github.com/valargroup/bindings/go/zcashtx"
)

const (
	guardians = 3
	required  = 2
	// coinbaseMaturity is the number of confirmations after which a coinbase output is
	// spendable.
	coinbaseMaturity = 100
	// maxInputs keeps a withdrawal under Zakura's 320,000-byte transaction limit: each
	// 2-of-3 input adds 15,806 bytes.
	maxInputs = 18
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pilot:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pilot setup|address|balance|withdraw -dir D ...")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := flags.String("dir", "", "the directory that holds the seeds and the policy")
	network := flags.String("network", "testnet", "setup: testnet or regtest")
	indices := flags.Uint("indices", 10, "setup: the number of address indices to define")
	index := flags.Uint("index", 0, "address: the address index")
	rpc := flags.String("rpc", "http://127.0.0.1:18232/", "the node's RPC URL")
	cookie := flags.String("cookie", "", "the node's RPC cookie file, if it uses cookie authentication")
	to := flags.String("to", "", "withdraw: the address to pay")
	amount := flags.Uint64("amount", 0, "withdraw: the zatoshis to pay")
	signers := flags.String("signers", "0,1", "withdraw: the positions of the guardians that sign")
	maxFee := flags.Uint64("max-fee", 2_000_000, "withdraw: the largest fee a guardian approves, in zatoshis")
	dryRun := flags.Bool("dry-run", false, "withdraw: print the transaction instead of sending it")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	switch args[0] {
	case "setup":
		n, err := parseNetwork(*network)
		if err != nil {
			return err
		}
		return setup(*dir, n, uint32(*indices), out)
	case "address":
		p, err := loadPolicy(*dir)
		if err != nil {
			return err
		}
		defer p.Close()
		a, err := p.Address(uint32(*index))
		if err != nil {
			return err
		}
		fmt.Fprintln(out, a)
		return nil
	case "balance", "withdraw":
		n, err := newNode(*rpc, *cookie)
		if err != nil {
			return err
		}
		if args[0] == "balance" {
			return balance(*dir, n, out)
		}
		positions, err := parsePositions(*signers)
		if err != nil {
			return err
		}
		_, err = withdraw(*dir, n, request{to: *to, amount: *amount, signers: positions, maxFee: *maxFee, dryRun: *dryRun}, out)
		return err
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func parseNetwork(s string) (threshold.Network, error) {
	for _, n := range []threshold.Network{threshold.Testnet, threshold.Regtest} {
		if s == n.String() {
			return n, nil
		}
	}
	return 0, fmt.Errorf("network %q: use testnet or regtest", s)
}

func parsePositions(s string) ([]int, error) {
	var positions []int
	for field := range strings.SplitSeq(s, ",") {
		p, err := strconv.Atoi(field)
		if err != nil || p < 0 || p >= guardians || slices.Contains(positions, p) {
			return nil, fmt.Errorf("-signers %q: name %d distinct positions from 0 to %d", s, required, guardians-1)
		}
		positions = append(positions, p)
	}
	if len(positions) != required {
		return nil, fmt.Errorf("-signers %q: name %d distinct positions from 0 to %d", s, required, guardians-1)
	}
	return positions, nil
}

func seedPath(dir string, position int) string {
	return filepath.Join(dir, fmt.Sprintf("guardian-%d.seed", position))
}

// setup makes the seeds and the policy. Each guardian exports a batch of keys for
// indices 0 to indices-1. In production each guardian runs on its own machine, backs up
// its seed encrypted, and compares the policy hash with the others out of band.
func setup(dir string, network threshold.Network, indices uint32, out io.Writer) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var batches [][]byte
	for position := range guardians {
		s, err := threshold.GenerateSeed()
		if err != nil {
			return err
		}
		defer s.Close()
		secret, err := s.Export()
		if err != nil {
			return err
		}
		// O_EXCL keeps setup from overwriting the seed of an existing pilot.
		f, err := os.OpenFile(seedPath(dir, position), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(secret)
		clear(secret)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		batch, err := s.ExportBatch(threshold.Account{Network: network}, 0, indices)
		if err != nil {
			return err
		}
		batches = append(batches, batch)
	}
	p, err := threshold.NewPolicy(network, required, batches)
	if err != nil {
		return err
	}
	defer p.Close()
	encoded, err := p.Encode()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.bin"), encoded, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "network"), []byte(network.String()+"\n"), 0o600); err != nil {
		return err
	}
	guards, err := loadGuardians(dir, p, []int{0, 1, 2})
	if err != nil {
		return err
	}
	closeAll(guards)
	hash, err := p.Hash()
	if err != nil {
		return err
	}
	deposit, err := p.Address(0)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "policy %x: %d-of-%d on %s, indices 0 to %d\n", hash, required, guardians, network, indices-1)
	fmt.Fprintf(out, "deposit address 0: %s\n", deposit)
	return nil
}

func loadPolicy(dir string) (*threshold.Policy, error) {
	name, err := os.ReadFile(filepath.Join(dir, "network"))
	if err != nil {
		return nil, err
	}
	network, err := parseNetwork(strings.TrimSpace(string(name)))
	if err != nil {
		return nil, err
	}
	encoded, err := os.ReadFile(filepath.Join(dir, "policy.bin"))
	if err != nil {
		return nil, err
	}
	return threshold.DecodePolicy(network, encoded)
}

// loadGuardians imports the seeds at positions and has each accept p.
func loadGuardians(dir string, p *threshold.Policy, positions []int) ([]*threshold.Guardian, error) {
	var guards []*threshold.Guardian
	for _, position := range positions {
		secret, err := os.ReadFile(seedPath(dir, position))
		if err != nil {
			closeAll(guards)
			return nil, err
		}
		s, err := threshold.ImportSeed(secret)
		if err != nil {
			closeAll(guards)
			return nil, err
		}
		g, err := s.Accept(p)
		s.Close()
		if err != nil {
			closeAll(guards)
			return nil, fmt.Errorf("guardian %d: %w", position, err)
		}
		guards = append(guards, g)
	}
	return guards, nil
}

func closeAll(guards []*threshold.Guardian) {
	for _, g := range guards {
		g.Close()
	}
}

// coin is a spendable coin of the policy with the transaction that created it.
type coin struct {
	pczt.Coin
	funding []byte
}

// coins returns the policy's coins that the node reports, after checking each against
// its parsed funding transaction. It leaves out a coinbase output that has not matured, and
// outside Regtest every coinbase output (see the note at the check).
func coins(p *threshold.Policy, n *node, tip uint32) ([]coin, error) {
	start, end := p.DefinedIndices()
	indexOf := map[string]uint32{}
	var addresses []string
	for index := start; index < end; index++ {
		a, err := p.Address(index)
		if err != nil {
			return nil, err
		}
		indexOf[a] = index
		addresses = append(addresses, a)
	}
	utxos, err := n.utxos(addresses)
	if err != nil {
		return nil, err
	}
	funding := map[string][]byte{}
	var found []coin
	for _, u := range utxos {
		index, ok := indexOf[u.Address]
		if !ok {
			return nil, fmt.Errorf("the node returned a coin of %s, which is not a policy address", u.Address)
		}
		raw, ok := funding[u.TxID]
		if !ok {
			if raw, err = n.rawTransaction(u.TxID); err != nil {
				return nil, err
			}
			funding[u.TxID] = raw
		}
		tx, err := zcashtx.Parse(p.Network(), u.Height, raw)
		if err != nil {
			return nil, fmt.Errorf("transaction %s: %w", u.TxID, err)
		}
		if tx.TxID.String() != u.TxID {
			return nil, fmt.Errorf("the node returned transaction %s for %s", tx.TxID, u.TxID)
		}
		commitment, err := p.Commitment(index)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(tx.PqOutputs, func(o zcashtx.PqOutput) bool { return o.Index == u.OutputIndex })
		if i < 0 || tx.PqOutputs[i].Commitment != commitment || tx.PqOutputs[i].Value != u.Satoshis {
			return nil, fmt.Errorf("transaction %s has no output %d that pays %d zatoshis to index %d", u.TxID, u.OutputIndex, u.Satoshis, index)
		}
		if tx.Coinbase && p.Network() != threshold.Regtest {
			// Consensus lets a transaction spend a coinbase output only if it has no
			// transparent outputs, and PQ outputs count as transparent. A withdrawal always
			// has one, so outside Regtest, which waives the rule, only a shielding
			// transaction can spend this coin.
			fmt.Fprintf(os.Stderr, "skipping coinbase coin %s:%d (%d zatoshis): only a shielding transaction can spend it\n",
				u.TxID, u.OutputIndex, u.Satoshis)
			continue
		}
		if tx.Coinbase && tip+1-u.Height < coinbaseMaturity {
			continue
		}
		found = append(found, coin{
			Coin:    pczt.Coin{TxID: tx.TxID, Output: u.OutputIndex, Value: u.Satoshis, PolicyIndex: index},
			funding: raw,
		})
	}
	return found, nil
}

func balance(dir string, n *node, out io.Writer) error {
	p, err := loadPolicy(dir)
	if err != nil {
		return err
	}
	defer p.Close()
	tip, err := n.height()
	if err != nil {
		return err
	}
	found, err := coins(p, n, tip)
	if err != nil {
		return err
	}
	var total uint64
	for _, c := range found {
		fmt.Fprintf(out, "%s:%d index %d: %d zatoshis\n", c.TxID, c.Output, c.PolicyIndex, c.Value)
		total += c.Value
	}
	fmt.Fprintf(out, "%d spendable coins, %d zatoshis, at height %d\n", len(found), total, tip)
	return nil
}

type request struct {
	to      string
	amount  uint64
	signers []int
	maxFee  uint64
	dryRun  bool
}

// build adds the largest coins one by one until they pay for the withdrawal, and
// returns the PCZT with the coins it spends. Change goes to the first coin's index.
func build(p *threshold.Policy, target uint32, found []coin, payments []pczt.Payment) ([]byte, []coin, error) {
	slices.SortFunc(found, func(a, b coin) int { return -compare(a.Value, b.Value) })
	err := errors.New("the policy has no spendable coin")
	for count := 1; count <= min(len(found), maxInputs); count++ {
		spent := found[:count]
		var inputs []pczt.Coin
		for _, c := range spent {
			inputs = append(inputs, c.Coin)
		}
		var built []byte
		if built, err = pczt.NewWithdrawal(p, target, inputs, payments, spent[0].PolicyIndex); err == nil {
			return built, spent, nil
		}
	}
	return nil, nil, err
}

func compare(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// approve is each guardian's own rule in this pilot: every output is change or the
// requested payment, and the fee is at most maxFee.
func approve(review pczt.Review, req request) error {
	paid := false
	for _, o := range review.Outputs {
		switch {
		case o.Change:
		case !paid && o.Address == req.to && o.Value == req.amount:
			paid = true
		default:
			return fmt.Errorf("output %+v is neither change nor the requested payment", o)
		}
	}
	if !paid {
		return errors.New("the transaction does not make the requested payment")
	}
	if review.Fee > req.maxFee {
		return fmt.Errorf("the fee of %d zatoshis exceeds %d", review.Fee, req.maxFee)
	}
	return nil
}

// withdraw runs the coordinator and the -signers guardians and returns the
// transaction's display-order ID.
func withdraw(dir string, n *node, req request, out io.Writer) (string, error) {
	if req.to == "" || req.amount == 0 {
		return "", errors.New("withdraw needs -to and -amount")
	}
	p, err := loadPolicy(dir)
	if err != nil {
		return "", err
	}
	defer p.Close()
	guards, err := loadGuardians(dir, p, req.signers)
	if err != nil {
		return "", err
	}
	defer closeAll(guards)
	tip, err := n.height()
	if err != nil {
		return "", err
	}
	target := tip + 1
	found, err := coins(p, n, tip)
	if err != nil {
		return "", err
	}

	// The coordinator builds the PCZT.
	built, spent, err := build(p, target, found, []pczt.Payment{{Address: req.to, Value: req.amount}})
	if err != nil {
		return "", err
	}
	var funding [][]byte
	for _, c := range spent {
		funding = append(funding, c.funding)
	}
	fmt.Fprintf(out, "spending %d coins at target height %d\n", len(spent), target)

	// Each guardian checks the PCZT against the funding transactions, reviews it and
	// signs. A production guardian fetches the funding from its own node.
	var signed [][]byte
	for _, g := range guards {
		prepared, err := pczt.Prepare(g, built, funding, target)
		if err != nil {
			return "", fmt.Errorf("guardian %d: %w", g.Position(), err)
		}
		review := prepared.Review()
		if err := approve(review, req); err != nil {
			prepared.Close()
			return "", fmt.Errorf("guardian %d declines: %w", g.Position(), err)
		}
		s, err := prepared.Sign(review.Planned)
		prepared.Close()
		if err != nil {
			return "", fmt.Errorf("guardian %d: %w", g.Position(), err)
		}
		fmt.Fprintf(out, "guardian %d signed %d inputs; fee %d zatoshis\n", g.Position(), len(review.Planned), review.Fee)
		signed = append(signed, s)
	}

	// The coordinator combines the signatures and extracts the transaction.
	combined, err := pczt.Combine(p.Network(), signed...)
	if err != nil {
		return "", err
	}
	raw, txid, err := pczt.Finalize(p.Network(), target, combined, funding)
	if err != nil {
		return "", err
	}
	if req.dryRun {
		fmt.Fprintf(out, "transaction %s (%d bytes) not sent\n", txid, len(raw))
		return txid.String(), nil
	}
	sent, err := n.send(raw)
	if err != nil {
		return "", err
	}
	if sent != txid.String() {
		return "", fmt.Errorf("the node returned ID %s for transaction %s", sent, txid)
	}
	fmt.Fprintf(out, "sent transaction %s (%d bytes)\n", sent, len(raw))
	return sent, nil
}
