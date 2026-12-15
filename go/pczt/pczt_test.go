//go:build vbtesting

package pczt

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/valargroup/bindings/go/internal/ffi"
	"github.com/valargroup/bindings/go/threshold"
)

const (
	network = threshold.Testnet
	// target is a height after NU8 activates on Testnet.
	target = 4_726_100
	payee  = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"
)

type fixture struct {
	seeds     []*threshold.Seed
	policy    *threshold.Policy
	guardians []*threshold.Guardian
}

func seed(t testing.TB, fill byte) *threshold.Seed {
	t.Helper()
	s, err := threshold.ImportSeed(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func newPolicy(t testing.TB, required uint8, seeds ...*threshold.Seed) *threshold.Policy {
	t.Helper()
	var batches [][]byte
	for _, s := range seeds {
		b, err := s.ExportBatch(threshold.Account{Network: network}, 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, b)
	}
	p, err := threshold.NewPolicy(network, required, batches)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// newFixture makes three guardians that accept a 2-of-3 policy with two indices.
func newFixture(t testing.TB) fixture {
	t.Helper()
	f := fixture{seeds: []*threshold.Seed{seed(t, 1), seed(t, 2), seed(t, 3)}}
	f.policy = newPolicy(t, 2, f.seeds...)
	for _, s := range f.seeds {
		g, err := s.Accept(f.policy)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		f.guardians = append(f.guardians, g)
	}
	return f
}

// fund makes a funding transaction whose output i pays values[i] to the policy's address
// at indices[i], and returns it with the coins it creates.
func fund(t testing.TB, p *threshold.Policy, nonce uint32, indices []uint32, values []uint64) ([]byte, []Coin) {
	t.Helper()
	outputs := make([]ffi.FundingOutput, len(indices))
	for i, index := range indices {
		commitment, err := p.Commitment(index)
		if err != nil {
			t.Fatal(err)
		}
		outputs[i] = ffi.FundingOutput{Commitment: commitment, Value: values[i]}
	}
	raw, txid, err := ffi.TestingFunding(uint8(network), target, nonce, outputs)
	if err != nil {
		t.Fatal(err)
	}
	coins := make([]Coin, len(indices))
	for i, index := range indices {
		coins[i] = Coin{TxID: txid, Output: uint32(i), Value: values[i], PolicyIndex: index}
	}
	return raw, coins
}

func prepare(t testing.TB, g *threshold.Guardian, pczt []byte, funding [][]byte) *Prepared {
	t.Helper()
	p, err := Prepare(g, pczt, funding, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestTwoOfThreeWithdrawal(t *testing.T) {
	f := newFixture(t)
	funding, coins := fund(t, f.policy, 1, []uint32{0, 1}, []uint64{3_000_000, 2_000_000})
	other := newPolicy(t, 1, seed(t, 7), seed(t, 8))
	pqPayee, err := other.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	payments := []Payment{{Address: payee, Value: 1_000_000}, {Address: pqPayee, Value: 500_000}}
	pczt, err := NewWithdrawal(f.policy, target, coins, payments, 1)
	if err != nil {
		t.Fatal(err)
	}

	var signed [][]byte
	for i, g := range f.guardians[:2] {
		prepared := prepare(t, g, pczt, [][]byte{funding})
		review := prepared.Review()
		if len(review.Outputs) != 3 || len(review.Inputs) != 2 || len(review.Planned) != 2 {
			t.Fatalf("guardian %d review: %+v", i, review)
		}
		if o := review.Outputs[0]; o.Kind != Transparent || o.Address != payee || o.Value != 1_000_000 || o.Change {
			t.Fatalf("output 0 = %+v", o)
		}
		wantCommitment, _ := other.Commitment(0)
		if o := review.Outputs[1]; o.Kind != PQ || o.Address != pqPayee || o.Commitment != wantCommitment || o.Change || o.PolicyIndex != nil {
			t.Fatalf("output 1 = %+v", o)
		}
		if o := review.Outputs[2]; o.Kind != PQ || !o.Change || o.PolicyIndex == nil || *o.PolicyIndex != 1 {
			t.Fatalf("output 2 = %+v", o)
		}
		var outputs uint64
		for _, o := range review.Outputs {
			outputs += o.Value
		}
		if review.InputTotal != 5_000_000 || review.Fee == 0 || outputs+review.Fee != review.InputTotal {
			t.Fatalf("totals: inputs %d, outputs %d, fee %d", review.InputTotal, outputs, review.Fee)
		}
		if len(review.ShieldedActivity) != 0 {
			t.Fatalf("shielded activity %v", review.ShieldedActivity)
		}
		for _, in := range review.Inputs {
			if in.Kind != PQInput || in.TxID != coins[0].TxID || in.PolicyIndex == nil {
				t.Fatalf("input %+v", in)
			}
		}
		out, err := prepared.Sign(review.Planned)
		if err != nil {
			t.Fatal(err)
		}
		signed = append(signed, out)
	}

	if _, _, err := Finalize(network, target, signed[0], [][]byte{funding}); err == nil {
		t.Fatal("one guardian's signatures finalize")
	}
	combined, err := Combine(network, signed...)
	if err != nil {
		t.Fatal(err)
	}
	raw, txid, err := Finalize(network, target, combined, [][]byte{funding})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || txid == (TxID{}) {
		t.Fatal("Finalize returned no transaction")
	}
	parsed, err := ParseTxID(txid.String())
	if err != nil || parsed != txid {
		t.Fatalf("ParseTxID(String()) = %v, %v", parsed, err)
	}
}

func TestWithheldApprovalSignsNothing(t *testing.T) {
	f := newFixture(t)
	funding, coins := fund(t, f.policy, 2, []uint32{0}, []uint64{3_000_000})
	pczt, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 1_000_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	prepared := prepare(t, f.guardians[0], pczt, [][]byte{funding})
	unsigned, err := prepared.Sign(nil)
	if err != nil {
		t.Fatal(err)
	}
	again := prepare(t, f.guardians[1], unsigned, [][]byte{funding})
	if len(again.Review().Planned) != 1 {
		t.Fatal("the second guardian lost its planned signature")
	}
	combined, err := Combine(network, unsigned, pczt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Finalize(network, target, combined, [][]byte{funding}); err == nil {
		t.Fatal("a PCZT with no signatures finalizes")
	}
}

func TestPrepareRefusesLies(t *testing.T) {
	f := newFixture(t)
	funding, coins := fund(t, f.policy, 3, []uint32{0, 1}, []uint64{3_000_000, 2_000_000})
	payments := []Payment{{payee, 1_000_000}}

	lie := func(name string, coins []Coin, funding [][]byte) {
		t.Helper()
		pczt, err := NewWithdrawal(f.policy, target, coins, payments, coins[0].PolicyIndex)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Prepare(f.guardians[0], pczt, funding, target); !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: Prepare = %v", name, err)
		}
	}
	higher := append([]Coin(nil), coins...)
	higher[0].Value++
	lie("a coin claimed at a higher value", higher, [][]byte{funding})
	lower := append([]Coin(nil), coins...)
	lower[1].Value--
	lie("a coin claimed at a lower value", lower, [][]byte{funding})
	swapped := append([]Coin(nil), coins...)
	swapped[0].PolicyIndex, swapped[1].PolicyIndex = 1, 0
	lie("coins claimed at each other's index", swapped, [][]byte{funding})
	otherFunding, _ := fund(t, f.policy, 4, []uint32{0, 1}, []uint64{3_000_000, 2_000_000})
	lie("funding of another transaction", coins, [][]byte{otherFunding})

	pczt, err := NewWithdrawal(f.policy, target, coins, payments, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(f.guardians[0], pczt, nil, target); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Prepare with no funding: %v", err)
	}
	if _, err := Prepare(f.guardians[0], pczt[:len(pczt)-1], [][]byte{funding}, target); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Prepare of a cut PCZT: %v", err)
	}
}

func TestPrepareRefusesACoinOfAnotherPolicy(t *testing.T) {
	f := newFixture(t)
	// A 1-of-2 policy that holds the first guardian's keys beside a stranger's.
	other := newPolicy(t, 1, f.seeds[0], seed(t, 9))
	funding, coins := fund(t, other, 5, []uint32{0}, []uint64{3_000_000})
	pczt, err := NewWithdrawal(other, target, coins, []Payment{{payee, 1_000_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(f.guardians[0], pczt, [][]byte{funding}, target); !errors.Is(err, ErrRefused) {
		t.Fatalf("Prepare of another policy's coin: %v", err)
	}
}

func TestSignReleasesOnlyPlannedSignatures(t *testing.T) {
	f := newFixture(t)
	funding, coins := fund(t, f.policy, 6, []uint32{0}, []uint64{3_000_000})
	pczt, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 1_000_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	prepared := prepare(t, f.guardians[0], pczt, [][]byte{funding})
	planned := prepared.Review().Planned
	planned[0].Digest[0] ^= 1
	if _, err := prepared.Sign(planned); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Sign of an unplanned digest: %v", err)
	}
	other := prepare(t, f.guardians[1], pczt, [][]byte{funding})
	if _, err := prepared.Sign(other.Review().Planned); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Sign of another guardian's planned signature: %v", err)
	}
}

func TestWithdrawalRules(t *testing.T) {
	f := newFixture(t)
	_, coins := fund(t, f.policy, 7, []uint32{0}, []uint64{3_000_000})
	if _, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 1_000_000}}, 1); !errors.Is(err, ErrRefused) {
		t.Fatalf("change to an index that the transaction does not spend: %v", err)
	}
	if _, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 3_000_000}}, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a payment above the coins: %v", err)
	}
	if _, err := NewWithdrawal(f.policy, target, coins, []Payment{{"not an address", 1}}, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a malformed address: %v", err)
	}
	if _, err := NewWithdrawal(f.policy, target, nil, []Payment{{payee, 1}}, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("no coins: %v", err)
	}
	if _, err := NewWithdrawal(f.policy, 4_000_000, coins, []Payment{{payee, 1_000_000}}, 0); err == nil {
		t.Fatal("a withdrawal before NU8")
	}
	if _, err := NewWithdrawal(nil, target, coins, []Payment{{payee, 1}}, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a nil policy: %v", err)
	}
	if _, err := Prepare(nil, nil, nil, target); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a nil guardian: %v", err)
	}
}

func TestCombineRefusesAnotherTransaction(t *testing.T) {
	f := newFixture(t)
	_, coins := fund(t, f.policy, 8, []uint32{0}, []uint64{3_000_000})
	a, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 1_000_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 900_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Combine(network, a, b); err == nil {
		t.Fatal("Combine merged two transactions")
	}
}

func TestConcurrentPrepare(t *testing.T) {
	f := newFixture(t)
	funding, coins := fund(t, f.policy, 9, []uint32{0}, []uint64{3_000_000})
	pczt, err := NewWithdrawal(f.policy, target, coins, []Payment{{payee, 1_000_000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := range 6 {
		wg.Go(func() {
			p, err := Prepare(f.guardians[i%3], pczt, [][]byte{funding}, target)
			if err == nil {
				_, err = p.Sign(p.Review().Planned)
				p.Close()
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestTxIDDisplayOrder(t *testing.T) {
	var id TxID
	id[0] = 0xab
	if s := id.String(); s[len(s)-2:] != "ab" {
		t.Fatalf("String() = %s", s)
	}
	if _, err := ParseTxID("00"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ParseTxID of one byte: %v", err)
	}
}

// BenchmarkGuardianSigns times one guardian's work for a one-input withdrawal: Prepare,
// which checks the PCZT against its funding, then Sign, which builds the index's key and
// signs. The library is a test build whose own code is not optimized; the Bonsai code it
// calls is.
func BenchmarkGuardianSigns(b *testing.B) {
	f := newFixture(b)
	funding, coins := fund(b, f.policy, 1, []uint32{0}, []uint64{3_000_000})
	pczt, err := NewWithdrawal(f.policy, target, coins, []Payment{{Address: payee, Value: 1_000_000}}, 0)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		prepared, err := Prepare(f.guardians[0], pczt, [][]byte{funding}, target)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := prepared.Sign(prepared.Review().Planned); err != nil {
			b.Fatal(err)
		}
		prepared.Close()
	}
}
