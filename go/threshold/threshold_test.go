package threshold

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func seed(t *testing.T, fill byte) *Seed {
	t.Helper()
	b := bytes.Repeat([]byte{fill}, 32)
	s, err := ImportSeed(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, make([]byte, 32)) {
		t.Fatal("ImportSeed left the seed in place")
	}
	t.Cleanup(s.Close)
	return s
}

var account = Account{Network: Testnet}

func batches(t *testing.T, seeds []*Seed, start, count uint32) [][]byte {
	t.Helper()
	out := make([][]byte, len(seeds))
	for i, s := range seeds {
		b, err := s.ExportBatch(account, start, count)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	return out
}

func policy(t *testing.T, seeds []*Seed, required uint8, count uint32) *Policy {
	t.Helper()
	p, err := NewPolicy(Testnet, required, batches(t, seeds, 0, count))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestBatchesDescribeThemselves(t *testing.T) {
	s := seed(t, 1)
	b, err := s.ExportBatch(Account{Network: Testnet, Number: 3, Profile: HighVolume}, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	info, err := DescribeBatch(Testnet, b)
	if err != nil {
		t.Fatal(err)
	}
	want := BatchInfo{
		SeedFingerprint: s.Fingerprint(),
		Account:         Account{Network: Testnet, Number: 3, Profile: HighVolume},
		Start:           0,
		Count:           2,
	}
	if info != want {
		t.Fatalf("DescribeBatch = %+v, want %+v", info, want)
	}
	if _, err := DescribeBatch(Mainnet, b); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DescribeBatch with another coin type: %v", err)
	}
}

func TestMainnetIsRefused(t *testing.T) {
	s := seed(t, 1)
	if _, err := s.ExportBatch(Account{Network: Mainnet}, 0, 1); !errors.Is(err, ErrRefused) {
		t.Fatalf("ExportBatch on Mainnet: %v", err)
	}
}

func TestSeedsRoundTrip(t *testing.T) {
	s, err := GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exported, err := s.Export()
	if err != nil || len(exported) != 32 {
		t.Fatalf("Export = %d bytes, %v", len(exported), err)
	}
	again, err := ImportSeed(exported)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.Fingerprint() != s.Fingerprint() {
		t.Fatal("an imported seed has another fingerprint")
	}
	if _, err := ImportSeed(make([]byte, 31)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ImportSeed of 31 bytes: %v", err)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	seeds := []*Seed{seed(t, 1), seed(t, 2), seed(t, 3)}
	p := policy(t, seeds, 2, 2)
	if p.Network() != Testnet || p.Required() != 2 || p.Guardians() != 3 {
		t.Fatalf("policy = %v, %d of %d", p.Network(), p.Required(), p.Guardians())
	}
	if start, end := p.DefinedIndices(); start != 0 || end != 2 {
		t.Fatalf("DefinedIndices = %d, %d", start, end)
	}
	encoded, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePolicy(Testnet, encoded)
	if err != nil {
		t.Fatal(err)
	}
	defer decoded.Close()
	h1, _ := p.Hash()
	h2, _ := decoded.Hash()
	if h1 != h2 {
		t.Fatal("a decoded policy has another hash")
	}
	if _, err := DecodePolicy(Testnet, append(encoded, 0)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DecodePolicy with a trailing byte: %v", err)
	}
	batch, err := p.Batch(1)
	if err != nil {
		t.Fatal(err)
	}
	info, err := DescribeBatch(Testnet, batch)
	if err != nil || info.SeedFingerprint != seeds[1].Fingerprint() {
		t.Fatalf("Batch(1) = %+v, %v", info, err)
	}
}

func TestAddressesParseToTheirCommitment(t *testing.T) {
	p := policy(t, []*Seed{seed(t, 1), seed(t, 2), seed(t, 3)}, 2, 2)
	var commitments [][32]byte
	for index := range uint32(2) {
		address, err := p.Address(index)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(address, "tu") {
			t.Fatalf("Address(%d) = %q", index, address)
		}
		scheme, commitment, err := ParseAddress(Testnet, address)
		if err != nil {
			t.Fatal(err)
		}
		want, err := p.Commitment(index)
		if err != nil {
			t.Fatal(err)
		}
		if scheme != Bonsai || commitment != want {
			t.Fatalf("ParseAddress(%d) = %d, %x; want Bonsai, %x", index, scheme, commitment, want)
		}
		body, err := p.Body(index)
		if err != nil || len(body) == 0 {
			t.Fatalf("Body(%d) = %d bytes, %v", index, len(body), err)
		}
		commitments = append(commitments, commitment)
	}
	if commitments[0] == commitments[1] {
		t.Fatal("two indices share a commitment")
	}
	if _, err := p.Address(2); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Address of an undefined index: %v", err)
	}
}

func TestPolicyRules(t *testing.T) {
	one := seed(t, 1)
	if _, err := NewPolicy(Testnet, 1, batches(t, []*Seed{one}, 0, 1)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a one-guardian policy: %v", err)
	}
	if _, err := NewPolicy(Testnet, 3, batches(t, []*Seed{one, seed(t, 2)}, 0, 1)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a 3-of-2 policy: %v", err)
	}
	if _, err := NewPolicy(Testnet, 1, batches(t, []*Seed{one, one}, 0, 1)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a policy with one seed twice: %v", err)
	}
}

func TestGuardiansAcceptAndUpdate(t *testing.T) {
	seeds := []*Seed{seed(t, 1), seed(t, 2), seed(t, 3)}
	p := policy(t, seeds, 2, 2)
	var guardians []*Guardian
	for i, s := range seeds {
		g, err := s.Accept(p)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		if g.Position() != i {
			t.Fatalf("guardian %d has position %d", i, g.Position())
		}
		guardians = append(guardians, g)
	}
	if _, err := seed(t, 9).Accept(p); !errors.Is(err, ErrInvalidArgument) && !errors.Is(err, ErrRefused) {
		t.Fatalf("a stranger accepts the policy: %v", err)
	}

	update, err := p.Update(batches(t, seeds, 2, 3))
	if err != nil {
		t.Fatal(err)
	}
	extended, err := p.ApplyUpdate(update)
	if err != nil {
		t.Fatal(err)
	}
	defer extended.Close()
	if start, end := extended.DefinedIndices(); start != 0 || end != 5 {
		t.Fatalf("the extended policy defines %d to %d", start, end)
	}
	want, _ := extended.Hash()
	for _, g := range guardians {
		next, err := g.AcceptUpdate(update)
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		accepted, err := next.Policy()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		if got, _ := accepted.Hash(); got != want {
			t.Fatal("a guardian accepted another extension than the coordinator")
		}
	}

	gap, err := p.Update(batches(t, seeds, 3, 1))
	if err == nil {
		_, err = guardians[0].AcceptUpdate(gap)
	}
	if err == nil {
		t.Fatal("a guardian accepted an update that leaves a gap")
	}
}

func TestClosedHandlesFail(t *testing.T) {
	p := policy(t, []*Seed{seed(t, 1), seed(t, 2)}, 1, 1)
	p.Close()
	if _, err := p.Encode(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Encode after Close: %v", err)
	}
}
