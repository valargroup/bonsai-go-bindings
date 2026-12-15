package bonsai

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newKey(t *testing.T, mode Mode, fill byte) *SigningKey {
	t.Helper()
	var material [KeyMaterialBytes]byte
	for i := range material {
		material[i] = fill + byte(i)
	}
	k, err := NewSigningKey(mode, &material)
	if err != nil {
		t.Fatal(err)
	}
	if material != [KeyMaterialBytes]byte{} {
		t.Fatal("NewSigningKey left the key material in place")
	}
	t.Cleanup(k.Close)
	return k
}

func TestRevisionNamesTheCrate(t *testing.T) {
	// The exact revision is the tripwire bonsai.revision in upstream-expectations.toml.
	rev, err := Revision()
	if err != nil || !strings.HasPrefix(rev, "zpq-blake2-160 ") {
		t.Fatalf("Revision() = %q, %v", rev, err)
	}
	version, err := LibraryVersion()
	if err != nil || !strings.Contains(version, rev) {
		t.Fatalf("LibraryVersion() = %q, %v", version, err)
	}
}

func TestSignVerifies(t *testing.T) {
	k := newKey(t, Regular, 1)
	pk := k.PublicKey()
	message, context := []byte("withdrawal approval"), []byte("unit/guardian")
	sig, err := k.Sign(message, context)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureBytes {
		t.Fatalf("len(sig) = %d", len(sig))
	}
	if !Verify(pk[:], message, context, sig) || !IsCanonical(pk[:], message, context, sig) {
		t.Fatal("the signature does not verify")
	}
	if Verify(pk[:], message, []byte("another context"), sig) {
		t.Fatal("the signature verifies under another context")
	}
	if Verify(pk[:], message, context, sig[1:]) {
		t.Fatal("a short signature verifies")
	}
}

func TestSignRefusesTheTransactionContext(t *testing.T) {
	k := newKey(t, Regular, 2)
	_, err := k.Sign(make([]byte, 32), []byte("ZcashT"))
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Sign with ZcashT: %v", err)
	}
	_, err = k.Sign(nil, make([]byte, MaxContextBytes+1))
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Sign with a long context: %v", err)
	}
}

func TestAnUnknownModeFails(t *testing.T) {
	var material [KeyMaterialBytes]byte
	material[0] = 7
	if _, err := NewSigningKey(Mode(2), &material); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewSigningKey(2): %v", err)
	}
	if material != [KeyMaterialBytes]byte{} {
		t.Fatal("a failed NewSigningKey left the key material in place")
	}
}

func TestCloseThenSignFails(t *testing.T) {
	k := newKey(t, Regular, 3)
	k.Close()
	k.Close()
	if _, err := k.Sign(nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sign after Close: %v", err)
	}
}

func TestConcurrentSigning(t *testing.T) {
	k := newKey(t, Regular, 4)
	pk := k.PublicKey()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Go(func() {
			message := []byte{byte(i)}
			sig, err := k.Sign(message, nil)
			if err == nil && !Verify(pk[:], message, nil, sig) {
				err = errors.New("a concurrent signature does not verify")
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

type katCase struct {
	Name      string `json:"name"`
	Valid     bool   `json:"valid"`
	Mode      string `json:"mode"`
	Secret    string `json:"secret"`
	PkSeed    string `json:"pk_seed"`
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKnownAnswers checks every case of the crate's kat.json through the library. The
// Makefile sets VB_BONSAI_VECTORS to the crate's vectors directory.
func TestKnownAnswers(t *testing.T) {
	dir := os.Getenv("VB_BONSAI_VECTORS")
	if dir == "" {
		t.Skip("VB_BONSAI_VECTORS is not set; `make test-go` sets it")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "kat.json"))
	if err != nil {
		t.Fatal(err)
	}
	var kat struct {
		Cases []katCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &kat); err != nil {
		t.Fatal(err)
	}
	if len(kat.Cases) == 0 {
		t.Fatal("kat.json has no cases")
	}
	for _, c := range kat.Cases {
		t.Run(c.Name, func(t *testing.T) {
			pk, message, context, sig := unhex(t, c.PublicKey), unhex(t, c.Message), unhex(t, c.Context), unhex(t, c.Signature)
			if got := Verify(pk, message, context, sig); got != c.Valid {
				t.Fatalf("Verify = %v, want %v", got, c.Valid)
			}
			if c.Secret == "" {
				return
			}
			// A case with key material is a signature that the signer made.
			if !IsCanonical(pk, message, context, sig) {
				t.Fatal("a signer's signature is not canonical")
			}
			var material [KeyMaterialBytes]byte
			copy(material[:40], unhex(t, c.Secret))
			copy(material[40:], unhex(t, c.PkSeed))
			mode := map[string]Mode{"regular": Regular, "custody": Custody}[c.Mode]
			k, err := NewSigningKey(mode, &material)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			if got := k.PublicKey(); !bytes.Equal(got[:], pk) {
				t.Fatalf("public key %x, want %x", got, pk)
			}
			got, err := k.Sign(message, context)
			if string(context) == "ZcashT" {
				if !errors.Is(err, ErrRefused) {
					t.Fatalf("Sign with ZcashT: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, sig) {
				t.Fatal("the signature differs from the known answer")
			}
		})
	}
}

// TestShippedSignatures checks the ten signatures against SHA256SUMS and verifies
// messages 130 to 139 under the shipped public key.
func TestShippedSignatures(t *testing.T) {
	dir := os.Getenv("VB_BONSAI_VECTORS")
	if dir == "" {
		t.Skip("VB_BONSAI_VECTORS is not set; `make test-go` sets it")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sums := strings.Split(strings.TrimSpace(string(read("SHA256SUMS"))), "\n")
	if len(sums) != 10 {
		t.Fatalf("SHA256SUMS lists %d files", len(sums))
	}
	for _, line := range sums {
		want, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("SHA256SUMS line %q", line)
		}
		got := sha256.Sum256(read(name))
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("%s does not match SHA256SUMS", name)
		}
	}
	pk := read("pk.bin")
	for number := 130; number < 140; number++ {
		message := read(fmt.Sprintf("%d.msg", number))
		signature := read(fmt.Sprintf("%d.sig", number))
		if !Verify(pk, message, nil, signature) || !IsCanonical(pk, message, nil, signature) {
			t.Fatalf("signature %d does not verify", number)
		}
		if Verify(pk, append(message, 0), nil, signature) {
			t.Fatalf("signature %d verifies a longer message", number)
		}
	}
}
