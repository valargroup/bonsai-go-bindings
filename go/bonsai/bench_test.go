package bonsai

import "testing"

// The benchmarks time each operation on the machine that runs them. `make bench` runs
// them against the release library; run it on the guardians' CPU.

var modes = []struct {
	name string
	mode Mode
}{{"Regular", Regular}, {"Custody", Custody}}

func benchKey(b *testing.B, mode Mode) *SigningKey {
	b.Helper()
	var material [KeyMaterialBytes]byte
	material[0] = 1
	key, err := NewSigningKey(mode, &material)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(key.Close)
	return key
}

// BenchmarkNewSigningKey builds a key from its material. A guardian builds one key per
// address index each time it signs for that index.
func BenchmarkNewSigningKey(b *testing.B) {
	for _, mode := range modes {
		b.Run(mode.name, func(b *testing.B) {
			var material [KeyMaterialBytes]byte
			for i := 0; b.Loop(); i++ {
				material[0] = byte(i)
				key, err := NewSigningKey(mode.mode, &material)
				if err != nil {
					b.Fatal(err)
				}
				key.Close()
			}
		})
	}
}

// BenchmarkSign signs a 32-byte message with a built key. Sign also verifies the
// signature and checks that it is canonical.
func BenchmarkSign(b *testing.B) {
	for _, mode := range modes {
		b.Run(mode.name, func(b *testing.B) {
			key := benchKey(b, mode.mode)
			message := make([]byte, 32)
			for i := 0; b.Loop(); i++ {
				message[0] = byte(i)
				if _, err := key.Sign(message, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	key := benchKey(b, Regular)
	message := make([]byte, 32)
	signature, err := key.Sign(message, nil)
	if err != nil {
		b.Fatal(err)
	}
	publicKey := key.PublicKey()
	for b.Loop() {
		if !Verify(publicKey[:], message, nil, signature) {
			b.Fatal("the signature does not verify")
		}
	}
}
