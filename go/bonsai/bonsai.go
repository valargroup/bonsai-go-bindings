// Package bonsai exposes Bonsai (zpq-blake2-160) keys, signatures and verification
// through the valar-bindings library. Every operation runs in Rust.
package bonsai

import (
	"errors"

	"github.com/valargroup/bindings/go/internal/ffi"
)

// Sizes and limits of Bonsai values.
const (
	PublicKeyBytes  = ffi.PublicKeyBytes
	SignatureBytes  = ffi.SignatureBytes
	MaxContextBytes = 255
	// KeyMaterialBytes is the size of a key's material: a 40-byte secret, then a
	// 20-byte public seed.
	KeyMaterialBytes = ffi.KeyMaterialBytes
)

// Errors that this package's functions return, matched with errors.Is. Each is the same
// value in every package of this module.
var (
	ErrInvalidArgument = ffi.ErrInvalidArgument
	ErrRefused         = ffi.ErrRefused
	ErrPanic           = ffi.ErrPanic
	ErrClosed          = ffi.ErrClosed
	ErrABIMismatch     = ffi.ErrABIMismatch
)

// Revision names the Bonsai revision of every key and signature, "zpq-blake2-160 0.4.0".
// Store it with every key.
func Revision() (string, error) {
	revision, err := ffi.BonsaiRevision()
	return string(revision), err
}

// LibraryVersion names the linked library: its version, its commit and the version of
// each upstream crate, the Bonsai revision among them.
func LibraryVersion() (string, error) {
	version, err := ffi.Version()
	return string(version), err
}

// Mode is a key's mode, which fixes its parameters and signing cost.
type Mode uint8

// Key modes.
const (
	Regular Mode = 0
	Custody Mode = 1
)

// SigningKey is a Bonsai signing key held in Rust. It never exposes the secret.
type SigningKey struct {
	k         *ffi.BonsaiKey
	publicKey [PublicKeyBytes]byte
	mode      Mode
}

// NewSigningKey builds a key in mode from material and wipes material, even on error.
// Building a Custody key takes longer than building a Regular one.
func NewSigningKey(mode Mode, material *[KeyMaterialBytes]byte) (*SigningKey, error) {
	if material == nil {
		return nil, errors.Join(ErrInvalidArgument, errors.New("bonsai: nil key material"))
	}
	k, err := ffi.BonsaiKeyNew(uint8(mode), material)
	if err != nil {
		return nil, err
	}
	pk, err := k.PublicKey()
	if err != nil {
		k.Close()
		return nil, err
	}
	return &SigningKey{k: k, publicKey: pk, mode: mode}, nil
}

// PublicKey returns the key's public key.
func (k *SigningKey) PublicKey() [PublicKeyBytes]byte { return k.publicKey }

// Mode returns the key's mode.
func (k *SigningKey) Mode() Mode { return k.mode }

// Sign signs message under context, which holds at most MaxContextBytes bytes. It
// returns a signature only after the signature verifies and passes IsCanonical. It
// refuses the transaction context "ZcashT" with ErrRefused: transaction signatures come
// from package pczt, which computes the digest itself.
func (k *SigningKey) Sign(message, context []byte) ([]byte, error) {
	signature, err := k.k.Sign(message, context)
	if err != nil {
		return nil, err
	}
	return signature[:], nil
}

// Close frees the key and wipes its secret. Calls after Close return ErrClosed.
func (k *SigningKey) Close() { k.k.Close() }

// Verify reports whether signature is a valid signature of message under context and
// publicKey. Inputs of the wrong length are not valid.
func Verify(publicKey, message, context, signature []byte) bool {
	valid, err := ffi.BonsaiVerify(publicKey, message, context, signature)
	return err == nil && valid == 1
}

// IsCanonical reports whether signature is valid and uses the smallest qualifying
// counters, as every signature that Sign returns does.
func IsCanonical(publicKey, message, context, signature []byte) bool {
	canonical, err := ffi.BonsaiIsCanonical(publicKey, message, context, signature)
	return err == nil && canonical == 1
}
