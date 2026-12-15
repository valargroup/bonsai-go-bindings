package ffi

/*
#include <valar_bindings.h>
*/
import "C"

import "unsafe"

// Sizes of Bonsai values.
const (
	PublicKeyBytes   = C.VB_PUBLIC_KEY_BYTES
	SignatureBytes   = C.VB_SIGNATURE_BYTES
	KeyMaterialBytes = C.VB_KEY_MATERIAL_BYTES
)

// BonsaiRevision returns the Bonsai revision every key of the library belongs to.
func BonsaiRevision() (string, error) {
	var b C.vb_buffer
	if err := call(func() C.int32_t { return C.vb_bonsai_revision(&b) }); err != nil {
		return "", err
	}
	return string(take(b)), nil
}

// SigningKey is a Bonsai signing key held by the library.
type SigningKey struct{ h *handle }

// NewSigningKey builds a key in mode from material and wipes material.
func NewSigningKey(mode uint8, material *[KeyMaterialBytes]byte) (*SigningKey, error) {
	var p *C.vb_signing_key
	err := call(func() C.int32_t {
		return C.vb_bonsai_key_new(C.uint8_t(mode), (*[KeyMaterialBytes]C.uint8_t)(unsafe.Pointer(material)), &p)
	})
	if err != nil {
		return nil, err
	}
	k := &SigningKey{}
	k.h = newHandle(k, unsafe.Pointer(p), func(p unsafe.Pointer) {
		C.vb_bonsai_key_free((*C.vb_signing_key)(p))
	})
	return k, nil
}

func (k *SigningKey) do(f func(*C.vb_signing_key) C.int32_t) error {
	return k.h.with(func(p unsafe.Pointer) error {
		return call(func() C.int32_t { return f((*C.vb_signing_key)(p)) })
	})
}

// PublicKey returns the key's public key.
func (k *SigningKey) PublicKey() ([PublicKeyBytes]byte, error) {
	var pk [PublicKeyBytes]byte
	err := k.do(func(p *C.vb_signing_key) C.int32_t {
		return C.vb_bonsai_key_public_key(p, (*[PublicKeyBytes]C.uint8_t)(unsafe.Pointer(&pk)))
	})
	return pk, err
}

// Mode returns the key's mode.
func (k *SigningKey) Mode() (uint8, error) {
	var mode C.uint8_t
	err := k.do(func(p *C.vb_signing_key) C.int32_t { return C.vb_bonsai_key_mode(p, &mode) })
	return uint8(mode), err
}

// Sign signs message under context with the library's checks.
func (k *SigningKey) Sign(message, context []byte) ([]byte, error) {
	sig := make([]byte, SignatureBytes)
	err := k.do(func(p *C.vb_signing_key) C.int32_t {
		return C.vb_bonsai_sign(p, bytesPtr(message), C.size_t(len(message)),
			bytesPtr(context), C.size_t(len(context)), (*[SignatureBytes]C.uint8_t)(unsafe.Pointer(&sig[0])))
	})
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// Close frees the key and wipes its secret seeds.
func (k *SigningKey) Close() { k.h.close() }

// Verify reports whether signature is valid for message, context and publicKey.
func Verify(publicKey, message, context, signature []byte) (bool, error) {
	var valid C.uint8_t
	err := call(func() C.int32_t {
		return C.vb_bonsai_verify(bytesPtr(publicKey), C.size_t(len(publicKey)),
			bytesPtr(message), C.size_t(len(message)), bytesPtr(context), C.size_t(len(context)),
			bytesPtr(signature), C.size_t(len(signature)), &valid)
	})
	return valid == 1, err
}

// IsCanonical reports whether signature is valid and uses the smallest counters.
func IsCanonical(publicKey, message, context, signature []byte) (bool, error) {
	var canonical C.uint8_t
	err := call(func() C.int32_t {
		return C.vb_bonsai_is_canonical(bytesPtr(publicKey), C.size_t(len(publicKey)),
			bytesPtr(message), C.size_t(len(message)), bytesPtr(context), C.size_t(len(context)),
			bytesPtr(signature), C.size_t(len(signature)), &canonical)
	})
	return canonical == 1, err
}
