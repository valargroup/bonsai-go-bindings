//! Bonsai primitives: keys built from key material, checked signing, verification.
//!
//! Rules this module adds to Bonsai:
//!
//! - Signing refuses the transaction signing context `ZcashT`. Transaction signatures come
//!   only from the PCZT signer in `withdrawal.rs`, which computes each digest itself.
//! - Every signature verifies and uses the smallest qualifying counters before it leaves
//!   Rust.

use zeroize::Zeroize;
use zpq_blake2_160::{
    KeyMode, MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, is_canonical,
    params::N, verify,
};

use crate::{
    BONSAI_REVISION, Error, VbBuffer, free_handle, guard, handle, input, input_mut, write,
    write_buffer, write_fixed, write_handle,
};

/// The bytes a key is built from: the 40-byte secret, then the 20-byte public seed.
pub(crate) const KEY_MATERIAL_BYTES: usize = 3 * N;

/// A Bonsai signing key. It exposes no secret, and wipes its secret seeds when freed.
pub struct VbSigningKey(SigningKey);

pub(crate) fn mode_from_code(code: u8) -> Result<KeyMode, Error> {
    match code {
        0 => Ok(KeyMode::Regular),
        1 => Ok(KeyMode::Custody),
        _ => Err(Error::invalid_argument(format!(
            "unknown Bonsai mode {code}"
        ))),
    }
}

/// Signs `message` under `context`, and checks that the signature verifies and is
/// canonical before returning it.
pub(crate) fn checked_sign(
    key: &SigningKey,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; SIGNATURE_BYTES], Error> {
    if context == transparent::pq::output::SIGNING_CONTEXT {
        return Err(Error::refused(
            "the context ZcashT is reserved for transaction signatures, which only the PCZT \
             signer makes",
        ));
    }
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::invalid_argument(format!(
            "context of {} bytes exceeds {MAX_CONTEXT_BYTES}",
            context.len()
        )));
    }
    let signature = key
        .sign(message, context)
        .map_err(|e| Error::invalid_argument(e.to_string()))?;
    let public_key = key.public_key();
    if !verify(&public_key, message, context, &signature)
        || !is_canonical(&public_key, message, context, &signature)
    {
        return Err(Error::refused(
            "the signature does not verify or is not canonical",
        ));
    }
    Ok(signature)
}

/// Writes the Bonsai revision, `zpq-blake2-160 0.4.0`, to `out`. Store it with every key.
///
/// # Safety
///
/// `out` must be null or writable for one [`VbBuffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_revision(out: *mut VbBuffer) -> i32 {
    // SAFETY: the caller guarantees `out` is null or writable.
    guard(|| unsafe { write_buffer(out, BONSAI_REVISION.as_bytes().to_vec()) })
}

/// Builds a key in `mode` (0 regular, 1 custody) from 60 bytes of key material, the
/// 40-byte secret followed by the 20-byte public seed, and wipes the material. A custody
/// key builds on every CPU.
///
/// # Safety
///
/// `material` must be null or point to 60 writable bytes. `out` must be null or writable
/// for one handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_key_new(
    mode: u8,
    material: *mut u8,
    out: *mut *mut VbSigningKey,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees 60 writable bytes at a non-null `material`.
        let material = unsafe { input_mut(material, KEY_MATERIAL_BYTES, "material") }?;
        let result = mode_from_code(mode).map(|mode| {
            let (secret, public_seed) = material.split_at_mut(2 * N);
            let public_seed: [u8; N] = public_seed.try_into().expect("N bytes");
            // `from_seed` wipes the secret in place.
            SigningKey::from_seed(mode, secret.try_into().expect("2 * N bytes"), public_seed)
        });
        material.zeroize();
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbSigningKey(result?)) }
    })
}

/// Writes the key's 40-byte public key to `out`.
///
/// # Safety
///
/// `key` must be null or a live key handle. `out` must be null or point to 40 writable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_key_public_key(key: *const VbSigningKey, out: *mut u8) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let key = unsafe { handle(key, "key") }?;
        // SAFETY: the caller guarantees 40 writable bytes.
        unsafe { write_fixed::<PUBLIC_KEY_BYTES>(out, &key.0.public_key()) }
    })
}

/// Writes the key's mode, 0 for regular or 1 for custody, to `out`.
///
/// # Safety
///
/// `key` must be null or a live key handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_key_mode(key: *const VbSigningKey, out: *mut u8) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let key = unsafe { handle(key, "key") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, key.0.mode() as u8) }
    })
}

/// Signs `message` under `context` and writes the 7,812-byte signature to `out`. It
/// refuses the context `ZcashT`, and returns a signature only after it verifies and is
/// canonical.
///
/// The caller enforces the key's signing budget: 2^21 distinct messages for a regular key
/// and 2^28 for a custody key.
///
/// # Safety
///
/// `key` must be null or a live key handle. `message` and `context` must point to their
/// lengths in bytes. `out` must be null or point to 7,812 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_sign(
    key: *const VbSigningKey,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and readable inputs.
        let (key, message, context) = unsafe {
            (
                handle(key, "key")?,
                input(message, message_len, "message")?,
                input(context, context_len, "context")?,
            )
        };
        let signature = checked_sign(&key.0, message, context)?;
        // SAFETY: the caller guarantees 7,812 writable bytes.
        unsafe { write_fixed(out, &signature) }
    })
}

/// Reads the four inputs of a verification.
///
/// # Safety
///
/// Each pointer must point to its length in bytes.
#[allow(clippy::too_many_arguments)]
unsafe fn verification_inputs<'a>(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> Result<[&'a [u8]; 4], Error> {
    // SAFETY: the caller guarantees readable inputs.
    unsafe {
        Ok([
            input(public_key, public_key_len, "public key")?,
            input(message, message_len, "message")?,
            input(context, context_len, "context")?,
            input(signature, signature_len, "signature")?,
        ])
    }
}

/// Writes 1 to `out` if `signature` is a valid signature of `message` under `context` and
/// `public_key`, and 0 otherwise. Inputs of the wrong length give 0.
///
/// # Safety
///
/// Each input must point to its length in bytes. `out` must be null or writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vb_bonsai_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    signature: *const u8,
    signature_len: usize,
    out: *mut u8,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees readable inputs.
        let [pk, message, context, signature] = unsafe {
            verification_inputs(
                public_key,
                public_key_len,
                message,
                message_len,
                context,
                context_len,
                signature,
                signature_len,
            )
        }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, u8::from(verify(pk, message, context, signature))) }
    })
}

/// Writes 1 to `out` if `signature` is valid and uses the smallest qualifying counters,
/// which every signature this library makes does, and 0 otherwise.
///
/// # Safety
///
/// As for [`vb_bonsai_verify`].
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vb_bonsai_is_canonical(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    signature: *const u8,
    signature_len: usize,
    out: *mut u8,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees readable inputs.
        let [pk, message, context, signature] = unsafe {
            verification_inputs(
                public_key,
                public_key_len,
                message,
                message_len,
                context,
                context_len,
                signature,
                signature_len,
            )
        }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, u8::from(is_canonical(pk, message, context, signature))) }
    })
}

/// Frees a key handle and wipes its secret seeds. A null handle does nothing.
///
/// # Safety
///
/// `key` must be null or a live key handle that the caller does not use again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_bonsai_key_free(key: *mut VbSigningKey) {
    // SAFETY: the caller passes a live handle once.
    unsafe { free_handle(key) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::last_error;
    use crate::{VB_ERR_INVALID_ARGUMENT, VB_ERR_REFUSED, VB_OK};
    use std::ptr;

    fn key(byte: u8) -> *mut VbSigningKey {
        let mut material = [byte; KEY_MATERIAL_BYTES];
        let mut key = ptr::null_mut();
        // SAFETY: valid material and output slot.
        assert_eq!(
            unsafe { vb_bonsai_key_new(0, material.as_mut_ptr(), &mut key) },
            VB_OK
        );
        assert_eq!(material, [0; KEY_MATERIAL_BYTES]);
        key
    }

    #[test]
    fn signs_verifies_and_refuses_the_transaction_context() {
        let key = key(7);
        let mut pk = [0; PUBLIC_KEY_BYTES];
        let mut signature = vec![0; SIGNATURE_BYTES];
        // SAFETY: live handle and correctly sized outputs.
        unsafe {
            assert_eq!(vb_bonsai_key_public_key(key, pk.as_mut_ptr()), VB_OK);
            assert_eq!(
                vb_bonsai_sign(
                    key,
                    b"m".as_ptr(),
                    1,
                    b"c".as_ptr(),
                    1,
                    signature.as_mut_ptr()
                ),
                VB_OK
            );
            let mut valid = 0;
            assert_eq!(
                vb_bonsai_verify(
                    pk.as_ptr(),
                    pk.len(),
                    b"m".as_ptr(),
                    1,
                    b"c".as_ptr(),
                    1,
                    signature.as_ptr(),
                    signature.len(),
                    &mut valid
                ),
                VB_OK
            );
            assert_eq!(valid, 1);
            assert_eq!(
                vb_bonsai_sign(
                    key,
                    b"m".as_ptr(),
                    1,
                    b"ZcashT".as_ptr(),
                    6,
                    signature.as_mut_ptr()
                ),
                VB_ERR_REFUSED
            );
            assert!(last_error().contains("ZcashT"));
            let long = [0; 256];
            assert_eq!(
                vb_bonsai_sign(
                    key,
                    b"m".as_ptr(),
                    1,
                    long.as_ptr(),
                    long.len(),
                    signature.as_mut_ptr()
                ),
                VB_ERR_INVALID_ARGUMENT
            );
            vb_bonsai_key_free(key);
        }
    }

    #[test]
    fn an_unknown_mode_wipes_the_material_and_fails() {
        let mut material = [9; KEY_MATERIAL_BYTES];
        let mut key = ptr::null_mut();
        // SAFETY: valid material and output slot.
        assert_eq!(
            unsafe { vb_bonsai_key_new(2, material.as_mut_ptr(), &mut key) },
            VB_ERR_INVALID_ARGUMENT
        );
        assert_eq!(material, [0; KEY_MATERIAL_BYTES]);
        assert!(key.is_null());
    }
}
