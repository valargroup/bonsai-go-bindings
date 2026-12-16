//! The C ABI that this repository's language bindings call. `include/valar_bindings.h`
//! declares it. `make gen` writes the header and the Go glue from this crate, and fails
//! on an entry point outside the conventions below.
//!
//! Every entry point follows the same conventions:
//!
//! - It returns [`VB_OK`] or a negative error code. After an error, [`vb_last_error`]
//!   returns the message on the calling thread until that thread's next call.
//! - It catches unwinding, so no panic crosses the boundary.
//! - It reads each input as a pointer and a length. It writes a fixed-size output into a
//!   buffer the caller provides, and returns a variable-size output as a [`VbBuffer`] that
//!   the caller frees with [`vb_buffer_free`].
//! - A list of byte strings arrives as one concatenated buffer and an array of lengths, so
//!   that the caller passes no pointer to a pointer.
//! - A handle is a pointer to a Rust value that is safe to share between threads. Each
//!   handle type has a `_free` function. No call changes a handle after it is created.
//!
//! This crate implements no protocol. It calls Bonsai, Common and wallet-libraries, and
//! adds only marshaling and the rules in `bonsai.rs` and `withdrawal.rs`. The one
//! exception is `zip48.rs`, which holds the key batch and policy encoding until
//! wallet-libraries provides it.

use std::cell::RefCell;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use zcash_protocol::consensus::{
    BlockHeight, MAIN_NETWORK, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK,
};
use zeroize::Zeroize;

mod abi;
mod bonsai;
#[cfg(test)]
mod expectations;
#[cfg(feature = "testing")]
mod testing;
mod threshold;
mod tx;
mod upstream;
mod withdrawal;
mod zip48;

pub use abi::VB_ABI_HASH;
pub(crate) use upstream::BONSAI_REVISION;

/// The call succeeded.
pub const VB_OK: i32 = 0;
/// An argument was null, the wrong length, or malformed.
pub const VB_ERR_INVALID_ARGUMENT: i32 = -1;
/// The call panicked. The library caught the panic, and its state may be inconsistent.
pub const VB_ERR_PANIC: i32 = -2;
/// A rule refused the request: a policy check, a signing rule, or a check against the
/// funding transactions. The message names the rule.
pub const VB_ERR_REFUSED: i32 = -3;

/// The bytes of a Bonsai public key.
pub const VB_PUBLIC_KEY_BYTES: usize = 40;
/// The bytes of a Bonsai signature.
pub const VB_SIGNATURE_BYTES: usize = 7812;
/// The bytes a Bonsai key is built from: the 40-byte secret, then the 20-byte public seed.
pub const VB_KEY_MATERIAL_BYTES: usize = 60;

// The header states the sizes as numbers, so check them against Bonsai's.
const _: () = {
    assert!(VB_PUBLIC_KEY_BYTES == zpq_blake2_160::PUBLIC_KEY_BYTES);
    assert!(VB_PUBLIC_KEY_BYTES == zakura_pq_keys::PQ_PUBLIC_KEY_BYTES);
    assert!(VB_SIGNATURE_BYTES == zpq_blake2_160::SIGNATURE_BYTES);
    assert!(VB_KEY_MATERIAL_BYTES == 3 * zpq_blake2_160::params::N);
};

/// A byte buffer that Rust allocated and the caller frees with [`vb_buffer_free`].
#[repr(C)]
pub struct VbBuffer {
    ptr: *mut u8,
    len: usize,
}

impl VbBuffer {
    fn from_vec(bytes: Vec<u8>) -> Self {
        let bytes = Box::into_raw(bytes.into_boxed_slice());
        Self {
            ptr: bytes.cast(),
            len: bytes.len(),
        }
    }
}

/// An error that an entry point reports through its return code and [`vb_last_error`].
#[derive(Debug)]
pub(crate) struct Error {
    code: i32,
    message: String,
}

impl Error {
    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            code: VB_ERR_INVALID_ARGUMENT,
            message: message.into(),
        }
    }

    pub(crate) fn refused(message: impl Into<String>) -> Self {
        Self {
            code: VB_ERR_REFUSED,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_last_error(message: &str) {
    // A message with an interior NUL would truncate in C, so replace each NUL.
    let message = CString::new(message.replace('\0', "\u{FFFD}"))
        .expect("the message has no NUL after replacement");
    LAST_ERROR.with(|last| *last.borrow_mut() = message);
}

/// Runs `f`, maps its result to a return code, and records any error message.
pub(crate) fn guard(f: impl FnOnce() -> Result<(), Error>) -> i32 {
    set_last_error("");
    // The caller sees VB_ERR_PANIC, and the only state shared across calls is
    // LAST_ERROR, which this function sets next. Handles are never changed after they
    // are created, so no value that a panic left half-written is reported as a success.
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => VB_OK,
        Ok(Err(e)) => {
            set_last_error(&e.message);
            e.code
        }
        Err(_) => {
            set_last_error("the library panicked");
            VB_ERR_PANIC
        }
    }
}

/// Reads `len` bytes at `ptr`. A null pointer is allowed only with length 0.
///
/// # Safety
///
/// A non-null `ptr` must point to `len` readable bytes that stay valid and unchanged for
/// `'a`.
pub(crate) unsafe fn input<'a>(ptr: *const u8, len: usize, name: &str) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::invalid_argument(format!("{name} is null")));
    }
    // SAFETY: the caller guarantees `len` readable bytes at the non-null `ptr`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Reads `len` bytes at `ptr` for writing, such as to wipe them.
///
/// # Safety
///
/// A non-null `ptr` must point to `len` writable bytes that nothing else accesses for
/// `'a`.
pub(crate) unsafe fn input_mut<'a>(
    ptr: *mut u8,
    len: usize,
    name: &str,
) -> Result<&'a mut [u8], Error> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err(Error::invalid_argument(format!("{name} is null")));
    }
    // SAFETY: the caller guarantees `len` exclusively accessible bytes at `ptr`.
    Ok(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
}

/// Borrows the `N` bytes at `ptr` for writing, such as to wipe them.
///
/// # Safety
///
/// `ptr` must be null or point to `N` writable bytes that nothing else accesses for `'a`.
pub(crate) unsafe fn fixed_mut<'a, const N: usize>(
    ptr: *mut [u8; N],
    name: &str,
) -> Result<&'a mut [u8; N], Error> {
    // SAFETY: the caller guarantees `N` exclusively accessible bytes at a non-null `ptr`.
    unsafe { ptr.as_mut() }.ok_or_else(|| Error::invalid_argument(format!("{name} is null")))
}

/// Reads `count` byte strings: `lens[i]` bytes each, one after another at `data`.
///
/// # Safety
///
/// `lens` must point to `count` lengths, and `data` to as many bytes as they sum to,
/// all valid for `'a`.
pub(crate) unsafe fn inputs<'a>(
    data: *const u8,
    lens: *const usize,
    count: usize,
    name: &str,
) -> Result<Vec<&'a [u8]>, Error> {
    // SAFETY: the caller guarantees `count` lengths at `lens`.
    let lens = unsafe { values(lens, count, name) }?;
    let total = lens
        .iter()
        .try_fold(0usize, |sum, &len| sum.checked_add(len))
        .ok_or_else(|| Error::invalid_argument(format!("{name} lengths overflow")))?;
    // SAFETY: the caller guarantees `total` readable bytes at `data`.
    let mut rest = unsafe { input(data, total, name) }?;
    Ok(lens
        .iter()
        .map(|&len| {
            let (item, after) = rest.split_at(len);
            rest = after;
            item
        })
        .collect())
}

/// Reads `count` values of `T` at `ptr`. A null pointer is allowed only with count 0.
///
/// # Safety
///
/// A non-null `ptr` must point to `count` initialized values that stay valid for `'a`.
pub(crate) unsafe fn values<'a, T>(
    ptr: *const T,
    count: usize,
    name: &str,
) -> Result<&'a [T], Error> {
    if count == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::invalid_argument(format!("{name} is null")));
    }
    // SAFETY: the caller guarantees `count` values at the non-null `ptr`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, count) })
}

/// Reads a UTF-8 string of `len` bytes at `ptr`.
///
/// # Safety
///
/// As for [`input`].
pub(crate) unsafe fn text<'a>(ptr: *const u8, len: usize, name: &str) -> Result<&'a str, Error> {
    // SAFETY: the caller upholds `input`'s contract.
    std::str::from_utf8(unsafe { input(ptr, len, name) }?)
        .map_err(|_| Error::invalid_argument(format!("{name} is not UTF-8")))
}

/// Writes `value` to `out`.
///
/// # Safety
///
/// `out` must be null or point to memory writable for one `T`.
pub(crate) unsafe fn write<T>(out: *mut T, value: T) -> Result<(), Error> {
    if out.is_null() {
        return Err(Error::invalid_argument("out is null"));
    }
    // SAFETY: `out` is non-null, and the caller guarantees it is writable.
    unsafe { out.write(value) };
    Ok(())
}

/// Writes `N` bytes to `out`.
///
/// # Safety
///
/// As for [`write`].
pub(crate) unsafe fn write_fixed<const N: usize>(
    out: *mut [u8; N],
    value: &[u8; N],
) -> Result<(), Error> {
    // SAFETY: the caller upholds `write`'s contract.
    unsafe { write(out, *value) }
}

/// Writes `bytes` to `out` as a library buffer.
///
/// # Safety
///
/// As for [`write`].
pub(crate) unsafe fn write_buffer(out: *mut VbBuffer, bytes: Vec<u8>) -> Result<(), Error> {
    if out.is_null() {
        return Err(Error::invalid_argument("out is null"));
    }
    // SAFETY: as above.
    unsafe { write(out, VbBuffer::from_vec(bytes)) }
}

/// Moves `value` to the heap and writes the handle to `out`.
///
/// # Safety
///
/// As for [`write`].
pub(crate) unsafe fn write_handle<T>(out: *mut *mut T, value: T) -> Result<(), Error> {
    if out.is_null() {
        return Err(Error::invalid_argument("out is null"));
    }
    // SAFETY: as above.
    unsafe { write(out, Box::into_raw(Box::new(value))) }
}

/// Borrows the value behind a handle.
///
/// # Safety
///
/// `handle` must be null or a live handle of type `T` from this library.
pub(crate) unsafe fn handle<'a, T>(handle: *const T, name: &str) -> Result<&'a T, Error> {
    // SAFETY: the caller guarantees a live handle.
    unsafe { handle.as_ref() }.ok_or_else(|| Error::invalid_argument(format!("{name} is null")))
}

/// Frees a handle. A null handle does nothing.
///
/// # Safety
///
/// `handle` must be null or a live handle of type `T`, which the caller does not use again.
pub(crate) unsafe fn free_handle<T>(handle: *mut T) {
    if handle.is_null() {
        return;
    }
    // A drop that panics leaks the rest of the value, which is better than unwinding into C.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the caller passes a live handle from `write_handle` exactly once.
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// The network a call is for: 0 for Mainnet, 1 for Testnet and 2 for Regtest.
///
/// Mainnet and Testnet use their consensus activation heights. Regtest activates every
/// network upgrade, NU8 included, at height 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Network {
    Main,
    Test,
    Regtest,
}

impl Network {
    pub(crate) fn from_code(code: u8) -> Result<Self, Error> {
        match code {
            0 => Ok(Self::Main),
            1 => Ok(Self::Test),
            2 => Ok(Self::Regtest),
            _ => Err(Error::invalid_argument(format!("unknown network {code}"))),
        }
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Main => 0,
            Self::Test => 1,
            Self::Regtest => 2,
        }
    }

    /// The NU8 activation height.
    pub(crate) fn nu8(self) -> BlockHeight {
        self.activation_height(NetworkUpgrade::Nu8)
            .expect("every network schedules NU8")
    }
}

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        match self {
            Self::Main => NetworkType::Main,
            Self::Test => NetworkType::Test,
            Self::Regtest => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Self::Main => MAIN_NETWORK.activation_height(upgrade),
            Self::Test => TEST_NETWORK.activation_height(upgrade),
            Self::Regtest => Some(BlockHeight::from_u32(1)),
        }
    }
}

/// Returns [`VB_ABI_HASH`], the hash of the ABI that the library was built with.
#[unsafe(no_mangle)]
pub extern "C" fn vb_abi_hash() -> u64 {
    VB_ABI_HASH
}

/// Returns the message of the calling thread's last error, or an empty string. The
/// pointer stays valid until the thread's next call into the library.
#[unsafe(no_mangle)]
pub extern "C" fn vb_last_error() -> *const c_char {
    LAST_ERROR.with(|last| last.borrow().as_ptr())
}

/// Wipes and frees a buffer that the library returned. Freeing a buffer with a null
/// pointer does nothing.
///
/// # Safety
///
/// `buffer` must come from this library, and the caller must not use or free it again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_buffer_free(buffer: VbBuffer) {
    if buffer.ptr.is_null() {
        return;
    }
    let bytes = ptr::slice_from_raw_parts_mut(buffer.ptr, buffer.len);
    // SAFETY: the caller passes a buffer from `VbBuffer::from_vec` exactly once.
    let mut bytes = unsafe { Box::from_raw(bytes) };
    // Some buffers hold a seed, so wipe every buffer.
    bytes.zeroize();
}

/// The release that `make release` names in VB_RELEASE, without its `v`, or the crate
/// version outside a release.
fn release() -> &'static str {
    option_env!("VB_RELEASE")
        .and_then(|tag| tag.strip_prefix('v'))
        .filter(|version| !version.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// Writes the library's version to `out`: the release, or the crate version outside a
/// release, the commit it was built from, and the version of each upstream crate, as
/// `valar-bindings <version> (<commit>; <crate> <version>, ...)`.
///
/// # Safety
///
/// `out` must be null or point to writable memory for one [`VbBuffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_version(out: *mut VbBuffer) -> i32 {
    guard(|| {
        let upstream: Vec<String> = upstream::UPSTREAM
            .iter()
            .map(|(name, version)| format!("{name} {version}"))
            .collect();
        let version = format!(
            "valar-bindings {} ({}; {})",
            release(),
            option_env!("VB_COMMIT")
                .filter(|commit| !commit.is_empty())
                .unwrap_or("unknown commit"),
            upstream.join(", "),
        );
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, version.into_bytes()) }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::CStr;

    use super::*;

    pub(crate) fn last_error() -> String {
        // SAFETY: `vb_last_error` returns a valid NUL-terminated string.
        unsafe { CStr::from_ptr(vb_last_error()) }
            .to_str()
            .unwrap()
            .to_owned()
    }

    pub(crate) fn empty() -> VbBuffer {
        VbBuffer {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    /// Copies a library buffer and frees it.
    pub(crate) fn take(buffer: VbBuffer) -> Vec<u8> {
        // SAFETY: the library filled `buffer` with `len` initialized bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec();
        // SAFETY: `buffer` came from the library and is freed once.
        unsafe { vb_buffer_free(buffer) };
        bytes
    }

    /// The versions themselves follow Cargo.lock: the generated-file check keeps
    /// upstream.rs current, and the tripwire bonsai.revision checks the revision.
    #[test]
    fn version_names_the_crate_and_each_upstream_crate() {
        let mut out = empty();
        // SAFETY: `out` is a valid buffer slot.
        assert_eq!(unsafe { vb_version(&mut out) }, VB_OK);
        assert_eq!(last_error(), "");
        let version = String::from_utf8(take(out)).unwrap();
        let release = format!("valar-bindings {} (", release());
        assert!(version.starts_with(&release), "{version}");
        assert!(
            upstream::UPSTREAM
                .iter()
                .any(|(name, _)| *name == "zakura-pczt")
        );
        for (name, upstream_version) in upstream::UPSTREAM {
            assert!(
                version.contains(&format!("{name} {upstream_version}")),
                "{version}"
            );
        }
        assert!(
            version.ends_with(&format!(", {BONSAI_REVISION})")),
            "{version}"
        );
    }

    #[test]
    fn a_null_output_reports_an_invalid_argument() {
        // SAFETY: a null `out` is allowed.
        assert_eq!(
            unsafe { vb_version(ptr::null_mut()) },
            VB_ERR_INVALID_ARGUMENT
        );
        assert_eq!(last_error(), "out is null");
    }

    #[test]
    fn a_panic_becomes_an_error_code() {
        assert_eq!(guard(|| panic!("boom")), VB_ERR_PANIC);
        assert_eq!(last_error(), "the library panicked");
    }

    #[test]
    fn a_message_with_a_nul_survives() {
        set_last_error("a\0b");
        assert_eq!(last_error(), "a\u{FFFD}b");
    }

    #[test]
    fn inputs_split_one_buffer_by_lengths() {
        let data = b"abcdef";
        let lens = [1usize, 0, 5];
        // SAFETY: `data` holds the 6 bytes that `lens` sums to.
        let items = unsafe { inputs(data.as_ptr(), lens.as_ptr(), 3, "items") }.unwrap();
        assert_eq!(items, [&b"a"[..], b"", b"bcdef"]);
    }
}
