//! ZIP 48 Revision 1 threshold policies: guardian seeds, key batches, policies, their
//! updates, and the body, commitment and `tu` address at each index.
//!
//! zakura-pq-keys derives the keys and applies ZIP 48's acceptance rules. Common computes
//! the threshold body and its commitment, and zakura-address encodes the address.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use rand::{Rng, rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret, SecretVec};
use transparent::pq::{ParameterSet, threshold::Threshold};
use zakura_pq_keys::{
    DerivationError, PqKeyBatch, PqKeyIndex, PqPolicyError, PqProfile, PqSignerError,
    PqThresholdError, PqThresholdKeys, PqThresholdPolicy, SeedPqSigner,
};
use zcash_address::unified::{PqReceiver, PqScheme, pq_lookup};
use zcash_protocol::consensus::{NetworkConstants, Parameters};
use zeroize::Zeroize;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use crate::{
    Error, Network, VbBuffer, free_handle, guard, handle, input, input_mut, inputs, text, write,
    write_buffer, write_fixed, write_handle, zip48,
};

/// The length of a seed that [`vb_seed_generate`] makes.
const GENERATED_SEED_BYTES: usize = 32;

/// A guardian's wallet seed and its ZIP 32 fingerprint.
pub(crate) struct Seed {
    seed: SecretVec<u8>,
    fingerprint: SeedFingerprint,
}

impl Seed {
    fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        let seed = SecretVec::new(bytes);
        let fingerprint = SeedFingerprint::from_seed(seed.expose_secret())
            .ok_or_else(|| Error::invalid_argument("a seed must hold 32 to 252 bytes"))?;
        Ok(Self { seed, fingerprint })
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint.to_bytes()
    }

    /// The software signer for `network`. It needs NU8 scheduled on the network.
    pub(crate) fn signer(&self, network: Network) -> Result<SeedPqSigner<'_>, Error> {
        SeedPqSigner::new(&self.seed, &network, network.nu8()).map_err(signer_error)
    }
}

/// A seed handle. A guardian keeps its own reference, so the secret is wiped once the
/// seed handle and every guardian made from it are freed.
pub struct VbSeed(Arc<Seed>);

pub(crate) fn signer_error(e: PqSignerError) -> Error {
    match e {
        PqSignerError::Derivation(DerivationError::ThresholdMainnet) => Error::refused(
            "ZIP 48 Revision 1 forbids deriving a Mainnet threshold key while its context \
             string is provisional",
        ),
        PqSignerError::InvalidSeedLength
        | PqSignerError::ContextTooLong(_)
        | PqSignerError::BatchTooLarge(_)
        | PqSignerError::InvalidRange
        | PqSignerError::UnsupportedPolicy(_) => Error::invalid_argument(e.to_string()),
        _ => Error::refused(e.to_string()),
    }
}

fn threshold_error(e: PqThresholdError<PqSignerError>) -> Error {
    match e {
        PqThresholdError::Signer(e) => signer_error(e),
        PqThresholdError::Batch(e) => Error::invalid_argument(e.to_string()),
        PqThresholdError::Policy(e) => Error::refused(e.to_string()),
        PqThresholdError::SignerResponse => Error::refused(e.to_string()),
    }
}

/// A policy that breaks a structural rule of ZIP 48 Revision 1: the number of
/// cosigners, the threshold, a repeated key, or batches that do not line up.
fn policy_error(e: PqPolicyError) -> Error {
    Error::invalid_argument(e.to_string())
}

fn decode_error(e: zip48::DecodeError) -> Error {
    Error::invalid_argument(e.to_string())
}

/// The public part of a policy, on one network.
pub(crate) struct Policy {
    network: Network,
    keys: PqThresholdKeys,
    /// Each defined index by its commitment, built on first use.
    indices: OnceLock<HashMap<[u8; 32], u32>>,
}

impl Policy {
    fn new(network: Network, keys: PqThresholdKeys) -> Result<Self, Error> {
        zip48::check_distinct_cosigners(keys.batches()).map_err(decode_error)?;
        Ok(Self {
            network,
            keys,
            indices: OnceLock::new(),
        })
    }

    pub(crate) fn network(&self) -> Network {
        self.network
    }

    pub(crate) fn keys(&self) -> &PqThresholdKeys {
        &self.keys
    }

    pub(crate) fn coin_type(&self) -> u32 {
        self.network.network_type().coin_type()
    }

    /// The threshold at a defined `index`.
    pub(crate) fn threshold_at(&self, index: u32) -> Result<Threshold, Error> {
        let keys = PqKeyIndex::new(index)
            .and_then(|i| self.keys.keys_at(i))
            .ok_or_else(|| {
                let defined = self.keys.defined_indices();
                Error::invalid_argument(format!(
                    "the policy defines indices {} to {}, not {index}",
                    defined.start,
                    defined.end.saturating_sub(1)
                ))
            })?;
        Threshold::sorted(
            ParameterSet::Bonsai,
            self.keys.threshold().into(),
            keys.iter().map(|key| key.as_slice()),
        )
        .map_err(|e| Error::refused(format!("the policy's body at index {index}: {e}")))
    }

    /// The defined index whose body has `commitment`, if any.
    pub(crate) fn index_of(&self, commitment: &[u8; 32]) -> Option<u32> {
        self.indices
            .get_or_init(|| {
                self.keys
                    .defined_indices()
                    .filter_map(|index| Some((self.threshold_at(index).ok()?.commitment(), index)))
                    .collect()
            })
            .get(commitment)
            .copied()
    }

    fn encode(&self) -> Vec<u8> {
        zip48::encode_policy(self.coin_type(), &self.keys)
    }

    /// Validates an update with no seed and returns the updated policy.
    fn apply_update(&self, update: &[PqKeyBatch]) -> Result<Self, Error> {
        let batches = zip48::apply_update(self.keys.batches(), update).map_err(decode_error)?;
        let keys = self
            .keys
            .validate_update(self.keys.threshold(), batches)
            .map_err(policy_error)?;
        Self::new(self.network, keys)
    }
}

/// A policy handle.
pub struct VbPolicy(pub(crate) Arc<Policy>);

/// A policy that a guardian accepted with its own seed.
pub(crate) struct Guardian {
    seed: Arc<Seed>,
    policy: PqThresholdPolicy,
    public: Arc<Policy>,
}

impl Guardian {
    pub(crate) fn seed(&self) -> &Seed {
        &self.seed
    }

    pub(crate) fn public(&self) -> &Policy {
        &self.public
    }

    /// The guardian's own key batch.
    pub(crate) fn own(&self) -> &PqKeyBatch {
        &self.policy.batches()[self.policy.own_cosigner()]
    }
}

/// A guardian handle.
pub struct VbGuardian(pub(crate) Arc<Guardian>);

/// What a key batch holds, without its keys.
#[repr(C)]
pub struct VbBatchInfo {
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    pub start: u32,
    pub count: u32,
    pub profile: u8,
}

/// What a policy holds, without its keys. It defines addresses at the indices from
/// `defined_start` up to but not including `defined_end`.
#[repr(C)]
pub struct VbPolicyInfo {
    pub threshold: u8,
    pub network: u8,
    pub cosigners: u32,
    pub defined_start: u32,
    pub defined_end: u32,
}

/// Imports a seed of 32 to 252 bytes and wipes the caller's copy.
///
/// # Safety
///
/// `seed` must point to `len` writable bytes. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_import(seed: *mut u8, len: usize, out: *mut *mut VbSeed) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees `len` writable bytes.
        let bytes = unsafe { input_mut(seed, len, "seed") }?;
        let copy = bytes.to_vec();
        bytes.zeroize();
        let seed = Seed::new(copy)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbSeed(Arc::new(seed))) }
    })
}

/// Generates a 32-byte seed from the operating system's random number generator.
///
/// # Safety
///
/// `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_generate(out: *mut *mut VbSeed) -> i32 {
    guard(|| {
        let mut bytes = vec![0; GENERATED_SEED_BYTES];
        UnwrapErr(SysRng).fill_bytes(&mut bytes);
        let seed = Seed::new(bytes)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbSeed(Arc::new(seed))) }
    })
}

/// Writes the seed's bytes to `out`, for the caller's encrypted backup only.
///
/// # Safety
///
/// `seed` must be null or a live seed handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_export(seed: *const VbSeed, out: *mut VbBuffer) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let seed = unsafe { handle(seed, "seed") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, seed.0.seed.expose_secret().clone()) }
    })
}

/// Writes the seed's 32-byte ZIP 32 fingerprint to `out`.
///
/// # Safety
///
/// `seed` must be null or a live seed handle. `out` must be null or point to 32 writable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_fingerprint(seed: *const VbSeed, out: *mut [u8; 32]) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and 32 writable bytes.
        unsafe { write_fixed(out, &handle(seed, "seed")?.0.fingerprint()) }
    })
}

/// Builds the keys at indices `start` to `start + count - 1` under `account` and
/// `profile` (0 regular, 1 high-volume) and writes their key batch in the zcash/zips#1579
/// encoding to `out`. Mainnet is refused while ZIP 48 Revision 1 is provisional.
///
/// # Safety
///
/// `seed` must be null or a live seed handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_export_batch(
    seed: *const VbSeed,
    network: u8,
    account: u32,
    profile: u8,
    start: u32,
    count: u32,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let seed = unsafe { handle(seed, "seed") }?;
        let network = Network::from_code(network)?;
        let account = AccountId::try_from(account)
            .map_err(|_| Error::invalid_argument(format!("account {account} is 2^31 or more")))?;
        let profile = PqProfile::from_code(profile)
            .ok_or_else(|| Error::invalid_argument(format!("unknown profile {profile}")))?;
        let start = PqKeyIndex::new(start)
            .ok_or_else(|| Error::invalid_argument(format!("index {start} is 2^31 or more")))?;
        let mut signer = seed.0.signer(network)?;
        let batch = PqKeyBatch::export(&mut signer, account, profile, start, count as usize)
            .map_err(threshold_error)?;
        let encoded = zip48::encode_batch(network.network_type().coin_type(), &batch);
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, encoded) }
    })
}

/// Frees a seed handle. A null handle does nothing.
///
/// # Safety
///
/// `seed` must be null or a live seed handle that the caller does not use again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_seed_free(seed: *mut VbSeed) {
    // SAFETY: the caller passes a live handle once.
    unsafe { free_handle(seed) }
}

/// Decodes a key batch for `network` and writes what it holds to `out`.
///
/// # Safety
///
/// `batch` must point to `len` bytes. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_batch_describe(
    network: u8,
    batch: *const u8,
    len: usize,
    out: *mut VbBatchInfo,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees `len` readable bytes.
        let bytes = unsafe { input(batch, len, "batch") }?;
        let batch =
            zip48::decode_batch(network.network_type().coin_type(), bytes).map_err(decode_error)?;
        let info = VbBatchInfo {
            seed_fingerprint: batch.seed_fingerprint().to_bytes(),
            account: batch.account().into(),
            start: batch.start().index(),
            count: batch.count() as u32,
            profile: batch.profile().code(),
        };
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, info) }
    })
}

/// Combines `threshold` and one key batch per guardian, in guardian order, into a policy.
/// Each batch must start at index 0. This is the coordinator's step; each guardian then
/// accepts the policy with [`vb_guardian_accept`].
///
/// # Safety
///
/// `batches` and `lens` must describe `count` byte strings. `out` must be null or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_new(
    network: u8,
    threshold: u8,
    batches: *const u8,
    lens: *const usize,
    count: usize,
    out: *mut *mut VbPolicy,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        let coin_type = network.network_type().coin_type();
        // SAFETY: the caller guarantees `count` byte strings.
        let batches = unsafe { inputs(batches, lens, count, "batches") }?
            .into_iter()
            .map(|bytes| zip48::decode_batch(coin_type, bytes).map_err(decode_error))
            .collect::<Result<Vec<_>, _>>()?;
        let keys = PqThresholdKeys::new(threshold, batches).map_err(policy_error)?;
        let policy = Policy::new(network, keys)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbPolicy(Arc::new(policy))) }
    })
}

/// Decodes a policy in the zcash/zips#1579 encoding for `network`.
///
/// # Safety
///
/// `policy` must point to `len` bytes. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_decode(
    network: u8,
    policy: *const u8,
    len: usize,
    out: *mut *mut VbPolicy,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees `len` readable bytes.
        let bytes = unsafe { input(policy, len, "policy") }?;
        let (threshold, batches) = zip48::decode_policy(network.network_type().coin_type(), bytes)
            .map_err(decode_error)?;
        let keys = PqThresholdKeys::new(threshold, batches).map_err(policy_error)?;
        let policy = Policy::new(network, keys)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbPolicy(Arc::new(policy))) }
    })
}

/// Writes the policy in the zcash/zips#1579 encoding to `out`.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_encode(policy: *const VbPolicy, out: *mut VbBuffer) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, policy.0.encode()) }
    })
}

/// Writes the 32-byte policy hash of zcash/zips#1579 to `out`. Guardians compare it over
/// a channel apart from the one that carried the batches.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or point to 32
/// writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_hash(policy: *const VbPolicy, out: *mut [u8; 32]) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        // SAFETY: the caller guarantees 32 writable bytes.
        unsafe { write_fixed(out, &zip48::policy_hash(&policy.0.encode())) }
    })
}

/// Writes what the policy holds to `out`.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_describe(
    policy: *const VbPolicy,
    out: *mut VbPolicyInfo,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        let defined = policy.0.keys.defined_indices();
        let info = VbPolicyInfo {
            threshold: policy.0.keys.threshold(),
            network: policy.0.network.code(),
            cosigners: policy.0.keys.batches().len() as u32,
            defined_start: defined.start,
            defined_end: defined.end,
        };
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, info) }
    })
}

/// Writes the key batch of the guardian at position `cosigner` to `out`: its whole list
/// of keys from index 0, in the zcash/zips#1579 encoding.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_batch(
    policy: *const VbPolicy,
    cosigner: u32,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        let batch = policy
            .0
            .keys
            .batches()
            .get(cosigner as usize)
            .ok_or_else(|| Error::invalid_argument(format!("no cosigner {cosigner}")))?;
        let encoded = zip48::encode_batch(policy.0.coin_type(), batch);
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, encoded) }
    })
}

/// Writes the threshold body at `index` to `out`.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_body(
    policy: *const VbPolicy,
    index: u32,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        let body = policy.0.threshold_at(index)?.body().0;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, body) }
    })
}

/// Writes the 32-byte commitment to the threshold body at `index` to `out`. A PQ output
/// that pays the address at `index` carries it.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or point to 32
/// writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_commitment(
    policy: *const VbPolicy,
    index: u32,
    out: *mut [u8; 32],
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        // SAFETY: the caller guarantees 32 writable bytes.
        unsafe { write_fixed(out, &policy.0.threshold_at(index)?.commitment()) }
    })
}

/// Writes the `tu` address at `index` to `out`: a ZIP 316 Revision 2 Unified Address
/// with one PQ receiver. Mainnet is refused while ZIP 48 Revision 1 is provisional.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_address(
    policy: *const VbPolicy,
    index: u32,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        if policy.0.network == Network::Main {
            return Err(Error::refused(
                "ZIP 48 Revision 1 forbids giving out a Mainnet address while its context \
                 string is provisional",
            ));
        }
        let commitment = policy.0.threshold_at(index)?.commitment();
        let address = pq_lookup::encode(
            policy.0.network.network_type(),
            PqReceiver::new(PqScheme::Bonsai, commitment),
        );
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, address.into_bytes()) }
    })
}

/// The coordinator's policy update: appends each guardian's next batch and writes the
/// update in the zcash/zips#1579 encoding to `out`. It checks that the update applies to
/// the policy.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `batches` and `lens` must describe
/// `count` byte strings. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_update(
    policy: *const VbPolicy,
    batches: *const u8,
    lens: *const usize,
    count: usize,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let policy = unsafe { handle(policy, "policy") }?;
        let coin_type = policy.0.coin_type();
        // SAFETY: the caller guarantees `count` byte strings.
        let batches = unsafe { inputs(batches, lens, count, "batches") }?
            .into_iter()
            .map(|bytes| zip48::decode_batch(coin_type, bytes).map_err(decode_error))
            .collect::<Result<Vec<_>, _>>()?;
        if batches.is_empty() {
            return Err(Error::invalid_argument(
                "an update needs at least one batch",
            ));
        }
        policy.0.apply_update(&batches)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, zip48::encode_update(coin_type, &batches)) }
    })
}

/// Applies an update to the policy with no seed, as a coordinator or a watcher does, and
/// writes the updated policy to `out`. A guardian uses [`vb_guardian_accept_update`].
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `update` must point to `len` bytes.
/// `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_apply_update(
    policy: *const VbPolicy,
    update: *const u8,
    len: usize,
    out: *mut *mut VbPolicy,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and `len` readable bytes.
        let (policy, update) =
            unsafe { (handle(policy, "policy")?, input(update, len, "update")?) };
        let update = zip48::decode_update(policy.0.coin_type(), update).map_err(decode_error)?;
        let updated = policy.0.apply_update(&update)?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbPolicy(Arc::new(updated))) }
    })
}

/// Frees a policy handle. A null handle does nothing.
///
/// # Safety
///
/// `policy` must be null or a live policy handle that the caller does not use again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_policy_free(policy: *mut VbPolicy) {
    // SAFETY: the caller passes a live handle once.
    unsafe { free_handle(policy) }
}

/// Accepts `policy` with this guardian's seed (ZIP 48 Revision 1,
/// `PqThresholdPolicy::accept`). The guardian's batch is the one with the seed's
/// fingerprint. Acceptance derives the guardian's key at every defined index and checks
/// that the policy holds it unchanged.
///
/// # Safety
///
/// `seed` and `policy` must be null or live handles. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_guardian_accept(
    seed: *const VbSeed,
    policy: *const VbPolicy,
    out: *mut *mut VbGuardian,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees live handles.
        let (seed, policy) = unsafe { (handle(seed, "seed")?, handle(policy, "policy")?) };
        let fingerprint = seed.0.fingerprint;
        let mut own = policy
            .0
            .keys
            .batches()
            .iter()
            .enumerate()
            .filter(|(_, batch)| batch.seed_fingerprint() == fingerprint)
            .map(|(i, _)| i);
        let (Some(own), None) = (own.next(), own.next()) else {
            return Err(Error::refused(
                "the policy must hold exactly one batch with this seed's fingerprint",
            ));
        };
        let mut signer = seed.0.signer(policy.0.network)?;
        let accepted = PqThresholdPolicy::accept(
            policy.0.keys.threshold(),
            policy.0.keys.batches().to_vec(),
            own,
            &mut signer,
        )
        .map_err(threshold_error)?;
        let guardian = Guardian {
            seed: seed.0.clone(),
            policy: accepted,
            public: policy.0.clone(),
        };
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbGuardian(Arc::new(guardian))) }
    })
}

/// Accepts an update of the guardian's policy (`PqThresholdPolicy::accept_update`) and
/// writes the guardian of the updated policy to `out`. The guardian's key is checked at
/// every index the update newly defines.
///
/// # Safety
///
/// `guardian` must be null or a live handle. `update` must point to `len` bytes. `out`
/// must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_guardian_accept_update(
    guardian: *const VbGuardian,
    update: *const u8,
    len: usize,
    out: *mut *mut VbGuardian,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and `len` readable bytes.
        let (guardian, update) =
            unsafe { (handle(guardian, "guardian")?, input(update, len, "update")?) };
        let guardian = &guardian.0;
        let network = guardian.public.network;
        let update =
            zip48::decode_update(guardian.public.coin_type(), update).map_err(decode_error)?;
        let batches =
            zip48::apply_update(guardian.policy.batches(), &update).map_err(decode_error)?;
        let mut policy = guardian.policy.clone();
        let mut signer = guardian.seed.signer(network)?;
        policy
            .accept_update(policy.threshold(), batches, &mut signer)
            .map_err(threshold_error)?;
        let public = Policy::new(network, policy.keys().clone())?;
        let updated = Guardian {
            seed: guardian.seed.clone(),
            policy,
            public: Arc::new(public),
        };
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbGuardian(Arc::new(updated))) }
    })
}

/// Writes a handle to the guardian's accepted policy to `out`.
///
/// # Safety
///
/// `guardian` must be null or a live handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_guardian_policy(
    guardian: *const VbGuardian,
    out: *mut *mut VbPolicy,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let guardian = unsafe { handle(guardian, "guardian") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, VbPolicy(guardian.0.public.clone())) }
    })
}

/// Writes the guardian's position among the policy's cosigners to `out`.
///
/// # Safety
///
/// `guardian` must be null or a live handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_guardian_position(guardian: *const VbGuardian, out: *mut u32) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let guardian = unsafe { handle(guardian, "guardian") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write(out, guardian.0.policy.own_cosigner() as u32) }
    })
}

/// Frees a guardian handle. A null handle does nothing.
///
/// # Safety
///
/// `guardian` must be null or a live handle that the caller does not use again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_guardian_free(guardian: *mut VbGuardian) {
    // SAFETY: the caller passes a live handle once.
    unsafe { free_handle(guardian) }
}

/// Parses a `tu` address that holds exactly one PQ receiver for `network`, and writes its
/// scheme byte and 32-byte commitment.
///
/// # Safety
///
/// `address` must point to `len` bytes. `scheme` must be null or writable, and
/// `commitment` null or 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_address_parse(
    network: u8,
    address: *const u8,
    len: usize,
    scheme: *mut u8,
    commitment: *mut [u8; 32],
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees `len` readable bytes.
        let address = unsafe { text(address, len, "address") }?;
        let parsed = pq_lookup::parse(address, network.network_type())
            .map_err(|e| Error::invalid_argument(e.to_string()))?;
        // SAFETY: the caller guarantees writable outputs.
        unsafe {
            write(scheme, parsed.scheme().byte())?;
            write_fixed(commitment, parsed.commitment())
        }
    })
}

/// Reads a guardian handle.
///
/// # Safety
///
/// As for [`handle`].
pub(crate) unsafe fn guardian<'a>(ptr: *const VbGuardian) -> Result<&'a Arc<Guardian>, Error> {
    // SAFETY: the caller upholds `handle`'s contract.
    Ok(&unsafe { handle(ptr, "guardian") }?.0)
}

/// Reads a policy handle.
///
/// # Safety
///
/// As for [`handle`].
pub(crate) unsafe fn policy<'a>(ptr: *const VbPolicy) -> Result<&'a Arc<Policy>, Error> {
    // SAFETY: the caller upholds `handle`'s contract.
    Ok(&unsafe { handle(ptr, "policy") }?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip48::tests::batch;

    /// Rebuilds the body from ZIP 273's k-of-n template and ZIP 48 Revision 1's sorted key
    /// order, and the commitment from ZIP 273's personalized BLAKE2b-256, without Common.
    #[test]
    fn bodies_and_commitments_follow_zip_273_and_zip_48() {
        // Batch keys chosen so that cosigner order differs from sorted order.
        let batches = vec![batch(3, 0, 0, 4), batch(1, 0, 0, 4), batch(2, 0, 0, 4)];
        let policy = Policy::new(
            Network::Test,
            PqThresholdKeys::new(2, batches.clone()).unwrap(),
        )
        .unwrap();
        for index in 0..4u32 {
            let mut keys: Vec<_> = batches.iter().map(|b| b.keys()[index as usize]).collect();
            keys.sort();
            let mut body = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                body.push(0x28); // a 40-byte push
                body.extend_from_slice(key);
                body.push(if i == 0 { 0xba } else { 0xbc }); // CHECKPQSIG, CHECKPQSIGADD
            }
            body.extend_from_slice(&[0x52, 0x9c]); // OP_2 OP_NUMEQUAL
            assert_eq!(body.len(), 128);

            let threshold = policy.threshold_at(index).unwrap();
            assert_eq!(threshold.body().0, body, "index {index}");
            let commitment = blake2b_simd::Params::new()
                .hash_length(32)
                .personal(b"ZcashIP273Script")
                .hash(&body);
            assert_eq!(
                &threshold.commitment(),
                commitment.as_bytes(),
                "index {index}"
            );
            assert_eq!(policy.index_of(&threshold.commitment()), Some(index));
        }
        assert!(policy.threshold_at(4).is_err());
    }
}
