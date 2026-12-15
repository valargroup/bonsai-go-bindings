//! The byte encodings of ZIP 48 Revision 1 key batches, policies and policy updates, and
//! the policy hash, as zcash/zips#1579 specifies them.
//!
//! Provisional. #1579 is open, and zakura-pq-keys defines no encoding yet. This module
//! moves into zakura-pq-keys once wallet-libraries adds the encoding, and the FFI then
//! calls it there. Its encoder follows ZIP 374's data type encodings, and its decoder
//! applies #1579's stricter rules: shortest varints, no trailing bytes, lists of at most
//! 2^31 elements, and fixed key origin fields.

use std::fmt;

use zakura_pq_keys::{
    PQ_MAX_COSIGNERS, PQ_PUBLIC_KEY_BYTES, PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqKeyIndex,
    PqProfile, PqPublicKey, PqThresholdKeys,
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

const BATCH_MAGIC: [u8; 4] = *b"Z48B";
const POLICY_MAGIC: [u8; 4] = *b"Z48P";
const UPDATE_MAGIC: [u8; 4] = *b"Z48U";
const VERSION: u32 = 1;
const ZIP_NUMBER: u64 = 48;
const PATH_ELEMENTS: u64 = 5;
const SCHEME_BONSAI: u8 = 1;
const MAX_LIST: u64 = 1 << 31;
const POLICY_HASH_PERSONALIZATION: &[u8; 16] = b"Zcash_PQ48Policy";

/// Why bytes are not a valid encoding.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DecodeError(String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, DecodeError> {
    Err(DecodeError(message.into()))
}

struct Writer(Vec<u8>);

impl Writer {
    fn header(magic: [u8; 4]) -> Self {
        let mut bytes = magic.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        Self(bytes)
    }

    fn varint(&mut self, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                self.0.push(byte);
                return;
            }
            self.0.push(byte | 0x80);
        }
    }

    fn origin(&mut self, coin_type: u32, batch: &PqKeyBatch, index: u32) {
        self.0
            .extend_from_slice(&batch.seed_fingerprint().to_bytes());
        self.varint(ZIP_NUMBER);
        self.varint(PATH_ELEMENTS);
        for element in [
            coin_type,
            batch.account().into(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            0,
            index,
        ] {
            self.varint(element.into());
        }
        self.0.push(SCHEME_BONSAI);
        self.0.push(batch.profile().code());
    }

    /// A `KeyBatch` from `start`: the batch's keys at `start` and after.
    fn batch(&mut self, coin_type: u32, batch: &PqKeyBatch, start: u32) {
        let keys = &batch.keys()[(start - batch.start().index()) as usize..];
        self.origin(coin_type, batch, start);
        self.varint(keys.len() as u64);
        for key in keys {
            self.0.extend_from_slice(key);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn header(bytes: &'a [u8], magic: [u8; 4], what: &str) -> Result<Self, DecodeError> {
        let Some((head, rest)) = bytes.split_first_chunk::<8>() else {
            return invalid(format!("{what} is shorter than its header"));
        };
        if head[..4] != magic {
            return invalid(format!("{what} has the wrong magic bytes"));
        }
        let version = u32::from_le_bytes(head[4..].try_into().expect("4 bytes"));
        if version != VERSION {
            return invalid(format!("{what} has version {version}, not {VERSION}"));
        }
        Ok(Self(rest))
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let Some((bytes, rest)) = self.0.split_first_chunk::<N>() else {
            return invalid("the encoding ends early");
        };
        self.0 = rest;
        Ok(*bytes)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.bytes::<1>()?[0])
    }

    /// A LEB128 varint of at most `max`, in its shortest encoding.
    fn varint(&mut self, max: u64) -> Result<u64, DecodeError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return invalid("a varint is not in its shortest encoding");
                }
                if value > max {
                    return invalid(format!("a varint of {value} exceeds {max}"));
                }
                return Ok(value);
            }
            if value > max {
                return invalid(format!("a varint exceeds {max}"));
            }
        }
        invalid("a varint is too long")
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::try_from(self.varint(u32::MAX.into())?).expect("at most u32::MAX"))
    }

    fn list_len(&mut self) -> Result<usize, DecodeError> {
        Ok(usize::try_from(self.varint(MAX_LIST)?).expect("at most 2^31"))
    }

    /// A `PqKeyOrigin`: the seed fingerprint, account, profile and index.
    fn origin(
        &mut self,
        coin_type: u32,
    ) -> Result<(SeedFingerprint, AccountId, PqProfile, u32), DecodeError> {
        let fingerprint = SeedFingerprint::from_bytes(self.bytes()?);
        if self.u32()? != 48 {
            return invalid("a key origin's zip_number is not 48");
        }
        if self.list_len()? != 5 {
            return invalid("a key origin's path does not have 5 elements");
        }
        let path = [
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
        ];
        if path[0] != coin_type {
            return invalid(format!(
                "a key origin has coin type {}, not this network's {coin_type}",
                path[0]
            ));
        }
        let account = AccountId::try_from(path[1])
            .or_else(|_| invalid(format!("account {} is 2^31 or more", path[1])))?;
        if path[2] != PQ_THRESHOLD_SCRIPT_TYPE {
            return invalid(format!(
                "a key origin's script type {} is not {PQ_THRESHOLD_SCRIPT_TYPE}",
                path[2]
            ));
        }
        if path[3] != 0 {
            return invalid("a key origin's change level is not 0");
        }
        if PqKeyIndex::new(path[4]).is_none() {
            return invalid(format!("index {} is 2^31 or more", path[4]));
        }
        if self.u8()? != SCHEME_BONSAI {
            return invalid("a key origin's scheme is not 1 (Bonsai)");
        }
        let mode = self.u8()?;
        let profile = PqProfile::from_code(mode).map_or_else(
            || invalid(format!("a key origin's mode {mode} is not 0 or 1")),
            Ok,
        )?;
        Ok((fingerprint, account, profile, path[4]))
    }

    fn batch(&mut self, coin_type: u32) -> Result<PqKeyBatch, DecodeError> {
        let (fingerprint, account, profile, start) = self.origin(coin_type)?;
        let count = self.list_len()?;
        if count == 0 {
            return invalid("a key batch holds no key");
        }
        if count > self.0.len() / PQ_PUBLIC_KEY_BYTES {
            return invalid("the encoding ends early");
        }
        let keys = (0..count)
            .map(|_| self.bytes::<PQ_PUBLIC_KEY_BYTES>())
            .collect::<Result<Vec<PqPublicKey>, _>>()?;
        PqKeyBatch::new(
            fingerprint,
            account,
            PQ_THRESHOLD_SCRIPT_TYPE,
            profile,
            PqKeyIndex::new(start).expect("checked in origin"),
            keys,
        )
        .map_err(|e| DecodeError(e.to_string()))
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            invalid("bytes follow the last field")
        }
    }
}

/// The key batch encoding of `batch` for a network of `coin_type`.
pub(crate) fn encode_batch(coin_type: u32, batch: &PqKeyBatch) -> Vec<u8> {
    let mut w = Writer::header(BATCH_MAGIC);
    w.batch(coin_type, batch, batch.start().index());
    w.0
}

/// Decodes a key batch for a network of `coin_type`.
pub(crate) fn decode_batch(coin_type: u32, bytes: &[u8]) -> Result<PqKeyBatch, DecodeError> {
    let mut r = Reader::header(bytes, BATCH_MAGIC, "key batch")?;
    let batch = r.batch(coin_type)?;
    r.finish()?;
    Ok(batch)
}

/// The identity of a cosigner in a policy update: seed fingerprint, account and mode.
fn cosigner_id(batch: &PqKeyBatch) -> ([u8; 32], u32, u8) {
    (
        batch.seed_fingerprint().to_bytes(),
        batch.account().into(),
        batch.profile().code(),
    )
}

/// Checks #1579's rule that no two cosigners share a seed fingerprint, account and mode.
pub(crate) fn check_distinct_cosigners(batches: &[PqKeyBatch]) -> Result<(), DecodeError> {
    for (i, batch) in batches.iter().enumerate() {
        if let Some(j) = batches[..i]
            .iter()
            .position(|earlier| cosigner_id(earlier) == cosigner_id(batch))
        {
            return invalid(format!(
                "cosigners {j} and {i} have the same seed fingerprint, account and mode"
            ));
        }
    }
    Ok(())
}

/// The policy encoding of `keys` for a network of `coin_type`.
pub(crate) fn encode_policy(coin_type: u32, keys: &PqThresholdKeys) -> Vec<u8> {
    let mut w = Writer::header(POLICY_MAGIC);
    w.0.push(keys.threshold());
    w.varint(keys.batches().len() as u64);
    for batch in keys.batches() {
        w.batch(coin_type, batch, 0);
    }
    w.0
}

/// Decodes a policy for a network of `coin_type` into its threshold and batches.
/// [`PqThresholdKeys::new`] then applies the checks of a policy that need no encoding.
pub(crate) fn decode_policy(
    coin_type: u32,
    bytes: &[u8],
) -> Result<(u8, Vec<PqKeyBatch>), DecodeError> {
    let mut r = Reader::header(bytes, POLICY_MAGIC, "policy")?;
    let threshold = r.u8()?;
    let cosigners = r.list_len()?;
    if !(2..=PQ_MAX_COSIGNERS).contains(&cosigners) {
        return invalid(format!(
            "policy has {cosigners} cosigners, outside 2 to {PQ_MAX_COSIGNERS}"
        ));
    }
    if threshold == 0 || usize::from(threshold) > cosigners {
        return invalid(format!(
            "threshold {threshold} is outside 1 to the {cosigners} cosigners"
        ));
    }
    let batches = (0..cosigners)
        .map(|_| r.batch(coin_type))
        .collect::<Result<Vec<_>, _>>()?;
    r.finish()?;
    if let Some(i) = batches.iter().position(|b| b.start() != PqKeyIndex::ZERO) {
        return invalid(format!("cosigner {i}'s keys do not start at index 0"));
    }
    check_distinct_cosigners(&batches)?;
    Ok((threshold, batches))
}

/// The policy hash: BLAKE2b-256 of the encoding, personalized with `Zcash_PQ48Policy`.
pub(crate) fn policy_hash(encoding: &[u8]) -> [u8; 32] {
    blake2b_simd::Params::new()
        .hash_length(32)
        .personal(POLICY_HASH_PERSONALIZATION)
        .hash(encoding)
        .as_bytes()
        .try_into()
        .expect("32 bytes")
}

/// The policy update encoding of `batches`.
pub(crate) fn encode_update(coin_type: u32, batches: &[PqKeyBatch]) -> Vec<u8> {
    let mut w = Writer::header(UPDATE_MAGIC);
    w.varint(batches.len() as u64);
    for batch in batches {
        w.batch(coin_type, batch, batch.start().index());
    }
    w.0
}

/// Decodes a policy update for a network of `coin_type` into its batches.
pub(crate) fn decode_update(coin_type: u32, bytes: &[u8]) -> Result<Vec<PqKeyBatch>, DecodeError> {
    let mut r = Reader::header(bytes, UPDATE_MAGIC, "policy update")?;
    let count = r.list_len()?;
    if count == 0 {
        return invalid("policy update holds no batch");
    }
    let mut batches = Vec::new();
    for _ in 0..count {
        batches.push(r.batch(coin_type)?);
    }
    r.finish()?;
    Ok(batches)
}

/// Appends each batch of an update, in order, to the list of the cosigner with the same
/// seed fingerprint, account and mode. Returns the cosigners' extended lists. The caller
/// then applies the checks of an update ([`PqThresholdKeys::validate_update`] or
/// `PqThresholdPolicy::accept_update`).
pub(crate) fn apply_update(
    batches: &[PqKeyBatch],
    update: &[PqKeyBatch],
) -> Result<Vec<PqKeyBatch>, DecodeError> {
    let mut extended = batches.to_vec();
    for (i, batch) in update.iter().enumerate() {
        let Some(cosigner) = extended
            .iter_mut()
            .find(|held| cosigner_id(held) == cosigner_id(batch))
        else {
            return invalid(format!("update batch {i} belongs to no cosigner"));
        };
        cosigner
            .extend(batch)
            .map_err(|e| DecodeError(format!("update batch {i}: {e}")))?;
    }
    Ok(extended)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn batch(fingerprint: u8, account: u32, start: u32, count: u8) -> PqKeyBatch {
        PqKeyBatch::new(
            SeedFingerprint::from_bytes([fingerprint; 32]),
            AccountId::try_from(account).unwrap(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            PqProfile::Regular,
            PqKeyIndex::new(start).unwrap(),
            (0..count)
                .map(|i| [fingerprint.wrapping_mul(37) ^ i; PQ_PUBLIC_KEY_BYTES])
                .collect(),
        )
        .unwrap()
    }

    /// The structure and lengths of ZIP 48's 2-of-3 Testnet example.
    #[test]
    fn encodings_match_the_zip_example() {
        let batches = [batch(1, 0, 0, 10), batch(2, 0, 0, 10), batch(3, 0, 0, 10)];
        let encoded = encode_batch(1, &batches[0]);
        crate::expectations::check_int("zip48.batch_of_ten_bytes", encoded.len());
        let mut expected = b"Z48B\x01\x00\x00\x00".to_vec();
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[
            0x30, 0x05, 0x01, 0x00, 0x99, 0x91, 0x08, 0x00, 0x00, 0x01, 0x00, 0x0a,
        ]);
        assert_eq!(&encoded[..expected.len()], expected);
        assert_eq!(decode_batch(1, &encoded).unwrap(), batches[0]);

        let keys = PqThresholdKeys::new(2, batches.to_vec()).unwrap();
        let policy = encode_policy(1, &keys);
        crate::expectations::check_int("zip48.two_of_three_policy_bytes", policy.len());
        assert_eq!(&policy[..10], b"Z48P\x01\x00\x00\x00\x02\x03");
        assert_eq!(&policy[10..454], &encoded[8..]);
        assert_eq!(decode_policy(1, &policy).unwrap(), (2, batches.to_vec()));
        assert_ne!(policy_hash(&policy), [0; 32]);
    }

    #[test]
    fn decoders_refuse_what_1579_forbids() {
        let encoded = encode_batch(1, &batch(1, 0, 0, 2));
        // Another network's coin type.
        assert!(decode_batch(133, &encoded).is_err());
        // A trailing byte.
        assert!(decode_batch(1, &[encoded.as_slice(), &[0]].concat()).is_err());
        // A non-shortest varint: zip_number 48 as two bytes.
        let mut long = encoded[..40].to_vec();
        long.extend_from_slice(&[0xb0, 0x00]);
        long.extend_from_slice(&encoded[41..]);
        assert!(decode_batch(1, &long).is_err());
        // Mode 2.
        let mut mode = encoded.clone();
        mode[50] = 2;
        assert!(decode_batch(1, &mode).is_err());
        // Another version.
        let mut version = encoded.clone();
        version[4] = 2;
        assert!(decode_batch(1, &version).is_err());
        // No key.
        let mut empty = encoded[..51].to_vec();
        empty.push(0);
        assert!(decode_batch(1, &empty).is_err());

        // A policy whose two cosigners share a fingerprint, account and mode.
        let twins = PqThresholdKeys::new(2, vec![batch(1, 0, 0, 1), batch(1, 0, 0, 1)]);
        assert!(twins.is_err(), "pq-keys refuses the repeated keys");
        let mut w = Writer::header(POLICY_MAGIC);
        w.0.push(1);
        w.varint(2);
        w.batch(1, &batch(1, 0, 0, 1), 0);
        let mut other = batch(1, 0, 0, 1);
        other = PqKeyBatch::new(
            other.seed_fingerprint(),
            other.account(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            other.profile(),
            other.start(),
            vec![[0xee; PQ_PUBLIC_KEY_BYTES]],
        )
        .unwrap();
        w.batch(1, &other, 0);
        assert!(decode_policy(1, &w.0).unwrap_err().0.contains("same seed"));
    }

    #[test]
    fn updates_append_to_the_named_cosigner() {
        let batches = vec![batch(1, 0, 0, 2), batch(2, 0, 0, 3)];
        let update = vec![batch(1, 0, 2, 1), batch(2, 0, 3, 2)];
        let decoded = decode_update(1, &encode_update(1, &update)).unwrap();
        assert_eq!(decoded, update);
        let extended = apply_update(&batches, &decoded).unwrap();
        assert_eq!(extended[0].indices(), 0..3);
        assert_eq!(extended[1].indices(), 0..5);
        // A gap, and a stranger.
        assert!(apply_update(&batches, &[batch(1, 0, 3, 1)]).is_err());
        assert!(apply_update(&batches, &[batch(9, 0, 2, 1)]).is_err());
        assert!(decode_update(1, b"Z48U\x01\x00\x00\x00\x00").is_err());
    }
}
