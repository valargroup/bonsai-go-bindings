//! Test support, built only with the `testing` feature. Release libraries leave it out.
//!
//! It makes the funding transactions that binding tests spend: v7 transactions that pay
//! PQ outputs. Each spends a coin of a fake v5 transaction, so no node would accept it,
//! but a PCZT's claimed coins check against it as against a real one.

#![cfg(feature = "testing")]

use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self, OutPoint, TxOut},
    pq::ParameterSet,
};
#[cfg(test)]
use zcash_primitives::transaction::v7::{CoinbaseBundle, PqParts, PqTxOut, V7Fields};
use zcash_primitives::transaction::{
    Authorized, TransactionData, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
#[cfg(test)]
use zcash_protocol::value::ZatBalance;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};

use crate::{Error, Network, VbBuffer, guard, input, values, write_buffer, write_fixed};

fn funding(
    network: Network,
    target: BlockHeight,
    nonce: u32,
    outputs: &[([u8; 32], u64)],
) -> Result<Vec<u8>, Error> {
    let fail = |e: &dyn std::fmt::Debug| Error::invalid_argument(format!("{e:?}"));
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).map_err(|e| fail(&e))?;
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let outputs = outputs
        .iter()
        .map(|&(commitment, value)| {
            Ok((commitment, Zatoshis::from_u64(value).map_err(|e| fail(&e))?))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let paid = outputs
        .iter()
        .try_fold(Zatoshis::ZERO, |sum, (_, value)| sum + *value)
        .ok_or_else(|| Error::invalid_argument("the values overflow"))?;
    let build = |seed: [u8; 32], value: Zatoshis| -> Result<Builder<Network, ()>, Error> {
        let mut builder = Builder::new(
            network,
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(seed, 0),
                TxOut::new(value, legacy.script().into()),
            )
            .map_err(|e| fail(&e))?;
        for (commitment, value) in &outputs {
            builder
                .add_transparent_pq_output::<std::convert::Infallible>(
                    ParameterSet::Bonsai,
                    commitment,
                    *value,
                )
                .map_err(|e| fail(&e))?;
        }
        Ok(builder)
    };
    let rule = zip317::FeeRule::standard();
    let fee = build([0; 32], paid)?.get_fee(&rule).map_err(|e| fail(&e))?;
    let value = (paid + fee).ok_or_else(|| Error::invalid_argument("the values overflow"))?;
    // The fake coin the funding transaction spends. The nonce, its lock time, keeps two
    // funding transactions with the same outputs apart.
    let seed = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        nonce,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(value, Script::from(legacy.script()))],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .map_err(|e| fail(&e))?;
    let parts = build(*seed.txid().as_ref(), value)?
        .build_for_pczt(rand::rand_core::UnwrapErr(rand::rngs::SysRng), &rule)
        .map_err(|e| fail(&e))?
        .pczt_parts;
    let mut pczt = pczt::v3::Pczt::from_parts(parts, target).map_err(|e| fail(&e))?;
    pczt.verify_spent_coins(std::slice::from_ref(&seed))
        .map_err(|e| fail(&e))?;
    pczt.sign_legacy(0, &key).map_err(|e| fail(&e))?;
    let tx = pczt
        .finalize()
        .map_err(|e| fail(&e))?
        .extract()
        .map_err(|e| fail(&e))?;
    let mut raw = Vec::new();
    tx.write(&mut raw).expect("writing to a vector succeeds");
    Ok(raw)
}

/// A v7 coinbase transaction for the block at `height` whose PQ output `i` pays
/// `outputs[i].1` to the commitment `outputs[i].0`, with no lockbox deposit. Output `i` has
/// outpoint index `i`. Only the Rust tests use it.
#[cfg(test)]
pub(crate) fn coinbase_funding(
    height: BlockHeight,
    outputs: &[([u8; 32], u64)],
) -> Result<Vec<u8>, Error> {
    let fail = |e: &dyn std::fmt::Debug| Error::invalid_argument(format!("{e:?}"));
    let paid: u64 = outputs.iter().map(|&(_, value)| value).sum();
    let subsidy = Zatoshis::from_u64(paid).map_err(|e| fail(&e))?;
    let mut fields = V7Fields::default();
    fields.coinbase_bundle =
        Some(CoinbaseBundle::new(height, subsidy, vec![], vec![], None).map_err(|e| fail(&e))?);
    let paid = i64::try_from(paid).map_err(|e| fail(&e))?;
    fields.value_deltas.coinbase = ZatBalance::from_i64(paid).map_err(|e| fail(&e))?;
    fields.value_deltas.transparent = ZatBalance::from_i64(-paid).map_err(|e| fail(&e))?;
    let outputs = outputs
        .iter()
        .map(|&(commitment, value)| {
            Ok(PqTxOut::new(
                Zatoshis::from_u64(value).map_err(|e| fail(&e))?,
                ParameterSet::Bonsai,
                commitment,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let tx = TransactionData::<Authorized>::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        height,
        None,
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(vec![], outputs)),
    )
    .map_err(|e| fail(&e))?
    .freeze()
    .map_err(|e| fail(&e))?;
    let mut raw = Vec::new();
    tx.write(&mut raw).expect("writing to a vector succeeds");
    Ok(raw)
}

/// Builds a v7 funding transaction for `network` at `target_height` whose PQ output `i`
/// pays `values[i]` to the commitment at `commitments + 32 * i`. Output `i` has outpoint
/// index `i`. Writes the raw transaction to `tx_out` and its txid, in internal byte order,
/// to `txid_out`. Distinct nonces give distinct transactions.
///
/// # Safety
///
/// `commitments` must point to `32 * count` bytes and `values` to `count` values.
/// `tx_out` must be null or writable, and `txid_out` null or 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_testing_funding(
    network: u8,
    target_height: u32,
    nonce: u32,
    commitments: *const u8,
    values_ptr: *const u64,
    count: usize,
    tx_out: *mut VbBuffer,
    txid_out: *mut u8,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        let length = count
            .checked_mul(32)
            .ok_or_else(|| Error::invalid_argument("count overflows"))?;
        // SAFETY: the caller guarantees readable inputs.
        let (commitments, amounts) = unsafe {
            (
                input(commitments, length, "commitments")?,
                values(values_ptr, count, "values")?,
            )
        };
        let outputs: Vec<([u8; 32], u64)> = commitments
            .as_chunks::<32>()
            .0
            .iter()
            .copied()
            .zip(amounts.iter().copied())
            .collect();
        let raw = funding(
            network,
            BlockHeight::from_u32(target_height),
            nonce,
            &outputs,
        )?;
        let tx = zcash_primitives::transaction::Transaction::read(&raw[..], BranchId::Nu8)
            .expect("the transaction just written parses");
        // SAFETY: the caller guarantees writable outputs.
        unsafe {
            write_fixed(txid_out, tx.txid().as_ref())?;
            write_buffer(tx_out, raw)
        }
    })
}
