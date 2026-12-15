//! Transaction parsing (bindings-4), for an indexer that reads raw blocks instead of a
//! node's RPC. Common's decoder parses every transaction version through v7; this module
//! reports what a deposit indexer needs: the ID, the outpoints each input spends, and each
//! output with the outpoint index that a later spend names.

use std::io::Cursor;

use serde::Serialize;
use transparent::address::Script;
use zcash_address::unified::{PqReceiver, PqScheme, pq_lookup};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};

use crate::withdrawal::{hex, transparent_address};
use crate::{Error, Network, VbBuffer, guard, input, write_buffer};

#[derive(Serialize)]
struct Spent {
    txid: String,
    output: u32,
}

#[derive(Serialize)]
struct LegacyOutput {
    index: u32,
    value: u64,
    script: String,
    /// The P2PKH or P2SH address the script pays, if it is one of those.
    address: Option<String>,
}

#[derive(Serialize)]
struct PqOutput {
    /// The outpoint index: the number of legacy outputs plus the PQ output's position.
    index: u32,
    value: u64,
    format: u8,
    scheme: u8,
    commitment: String,
    /// The address with this one PQ receiver, if the scheme is known.
    address: Option<String>,
}

#[derive(Serialize)]
struct Parsed {
    txid: String,
    version: u32,
    lock_time: u32,
    expiry_height: u32,
    coinbase: bool,
    legacy_inputs: Vec<Spent>,
    legacy_outputs: Vec<LegacyOutput>,
    pq_inputs: Vec<Spent>,
    pq_outputs: Vec<PqOutput>,
    /// The shielded pools the transaction touches.
    shielded: Vec<&'static str>,
}

fn parse(network: Network, height: BlockHeight, raw: &[u8]) -> Result<Parsed, Error> {
    let mut cursor = Cursor::new(raw);
    // v5 and later name their own branch; the height's branch reads older versions.
    let tx = Transaction::read(&mut cursor, BranchId::for_height(&network, height))
        .map_err(|e| Error::invalid_argument(format!("transaction: {e}")))?;
    if cursor.position() != raw.len() as u64 {
        return Err(Error::invalid_argument(
            "the transaction has bytes after its end",
        ));
    }
    let (legacy_inputs, legacy_outputs) = match tx.transparent_bundle() {
        None => (Vec::new(), Vec::new()),
        Some(bundle) => (
            if tx.is_coinbase() {
                Vec::new()
            } else {
                bundle
                    .vin
                    .iter()
                    .map(|txin| Spent {
                        txid: hex(txin.prevout().hash()),
                        output: txin.prevout().n(),
                    })
                    .collect()
            },
            bundle
                .vout
                .iter()
                .enumerate()
                .map(|(index, txout)| {
                    let script: &Script = txout.script_pubkey();
                    LegacyOutput {
                        index: index as u32,
                        value: txout.value().into_u64(),
                        script: hex(&script.0.0),
                        address: transparent_address(network, script),
                    }
                })
                .collect(),
        ),
    };
    let (pq_inputs, pq_outputs) = match tx.pq_parts() {
        None => (Vec::new(), Vec::new()),
        Some(parts) => {
            let inputs = parts
                .inputs()
                .iter()
                .map(|input| Spent {
                    txid: hex(input.prevout().hash()),
                    output: input.prevout().n(),
                })
                .collect();
            let outputs = parts
                .outputs()
                .iter()
                .enumerate()
                .map(|(j, output)| {
                    // PQ outputs share the transparent outpoint space after the legacy
                    // outputs (zakura-primitives `v7::pq`).
                    let index = legacy_outputs
                        .len()
                        .checked_add(j)
                        .and_then(|index| u32::try_from(index).ok())
                        .ok_or_else(|| {
                            Error::invalid_argument("an output index does not fit in 32 bits")
                        })?;
                    let commitment = *output.commitment();
                    let scheme = output.scheme();
                    Ok(PqOutput {
                        index,
                        value: output.value().into_u64(),
                        format: output.format(),
                        scheme,
                        commitment: hex(&commitment),
                        address: match PqScheme::from_byte(scheme) {
                            PqScheme::Unknown(_) => None,
                            known => Some(pq_lookup::encode(
                                network.network_type(),
                                PqReceiver::new(known, commitment),
                            )),
                        },
                    })
                })
                .collect::<Result<_, Error>>()?;
            (inputs, outputs)
        }
    };
    let shielded = [
        (tx.sprout_bundle().is_some(), "sprout"),
        (tx.sapling_bundle().is_some(), "sapling"),
        (tx.orchard_bundle().is_some(), "orchard"),
        (tx.ironwood_bundle().is_some(), "ironwood"),
    ]
    .into_iter()
    .filter_map(|(present, pool)| present.then_some(pool))
    .collect();
    Ok(Parsed {
        txid: hex(tx.txid().as_ref()),
        version: tx.version().header() & 0x7fff_ffff,
        lock_time: tx.lock_time(),
        expiry_height: tx.expiry_height().into(),
        coinbase: tx.is_coinbase(),
        legacy_inputs,
        legacy_outputs,
        pq_inputs,
        pq_outputs,
        shielded,
    })
}

/// Parses the raw transaction `raw` for `network` and writes a JSON description to
/// `out`: its txid in internal byte order, version, lock time, expiry height, whether it
/// is a coinbase, the outpoints its legacy and PQ inputs spend, its legacy and PQ outputs
/// with their outpoint indices and addresses, and the shielded pools it touches.
/// `height` is the height of the block that holds it, which selects the consensus branch
/// of a transaction older than v5.
///
/// # Safety
///
/// `raw` must point to `len` readable bytes. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_transaction_parse(
    network: u8,
    height: u32,
    raw: *const u8,
    len: usize,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees `len` readable bytes.
        let raw = unsafe { input(raw, len, "transaction") }?;
        let parsed = parse(network, BlockHeight::from_u32(height), raw)?;
        let json = serde_json::to_vec(&parsed).expect("the description serializes");
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, json) }
    })
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::tests::{empty, last_error, take};
    use crate::{VB_ERR_INVALID_ARGUMENT, VB_OK};

    #[test]
    fn parses_a_funding_transaction() {
        let outputs = [
            crate::testing::VbFundingOutput {
                commitment: [7; 32],
                value: 5_000,
            },
            crate::testing::VbFundingOutput {
                commitment: [9; 32],
                value: 6_000,
            },
        ];
        let mut tx = empty();
        let mut txid = [0; 32];
        // SAFETY: valid inputs and outputs.
        let rc = unsafe {
            crate::testing::vb_testing_funding(
                1,
                4_726_100,
                3,
                outputs.as_ptr(),
                2,
                &mut tx,
                &mut txid,
            )
        };
        assert_eq!(rc, VB_OK, "{}", last_error());
        let raw = take(tx);
        let mut out = empty();
        // SAFETY: valid inputs and an output slot.
        let rc = unsafe { vb_transaction_parse(1, 4_726_100, raw.as_ptr(), raw.len(), &mut out) };
        assert_eq!(rc, VB_OK, "{}", last_error());
        let parsed: serde_json::Value = serde_json::from_slice(&take(out)).unwrap();
        assert_eq!(parsed["txid"], hex(&txid));
        assert_eq!(parsed["version"], 7);
        assert_eq!(parsed["coinbase"], false);
        assert_eq!(parsed["legacy_inputs"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["legacy_outputs"].as_array().unwrap().len(), 0);
        let parsed_outputs = parsed["pq_outputs"].as_array().unwrap();
        assert_eq!(parsed_outputs.len(), 2);
        for (j, output) in parsed_outputs.iter().enumerate() {
            assert_eq!(output["index"], j);
            assert_eq!(output["value"], outputs[j].value);
            assert_eq!(output["scheme"], 1);
            assert_eq!(output["commitment"], hex(&outputs[j].commitment));
            assert!(output["address"].as_str().unwrap().starts_with("tu"));
        }

        let mut out = empty();
        let mut long = raw.clone();
        long.push(0);
        // SAFETY: valid inputs and an output slot.
        let rc = unsafe { vb_transaction_parse(1, 4_726_100, long.as_ptr(), long.len(), &mut out) };
        assert_eq!(rc, VB_ERR_INVALID_ARGUMENT);
    }
}
