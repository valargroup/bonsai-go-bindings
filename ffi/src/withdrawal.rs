//! Withdrawals: the coordinator's PCZT, a guardian's review and signatures, and the
//! combine and finalize steps. zakura-pczt plays every PCZT role, and Common's PCZT signer
//! computes every signature digest from the transaction and its spent coins.
//!
//! Rules this module adds:
//!
//! - A guardian signs a PQ input only if its key origin names the guardian's own key in
//!   its accepted policy, at a defined index, and the input's body is the policy's body at
//!   that index. A PCZT that claims the guardian's seed for any other key is refused
//!   before any signature exists.
//! - Review and signing share one handle. Prepare checks the claimed coins against the
//!   funding transactions and dry-runs the signer, which returns no signature, to list the
//!   payment summary and every planned signature. Sign repeats the same call on the same
//!   bytes and releases only planned signatures that the caller approved.
//! - A guardian refuses to sign a transaction with shielded activity, which the summary
//!   cannot show.
//! - Change goes only to an address that the transaction spends from (ZIP 48 Revision 1).

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::io::Cursor;
use std::sync::Arc;

use pczt::v3::Pczt;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde::Serialize;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
    pq::{ParameterSet, threshold::Threshold},
};
use zakura_pq_keys::{
    PQ_THRESHOLD_SCRIPT_TYPE, PqKeyIndex, PqThresholdKeyOrigin, PqThresholdSignRequest,
    PqThresholdSigner,
};
use zcash_address::{
    ConversionError, ToAddress, TryFromAddress, ZcashAddress,
    unified::{self, Container, PqReceiver, PqScheme, pq_lookup},
};
use zcash_primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding, PqSigningRequest},
    fees::zip317,
    pq::pczt::{KeyOrigin, PaymentOutputKind, PaymentSummary},
    v7::PqTxOut,
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, BranchId, NetworkType, Parameters},
    value::Zatoshis,
};
use zcash_script::script;

use crate::threshold::{self, Guardian, Policy, VbGuardian, VbPolicy, signer_error};
use crate::{
    Error, Network, VB_PUBLIC_KEY_BYTES, VbBuffer, free_handle, guard, handle, input, inputs,
    values, write_buffer, write_fixed, write_handle,
};

/// A coin that a withdrawal spends: a PQ output paying the policy's address at
/// `policy_index`. `txid` is in the transaction's internal byte order, and `output` is the
/// outpoint index that the node reports.
#[repr(C)]
pub struct VbCoin {
    pub txid: [u8; 32],
    pub value: u64,
    pub output: u32,
    pub policy_index: u32,
}

/// A signature that a guardian plans to make: the key, the digest it signs, the PQ input
/// it authorizes and the policy index of the key.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VbPlanned {
    pub public_key: [u8; VB_PUBLIC_KEY_BYTES],
    pub digest: [u8; 32],
    pub input: u32,
    pub policy_index: u32,
}

/// A guardian's validated PCZT, for review and then signing.
pub struct VbPrepared {
    guardian: Arc<Guardian>,
    target: BlockHeight,
    pczt: Vec<u8>,
    funding: Vec<Transaction>,
    summary: PaymentSummary,
    plan: Vec<VbPlanned>,
    review: Vec<u8>,
}

fn pczt_error(context: &str, e: pczt::v3::Error) -> Error {
    use pczt::v3::Error as E;
    let message = match e {
        E::Unfinalized => format!("{context}: the PCZT does not hold enough signatures"),
        _ => format!("{context}: {e:?}"),
    };
    match e {
        E::InvalidEncoding | E::InvalidVersion | E::InvalidIndex | E::InvalidPq(_) => {
            Error::invalid_argument(message)
        }
        _ => Error::refused(message),
    }
}

fn amount(value: u64) -> Result<Zatoshis, Error> {
    Zatoshis::from_u64(value)
        .map_err(|_| Error::invalid_argument(format!("{value} zatoshis is not a valid amount")))
}

fn total(mut values: impl Iterator<Item = u64>) -> Result<u64, Error> {
    values
        .try_fold(0u64, u64::checked_add)
        .ok_or_else(|| Error::invalid_argument("the values overflow"))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where a payment goes.
enum Recipient {
    Transparent(TransparentAddress),
    Pq([u8; 32]),
}

impl TryFromAddress for Recipient {
    type Error = &'static str;

    fn try_from_transparent_p2pkh(
        _: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::Transparent(TransparentAddress::PublicKeyHash(data)))
    }

    fn try_from_transparent_p2sh(
        _: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::Transparent(TransparentAddress::ScriptHash(data)))
    }

    /// Pays a Unified Address's Bonsai PQ receiver if it has one, and otherwise its
    /// transparent receiver.
    fn try_from_unified(
        _: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let mut transparent = None;
        for receiver in address.items() {
            match receiver {
                unified::Receiver::PqTransparent(pq) if pq.scheme() == PqScheme::Bonsai => {
                    return Ok(Self::Pq(*pq.commitment()));
                }
                unified::Receiver::P2pkh(data) => {
                    transparent = Some(TransparentAddress::PublicKeyHash(data));
                }
                unified::Receiver::P2sh(data) => {
                    transparent = Some(TransparentAddress::ScriptHash(data));
                }
                _ => {}
            }
        }
        transparent
            .map(Self::Transparent)
            .ok_or(ConversionError::User(
                "the Unified Address has no Bonsai PQ or transparent receiver",
            ))
    }
}

fn recipient(network: Network, address: &str) -> Result<Recipient, Error> {
    ZcashAddress::try_from_encoded(address)
        .map_err(|e| Error::invalid_argument(format!("payment address {address}: {e}")))?
        .convert_if_network::<Recipient>(network.network_type())
        .map_err(|e| Error::invalid_argument(format!("payment address {address}: {e}")))
}

fn standard_builder(network: Network, target: BlockHeight) -> Builder<Network, ()> {
    Builder::new(
        network,
        target,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

/// The key origin of the cosigner at `cosigner` for the key at `index`, as zcash/zips#1579
/// and ZIP 374 specify it.
fn key_origin(policy: &Policy, cosigner: usize, index: u32) -> KeyOrigin {
    let batch = &policy.keys().batches()[cosigner];
    KeyOrigin::new(
        batch.seed_fingerprint().to_bytes(),
        48,
        vec![
            policy.coin_type(),
            batch.account().into(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            0,
            index,
        ],
        ParameterSet::Bonsai.scheme(),
        batch.profile().code(),
    )
}

/// Builds the coordinator's PCZT: every coin as a threshold input with each guardian's
/// key origin, every payment, and change to the policy address at `change_index`, at
/// ZIP 317 fees.
fn build_withdrawal(
    policy: &Policy,
    target: BlockHeight,
    coins: &[VbCoin],
    payments: &[(&str, u64)],
    change_index: u32,
    origin: impl Fn(&Policy, usize, u32) -> KeyOrigin,
) -> Result<Vec<u8>, Error> {
    let network = policy.network();
    if coins.is_empty() {
        return Err(Error::invalid_argument(
            "a withdrawal spends at least one coin",
        ));
    }
    if !coins.iter().any(|coin| coin.policy_index == change_index) {
        return Err(Error::refused(format!(
            "ZIP 48 Revision 1 pays change only to an address that the transaction spends \
             from, and no coin is at index {change_index}"
        )));
    }
    let inputs = coins
        .iter()
        .map(|coin| {
            let threshold = policy.threshold_at(coin.policy_index)?;
            let txout = PqTxOut::new(
                amount(coin.value)?,
                ParameterSet::Bonsai,
                threshold.commitment(),
            );
            Ok((threshold, OutPoint::new(coin.txid, coin.output), txout))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let outputs = payments
        .iter()
        .map(|&(address, value)| Ok((recipient(network, address)?, amount(value)?)))
        .collect::<Result<Vec<_>, Error>>()?;
    let change_commitment = policy.threshold_at(change_index)?.commitment();

    let build = |change: Option<Zatoshis>| -> Result<Builder<Network, ()>, Error> {
        let builder_error = |e: zcash_primitives::transaction::builder::Error<Infallible>| {
            Error::invalid_argument(e.to_string())
        };
        let mut builder = standard_builder(network, target);
        for (threshold, outpoint, txout) in &inputs {
            builder
                .add_transparent_pq_threshold_input(threshold, outpoint.clone(), *txout)
                .map_err(builder_error)?;
        }
        for (recipient, value) in &outputs {
            match recipient {
                Recipient::Transparent(address) => builder
                    .add_transparent_output(address, *value)
                    .map_err(|e| Error::invalid_argument(format!("{e:?}")))?,
                Recipient::Pq(commitment) => builder
                    .add_transparent_pq_output(ParameterSet::Bonsai, commitment, *value)
                    .map_err(builder_error)?,
            }
        }
        if let Some(change) = change {
            builder
                .add_transparent_pq_output(ParameterSet::Bonsai, &change_commitment, change)
                .map_err(builder_error)?;
        }
        Ok(builder)
    };
    let rule = zip317::FeeRule::standard();
    let fee = |builder: &Builder<Network, ()>| {
        builder
            .get_fee(&rule)
            .map_err(|e| Error::invalid_argument(format!("fee: {e}")))
    };
    let spent = total(coins.iter().map(|coin| coin.value))?;
    let paid = total(payments.iter().map(|&(_, value)| value))?;
    let one = Zatoshis::const_from_u64(1);
    let fee_with_change = fee(&build(Some(one))?)?.into_u64();
    let builder = match spent
        .checked_sub(paid)
        .and_then(|rest| rest.checked_sub(fee_with_change))
    {
        Some(change) if change > 0 => build(Some(amount(change)?))?,
        _ => {
            let without = build(None)?;
            let fee_without = fee(&without)?.into_u64();
            match spent.checked_sub(paid) {
                Some(rest) if rest == fee_without => without,
                Some(rest) if rest > fee_without => {
                    return Err(Error::invalid_argument(format!(
                        "the change of {} zatoshis does not pay for its own output; add or \
                         remove a coin",
                        rest - fee_without
                    )));
                }
                _ => {
                    return Err(Error::invalid_argument(format!(
                        "the coins hold {spent} zatoshis, and the payments and fee need {}",
                        paid.saturating_add(fee_without)
                    )));
                }
            }
        }
    };
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .map_err(|e| Error::invalid_argument(e.to_string()))?
        .pczt_parts;
    let mut pczt = Pczt::from_parts(parts, target).map_err(|e| pczt_error("build", e))?;

    let cosigners = policy.keys().batches().len();
    for i in 0..pczt.pq_transparent().inputs().len() {
        let input = &pczt.pq_transparent().inputs()[i];
        let prevout = (*input.prevout_txid().as_ref(), input.prevout_index());
        let coin = coins
            .iter()
            .find(|coin| (coin.txid, coin.output) == prevout)
            .expect("the builder spends only the coins it was given");
        let index = coin.policy_index;
        let keys = policy
            .keys()
            .keys_at(PqKeyIndex::new(index).expect("a defined index"))
            .expect("a defined index");
        for (cosigner, key) in keys.iter().enumerate().take(cosigners) {
            let origin = origin(policy, cosigner, index);
            pczt.update_pq_input(i, |input| input.set_key_origin(key, origin))
                .map_err(|e| pczt_error("key origin", e))?;
        }
    }
    Ok(pczt.serialize())
}

/// Parses each funding transaction, which must use all its bytes.
fn parse_funding(funding: &[&[u8]]) -> Result<Vec<Transaction>, Error> {
    if funding.is_empty() {
        return Err(Error::invalid_argument(
            "a PCZT is checked against the funding transactions of its coins, and none \
             were given",
        ));
    }
    funding
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            let mut cursor = Cursor::new(*bytes);
            let tx = Transaction::read(&mut cursor, BranchId::Nu8)
                .map_err(|e| Error::invalid_argument(format!("funding transaction {i}: {e}")))?;
            if cursor.position() != bytes.len() as u64 {
                return Err(Error::invalid_argument(format!(
                    "funding transaction {i} has bytes after its end"
                )));
            }
            Ok(tx)
        })
        .collect()
}

/// Parses a PCZT for the guardian's network at `target` and checks its claimed coins
/// against `funding`.
fn open(
    network: Network,
    target: BlockHeight,
    bytes: &[u8],
    funding: &[Transaction],
) -> Result<Pczt, Error> {
    let pczt = Pczt::parse(bytes, &network, target).map_err(|e| pczt_error("PCZT", e))?;
    pczt.verify_spent_coins(funding).map_err(|e| {
        Error::refused(format!(
            "the PCZT's claimed coins do not match the funding transactions: {e:?}"
        ))
    })?;
    Ok(pczt)
}

/// Checks that a signing request is for the guardian's own key in its accepted policy,
/// and that the input spends the policy's address at that key's index.
fn check_request(
    guardian: &Guardian,
    bodies: &[Option<Vec<u8>>],
    request: &PqSigningRequest,
    origin: &KeyOrigin,
) -> Result<VbPlanned, Error> {
    let input = request.pq_input();
    let refuse = |why: String| Error::refused(format!("PQ input {input}: {why}"));
    if origin.zip_number() != 48 {
        return Err(refuse(format!(
            "the key origin names ZIP {}, and a guardian signs only ZIP 48 keys",
            origin.zip_number()
        )));
    }
    let policy = guardian.public();
    let own = guardian.own();
    let account: u32 = own.account().into();
    let index = match origin.path() {
        &[coin, a, script_type, 0, index]
            if coin == policy.coin_type()
                && a == account
                && script_type == PQ_THRESHOLD_SCRIPT_TYPE
                && origin.scheme() == ParameterSet::Bonsai.scheme()
                && origin.mode() == own.profile().code() =>
        {
            index
        }
        path => {
            return Err(refuse(format!(
                "the key origin {path:?} with mode {} is not a key of this guardian's account",
                origin.mode()
            )));
        }
    };
    let threshold: Threshold = policy.threshold_at(index).map_err(|e| refuse(e.message))?;
    let key = own
        .key(PqKeyIndex::new(index).expect("a defined index"))
        .expect("the guardian's batch covers every defined index");
    if request.public_key() != key.as_slice() {
        return Err(refuse(format!(
            "the key is not this guardian's key at index {index}"
        )));
    }
    if bodies.get(input).and_then(Option::as_deref) != Some(threshold.body().0.as_slice()) {
        return Err(refuse(format!(
            "the input does not spend the policy's address at index {index}"
        )));
    }
    Ok(VbPlanned {
        public_key: *key,
        digest: *request.digest(),
        input: input as u32,
        policy_index: index,
    })
}

/// Runs the PCZT signer for the guardian's seed. It signs the planned signatures that
/// `approved` accepts and returns the payment summary and every planned signature. When
/// `expected` is set, the signer refuses a summary that differs from it.
fn sign_round(
    guardian: &Guardian,
    pczt: &mut Pczt,
    expected: Option<&PaymentSummary>,
    approved: &dyn Fn(&VbPlanned) -> bool,
) -> Result<(PaymentSummary, Vec<VbPlanned>), Error> {
    let bodies: Vec<Option<Vec<u8>>> = pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| input.body().map(<[u8]>::to_vec))
        .collect();
    let network = guardian.public().network();
    let own = guardian.own();
    let mut signer = guardian.seed().signer(network)?;
    let mut summary = None;
    let mut plan = Vec::new();
    let reviewed = pczt.review_and_sign_bonsai_by_origin(
        &guardian.seed().fingerprint(),
        |prepared| {
            let current = prepared.payment_summary().clone();
            let same = expected.is_none_or(|expected| *expected == current);
            summary = Some(current);
            same
        },
        |request, origin| {
            let planned = check_request(guardian, &bodies, request, origin)?;
            let signature = if approved(&planned) {
                let request = PqThresholdSignRequest {
                    origin: PqThresholdKeyOrigin {
                        network: network.network_type(),
                        account: own.account(),
                        profile: own.profile(),
                        index: PqKeyIndex::new(planned.policy_index).expect("a defined index"),
                    },
                    public_key: planned.public_key,
                    message: request.digest().to_vec(),
                    ctx: request.signing_context().to_vec(),
                };
                let mut signatures = signer.sign_threshold(&[request]).map_err(signer_error)?;
                Some(signatures.pop().expect("one signature per request").0)
            } else {
                None
            };
            plan.push(planned);
            Ok::<_, Error>(signature)
        },
    );
    match reviewed {
        Ok(true) => Ok((summary.expect("the review ran"), plan)),
        Ok(false) => Err(Error::refused(
            "the payment summary differs from the one that Prepare reviewed",
        )),
        Err(pczt::v3::BonsaiSigningError::Proposal(e)) => Err(pczt_error("PCZT", e)),
        Err(pczt::v3::BonsaiSigningError::Signing(e)) => Err(match e {
            zcash_primitives::transaction::pq::pczt::SignerError::Signer(e) => e,
            e => Error::refused(format!("PQ signer: {e}")),
        }),
    }
}

#[derive(Serialize)]
struct ReviewOutput {
    /// `transparent`, `pq` or `shielded`.
    kind: &'static str,
    value: u64,
    /// The address the output pays, if it has one.
    address: Option<String>,
    /// A PQ output's commitment.
    commitment: Option<String>,
    /// A shielded output's pool.
    pool: Option<&'static str>,
    /// Whether the output is change under ZIP 48 Revision 1: it pays the policy's address
    /// at `policy_index`, which the transaction also spends from.
    change: bool,
    policy_index: Option<u32>,
}

#[derive(Serialize)]
struct ReviewInput {
    /// `legacy` or `pq`.
    kind: &'static str,
    txid: String,
    output: u32,
    value: u64,
    /// The policy index whose address the coin pays, if any.
    policy_index: Option<u32>,
}

#[derive(Serialize)]
struct ReviewPlanned {
    input: u32,
    policy_index: u32,
    public_key: String,
    digest: String,
}

#[derive(Serialize)]
struct Review {
    outputs: Vec<ReviewOutput>,
    inputs: Vec<ReviewInput>,
    input_total: u64,
    fee: u64,
    removed_from_circulation: u64,
    shielded_activity: Vec<&'static str>,
    expiry_height: u32,
    planned: Vec<ReviewPlanned>,
}

fn pool_name(pool: &ShieldedPool) -> &'static str {
    match pool {
        ShieldedPool::Sapling => "sapling",
        ShieldedPool::Orchard => "orchard",
        ShieldedPool::Ironwood => "ironwood",
    }
}

pub(crate) fn transparent_address(network: Network, script: &Script) -> Option<String> {
    let parsed = script::FromChain::parse(&script.0).ok()?;
    let net = network.network_type();
    Some(
        match TransparentAddress::from_script_from_chain(&parsed)? {
            TransparentAddress::PublicKeyHash(data) => {
                ZcashAddress::from_transparent_p2pkh(net, data)
            }
            TransparentAddress::ScriptHash(data) => ZcashAddress::from_transparent_p2sh(net, data),
        }
        .encode(),
    )
}

fn review(
    guardian: &Guardian,
    pczt: &Pczt,
    summary: &PaymentSummary,
    plan: &[VbPlanned],
) -> Review {
    let policy = guardian.public();
    let network = policy.network();
    let spent: BTreeSet<[u8; 32]> = pczt
        .pq_transparent()
        .inputs()
        .iter()
        .filter(|input| input.coin().parameters() == ParameterSet::Bonsai)
        .map(|input| *input.coin().commitment())
        .collect();
    let outputs = summary
        .outputs()
        .iter()
        .map(|output| {
            let value = output.value().into_u64();
            match output.kind() {
                PaymentOutputKind::Transparent(script) => ReviewOutput {
                    kind: "transparent",
                    value,
                    address: transparent_address(network, script),
                    commitment: None,
                    pool: None,
                    change: false,
                    policy_index: None,
                },
                PaymentOutputKind::Pq {
                    parameters,
                    commitment,
                } => {
                    let bonsai = *parameters == ParameterSet::Bonsai;
                    let policy_index = bonsai.then(|| policy.index_of(commitment)).flatten();
                    ReviewOutput {
                        kind: "pq",
                        value,
                        address: bonsai.then(|| {
                            pq_lookup::encode(
                                network.network_type(),
                                PqReceiver::new(PqScheme::Bonsai, *commitment),
                            )
                        }),
                        commitment: Some(hex(commitment)),
                        pool: None,
                        change: policy_index.is_some() && spent.contains(commitment),
                        policy_index,
                    }
                }
                PaymentOutputKind::Shielded(pool) => ReviewOutput {
                    kind: "shielded",
                    value,
                    address: None,
                    commitment: None,
                    pool: Some(pool_name(pool)),
                    change: false,
                    policy_index: None,
                },
            }
        })
        .collect();
    let legacy = pczt.transparent().inputs().iter().map(|input| ReviewInput {
        kind: "legacy",
        txid: hex(input.prevout_txid().as_ref()),
        output: *input.prevout_index(),
        value: input.value().into_u64(),
        policy_index: None,
    });
    let pq = pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| ReviewInput {
            kind: "pq",
            txid: hex(input.prevout_txid().as_ref()),
            output: input.prevout_index(),
            value: input.coin().value().into_u64(),
            policy_index: (input.coin().parameters() == ParameterSet::Bonsai)
                .then(|| policy.index_of(input.coin().commitment()))
                .flatten(),
        });
    Review {
        outputs,
        inputs: legacy.chain(pq).collect(),
        input_total: summary.input_total().into_u64(),
        fee: summary.fee().into_u64(),
        removed_from_circulation: summary.removed_from_circulation().into_u64(),
        shielded_activity: summary.shielded_activity().iter().map(pool_name).collect(),
        expiry_height: pczt.expiry_height().into(),
        planned: plan
            .iter()
            .map(|planned| ReviewPlanned {
                input: planned.input,
                policy_index: planned.policy_index,
                public_key: hex(&planned.public_key),
                digest: hex(&planned.digest),
            })
            .collect(),
    }
}

/// The coordinator's Constructor and Updater. It builds a PCZT that spends `coins` and
/// pays each payment (`addresses[i]`, `amounts[i]`), and pays change to the policy's
/// address at `change_index`, which must be the index of a spent coin. Each input carries
/// its body and every guardian's key origin. The fee follows ZIP 317 at `target_height`.
///
/// A payment address is a `t` address, or a Unified Address, which is paid at its Bonsai
/// PQ receiver if it has one and otherwise at its transparent receiver.
///
/// # Safety
///
/// `policy` must be null or a live policy handle. `coins` must point to `coin_count`
/// coins, `addresses` and `address_lens` must describe `payment_count` strings, and
/// `amounts` must point to `payment_count` values. `out` must be null or writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vb_withdrawal_new(
    policy: *const VbPolicy,
    target_height: u32,
    coins: *const VbCoin,
    coin_count: usize,
    addresses: *const u8,
    address_lens: *const usize,
    amounts: *const u64,
    payment_count: usize,
    change_index: u32,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and readable inputs.
        let (policy, coins, addresses, amounts) = unsafe {
            (
                threshold::policy(policy)?,
                values(coins, coin_count, "coins")?,
                inputs(addresses, address_lens, payment_count, "addresses")?,
                values(amounts, payment_count, "amounts")?,
            )
        };
        let payments = addresses
            .iter()
            .zip(amounts)
            .map(|(address, &amount)| {
                std::str::from_utf8(address)
                    .map(|address| (address, amount))
                    .map_err(|_| Error::invalid_argument("a payment address is not UTF-8"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let pczt = build_withdrawal(
            policy,
            BlockHeight::from_u32(target_height),
            coins,
            &payments,
            change_index,
            key_origin,
        )?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, pczt) }
    })
}

/// A guardian's Prepare. It parses the PCZT for the guardian's network at
/// `target_height`, checks every claimed coin against `funding`, the raw transactions
/// that created the coins, which the guardian fetched from its own node, and dry-runs the
/// PCZT signer for the guardian's seed. The dry run signs nothing. It lists the payment
/// summary and every planned signature, which [`vb_prepared_review`] returns.
///
/// It refuses a PCZT that claims the guardian's seed for a key that is not the guardian's
/// own key at a defined index of its accepted policy, or for an input that does not spend
/// the policy's address at that index.
///
/// # Safety
///
/// `guardian` must be null or a live handle. `pczt` must point to `pczt_len` bytes, and
/// `funding` and `funding_lens` must describe `funding_count` byte strings. `out` must be
/// null or writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vb_guardian_prepare(
    guardian: *const VbGuardian,
    target_height: u32,
    pczt: *const u8,
    pczt_len: usize,
    funding: *const u8,
    funding_lens: *const usize,
    funding_count: usize,
    out: *mut *mut VbPrepared,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and readable inputs.
        let (guardian, bytes, funding) = unsafe {
            (
                threshold::guardian(guardian)?,
                input(pczt, pczt_len, "pczt")?,
                inputs(funding, funding_lens, funding_count, "funding")?,
            )
        };
        let target = BlockHeight::from_u32(target_height);
        let funding = parse_funding(&funding)?;
        let mut pczt = open(guardian.public().network(), target, bytes, &funding)?;
        let (summary, plan) = sign_round(guardian, &mut pczt, None, &|_| false)?;
        let review = serde_json::to_vec(&review(guardian, &pczt, &summary, &plan))
            .expect("the review serializes");
        let prepared = VbPrepared {
            guardian: guardian.clone(),
            target,
            pczt: bytes.to_vec(),
            funding,
            summary,
            plan,
            review,
        };
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_handle(out, prepared) }
    })
}

/// Writes the review of a prepared PCZT to `out` as JSON: its outputs, inputs, totals,
/// fee, shielded activity, expiry height and planned signatures.
///
/// # Safety
///
/// `prepared` must be null or a live handle. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_prepared_review(
    prepared: *const VbPrepared,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle.
        let prepared = unsafe { handle(prepared, "prepared") }?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, prepared.review.clone()) }
    })
}

/// A guardian's Sign. It repeats Prepare's signing call on the same PCZT, and releases
/// only the planned signatures in `approved`, which the guardian recorded durably first.
/// It refuses an approved signature that is not planned, and a PCZT with shielded
/// activity. Each signature verifies and is canonical before it is stored. It writes the
/// PCZT with the new signatures to `out`.
///
/// # Safety
///
/// `prepared` must be null or a live handle. `approved` must point to `approved_count`
/// planned signatures. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_prepared_sign(
    prepared: *const VbPrepared,
    approved: *const VbPlanned,
    approved_count: usize,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        // SAFETY: the caller guarantees a live handle and readable inputs.
        let (prepared, approved) = unsafe {
            (
                handle(prepared, "prepared")?,
                values(approved, approved_count, "approved")?,
            )
        };
        if let Some(stranger) = approved.iter().find(|a| !prepared.plan.contains(a)) {
            return Err(Error::invalid_argument(format!(
                "the approved signature for PQ input {} is not planned",
                stranger.input
            )));
        }
        if !prepared.summary.shielded_activity().is_empty() {
            return Err(Error::refused(
                "the transaction has shielded activity, which the review cannot show",
            ));
        }
        let approved: BTreeSet<VbPlanned> = approved.iter().copied().collect();
        let guardian = &prepared.guardian;
        let mut pczt = open(
            guardian.public().network(),
            prepared.target,
            &prepared.pczt,
            &prepared.funding,
        )?;
        let (_, plan) = sign_round(guardian, &mut pczt, Some(&prepared.summary), &|planned| {
            approved.contains(planned)
        })?;
        if plan != prepared.plan {
            return Err(Error::refused(
                "the signer asked for other signatures than Prepare planned",
            ));
        }
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, pczt.serialize()) }
    })
}

/// Frees a prepared handle. A null handle does nothing.
///
/// # Safety
///
/// `prepared` must be null or a live handle that the caller does not use again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_prepared_free(prepared: *mut VbPrepared) {
    // SAFETY: the caller passes a live handle once.
    unsafe { free_handle(prepared) }
}

/// The Combiner: merges the signatures of `count` copies of one PCZT for `network`, and
/// writes the result to `out`. It refuses copies of different transactions, and two
/// different signatures for one key.
///
/// # Safety
///
/// `pczts` and `lens` must describe `count` byte strings. `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vb_pczt_combine(
    network: u8,
    pczts: *const u8,
    lens: *const usize,
    count: usize,
    out: *mut VbBuffer,
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees `count` byte strings.
        let pczts = unsafe { inputs(pczts, lens, count, "pczts") }?;
        let mut parsed = pczts.iter().enumerate().map(|(i, bytes)| {
            Pczt::parse_on_device(bytes, network.network_type())
                .map_err(|e| pczt_error(&format!("PCZT {i}"), e))
        });
        let first = parsed
            .next()
            .ok_or_else(|| Error::invalid_argument("combine needs at least one PCZT"))??;
        let combined = parsed.try_fold(first, |combined, next| {
            combined
                .combine(next?)
                .map_err(|e| pczt_error("combine", e))
        })?;
        // SAFETY: the caller guarantees `out` is null or writable.
        unsafe { write_buffer(out, combined.serialize()) }
    })
}

/// The Spend Finalizer and Transaction Extractor. It parses the PCZT for `network` at
/// `target_height`, checks its claimed coins against `funding`, assembles each input
/// script from the signatures, verifies every spend, and writes the raw transaction to
/// `tx_out` and its 32-byte txid, in internal byte order, to `txid_out`.
///
/// # Safety
///
/// `pczt` must point to `pczt_len` bytes, and `funding` and `funding_lens` must describe
/// `funding_count` byte strings. `tx_out` must be null or writable, and `txid_out` null or
/// 32 writable bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vb_pczt_finalize(
    network: u8,
    target_height: u32,
    pczt: *const u8,
    pczt_len: usize,
    funding: *const u8,
    funding_lens: *const usize,
    funding_count: usize,
    tx_out: *mut VbBuffer,
    txid_out: *mut [u8; 32],
) -> i32 {
    guard(|| {
        let network = Network::from_code(network)?;
        // SAFETY: the caller guarantees readable inputs.
        let (bytes, funding) = unsafe {
            (
                input(pczt, pczt_len, "pczt")?,
                inputs(funding, funding_lens, funding_count, "funding")?,
            )
        };
        let funding = parse_funding(&funding)?;
        let pczt = open(
            network,
            BlockHeight::from_u32(target_height),
            bytes,
            &funding,
        )?;
        let tx = pczt
            .finalize()
            .map_err(|e| pczt_error("finalize", e))?
            .extract()
            .map_err(|e| pczt_error("extract", e))?;
        let mut raw = Vec::new();
        tx.write(&mut raw).expect("writing to a vector succeeds");
        // SAFETY: the caller guarantees writable outputs.
        unsafe {
            write_fixed(txid_out, tx.txid().as_ref())?;
            write_buffer(tx_out, raw)
        }
    })
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use std::ptr;

    use super::*;
    use crate::testing::{VbFundingOutput, vb_testing_funding};
    use crate::tests::{empty, last_error, take};
    use crate::threshold::*;
    use crate::{VB_ERR_REFUSED, VB_OK};

    const TESTNET: u8 = 1;
    const TARGET: u32 = 4_726_100;

    fn ok(rc: i32) {
        assert_eq!(rc, VB_OK, "{}", last_error());
    }

    fn concat(items: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
        (items.concat(), items.iter().map(Vec::len).collect())
    }

    struct Setup {
        seeds: Vec<*mut VbSeed>,
        policy: *mut VbPolicy,
        guardians: Vec<*mut VbGuardian>,
    }

    /// Three guardians, each exporting `count` keys, accept a 2-of-3 policy.
    fn setup(count: u32) -> Setup {
        let mut seeds = Vec::new();
        let mut batches = Vec::new();
        for byte in [1u8, 2, 3] {
            let mut bytes = [byte; 32];
            let mut seed = ptr::null_mut();
            let mut batch = empty();
            // SAFETY: valid inputs and output slots.
            unsafe {
                ok(vb_seed_import(bytes.as_mut_ptr(), 32, &mut seed));
                ok(vb_seed_export_batch(
                    seed, TESTNET, 0, 0, 0, count, &mut batch,
                ));
            }
            seeds.push(seed);
            batches.push(take(batch));
        }
        let (data, lens) = concat(&batches);
        let mut policy = ptr::null_mut();
        // SAFETY: valid inputs and output slot.
        ok(unsafe { vb_policy_new(TESTNET, 2, data.as_ptr(), lens.as_ptr(), 3, &mut policy) });
        let guardians = seeds
            .iter()
            .map(|&seed| {
                let mut guardian = ptr::null_mut();
                // SAFETY: live handles and an output slot.
                ok(unsafe { vb_guardian_accept(seed, policy, &mut guardian) });
                guardian
            })
            .collect();
        Setup {
            seeds,
            policy,
            guardians,
        }
    }

    fn commitment(policy: *const VbPolicy, index: u32) -> [u8; 32] {
        let mut out = [0; 32];
        // SAFETY: a live handle and a 32-byte output.
        ok(unsafe { vb_policy_commitment(policy, index, &mut out) });
        out
    }

    fn fund(policy: *const VbPolicy, nonce: u32, coins: &[(u32, u64)]) -> (Vec<u8>, [u8; 32]) {
        let outputs: Vec<VbFundingOutput> = coins
            .iter()
            .map(|&(index, value)| VbFundingOutput {
                commitment: commitment(policy, index),
                value,
            })
            .collect();
        let mut tx = empty();
        let mut txid = [0; 32];
        // SAFETY: valid inputs and outputs.
        ok(unsafe {
            vb_testing_funding(
                TESTNET,
                TARGET,
                nonce,
                outputs.as_ptr(),
                outputs.len(),
                &mut tx,
                &mut txid,
            )
        });
        (take(tx), txid)
    }

    fn withdrawal(
        policy: *const VbPolicy,
        coins: &[VbCoin],
        payments: &[(&str, u64)],
        change: u32,
    ) -> Result<Vec<u8>, String> {
        let (addresses, lens) = concat(
            &payments
                .iter()
                .map(|(a, _)| a.as_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        let amounts: Vec<u64> = payments.iter().map(|&(_, v)| v).collect();
        let mut out = empty();
        // SAFETY: valid inputs and an output slot.
        let rc = unsafe {
            vb_withdrawal_new(
                policy,
                TARGET,
                coins.as_ptr(),
                coins.len(),
                addresses.as_ptr(),
                lens.as_ptr(),
                amounts.as_ptr(),
                payments.len(),
                change,
                &mut out,
            )
        };
        if rc == VB_OK {
            Ok(take(out))
        } else {
            Err(last_error())
        }
    }

    fn prepare(
        guardian: *const VbGuardian,
        pczt: &[u8],
        funding: &[Vec<u8>],
    ) -> Result<*mut VbPrepared, (i32, String)> {
        let (data, lens) = concat(funding);
        let mut prepared = ptr::null_mut();
        // SAFETY: valid inputs and an output slot.
        let rc = unsafe {
            vb_guardian_prepare(
                guardian,
                TARGET,
                pczt.as_ptr(),
                pczt.len(),
                data.as_ptr(),
                lens.as_ptr(),
                funding.len(),
                &mut prepared,
            )
        };
        if rc == VB_OK {
            Ok(prepared)
        } else {
            Err((rc, last_error()))
        }
    }

    fn plan(prepared: &VbPrepared) -> Vec<VbPlanned> {
        prepared.plan.clone()
    }

    fn sign(prepared: *const VbPrepared, approved: &[VbPlanned]) -> Vec<u8> {
        let mut out = empty();
        // SAFETY: valid inputs and an output slot.
        ok(unsafe { vb_prepared_sign(prepared, approved.as_ptr(), approved.len(), &mut out) });
        take(out)
    }

    /// Builds a withdrawal of one coin at index 0 whose key origins come from `origin`,
    /// and returns the error that the first guardian's Prepare gives.
    fn prepare_with_origins(
        origin: impl Fn(&Policy, usize, u32) -> KeyOrigin,
    ) -> Result<(i32, String), (i32, String)> {
        let s = setup(2);
        let (funding, txid) = fund(s.policy, 7, &[(0, 3_000_000)]);
        let coins = [VbCoin {
            txid,
            value: 3_000_000,
            output: 0,
            policy_index: 0,
        }];
        // SAFETY: the handle is live.
        let policy = unsafe { threshold::policy(s.policy) }.unwrap();
        let pczt = build_withdrawal(
            policy,
            BlockHeight::from_u32(TARGET),
            &coins,
            &[("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", 1_000_000)],
            0,
            origin,
        )
        .map_err(|e| {
            (
                e.code,
                format!("Common's Updater refused it: {}", e.message),
            )
        })?;
        Ok(prepare(s.guardians[0], &pczt, &[funding]).unwrap_err())
    }

    /// A lie: the ZIP number, path and mode that a dishonest coordinator claims, given the
    /// honest key origin.
    type Lie = fn(&KeyOrigin) -> (u32, Vec<u32>, u8);

    fn origin_with(lie: Lie) -> impl Fn(&Policy, usize, u32) -> KeyOrigin {
        move |policy, cosigner, index| {
            let honest = key_origin(policy, cosigner, index);
            let (zip, path, mode) = lie(&honest);
            KeyOrigin::new(*honest.seed_fingerprint(), zip, path, honest.scheme(), mode)
        }
    }

    fn with_path(origin: &KeyOrigin, position: usize, value: u32) -> (u32, Vec<u32>, u8) {
        let mut path = origin.path().to_vec();
        path[position] = value;
        (origin.zip_number(), path, origin.mode())
    }

    /// Each lie passes the Updater's key-origin checks, so only the guardian's rule
    /// refuses it. The Updater itself refuses a coin type of another network, and the
    /// signer never presents one.
    #[test]
    fn prepare_refuses_lying_key_origins() {
        let lies: [(&str, Lie); 5] = [
            ("another index", |o| with_path(o, 4, 1)),
            ("an undefined index", |o| with_path(o, 4, 9)),
            ("another account", |o| with_path(o, 1, 1)),
            ("another mode", |o| (o.zip_number(), o.path().to_vec(), 1)),
            ("a ZIP 333 single key", |o| {
                (333, vec![o.path()[0], 0, 0, o.path()[4]], o.mode())
            }),
        ];
        for (name, lie) in lies {
            let (rc, message) = prepare_with_origins(origin_with(lie))
                .unwrap_or_else(|(_, message)| panic!("{name}: {message}"));
            assert_eq!(rc, VB_ERR_REFUSED, "{name}: {message}");
        }
    }

    #[test]
    fn prepare_refuses_a_coin_of_another_policy() {
        // A policy that holds the first guardian's keys beside a stranger's, at a lower
        // threshold. The first guardian accepted only the 2-of-3 policy.
        let s = setup(2);
        let mut batches = Vec::new();
        // SAFETY: valid inputs and output slots.
        unsafe {
            for (seed, byte) in [(s.seeds[0], None), (ptr::null_mut(), Some(9u8))] {
                let seed = match byte {
                    None => seed,
                    Some(byte) => {
                        let mut bytes = [byte; 32];
                        let mut seed = ptr::null_mut();
                        ok(vb_seed_import(bytes.as_mut_ptr(), 32, &mut seed));
                        seed
                    }
                };
                let mut batch = empty();
                ok(vb_seed_export_batch(seed, TESTNET, 0, 0, 0, 2, &mut batch));
                batches.push(take(batch));
            }
        }
        let (data, lens) = concat(&batches);
        let mut other = ptr::null_mut();
        // SAFETY: valid inputs and an output slot.
        ok(unsafe { vb_policy_new(TESTNET, 1, data.as_ptr(), lens.as_ptr(), 2, &mut other) });
        let (funding, txid) = fund(other, 8, &[(0, 3_000_000)]);
        let coins = [VbCoin {
            txid,
            value: 3_000_000,
            output: 0,
            policy_index: 0,
        }];
        let pczt = withdrawal(
            other,
            &coins,
            &[("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", 1_000_000)],
            0,
        )
        .unwrap();
        let (rc, message) = prepare(s.guardians[0], &pczt, &[funding]).unwrap_err();
        assert_eq!(rc, VB_ERR_REFUSED, "{message}");
        assert!(
            message.contains("does not spend the policy's address"),
            "{message}"
        );
    }

    #[test]
    fn change_goes_only_to_a_spent_index() {
        let s = setup(2);
        let (_, txid) = fund(s.policy, 9, &[(0, 3_000_000)]);
        let coins = [VbCoin {
            txid,
            value: 3_000_000,
            output: 0,
            policy_index: 0,
        }];
        let message = withdrawal(
            s.policy,
            &coins,
            &[("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", 1_000_000)],
            1,
        )
        .unwrap_err();
        assert!(message.contains("change only to an address"), "{message}");
    }

    #[test]
    fn sign_refuses_an_unplanned_signature() {
        let s = setup(2);
        let (funding, txid) = fund(s.policy, 10, &[(0, 3_000_000)]);
        let coins = [VbCoin {
            txid,
            value: 3_000_000,
            output: 0,
            policy_index: 0,
        }];
        let pczt = withdrawal(
            s.policy,
            &coins,
            &[("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", 1_000_000)],
            0,
        )
        .unwrap();
        let prepared = prepare(s.guardians[0], &pczt, &[funding]).unwrap();
        // SAFETY: the handle is live.
        let mut planned = plan(unsafe { &*prepared });
        planned[0].digest[0] ^= 1;
        let mut out = empty();
        // SAFETY: valid inputs and an output slot.
        let rc = unsafe { vb_prepared_sign(prepared, planned.as_ptr(), 1, &mut out) };
        assert_eq!(rc, crate::VB_ERR_INVALID_ARGUMENT, "{}", last_error());
        // SAFETY: freed once.
        unsafe { vb_prepared_free(prepared) };
    }

    /// Withdraws `inputs` coins of 3,000,000 zatoshis from a 2-of-3 policy: one
    /// transparent payment of 1,000,000 and PQ change. Returns the unsigned PCZT, the fee
    /// that the review reports, and the final transaction.
    fn withdraw(inputs: u32) -> (Vec<u8>, u64, Vec<u8>) {
        let s = setup(inputs);
        let (funding, txid) = fund(
            s.policy,
            inputs,
            &(0..inputs).map(|i| (i, 3_000_000)).collect::<Vec<_>>(),
        );
        let coins: Vec<VbCoin> = (0..inputs)
            .map(|i| VbCoin {
                txid,
                value: 3_000_000,
                output: i,
                policy_index: i,
            })
            .collect();
        let payee = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        let pczt = withdrawal(s.policy, &coins, &[(payee, 1_000_000)], 0).unwrap();
        let mut signed = Vec::new();
        let mut fee = 0;
        for &guardian in &s.guardians[..2] {
            let prepared = prepare(guardian, &pczt, std::slice::from_ref(&funding)).unwrap();
            let mut review = empty();
            // SAFETY: a live handle and an output slot.
            ok(unsafe { vb_prepared_review(prepared, &mut review) });
            let review: serde_json::Value = serde_json::from_slice(&take(review)).unwrap();
            fee = review["fee"].as_u64().unwrap();
            // SAFETY: the handle is live.
            signed.push(sign(prepared, &plan(unsafe { &*prepared })));
            // SAFETY: freed once.
            unsafe { vb_prepared_free(prepared) };
        }
        let (data, lens) = concat(&signed);
        let mut combined = empty();
        // SAFETY: valid inputs and an output slot.
        ok(unsafe { vb_pczt_combine(TESTNET, data.as_ptr(), lens.as_ptr(), 2, &mut combined) });
        let combined = take(combined);
        let mut tx = empty();
        let mut final_txid = [0; 32];
        // SAFETY: valid inputs and outputs.
        ok(unsafe {
            vb_pczt_finalize(
                TESTNET,
                TARGET,
                combined.as_ptr(),
                combined.len(),
                funding.as_ptr(),
                [funding.len()].as_ptr(),
                1,
                &mut tx,
                &mut final_txid,
            )
        });
        // SAFETY: each handle is freed once.
        unsafe {
            s.guardians.into_iter().for_each(|g| vb_guardian_free(g));
            s.seeds.into_iter().for_each(|seed| vb_seed_free(seed));
            vb_policy_free(s.policy);
        }
        (pczt, fee, take(tx))
    }

    /// The tripwires on fees and sizes in upstream-expectations.toml.
    #[test]
    fn withdrawal_fee_and_sizes() {
        use crate::expectations::{check_int, expected};
        let (pczt, fee, tx) = withdraw(1);
        check_int("withdrawal.one_input_unsigned_pczt_bytes", pczt.len());
        check_int("withdrawal.one_input_transaction_bytes", tx.len());
        check_int("withdrawal.one_input_fee", fee);
        let marginal = expected("withdrawal.marginal_fee").as_integer().unwrap();
        check_int("withdrawal.input_logical_actions", fee as i64 / marginal);
        let (_, _, two) = withdraw(2);
        check_int("withdrawal.input_bytes", two.len() - tx.len());
    }

    #[test]
    fn two_of_three_withdrawal_round_trip() {
        let s = setup(2);
        let mut address = empty();
        // SAFETY: a live handle and an output slot.
        ok(unsafe { vb_policy_address(s.policy, 1, &mut address) });
        let payee = String::from_utf8(take(address)).unwrap();
        assert!(payee.starts_with("tu"), "{payee}");

        let (funding, txid) = fund(s.policy, 1, &[(0, 3_000_000), (1, 2_000_000)]);
        let coins = [
            VbCoin {
                txid,
                value: 3_000_000,
                output: 0,
                policy_index: 0,
            },
            VbCoin {
                txid,
                value: 2_000_000,
                output: 1,
                policy_index: 1,
            },
        ];
        let payee = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        let pczt = withdrawal(s.policy, &coins, &[(payee, 1_000_000)], 0).unwrap();

        let mut signed = Vec::new();
        for &guardian in &s.guardians[..2] {
            let prepared = prepare(guardian, &pczt, std::slice::from_ref(&funding)).unwrap();
            let mut review = empty();
            // SAFETY: a live handle and an output slot.
            ok(unsafe { vb_prepared_review(prepared, &mut review) });
            let review: serde_json::Value = serde_json::from_slice(&take(review)).unwrap();
            assert_eq!(review["planned"].as_array().unwrap().len(), 2, "{review}");
            assert_eq!(review["outputs"][0]["address"], payee);
            assert_eq!(review["outputs"][1]["change"], true);
            // SAFETY: the handle is live.
            let planned = plan(unsafe { &*prepared });
            signed.push(sign(prepared, &planned));
            // SAFETY: freed once.
            unsafe { vb_prepared_free(prepared) };
        }
        let (data, lens) = concat(&signed);
        let mut combined = empty();
        // SAFETY: valid inputs and an output slot.
        ok(unsafe { vb_pczt_combine(TESTNET, data.as_ptr(), lens.as_ptr(), 2, &mut combined) });
        let combined = take(combined);
        let mut tx = empty();
        let mut final_txid = [0; 32];
        // SAFETY: valid inputs and outputs.
        ok(unsafe {
            vb_pczt_finalize(
                TESTNET,
                TARGET,
                combined.as_ptr(),
                combined.len(),
                funding.as_ptr(),
                [funding.len()].as_ptr(),
                1,
                &mut tx,
                &mut final_txid,
            )
        });
        let tx = Transaction::read(&take(tx)[..], BranchId::Nu8).unwrap();
        assert_eq!(*tx.txid().as_ref(), final_txid);
        assert_eq!(tx.pq_parts().unwrap().inputs().len(), 2);

        // The third guardian refuses a coin claimed at the wrong value.
        let mut lie = coins;
        lie[0].value += 1;
        let pczt = withdrawal(s.policy, &lie, &[(payee, 1_000_000)], 0).unwrap();
        let (rc, message) = prepare(s.guardians[2], &pczt, &[funding]).unwrap_err();
        assert_eq!(rc, VB_ERR_REFUSED, "{message}");
        // SAFETY: each handle is freed once.
        unsafe {
            s.guardians.into_iter().for_each(|g| vb_guardian_free(g));
            s.seeds.into_iter().for_each(|seed| vb_seed_free(seed));
            vb_policy_free(s.policy);
        }
    }
}
