// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Sign, write ahead, send (spec §13.4, CLI-SDK-0009; owner 2026-11-19, ruling A): sign → write the row (state `signed`) →
//! simulate a self-relay's signed calldata → send → state `sent`. Nothing signed leaves the SDK before its row is written (the
//! simulation sends the signed calldata to an endpoint). `submit` returns once the row is written; the simulation and the send
//! run on as a task and report as `Event::OpState`, never as `submit`'s error: a refused simulation is `InFlight { SimRefused }`,
//! the operation tracked to a chain fact like any other. A row still `signed` after a restart is sent by `resume` (unless its
//! simulation was refused); a row `sent` is sent again only by the user's `resend`, the same bytes.
//!
//! An `OFFCHAIN` PQZ debit (CTR-PQZ-0081, CLI-SDK-0010; core-l0 D-1, E-1, G-1, G-4, G-5, codex G-2 / D-4) is written ahead with
//! its verdict request, which stays on the row: its verdict is asked after the write and attached before any send. A verdict
//! refused or unreachable is no `submit` error: `submit` answers the row's id, its state `InFlight { VerdictPending }` and
//! `Op::refusal` the reason, nothing has left the SDK; `resume` and `resend` ask again (an explicit `resend` that still gets
//! none is `VerdictRefused`), `Op::drop_unsent` ends it, and so does the write of another operation on its lane and nonce
//! (OPL-0005 (a)): a call that held the row in memory then neither writes nor sends it. Before each send an attached verdict
//! whose `validUntil` is before the chain head's time plus `Limits::verdict_margin_secs` (OPL-0003) or of
//! another epoch than the token's is asked again and attached, with no new holder signature; a self-relay's transaction is
//! signed at each attach over the new calldata, its payer nonce taken fresh. A row waiting for its verdict keeps its path.
use super::gas::{statement, Check};
use super::pool_door;
use super::prepared::{envelope, Prepared};
use super::quote::{
    attached_slots, check_caps, check_gateways, door_a, fee_of, figure, kept_gateways, msig_slots,
    payer_address, payer_nonce, signed_quote, signer_kind, SubmitPath, SubmitQuote,
};
use super::state::{self, Row};
use super::{dec, evm, hex, key, lane_nonce, unhex, InFlight, Op, OpState};
#[cfg(feature = "pqz")]
use crate::confidential::pqz_pool::{ask::Ask, auth::PqzAnonPayoutHandoff};
#[cfg(feature = "pqz")]
use crate::confidential::PqzAnonRequestAuth;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::BroadcastOutcome;
use scaas_rpc::node::{SubmitOutcome, UaMetaTxReq};
use scaas_rpc::Fanout;
use scaas_ua::wallet::entries::{entry, relay_fee_op, transfer_on_ids, Built};
use scaas_ua::wallet::{sign_scaas, EvmTx};
use serde_json::{json, Value};
use std::sync::{Arc, PoisonError};

/// `PreparedStale`: past its `validUntil` or its proof's last block at the chain's head, or its lane's nonce moved;
/// `ConfirmationMissing`: its review does not say what its holder has to accept.
pub(crate) async fn fresh(sdk: &Arc<Sdk>, p: &Prepared) -> Result<(), SdkError> {
    #[cfg(feature = "pqz")]
    crate::confidential::pqz_key::told(p)?;
    let (_, _, pool) = evm(sdk, &p.chain())?;
    let (number, now) = super::head(&pool).await?;
    let last = state::last_block(p.t.kind, &p.entry(), &p.t.message)?;
    if now >= p.expires_at() || last.is_some_and(|b| number >= b) {
        return Err(SdkError::PreparedStale);
    }
    if let Some((from, batch, nonce)) = &p.t.lane {
        let at = lane_nonce(
            &pool,
            Address::from(p.t.contract),
            p.t.kind,
            from,
            *batch,
            super::gov_target(&p.t.message),
        )
        .await?;
        if at != *nonce {
            return Err(SdkError::PreparedStale);
        }
    }
    #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
    crate::admin::exclusion::fresh(sdk, p).await?;
    #[cfg(feature = "zether-anon")]
    crate::confidential::pool_withdraw::fresh(sdk, p).await?;
    #[cfg(feature = "pqz")]
    crate::confidential::pqz_pool::tries::fresh(sdk, p).await?;
    Ok(())
}

/// A signature in the entry's form (`scaas-ua`'s rows): `bytes` for `@bytes` and the address entries, a `UASig` for `@ua` and
/// the `UA*` / `CancelUA*` structs, `SmartKeyAccount`'s own an `AccountSig{keyIndex, proof, signature}` (plan T13 adds the key
/// tree's proof).
pub(crate) fn sig_json(p: &Prepared, key_data: &[u8], signature: &[u8]) -> Result<Value, SdkError> {
    let plan = super::prepared::signed_rows()
        .find(|r| r.name == p.t.name && r.kinds.contains(&p.t.kind))
        .map(|r| r.plan)
        .ok_or(SdkError::Argument)?;
    let name = p.t.name;
    let ua = plan.contains("@ua") || name.starts_with("UA") || name.starts_with("CancelUA");
    Ok(if plan.contains("@bytes") {
        json!(hex(signature))
    } else if ua {
        json!({"keyData": hex(key_data), "signature": hex(signature), "members": []})
    } else if p.t.kind == "account" {
        json!({"keyIndex": p.t.key_index.to_string(), "proof": [], "signature": hex(signature)})
    } else {
        json!(hex(signature))
    })
}

/// The call of the struct `name` on `to`: an entry no key signs is its arguments `extra` alone.
fn built(
    (name, kind): (&str, &str),
    to: &[u8; 20],
    message: &Value,
    extra: &Value,
    sig: &Value,
) -> Result<Built, SdkError> {
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    if super::prepared::unsigned_entry_of(name).is_some() {
        let unsigned = scaas_ua::wallet::entries::unsigned_entry;
        return Ok(unsigned(name, to, extra)?);
    }
    Ok(entry(name, kind, to, message, extra, sig)?)
}

/// CTR-PQZ-0082 (job-api.md#pqz-proof-carry): the job `op` of a token that takes a proof by its hash names it, `args.proof_hash`, beside the
/// proof it is of. A job that carries no proof has none to name.
fn name_proof(op: &mut Option<Value>) -> Result<(), SdkError> {
    let args = op.as_mut().and_then(|o| o.get_mut("args"));
    let Some(args) = args.and_then(Value::as_object_mut) else {
        return Ok(());
    };
    if let Some(proof) = args.get("proof").and_then(Value::as_str) {
        let hash = hex(&scaas_ua::keccak256(&super::unhex(proof)?));
        args.insert("proof_hash".into(), hash.into());
    }
    Ok(())
}

pub(crate) fn build(p: &Prepared, sig: &Value, extra: &Value) -> Result<Built, SdkError> {
    if p.t.ids {
        return Ok(transfer_on_ids(p.t.kind, &p.t.contract, &p.t.message, sig)?);
    }
    let of = (p.t.name, p.t.kind);
    let mut b = built(of, &p.t.entry_contract(), &p.t.message, extra, sig)?;
    if p.t.hash_carry {
        name_proof(&mut b.op)?;
    }
    // a relay fee's job carries the call it pays for (job-api's relay-fee job; owner 2026-11-19, ruling F)
    if let Some((op, calldata)) = &p.t.relay_call {
        let call = Built {
            calldata: calldata.clone(),
            op: Some(op.clone()),
            message: Value::Null,
        };
        b.op = Some(relay_fee_op(&b, &call)?);
    }
    Ok(b)
}

/// The entry of `p` with an empty signature: the unsigned form a quote estimates (owner 2026-11-18, ruling 1).
pub(crate) fn unsigned(p: &Prepared) -> Result<Built, SdkError> {
    if super::prepared::unsigned_entry_of(p.t.name).is_some() {
        return build(p, &Value::Null, &p.t.extra);
    }
    build(p, &sig_json(p, &[], &[])?, &p.t.extra)
}

/// The signature of `p` in the entry's form and the entry's unsigned arguments with any statement signed first (`ownerSig`);
/// an imported operation's own, made elsewhere (spec §27.5 (c)). A stored key row (a passkey, a secure-element key) signs
/// through the platform's authenticator (`external`); [`build`] makes the entry of both.
pub(crate) async fn signature(sdk: &Sdk, p: &Prepared) -> Result<(Value, Value), SdkError> {
    // a group's slots and parts sign the same body below
    #[cfg(feature = "pqz")]
    if let Some((call, body)) = p.t.signs.get().filter(|_| p.t.kind == "pqz") {
        return crate::confidential::pqz_pool::public::sign(sdk, p, call, body).await;
    }
    #[cfg(feature = "zether-anon")]
    let key = p.signer();
    #[cfg(feature = "zether-anon")]
    let group = matches!(
        key,
        super::KeyRef::Msig { .. } | super::KeyRef::BlsMulti { .. }
    );
    #[cfg(feature = "zether-anon")]
    if let Some((call, body)) = p.t.signs.get().filter(|_| !group) {
        let sig = crate::confidential::pool_deposit::sign_call(sdk, &key, call, body).await?;
        return Ok((sig, p.t.extra.clone()));
    }
    if let Some((sig, _)) = &p.t.signed {
        let mut extra = p.t.extra.clone();
        // signed at its prepare, its signature an argument of the entry: in no question before this point (CLI-SDK-0033)
        if p.t.name == "PqzPoolPublicDeposit" {
            let args = extra.as_object_mut().ok_or(SdkError::Internal)?;
            args.insert("poolAuth".into(), sig.clone());
        }
        return Ok((sig.clone(), extra));
    }
    if let super::KeyRef::Msig { ua, slots } = p.signer() {
        return Ok((sign_msig(sdk, p, &ua, &slots).await?, p.t.extra.clone()));
    }
    if let super::KeyRef::BlsMulti { .. } = p.signer() {
        return Err(SdkError::Argument); // a group signs by its members' aggregate: `Op::submit_bls_multi`
    }
    let k = super::key_opened(sdk, &p.signer()).await?;
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // the statement of the named slot first (`ownerSig`, owner 2026-11-19 C3; a PQZ debit's `pqzAuth`), then the entry: each
    // digest approved, then signed under its check
    let mut extra = p.t.extra.clone();
    if let Some((td, ex, slot)) = &p.t.owner {
        #[cfg(feature = "pqz")]
        let o = match p.t.tax.get() {
            Some(t) => t.sign(k.signer())?,
            None => sign_one(sdk, &k, td, ex).await?,
        };
        #[cfg(not(feature = "pqz"))]
        let o = sign_one(sdk, &k, td, ex).await?;
        extra.as_object_mut().ok_or(SdkError::Internal)?.insert(
            (*slot).into(),
            json!({"keyData": hex(&o.key_data), "signature": hex(&o.signature), "members": []}),
        );
    }
    #[cfg(all(feature = "zether-anon", feature = "admin"))]
    if p.t.name == crate::admin::zether_anon::EXCLUDE {
        let (key_data, signature) = crate::admin::zether_anon::sign(sdk, p, k.signer())?;
        return Ok((sig_json(p, &key_data, &signature)?, extra));
    }
    #[cfg(all(feature = "pqz", feature = "admin"))]
    if p.t.name == crate::admin::pqz_anon::EXCLUDE {
        let (key_data, signature) = crate::admin::pqz_anon::sign(sdk, p, k.signer())?;
        return Ok((sig_json(p, &key_data, &signature)?, extra));
    }
    let s = sign_one(sdk, &k, &p.t.td, &p.t.expect).await?;
    Ok((sig_json(p, &s.key_data, &s.signature)?, extra))
}

/// An `msig` signer (`KeyRef::Msig`): its `UASig{"", "", members}` by `account::msig` under the operation's check, for a `UA*` entry
/// only (an `msig` has no native or account form, no owner statement).
#[cfg(feature = "account")]
async fn sign_msig(
    sdk: &Sdk,
    p: &Prepared,
    ua: &str,
    slots: &[super::MsigSlot],
) -> Result<Value, SdkError> {
    let plan = super::prepared::signed_rows()
        .find(|r| r.name == p.t.name && r.kinds.contains(&p.t.kind))
        .map(|r| r.plan)
        .ok_or(SdkError::Argument)?;
    let ua_form =
        plan.contains("@ua") || p.t.name.starts_with("UA") || p.t.name.starts_with("CancelUA");
    if !ua_form || plan.contains("@bytes") || p.t.owner.is_some() {
        return Err(SdkError::Argument);
    }
    let check = crate::account::msig::Check::of(sdk, p).await?;
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let s = crate::account::msig::sign_typed(sdk, &p.chain(), ua, slots, &check).await?;
    serde_json::from_str(&scaas_ua::json::uasig_json(&s)).map_err(|_| SdkError::Internal)
}

#[cfg(not(feature = "account"))]
async fn sign_msig(
    _: &Sdk,
    _: &Prepared,
    _: &str,
    _: &[super::MsigSlot],
) -> Result<Value, SdkError> {
    Err(SdkError::FeatureMissing)
}

pub(crate) async fn sign_one(
    sdk: &Sdk,
    k: &super::Key,
    td: &scaas_ua::wallet::TypedData,
    ex: &scaas_ua::wallet::Expect,
) -> Result<scaas_ua::ua_portable::UASig, SdkError> {
    #[cfg(feature = "zether")]
    if let super::Key::Zether(_, z) = k {
        z.approve(td.digest()?);
    }
    let s = match k {
        super::Key::External(row, _) => super::external::sign(sdk, row, td, ex).await?,
        _ => sign_scaas(k.signer(), td, ex.clone())?,
    };
    if !s.members.is_empty() {
        return Err(SdkError::Argument);
    }
    Ok(s)
}

/// The transaction of `quote` to `to` with `value` and `data`, unsigned (its type, nonce, gas and fees; the L1 data fee's
/// input, plan T38).
pub(crate) fn evm_tx(
    chain_id: u64,
    quote: &SubmitQuote,
    to: [u8; 20],
    value: U256,
    data: Vec<u8>,
) -> Result<EvmTx, SdkError> {
    let word = |s: &str| -> Result<[u8; 32], SdkError> {
        Ok(U256::from_str_radix(s, 10)
            .map_err(|_| SdkError::Argument)?
            .to_be_bytes::<32>())
    };
    let (nonce, gas_limit, to, value) = (
        quote.tx_nonce,
        quote.gas_limit,
        Some(to),
        value.to_be_bytes::<32>(),
    );
    // types 0, 1, 2 (owner 2026-11-18, ruling 3); a legacy price is the quote's maximum fee per gas
    Ok(match quote.tx_type {
        0 => EvmTx::Legacy {
            chain_id,
            nonce,
            gas_price: word(&quote.max_fee_per_gas)?,
            gas_limit,
            to,
            value,
            data,
        },
        1 => EvmTx::Eip2930 {
            chain_id,
            nonce,
            gas_price: word(&quote.max_fee_per_gas)?,
            gas_limit,
            to,
            value,
            data,
            access_list: vec![],
        },
        2 => EvmTx::Eip1559 {
            chain_id,
            nonce,
            max_priority_fee_per_gas: word(&quote.max_priority_fee_per_gas)?,
            max_fee_per_gas: word(&quote.max_fee_per_gas)?,
            gas_limit,
            to,
            value,
            data,
            access_list: vec![],
        },
        _ => return Err(SdkError::TxTypeRefused),
    })
}

/// The payer's nonce a transaction just signed took. Dropped, it goes back, so the payer's next quote takes it again: no endpoint
/// has the transaction. [`Taken::keep`] once its row is written.
#[must_use]
pub(crate) struct Taken<'a> {
    sdk: &'a Sdk,
    /// the payer on its chain, the nonce, and its floor before
    at: Option<((String, String), u64, u64)>,
}

impl Taken<'_> {
    pub(crate) fn keep(mut self) {
        self.at = None;
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let Some((payer, nonce, before)) = self.at.take() else {
            return;
        };
        let floors = self.sdk.sent_nonces.lock();
        let mut floors = floors.unwrap_or_else(PoisonError::into_inner);
        // not where this nonce was another's already, nor where a later one was signed since
        if let Some(f) = floors.get_mut(&payer) {
            if before <= nonce && *f == nonce.saturating_add(1) {
                *f = before;
            }
        }
    }
}

/// An EIP-1559 transaction of `quote` from its payer to `to` with `data`, signed by `scaas-ua`: the raw bytes, the id and the
/// payer's nonce it took.
pub(crate) fn sign_tx<'a>(
    sdk: &'a Sdk,
    chain_id: u64,
    quote: &SubmitQuote,
    to: [u8; 20],
    value: U256,
    data: Vec<u8>,
) -> Result<(Vec<u8>, String, Taken<'a>), SdkError> {
    let SubmitPath::SelfRelay { payer } = &quote.path else {
        return Err(SdkError::Argument);
    };
    let super::Key::Native(_, k) = key(sdk, payer)? else {
        return Err(SdkError::Argument);
    };
    let nonce = quote.tx_nonce;
    let tx = evm_tx(chain_id, quote, to, value, data)?;
    let signed = k.sign_transaction(&tx)?;
    let id = hex(&scaas_ua::keccak256(&signed.raw));
    // the payer's next nonce after this one, the floor of its next quote in this session
    let mut taken = Taken { sdk, at: None };
    if let (Some(c), Ok(from)) = (
        sdk.chain_where(|c| c.chain_profile.chain_id == Some(chain_id))
            .ok(),
        payer_address(sdk, payer),
    ) {
        let mut n = sdk
            .sent_nonces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let payer = (c.chain_profile.key.clone(), format!("{from:#x}"));
        let e = n.entry(payer.clone()).or_insert(0);
        taken.at = Some((payer, nonce, *e));
        *e = (*e).max(nonce.saturating_add(1));
    }
    Ok((signed.raw, id, taken))
}

/// `submit`'s re-check of the quote it takes: a resolved path and the SDK's caps. A gateway quote, built by `quote` or by hand,
/// is checked as `quote` checks it: a door-A entry and gateways that announce the chain profile's `chain_uid`.
async fn check_quote(sdk: &Sdk, p: Option<&Prepared>, q: &SubmitQuote) -> Result<(), SdkError> {
    match &q.path {
        SubmitPath::Gateway => {
            if p.is_some_and(|p| !door_a(p)) {
                return Err(SdkError::SubmitPathNone);
            }
            Ok(())
        }
        SubmitPath::SelfRelay { .. } => {
            let fee = q
                .max_fee_per_gas
                .parse::<u128>()
                .map_err(|_| SdkError::Argument)?;
            check_caps(sdk, q.gas_limit, fee).map(|_| ())
        }
        SubmitPath::Auto { .. } => Err(SdkError::Argument),
    }
}

/// Takes `p` out of the SDK's table (one `submit` of a `Prepared`: a second, concurrent or later, is `PreparedUnknown`).
pub(crate) fn take(sdk: &Sdk, p: &Arc<Prepared>) -> Result<(), SdkError> {
    let mut t = sdk.prepared.lock().unwrap_or_else(PoisonError::into_inner);
    match t.get(&p.id()) {
        Some(q) if Arc::ptr_eq(q, p) => {
            t.remove(&p.id());
            Ok(())
        }
        _ => Err(SdkError::PreparedUnknown),
    }
}

/// The message without its `validUntil` (the envelope's, or its `payment`'s): what a retry repeats.
pub(crate) fn retried(m: &Value) -> Value {
    let mut m = m.clone();
    if let Some(o) = m.as_object_mut() {
        o.remove("validUntil");
        if let Some(p) = o.get_mut("payment").and_then(Value::as_object_mut) {
            p.remove("validUntil");
        }
    }
    m
}

/// An earlier operation of this SDK that `p` retries (the same struct and message on the same lane and nonce, another
/// `validUntil`) and that is not over (owner 2026-11-19, T13b ruling 7): a retry after its `validUntil` lapsed signs again on
/// the same lane only once it is `Expired` by a chain fact; before that the retry is that operation. Its id, after following
/// it once; `None`: none, or the earlier one `Expired`.
async fn earlier_on_lane(sdk: &Arc<Sdk>, p: &Prepared) -> Result<Option<String>, SdkError> {
    let Some((from, batch, nonce)) = &p.t.lane else {
        return Ok(None);
    };
    let (from, batch, nonce) = (hex(from), batch.to_string(), nonce.to_string());
    let contract = hex(&p.t.contract);
    let mine = retried(&p.t.message);
    for row in state::rows(sdk).await? {
        let same = row.chain == p.chain()
            && row.name == p.t.name
            && row.contract.eq_ignore_ascii_case(&contract)
            && row.from.eq_ignore_ascii_case(&from)
            && row.batch == batch
            && row.nonce == nonce
            && retried(&row.message) == mine;
        if !same || row.state == "expired" {
            continue;
        }
        let op = Op { sdk: sdk.clone() };
        if !matches!(op.state(row.op.clone()).await?, OpState::Expired { .. }) {
            return Ok(Some(row.op));
        }
    }
    Ok(None)
}

/// The entries of S3 §2's classes (by prefix): the debits of both families, and the confidential calls without a proof.
const CONFIDENTIAL: [&str; 6] = [
    "mtxConfidential",
    "mtxUnshield",
    "mtxShield",
    "mtxWrapShield",
    "mtxRollOver",
    "mtxPrepareAcc",
];

/// The PQZ pool's entries on the UA nonce (`pqz_pool::ops::Class::lane`), beside [`CONFIDENTIAL`].
const PQZ_POOL: [&str; 3] = [
    "mtxPoolDepositHidden",
    "mtxPoolDepositPublic",
    "mtxPoolPostAspRoot",
];

/// OPL-0005: the confidential operations past their commitment point on `lane` and `nonce` that no chain fact has ended (what the
/// account holds beyond them is [`crate::confidential::hold`]'s; each
/// followed once, as [`earlier_on_lane`] does): one, or the attempts of one payment (ABS-0007). A Pending row holds nothing. An `imported` row is not read before
/// [`Op::follow_imported`], so it holds its nonce until then.
pub(crate) async fn committed(
    sdk: &Arc<Sdk>,
    chain: &str,
    (contract, from, batch, target): super::prepared::Lane<'_>,
    nonce: U256,
) -> Result<Vec<Row>, SdkError> {
    let mut all = vec![];
    let target = |kind: &str| state::lane_target(kind, from, target).map(|t| hex(&t));
    let (contract, from) = (hex(&contract), hex(from));
    let (batch, nonce) = (batch.to_string(), nonce.to_string());
    for row in state::rows(sdk).await? {
        let pool = row.kind == "pqz" && PQZ_POOL.contains(&row.entry.as_str());
        let held = (pool || CONFIDENTIAL.iter().any(|e| row.entry.starts_with(e)))
            && row.holds_nonce()
            && row.chain == chain
            && row.contract.eq_ignore_ascii_case(&contract)
            && row.from.eq_ignore_ascii_case(&from)
            && row.batch == batch
            && row.nonce == nonce
            && row.lane_target() == target(&row.kind);
        if !held {
            continue;
        }
        let op = Op { sdk: sdk.clone() };
        op.state(row.op.clone()).await?;
        let now = state::rows(sdk).await?.into_iter();
        all.extend(now.filter(|r| r.op == row.op && r.holds_nonce()));
    }
    Ok(all)
}

/// How `submit` signs: the signer's own key, or a `bls12381-multi` group's aggregate of its members' partials (plan Task 17:
/// the parts, `surplus`).
pub(crate) enum Signing {
    Key,
    BlsMulti(Vec<super::BlsMultiPart>, bool),
}

/// Puts `p` back after a failure before anything was signed or written.
pub(crate) fn put_back(sdk: &Sdk, p: &Arc<Prepared>) {
    sdk.prepared
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(p.id())
        .or_insert_with(|| p.clone());
}

impl Op {
    /// Signs `prepared` under its check, writes the operation's row (state `signed`) and returns its id (spec §13.4, R17;
    /// owner 2026-11-19, ruling A); the simulation of a self-relay and the send run on and report as `Event::OpState`. An
    /// `OFFCHAIN` PQZ debit's verdict is asked after the write: refused, unreachable, or its payer transaction refused at the
    /// attach, the row's id is answered all the same, its state `InFlight { VerdictPending }` and `Op::refusal` the code,
    /// nothing sent (module doc; core-l0 G-1). So is a self-relay on a `Linea` chain that costs more than `quote.max_cost`: its
    /// state is `InFlight { SimRefused }`, `Op::refusal` `QuoteRaised`, and [`Op::raised_quote`] the quote to confirm by
    /// [`Op::resend`] (docs/clients/scaas-sdk.md#linea-local-quote). An `Err` means nothing was written or sent (a signature made before a failed
    /// write never leaves the SDK): `PreparedUnknown`,
    /// `PreparedStale`, `PolicyRefused`, `FeeAboveCap`, `SubmitPathNone`, `ChainProfileMismatch`, a store failure; a self-relay's
    /// gas recomputed from the signed calldata (owner 2026-11-19, G3: never below the quote's, its transaction sent with it)
    /// above `Limits::max_gas` `SignedGasAboveCap`, above the chain's per-transaction cap `GasAboveTxCap`. An earlier operation
    /// of the same message on the lane answers with its id and nothing is signed or sent, an `imported` one too (review B-10:
    /// its state stays `InFlight { Imported }` until [`Op::follow_imported`]).
    pub async fn submit(
        &self,
        prepared: Arc<Prepared>,
        quote: SubmitQuote,
    ) -> Result<String, SdkError> {
        self.submit_with(prepared, quote, Signing::Key, None).await
    }

    /// [`Op::submit`] of a pool entry sent by the user's own account (ZAP-0059, PQP-0093 "The own account"): `link` names the payer the display
    /// showed beside the entry, else `ConfirmationMissing`, nothing written or sent. An entry prepared for that account needs no second
    /// one, nor does one whose signer is that account's native id: [`Op::submit`] sends both. `Argument` for any other operation.
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub async fn submit_linked(
        &self,
        prepared: Arc<Prepared>,
        quote: SubmitQuote,
        link: pool_door::ConfirmPayerLink,
    ) -> Result<String, SdkError> {
        if !pool_door::chosen_alone(prepared.t.kind, &prepared.entry()) {
            return Err(SdkError::Argument);
        }
        self.submit_with(prepared, quote, Signing::Key, Some(link))
            .await
    }

    /// The holder's answer to a preview that is not sent (BCF-0006): cancelled, or refused by its `prepare`. An application
    /// calls it after every `prepare` of a confidential operation that it does not submit, an error included: on wasm32 the
    /// watch reads nothing from the start of such a `prepare` until this call or a `submit`. Nothing when no preview is open.
    pub fn end_preview(&self) {
        self.sdk.preview.end();
    }

    /// [`Op::submit`] signed as `how` says.
    pub(crate) async fn submit_with(
        &self,
        prepared: Arc<Prepared>,
        quote: SubmitQuote,
        how: Signing,
        link: Option<pool_door::ConfirmPayerLink>,
    ) -> Result<String, SdkError> {
        self.end_preview();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                Op::known(&sdk, &prepared)?;
                check_quote(&sdk, Some(&prepared), &quote).await?;
                fresh(&sdk, &prepared).await?;
                let (chain_profile, chain_id, pool) = evm(&sdk, &prepared.chain())?;
                // a pool entry's gateways are the ones that take it (ZAP-0059, ZAP-0077), its one gateway kept on the row
                let door = pool_door::admit(&sdk, &prepared, &quote.path, link.as_ref()).await?;
                let pool_entry = pool_door::pool_entry(prepared.t.kind, &prepared.entry());
                if quote.path == SubmitPath::Gateway && pool_entry.is_none() {
                    check_gateways(&sdk, &prepared.chain()).await?;
                }
                // the first block the operation may land in: the final block now, before it is signed (P2-5)
                let from_block = super::final_number(&pool, &chain_profile).await?;
                // a retry on the lane of an operation not yet `Expired` by a chain fact is that operation (T13b ruling 7)
                if let Some(op) = earlier_on_lane(&sdk, &prepared).await? {
                    return Ok(op);
                }
                // OPL-0005: one that keeps it back was committed since its prepare
                #[cfg(any(feature = "pqz", feature = "zether"))]
                crate::confidential::hold::again(&sdk, &prepared).await?;
                take(&sdk, &prepared)?;
                // the signature and the arguments with any statement signed first, kept for an `OFFCHAIN` debit's verdict
                let signed = match &how {
                    Signing::Key => signature(&sdk, &prepared).await.and_then(|(sig, extra)| {
                        Ok((build(&prepared, &sig, &extra)?, Some((sig, extra))))
                    }),
                    Signing::BlsMulti(parts, surplus) => {
                        super::bls_multi::sign(&prepared, parts, *surplus).map(|b| (b, None))
                    }
                }
                .and_then(|b| {
                    if quote.path == SubmitPath::Gateway && b.0.op.is_none() {
                        return Err(SdkError::SubmitPathNone);
                    }
                    Ok(b)
                });
                let (built, parts) = match signed {
                    Ok(b) => b,
                    Err(e) => {
                        put_back(&sdk, &prepared);
                        return Err(e);
                    }
                };
                // an `OFFCHAIN` PQZ debit (CTR-PQZ-0081, CLI-SDK-0010): written ahead as signed, its verdict asked after
                let pending = match (&prepared.t.verdict, parts) {
                    (None, _) => None,
                    (Some(request), Some((sig, extra))) => Some(
                        json!({"request": request, "sig": sig, "extra": extra, "quote": quote}),
                    ),
                    (Some(_), None) => {
                        put_back(&sdk, &prepared);
                        return Err(SdkError::Argument);
                    }
                };
                // G3: a self-relay's gas recomputed from the signed calldata, before anything is written or sent; the signer's
                // kind and the unsigned calldata's length kept on the row for a later self-relay `resend` (Q5)
                let kind = signer_kind(&sdk, &prepared).await;
                let slots = msig_slots(&sdk, &prepared).await;
                let (signer, slots, unsigned_len) =
                    match unsigned(&prepared).and_then(|u| Ok((kind?, slots?, u.calldata.len()))) {
                        Ok(v) => v,
                        Err(e) => {
                            put_back(&sdk, &prepared);
                            return Err(e);
                        }
                    };
                let mut raised = None;
                let quote = match &quote.path {
                    SubmitPath::SelfRelay { .. } if pending.is_none() => {
                        match signed_quote(
                            &sdk,
                            &prepared.chain(),
                            // one with a verdict to come is priced once it is there ([`Row::check`])
                            (
                                signer,
                                statement(&prepared.entry(), prepared.t.kind),
                                Check::None,
                            ),
                            &slots,
                            unsigned_len,
                            &quote,
                            Address::from(prepared.t.entry_contract()),
                            &built.calldata,
                            None,
                        )
                        .await
                        {
                            Ok(q) => q,
                            // the endpoint has the signed call: written as one that may land, nothing of it sent
                            Err(SdkError::QuoteRaised(q)) => {
                                raised = Some(json!(q));
                                *q
                            }
                            Err(e) => {
                                put_back(&sdk, &prepared);
                                return Err(e);
                            }
                        }
                    }
                    _ => quote,
                };
                // core-l0 G-1: a decrypting operation's quote read nothing of the payer; its code and nonce now, after the
                // holder confirmed
                let quote = match &quote.path {
                    SubmitPath::SelfRelay { payer }
                        if pending.is_none() && raised.is_none() && prepared.t.quote.is_some() =>
                    {
                        let n = match payer_address(&sdk, payer) {
                            Ok(from) => payer_nonce(&sdk, &prepared.chain(), from).await,
                            Err(e) => Err(e),
                        };
                        match n {
                            Ok(tx_nonce) => SubmitQuote { tx_nonce, ..quote },
                            Err(e) => {
                                put_back(&sdk, &prepared);
                                return Err(e);
                            }
                        }
                    }
                    _ => quote,
                };
                let (raw, tx_id, payer, taken) = match &quote.path {
                    SubmitPath::SelfRelay { payer } if pending.is_some() || raised.is_some() => (
                        None,
                        None,
                        Some(format!("{:#x}", payer_address(&sdk, payer)?)),
                        None,
                    ),
                    SubmitPath::SelfRelay { payer } => {
                        let (raw, id, taken) = sign_tx(
                            &sdk,
                            chain_id,
                            &quote,
                            prepared.t.entry_contract(),
                            U256::ZERO,
                            built.calldata.clone(),
                        )?;
                        (
                            Some(hex(&raw)),
                            Some(id),
                            Some(format!("{:#x}", payer_address(&sdk, payer)?)),
                            Some(taken),
                        )
                    }
                    _ => (None, None, None, None),
                };
                let (from, batch, nonce) = prepared
                    .t
                    .lane
                    .as_ref()
                    .map(|(f, b, n)| (hex(f), b.to_string(), n.to_string()))
                    .unwrap_or_default();
                let held = raised.is_some();
                let row = Row {
                    refusal: held.then(|| RAISED.into()),
                    raised,
                    op: crate::vault::uuid4()?,
                    chain: prepared.chain(),
                    entry: prepared.entry(),
                    name: prepared.t.name.into(),
                    kind: prepared.t.kind.into(),
                    contract: hex(&prepared.t.entry_contract()),
                    from,
                    batch,
                    nonce,
                    valid_until: prepared.expires_at(),
                    digest: prepared.id(),
                    op_json: built.op.clone().unwrap_or(Value::Null),
                    calldata: hex(&built.calldata),
                    raw,
                    tx_id,
                    tx_nonce: payer.as_ref().filter(|_| !held).map(|_| quote.tx_nonce),
                    gas_limit: payer.as_ref().filter(|_| !held).map(|_| quote.gas_limit),
                    signer_kind: Some(signer),
                    unsigned_len: Some(unsigned_len as u64),
                    members: super::bls_multi::members(&prepared.signer()),
                    slots,
                    sum: prepared.t.quote.as_ref().and_then(|q| q.sum.clone()),
                    check: prepared.t.quote.as_ref().map_or(Check::None, |q| q.check),
                    variants: own_variants(&prepared.t),
                    ended_at: None,
                    fact: prepared
                        .t
                        .fact
                        .as_ref()
                        .map(|(c, e, h)| (hex(c), (*e).to_string(), hex(h))),
                    message: prepared.t.message.clone(),
                    extra: prepared.t.extra.clone(),
                    basis: None,
                    path: if payer.is_some() { "self" } else { "gateway" }.into(),
                    payer,
                    from_block,
                    state: "signed".into(),
                    detail: match &pending {
                        // OPL-0005 (b): Committed before its authenticated request leaves
                        Some(v) if state::at_request(v) => "VerdictCommitted",
                        Some(_) => "VerdictPending",
                        None if held => "SimRefused",
                        None => "Signed",
                    }
                    .into(),
                    landed: None,
                    imported: false,
                    hidden: None,
                    relayer_bound: envelope(&prepared.t.message)
                        .and_then(|e| e.get("mode"))
                        .map(dec)
                        .transpose()?
                        .is_some_and(|m| m.bit(0)),
                    verdict: pending,
                    door,
                    posted: vec![],
                    pool: prepared.t.pool.get().cloned(),
                    #[cfg(feature = "pqz")]
                    pqz_pool: prepared.t.pqz_pool.get().map(|p| p.sent_by(&quote.path)),
                    #[cfg(not(feature = "pqz"))]
                    pqz_pool: None,
                    attempt: prepared.t.attempt.get().map(|a| a.attempt.clone()),
                    payment: prepared.t.paying.get().map(|p| p.name.clone()),
                    reference: prepared
                        .t
                        .paying
                        .get()
                        .and_then(|p| p.told.reference.clone()),
                    read_at: prepared.t.paying.get().and_then(|p| p.read_at),
                    tried: prepared.t.pool.get().map(|_| Default::default()),
                };
                #[cfg(feature = "zether-anon")]
                let row = match crate::confidential::pool_withdraw::hidden_set(&sdk, &prepared) {
                    Ok(hidden) => Row { hidden, ..row },
                    Err(e) => {
                        put_back(&sdk, &prepared);
                        return Err(e);
                    }
                };
                #[cfg(feature = "pqz")]
                if let Err(e) =
                    crate::confidential::pqz_pool::public::keep(&sdk, &prepared, &row.op).await
                {
                    put_back(&sdk, &prepared);
                    return Err(e);
                }
                #[cfg(feature = "zether-anon")]
                if let Err(e) = crate::confidential::pool_deposit::keep(&sdk, &prepared).await {
                    put_back(&sdk, &prepared);
                    return Err(e);
                }
                // before the row, which names it: a crash between the two leaves a choice no attempt has
                #[cfg(feature = "zether-anon")]
                if let Err(e) =
                    crate::confidential::pool_withdraw::keep(&sdk, &prepared, &row.op).await
                {
                    put_back(&sdk, &prepared);
                    return Err(e);
                }
                // the write ahead: nothing signed has left the SDK yet (ruling A), but to a `Linea` chain profile's endpoint for its
                // fees ([`signed_quote`]); a Pending row of this lane and nonce ends
                // in the same write (OPL-0005 (a))
                let opened = prepared.t.attempt.get();
                let beside = opened.and_then(|o| o.beside.as_deref());
                let paying = prepared.t.paying.get();
                if let Err(e) = state::put_new(&sdk, &row, beside, paying).await {
                    // refused for what the item holds: nothing was written
                    if matches!(
                        e,
                        SdkError::LaneCommitted | SdkError::PreparedStale | SdkError::StateFull
                    ) {
                        put_back(&sdk, &prepared);
                    }
                    return Err(e);
                }
                if let Some(taken) = taken {
                    taken.keep();
                }
                let op = row.op.clone();
                // an `OFFCHAIN` debit's verdict after the holder confirmed and signed and the row is written ahead: refused or
                // unreachable (or the payer's transaction refused at the attach), nothing sent, the row's id answered with its
                // state `VerdictPending` (core-l0 G-1)
                let mut row = row;
                if row.verdict.is_some() {
                    let mut read = row.clone();
                    let turn = match ensure(&sdk, &mut row, &mut read, false).await {
                        Ok(turn) => turn,
                        Err(e) => {
                            pending_refused(&sdk, &mut row, &e).await?;
                            return Ok(op);
                        }
                    };
                    // removed or attached by another call meanwhile, or the write failed (the row Pending on disk): not sent
                    if !keep(&sdk, &row, &read, turn).await.unwrap_or(false) {
                        return Ok(op);
                    }
                }
                let s2 = sdk.clone();
                detach(&sdk, async move { send(&s2, row).await });
                Ok(op)
            })
            .await
    }

    /// Sends every row still `signed` (a send cut by a restart), its first send, the same bytes; a row `sent` is not sent
    /// again (spec §13.4). Returns how many were sent.
    pub async fn resume(&self) -> Result<u32, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let mut n = 0;
                for row in state::rows(&sdk).await? {
                    // a refused simulation is sent again only by the user's `resend`; a row of another family is its own
                    // module's (review T26 B-8)
                    if row.state == "signed"
                        && row.detail != "SimRefused"
                        && evm(&sdk, &row.chain).is_ok()
                    {
                        // an `OFFCHAIN` debit: its verdict asked again while it is unexpired when none is attached, or the
                        // attached one expired or is of a past epoch (core-l0 E-1, G-4); refused, the row stays unsent
                        n += u32::from(resumed(&sdk, row).await);
                    }
                }
                Ok(n)
            })
            .await
    }

    /// The same signed bytes again, at the user's request only (spec §13.3): on its own path, or a gateway's operation
    /// self-relayed by a payer when its `relayer` is unbound (`Argument` otherwise), or a self-relayed one posted to the
    /// gateways. Never re-signed (a self-relay's transaction by a new payer quote is the payer's own new transaction). A
    /// gateway's operation self-relayed: its gas recomputed from the row's stored signed calldata as `submit` does (owner
    /// 2026-11-19, Q5, G3's rule): never below `quote`'s, above `Limits::max_gas` `SignedGasAboveCap`, above the chain's
    /// per-transaction cap `GasAboveTxCap`, a cost above the caps `FeeAboveCap`, nothing written or sent; a row without the
    /// signer's kind and unsigned length (written before Q5), or neither `signed` nor `sent` (an `imported` one before
    /// [`Op::follow_imported`]): `Argument`.
    /// On a `Linea` chain a cost above `quote.max_cost` is `QuoteRaised` with the new quote: nothing sent, the row kept.
    /// A pool entry that names no sender goes from another own account than the one that sent it only by [`Op::resend_linked`]
    /// (`ConfirmationMissing` here).
    /// A followed imported gateway operation self-relayed is `ConfirmationMissing` (review B-2: the payer would sign the
    /// export author's `contract` and `calldata`): [`Op::resend_imported`]. A self-relay refused at its simulation whose
    /// nonce, given back, a later write of its payer took in this session: `PreparedStale` (review R2-B-1).
    /// An `OFFCHAIN` PQZ debit (module doc): its verdict attached first, asked again when none is attached or the attached one
    /// expired or is of a past epoch, its self-relay transaction signed then at a fresh payer nonce (`VerdictRefused`:
    /// still none, nothing sent; `PreparedStale`: the quote's fee cap below the chain's base fee); a path change keeps the
    /// new path's quote beside the verdict request; a row still waiting for its verdict keeps its path (`Argument`, codex
    /// G-2: its signed calldata goes to no endpoint before the verdict).
    pub async fn resend(&self, op: String, quote: SubmitQuote) -> Result<(), SdkError> {
        self.resend_with(op, quote, None, None).await
    }

    /// [`Op::resend`] of a followed imported gateway operation self-relayed by a payer (review B-2): `confirm` names the
    /// `contract` the payer's transaction calls with the import's calldata, as the client showed it (`ConfirmationMissing`
    /// for another). Rust-only until plan W7's bindings.
    pub async fn resend_imported(
        &self,
        op: String,
        quote: SubmitQuote,
        confirm: ConfirmImportedResign,
    ) -> Result<(), SdkError> {
        self.resend_with(op, quote, Some(confirm), None).await
    }

    /// [`Op::resend`] of a pool entry by the user's own account (ZAP-0059, ZAP-0084, PQP-0093), the one that sent it or another: the
    /// stored call bytes, their proof, relayer and fee unchanged, the outer transaction alone signed. `link` names the payer the display
    /// showed beside the entry, with the word that a gateway given the entry may still land it first; an imported row also asks
    /// `imported`, as [`Op::resend_imported`] does (`ConfirmationMissing`: either missing or of another name). `Argument` for a hidden
    /// deposit built for a gateway, for a spend of the PQZ pool that names another relayer, whose way is its operation's next attempt on
    /// the own account ([`crate::confidential::Confidential::pqz_anon_withdraw_next`]), and for any other operation.
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub async fn resend_linked(
        &self,
        op: String,
        quote: SubmitQuote,
        link: pool_door::ConfirmPayerLink,
        imported: Option<ConfirmImportedResign>,
    ) -> Result<(), SdkError> {
        self.resend_with(op, quote, imported, Some(link)).await
    }

    async fn resend_with(
        &self,
        op: String,
        quote: SubmitQuote,
        confirm: Option<ConfirmImportedResign>,
        link: Option<pool_door::ConfirmPayerLink>,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let mut row = state::row(&sdk, &op).await?;
                let ours = pool_door::chosen_alone(&row.kind, &row.entry);
                if (row.state != "signed" && row.state != "sent") || (link.is_some() && !ours) {
                    return Err(SdkError::Argument);
                }
                // of a pool entry another own account sends the same call in a transaction of its own
                let same = match &quote.path {
                    SubmitPath::SelfRelay { payer } => {
                        pool_door::resent_by(&sdk, &row, payer, link.as_ref())?.unwrap_or(true)
                    }
                    _ => true,
                };
                check_quote(&sdk, None, &quote).await?;
                // OPL-0003 (a): nothing leaves once the head is at the proof's last block
                if row.last_block()?.is_some() && !live(&sdk, &row).await? {
                    return Err(SdkError::PreparedStale);
                }
                // whether or not a verdict stands beside it
                if matches!(quote.path, SubmitPath::Gateway) && !row.op_json.is_null() {
                    pool_door::resendable(&sdk, &row).await?;
                }
                if row.verdict.is_some() {
                    let mut read = row.clone();
                    let debit =
                        resend_debit(&sdk, &mut row, &mut read, quote, confirm.as_ref()).await;
                    let turn = match debit {
                        // a new path's: the row stays on its own
                        Err(SdkError::QuoteRaised(q)) => {
                            let mut noted = read.clone();
                            noted.raised = Some(json!(q));
                            state::put_held(&sdk, &noted, &read).await?;
                            return Err(SdkError::QuoteRaised(q));
                        }
                        turn => turn?,
                    };
                    if !unconfirmed(&row) {
                        // as below: what an earlier send met says nothing of this one
                        row.detail = format!("{:?}", InFlight::Signed);
                    }
                    if !keep(&sdk, &row, &read, turn).await? {
                        return Err(SdkError::Argument);
                    }
                    if unconfirmed(&row) {
                        let q = raised_of(&row)?.ok_or(SdkError::Internal)?;
                        return Err(SdkError::QuoteRaised(Box::new(q)));
                    }
                    send(&sdk, row).await;
                    return Ok(());
                }
                let read = row.clone();
                let mut signed = None;
                match (&quote.path, row.path.as_str()) {
                    (SubmitPath::Gateway, _) if !row.op_json.is_null() => {
                        row.path = "gateway".into()
                    }
                    (SubmitPath::SelfRelay { .. }, "self") if same && !unconfirmed(&row) => {
                        if nonce_taken(&sdk, &row) {
                            return Err(SdkError::PreparedStale);
                        }
                    }
                    (SubmitPath::SelfRelay { payer }, _) => {
                        let from = payer_address(&sdk, payer)?;
                        // the payer a raised quote is of has its relayer's place already
                        let again = unconfirmed(&row)
                            && row.payer.as_deref() == Some(format!("{from:#x}").as_str());
                        if row.relayer_bound && !again {
                            return Err(SdkError::Argument);
                        }
                        let named = confirm
                            .as_ref()
                            .is_some_and(|c| c.contract.eq_ignore_ascii_case(&row.contract));
                        if row.imported && !named {
                            return Err(SdkError::ConfirmationMissing);
                        }
                        let (_, chain_id, _) = evm(&sdk, &row.chain)?;
                        let to = super::addr20(&row.contract)?;
                        let mut quote = match requoted(&sdk, &row, &quote).await {
                            Err(SdkError::QuoteRaised(q)) => {
                                // kept beside the row, which stays as it is: what it was sent as may land
                                row.raised = Some(json!(q));
                                if row.path == "self" && row.raw.is_none() {
                                    row.refusal = Some(RAISED.into());
                                }
                                state::put_over(&sdk, &row, &read).await?;
                                return Err(SdkError::QuoteRaised(q));
                            }
                            q => q?,
                        };
                        if row.raised.is_some() {
                            // confirmed after it was raised: the payer may have sent at the quote's since
                            quote.tx_nonce = payer_nonce(&sdk, &row.chain, from).await?;
                        }
                        let (raw, id, taken) = sign_tx(
                            &sdk,
                            chain_id,
                            &quote,
                            to,
                            U256::ZERO,
                            unhex(&row.calldata)?,
                        )?;
                        signed = Some(taken);
                        carry(&mut row, (&raw, id), &quote, from);
                        row.path = "self".into();
                    }
                    _ => return Err(SdkError::Argument),
                }
                if row.raised.take().is_some() {
                    row.refusal = None;
                }
                // what an earlier send met says nothing of this one, should it be cut
                row.detail = format!("{:?}", InFlight::Signed);
                // it ended meanwhile, or another call sends it another way: a transaction signed here goes nowhere
                if !state::put_over(&sdk, &row, &read).await? {
                    return Err(SdkError::Argument);
                }
                if let Some(taken) = signed {
                    taken.keep();
                    // the nonce given back was an earlier transaction's ([`nonce_taken`])
                    let given = sdk.given_back.lock();
                    given
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&row.op);
                }
                send(&sdk, row).await;
                Ok(())
            })
            .await
    }
}

impl Op {
    /// Ends a row whose signed bytes never left the SDK (core-l0 G-1; CLI-SDK-0010: an at-send row never sent ends as any unsent
    /// row does): an `OFFCHAIN` PQZ debit written ahead whose verdict was never attached (`InFlight { VerdictPending }`); the
    /// row is removed, nothing is sent then or later. `Argument` for any other row, a `VerdictCommitted` one whether or not its
    /// request had left (its bytes may be public: a chain fact ends it).
    pub async fn drop_unsent(&self, op: String) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                // judged and removed in one write: a call attaching its verdict meanwhile finds the row gone, or won
                match state::drop_pending(&sdk, &op).await? {
                    true => Ok(()),
                    false => Err(SdkError::Argument),
                }
            })
            .await
    }
}

/// [`Op::resend_imported`]'s confirm (review B-2): the contract a followed imported operation's self-relay calls, with the
/// calldata of the import (its origin "imported"), shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "wasm", serde(deny_unknown_fields))]
pub struct ConfirmImportedResign {
    pub contract: String,
}

/// Runs `f` on as a task of the SDK's runtime, whatever happens to the caller (spec §13.4); on wasm32 a task of the page's event
/// loop (`wasm_bindgen_futures::spawn_local`: no tokio `LocalSet` there; closing review P2-9). After `Sdk::close` nothing
/// starts; a close aborts one in flight and waits for it, natively (on wasm32 it runs to its end: user-profiles review C-8).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn detach(sdk: &Arc<Sdk>, f: impl std::future::Future<Output = ()> + Send + 'static) {
    let _ = sdk.task(f);
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn detach(sdk: &Arc<Sdk>, f: impl std::future::Future<Output = ()> + 'static) {
    if sdk.live().is_ok() {
        wasm_bindgen_futures::spawn_local(f);
    }
}

/// The gas variants of an operation that is no pool's entry, for its row: a pool's row holds its own.
fn own_variants(t: &super::prepared::Typed) -> Vec<String> {
    #[cfg(feature = "pqz")]
    let pool = t.pool.get().is_some() || t.pqz_pool.get().is_some();
    #[cfg(not(feature = "pqz"))]
    let pool = t.pool.get().is_some();
    let own = t.gas_variants.get().filter(|_| !pool);
    own.cloned().unwrap_or_default()
}

/// A self-relay quote of a gateway row's stored signed calldata (owner 2026-11-19, Q5, G3's rule): `quote`'s gas recomputed
/// from the row's own figure (PR A review, finding 2: its entry, kind, signer kind and lane state, from its stored message and
/// arguments, so a payer's quote of another operation never lowers it); a row without the signer's kind and unsigned length
/// (written before Q5): `Argument`.
async fn requoted(sdk: &Sdk, row: &Row, quote: &SubmitQuote) -> Result<SubmitQuote, SdkError> {
    let to = super::addr20(&row.contract)?;
    let (Some(signer), Some(unsigned_len)) = (row.signer_kind, row.unsigned_len) else {
        return Err(SdkError::Argument);
    };
    let unsigned_len = usize::try_from(unsigned_len).map_err(|_| SdkError::Argument)?;
    let c = sdk.chain(&row.chain)?;
    let attached = attached_slots(sdk, &row.chain, &row.extra, &row.message).await?;
    // review X-1, KP-13: the chain's verify path of each of the row's PQ kinds
    let precompiled = super::gas::precompiled_for(
        sdk,
        &c.chain_profile,
        signer,
        &[row.slots.as_slice(), &attached].concat(),
        &row.extra,
        &row.message,
    )
    .await?;
    // a pool row's own gas rows, each a fresh lane's
    let variants = row.pool.as_ref().map(|p| match &p.attempt {
        Some(a) => a.variants.as_slice(),
        None => p.variants.as_slice(),
    });
    #[cfg(feature = "pqz")]
    let variants = variants.or(row.pqz_pool.as_ref().map(|p| p.variants.as_slice()));
    let variants = variants.or(Some(row.variants.as_slice()).filter(|v| !v.is_empty()));
    let fresh = row.nonce == "0" || variants.is_some();
    let variants = variants.unwrap_or_default();
    let signed = unhex(&row.calldata)?;
    let own = figure(
        sdk,
        &c.chain_profile,
        (&row.entry, &row.kind, signer, fresh),
        &row.extra,
        &row.message,
        &fee_of(&row.name, &row.message)?,
        None,
        super::gas::Calldata::Signed(signed.len()),
        row.members,
        &row.slots,
        &attached,
        &precompiled,
        variants,
        row.sum.as_ref(),
        row.check,
    )?;
    // Q5: the gas from the stored signed calldata, before anything is written or sent
    signed_quote(
        sdk,
        &row.chain,
        (signer, statement(&row.entry, &row.kind), row.check),
        &row.slots,
        unsigned_len,
        quote,
        Address::from(to),
        &signed,
        own,
    )
    .await
}

/// Whether something new of `row` may leave by the chain's head (core-l0 cx D-5, as [`fresh`]; OPL-0003's threshold (a)): its time before
/// the envelope's `validUntil`, its number before the last block of the row's proof. Past it what was sent may still land ([`Row::past`]).
async fn live(sdk: &Sdk, row: &Row) -> Result<bool, SdkError> {
    let (_, _, pool) = evm(sdk, &row.chain)?;
    let (number, time) = super::head(&pool).await?;
    let last = row.last_block()?;
    Ok(time < row.valid_until && last.is_none_or(|b| number < b))
}

/// [`Op::resume`] of one row; `false`: not sent.
async fn resumed(sdk: &Arc<Sdk>, mut row: Row) -> bool {
    // core-l0 cx D-5: unexpired by the chain's head, as `fresh` judges it, never the device's clock
    let dated = row.verdict.is_some() || !matches!(row.last_block(), Ok(None));
    if dated && !live(sdk, &row).await.unwrap_or(false) {
        return false;
    }
    if row.verdict.is_some() {
        let mut read = row.clone();
        let turn = match ensure(sdk, &mut row, &mut read, false).await {
            Ok(turn) => turn,
            Err(e) => {
                if awaiting(&read) {
                    let _ = pending_refused(sdk, &mut row, &e).await;
                } else {
                    // OPL-0008: a Ready row stays Ready, the reason recorded
                    let why = said(&row);
                    row.refusal = Some(why.unwrap_or_else(|| e.code().into()));
                    let _ = state::put_held(sdk, &row, &read).await;
                }
                return false;
            }
        };
        if !keep(sdk, &row, &read, turn).await.unwrap_or(false) {
            return false;
        }
    }
    let sent = !unconfirmed(&row);
    send(sdk, row).await;
    sent
}

/// The Committed row of `op` that waits for its verdict, and its asking as it stands; `Argument`: another row.
#[cfg(feature = "pqz")]
async fn waiting(sdk: &Sdk, op: &str) -> Result<(Row, Ask), SdkError> {
    let row = state::row(sdk, op).await?;
    let out = matches!(row.state.as_str(), "signed" | "sent") && row.at_request();
    // one whose verdict lapsed waits for the next one, whether or not it was sent with it
    if !out || verdict_holds(sdk, &row).await? {
        return Err(SdkError::Argument);
    }
    let pending = row.verdict.as_ref().ok_or(SdkError::Internal)?;
    let a = Ask::load(sdk, &row.chain, pending).await?;
    Ok((row, a))
}

/// What the recipient that `op` waits for signs (PQP-0143 point 4).
#[cfg(feature = "pqz")]
pub(crate) async fn handoff_of(sdk: &Sdk, op: &str) -> Result<PqzAnonPayoutHandoff, SdkError> {
    let (row, a) = waiting(sdk, op).await?;
    // OPL-0003 (a): nobody is asked for a signature no request can carry in time
    if !live(sdk, &row).await? {
        return Err(SdkError::PreparedStale);
    }
    a.handoff(sdk, op)
}

/// The recipient's signature on the row of `op`, written before its request leaves, then [`resumed`].
#[cfg(feature = "pqz")]
pub(crate) async fn attach_auth(
    sdk: &Arc<Sdk>,
    op: &str,
    auth: &PqzAnonRequestAuth,
) -> Result<(), SdkError> {
    let (mut row, mut a) = waiting(sdk, op).await?;
    a.attach(sdk, auth).await?;
    let (mut read, mut copy) = (row.clone(), row.clone());
    keep_asked(sdk, a.kept()?, [&mut row, &mut copy], &mut read).await?;
    resumed(sdk, row).await;
    Ok(())
}

/// Whether `row` waits for its verdict: an `OFFCHAIN` debit written ahead with no verdict attached (core-l0 G-1, codex G-2):
/// its signed bytes have left the SDK to no endpoint.
fn awaiting(row: &Row) -> bool {
    row.verdict
        .as_ref()
        .is_some_and(|v| v.get("attached").is_none())
}

/// Writes `row`, its verdict attached, before its send; `false`: it was removed (OPL-0005 (a)) or attached or sent by another call
/// since this one read it as `read`, and is not to be sent by this one. The payer's nonce the first attach of a Pending row's
/// self-relay took goes back where the row was not written: that transaction reached no endpoint. `_turn` ([`ensure`]'s) ends here.
async fn keep(sdk: &Sdk, row: &Row, read: &Row, _turn: Option<Turn<'_>>) -> Result<bool, SdkError> {
    let kept = state::put_held(sdk, row, read).await;
    if !matches!(kept, Ok(state::Held::Written)) && awaiting(read) {
        move_floor(sdk, row, InFlight::SimRefused);
    }
    Ok(kept? == state::Held::Written)
}

/// A step 2 with a verdict posted at gateways, at an app's call (PQP-0091, PQP-0130): each of them is asked for its job, and the same entry goes there
/// again where the job waits for another verdict, or where there is none: over the same proof, the new verdict on the row before it
/// leaves. A verdict nobody gives, or a gateway that does not answer, leaves the row as it is, the reason recorded: the next call tries
/// again. One without a verdict has nothing to renew: it is asked nowhere and goes again by `Op::resend` alone. `block`: the final one.
#[cfg(feature = "pqz")]
pub(crate) async fn renew(sdk: &Arc<Sdk>, op: &str, block: u64) -> Result<(), SdkError> {
    use crate::confidential::pqz_pool::deposit::{at_door, At, Pending};
    let mut row = state::row(sdk, op).await?;
    let renews = row.verdict.is_some() && !row.op_json.is_null();
    if row.state != "sent" || row.path != "gateway" || !renews {
        return Ok(());
    }
    let until = row.last_block()?.ok_or(SdkError::Internal)?;
    let (_, chain_id, _) = evm(sdk, &row.chain)?;
    for source in row.posted.clone() {
        // one that left the list, or announces another chain, is asked nothing
        let Ok((i, c)) = pool_door::door(sdk, &row.chain, &source).await else {
            continue;
        };
        let p = Pending {
            proved: true,
            until,
            block,
            moved: false,
            offchain: true,
            verdict_holds: verdict_holds(sdk, &row).await?,
            at: At::Nowhere,
            reason: None,
        };
        let (was, id) = (row.op_json.clone(), row.digest.clone());
        let verdict = async || {
            let (mut now, mut read) = (row.clone(), row.clone());
            let turn = match ensure(sdk, &mut now, &mut read, false).await {
                Ok(turn) => turn,
                Err(e) => {
                    // what was asked is on the stored row, and stays there
                    row = read;
                    return Err(e);
                }
            };
            if !keep(sdk, &now, &read, turn).await? {
                return Err(SdkError::Argument);
            }
            row = now;
            let v = row.op_json.pointer("/args/pqzVerdict").cloned();
            v.ok_or(SdkError::Internal)
        };
        let of = (&was, id.as_str());
        match at_door(&c, i, chain_id, of, &p, verdict).await {
            Ok((_, None)) => continue,
            Ok((_, Some(outcome))) => {
                let (detail, refusal) = posted(&outcome);
                row.refusal = refusal.map(|r| r.chars().take(state::REFUSAL_MAX).collect());
                if detail != InFlight::Signed {
                    row.detail = format!("{detail:?}");
                }
            }
            Err(e) => row.refusal = Some(e.code().into()),
        }
        // it ended meanwhile
        if !state::put(sdk, &row).await? {
            return Ok(());
        }
    }
    Ok(())
}

/// Of a row whose statement the token no longer builds (PQP-0100), why: it says more than the round that brought no verdict.
pub(crate) fn moved(row: &Row) -> Option<String> {
    let why = row.verdict.as_ref()?.pointer("/asked/moved")?;
    why.as_str().map(str::to_owned)
}

/// [`moved`], else what the row waits for before a signer's answer can count (PQP-0100).
fn said(row: &Row) -> Option<String> {
    let waits = || row.verdict.as_ref()?.pointer("/asked/waits")?.as_str();
    moved(row).or_else(|| waits().map(str::to_owned))
}

/// A verdict not attached at `submit` or `resume` (core-l0 G-1): the row kept unsent, its state `VerdictPending` (an `at-request`
/// one's `VerdictCommitted`), the reason's code for `Op::refusal`, the event.
async fn pending_refused(sdk: &Sdk, row: &mut Row, e: &SdkError) -> Result<(), SdkError> {
    let read = row.clone();
    let detail = if row.at_request() {
        InFlight::VerdictCommitted
    } else {
        InFlight::VerdictPending
    };
    row.detail = format!("{detail:?}");
    row.refusal = Some(said(row).unwrap_or_else(|| e.code().into()));
    if state::put_held(sdk, row, &read).await? != state::Held::Written {
        return Ok(()); // removed (OPL-0005 (a)), or attached by another call, meanwhile
    }
    state::announce(sdk, row, OpState::InFlight { detail });
    Ok(())
}

/// [`Op::resend`] of an `OFFCHAIN` debit (its doc): a path change (an attached verdict only) re-quotes for the new path and keeps
/// that quote beside the verdict request, then the verdict ensured; the self-relay's transaction signed again on a path change
/// or when a later write of its payer took its given-back nonce.
async fn resend_debit<'a>(
    sdk: &'a Sdk,
    row: &mut Row,
    read: &mut Row,
    quote: SubmitQuote,
    confirm: Option<&ConfirmImportedResign>,
) -> Result<Option<Turn<'a>>, SdkError> {
    let to_path = match &quote.path {
        SubmitPath::Gateway => "gateway",
        SubmitPath::SelfRelay { .. } => "self",
        SubmitPath::Auto { .. } => return Err(SdkError::Argument),
    };
    let moved = to_path != row.path;
    // the new quote of one that waits for it ([`unconfirmed`])
    let again = !moved && unconfirmed(row);
    if moved {
        // codex G-2: a row waiting for its verdict keeps its path; nothing reads its signed calldata before the verdict
        if awaiting(row) {
            return Err(SdkError::Argument);
        }
        let q = match &quote.path {
            SubmitPath::SelfRelay { payer } => {
                if row.relayer_bound {
                    return Err(SdkError::Argument);
                }
                let named = confirm.is_some_and(|c| c.contract.eq_ignore_ascii_case(&row.contract));
                if row.imported && !named {
                    return Err(SdkError::ConfirmationMissing);
                }
                payer_address(sdk, payer)?;
                requoted(sdk, row, &quote).await?
            }
            _ if row.op_json.is_null() => return Err(SdkError::Argument),
            _ => quote.clone(),
        };
        // the cost held to at each signing is the one the person confirmed, not a lower one read just now
        let q = SubmitQuote {
            max_cost: quote.max_cost,
            ..q
        };
        confirmed_as(row, &q)?;
        row.path = to_path.into();
    } else if again {
        if let SubmitPath::SelfRelay { payer } = &quote.path {
            let from = format!("{:#x}", payer_address(sdk, payer)?);
            if row.relayer_bound && row.payer.as_deref() != Some(from.as_str()) {
                return Err(SdkError::Argument);
            }
        }
        confirmed_as(row, &quote)?;
    }
    if row.raised.take().is_some() {
        row.refusal = None;
    }
    let resign = moved || again || (row.path == "self" && nonce_taken(sdk, row));
    ensure(sdk, row, read, resign).await
}

/// `Sdk::attaching`, held from a payer nonce's taking to the write of the row that holds it.
type Turn<'a> = tokio::sync::MutexGuard<'a, ()>;

/// Before a send of a row with a verdict request (core-l0 E-1, G-4): its verdict attached and holding, else asked again and
/// attached, with no new holder signature; a self-relay's transaction signed then over the attached calldata ([`sign_self`]),
/// `resign`: signed again even where the verdict holds. A row another call attached, sent or removed since it was read as `read`
/// takes no payer nonce: [`keep`], which takes the turn answered, does not write it. On a copy: an `Err` leaves `row` as it was, but for
/// what an `at-request` one asked, which is written before it leaves and moves `row` and `read` with it ([`ask`]).
async fn ensure<'a>(
    sdk: &'a Sdk,
    row: &mut Row,
    read: &mut Row,
    resign: bool,
) -> Result<Option<Turn<'a>>, SdkError> {
    if row.verdict.is_none() {
        return Ok(None);
    }
    let mut r = row.clone();
    let asked = awaiting(&r) || !verdict_holds(sdk, &r).await?;
    if asked {
        let v = if r.at_request() {
            ask(sdk, &mut r, row, read).await?
        } else {
            let request = r.verdict.as_ref().and_then(|v| v.get("request"));
            verdict_for(sdk, request.ok_or(SdkError::Internal)?).await?
        };
        // the head went on while it was asked for
        if !live(sdk, &r).await? {
            return Err(SdkError::PreparedStale);
        }
        attach(&mut r, v)?;
    }
    let mut turn = None;
    if r.path == "self" && (asked || resign) {
        turn = Some(sdk.attaching.lock().await);
        if state::holds(sdk, read).await? {
            match sign_self(sdk, &mut r).await {
                // as a refused simulation: the endpoint has the call, its verdict attached, and the SDK no transaction of it
                Err(SdkError::QuoteRaised(q)) => {
                    (r.raw, r.tx_id, r.tx_nonce, r.gas_limit) = (None, None, None, None);
                    r.raised = Some(json!(q));
                    r.refusal = Some(RAISED.into());
                    r.detail = format!("{:?}", InFlight::SimRefused);
                }
                signed => signed?,
            }
        } else {
            (r.raw, r.tx_id, r.tx_nonce, r.gas_limit) = (None, None, None, None);
        }
    }
    *row = r;
    Ok(turn)
}

/// The verdict of a Committed row (OPL-0005 (b), PQP-0105): the requests due, written on the row it was read at before any leaves, then one
/// round with the token's signers. `VerdictRefused`: none yet, or nobody to ask; `Argument`: another call moved the row, nothing asked.
#[cfg(feature = "pqz")]
async fn ask(sdk: &Sdk, r: &mut Row, row: &mut Row, read: &mut Row) -> Result<Value, SdkError> {
    let pending = read.verdict.as_ref().ok_or(SdkError::Internal)?;
    let mut a = Ask::open(sdk, &read.chain, &read.message, pending).await?;
    keep_asked(sdk, a.kept()?, [&mut *r, &mut *row], read).await?;
    let mut v = a.round(sdk).await;
    keep_asked(sdk, a.kept()?, [&mut *r, &mut *row], read).await?;
    // PQP-0143 point 3: a put is on the row before it is made
    if matches!(v, Ok(None)) && a.due() {
        v = a.put(sdk).await;
        keep_asked(sdk, a.kept()?, [r, row], read).await?;
    }
    v?.ok_or_else(|| a.unanswered())
}

/// `asked` on the stored row of `read`, and on its copies `of`; a statement found moved is the row's refusal from then on.
#[cfg(feature = "pqz")]
async fn keep_asked(
    sdk: &Sdk,
    asked: Value,
    of: [&mut Row; 2],
    read: &mut Row,
) -> Result<(), SdkError> {
    let put = |r: &mut Row| {
        let v = r.verdict.as_mut().and_then(Value::as_object_mut);
        v.map(|v| v.insert("asked".into(), asked.clone()))?;
        if let Some(why) = said(r) {
            r.refusal = Some(why);
        }
        Some(())
    };
    let mut now = read.clone();
    put(&mut now).ok_or(SdkError::Internal)?;
    if state::put_held(sdk, &now, read).await? != state::Held::Written {
        return Err(SdkError::Argument);
    }
    *read = now;
    for r in of {
        let _ = put(r);
    }
    Ok(())
}

/// No request without the PQZ module: a Committed row was written by a build with it.
#[cfg(not(feature = "pqz"))]
async fn ask(_: &Sdk, _: &mut Row, _: &mut Row, _: &mut Row) -> Result<Value, SdkError> {
    Err(SdkError::VerdictRefused)
}

/// The checked verdict `v` of an `OFFCHAIN` PQZ debit (CTR-PQZ-0081, CLI-SDK-0010; [`verdict_for`], [`ask`]) attached as the entry's `pqzVerdict` beside the
/// holder's own signatures (`pqzAuth` binds the statement and the proof, never the verdict), the job and calldata rebuilt, the
/// verdict kept as `attached` beside the request (which stays: core-l0 E-1); a self-relay's transaction is [`ensure`]'s to sign
/// then.
fn attach(row: &mut Row, v: Value) -> Result<(), SdkError> {
    let Some(pending) = row.verdict.clone() else {
        return Ok(());
    };
    let part = |k: &str| pending.get(k).ok_or(SdkError::Internal);
    let mut extra = part("extra")?.clone();
    extra
        .as_object_mut()
        .ok_or(SdkError::Internal)?
        .insert("pqzVerdict".into(), v.clone());
    let to = super::addr20(&row.contract)?;
    let of = (row.name.as_str(), row.kind.as_str());
    let mut b = built(of, &to, &row.message, &extra, part("sig")?)?;
    if row.op_json.pointer("/args/proof_hash").is_some() {
        name_proof(&mut b.op)?;
    }
    row.op_json = b.op.unwrap_or(Value::Null);
    row.calldata = hex(&b.calldata);
    row.verdict
        .as_mut()
        .and_then(Value::as_object_mut)
        .ok_or(SdkError::Internal)?
        .insert("attached".into(), v);
    row.refusal = None;
    if matches!(row.detail.as_str(), "VerdictPending" | "VerdictCommitted") {
        row.detail = format!("{:?}", InFlight::Signed);
    }
    if row.path != "self" {
        // OPL-0004: a row moved to the gateways keeps no transaction over its former calldata
        (row.raw, row.tx_id, row.tx_nonce, row.gas_limit) = (None, None, None, None);
    }
    Ok(())
}

/// The payer's transaction of a self-relayed `OFFCHAIN` debit over its attached calldata (core-l0 D-1, G-5): the quote kept
/// beside the verdict request, its gas recomputed from the signed calldata (G3); its fee cap at least the chain's base fee, else
/// `PreparedStale` (a new quote by `resend`); the payer's nonce taken fresh, as a quote takes it (the endpoints' pending nonce,
/// never below this session's floor), and the floor moved by the signing.
async fn sign_self(sdk: &Sdk, row: &mut Row) -> Result<(), SdkError> {
    let pending = row.verdict.as_ref().ok_or(SdkError::Internal)?;
    let quote: SubmitQuote =
        serde_json::from_value(pending.get("quote").cloned().ok_or(SdkError::Internal)?)
            .map_err(|_| SdkError::Internal)?;
    let SubmitPath::SelfRelay { payer } = &quote.path else {
        return Err(SdkError::Argument);
    };
    let (Some(signer), Some(unsigned_len)) = (row.signer_kind, row.unsigned_len) else {
        return Err(SdkError::Internal);
    };
    let unsigned_len = usize::try_from(unsigned_len).map_err(|_| SdkError::Internal)?;
    let (_, chain_id, pool) = evm(sdk, &row.chain)?;
    let to = super::addr20(&row.contract)?;
    let calldata = unhex(&row.calldata)?;
    let mut q = signed_quote(
        sdk,
        &row.chain,
        (signer, statement(&row.entry, &row.kind), row.check),
        &row.slots,
        unsigned_len,
        &quote,
        Address::from(to),
        &calldata,
        None,
    )
    .await?;
    let max_fee = q
        .max_fee_per_gas
        .parse::<u128>()
        .map_err(|_| SdkError::Argument)?;
    let block = pool.block_gas().await.map_err(super::sim)?;
    if block.base_fee.is_some_and(|b| b > max_fee) {
        return Err(SdkError::PreparedStale);
    }
    let from = payer_address(sdk, payer)?;
    // the payer's code too (core-l0 G-1: the review quote read nothing of it)
    q.tx_nonce = payer_nonce(sdk, &row.chain, from).await?;
    let (raw, id, taken) = sign_tx(sdk, chain_id, &q, to, U256::ZERO, calldata)?;
    // given back by [`keep`] where the row is not written
    taken.keep();
    carry(row, (&raw, id), &q, from);
    Ok(())
}

/// The quote the person confirmed, kept beside the verdict request of `row`: what each of its transactions is signed under.
fn confirmed_as(row: &mut Row, q: &SubmitQuote) -> Result<(), SdkError> {
    let kept = row.verdict.as_mut().and_then(Value::as_object_mut);
    kept.ok_or(SdkError::Internal)?
        .insert("quote".into(), json!(q));
    Ok(())
}

/// The new quote `row` keeps, to be confirmed.
pub(crate) fn raised_of(row: &Row) -> Result<Option<SubmitQuote>, SdkError> {
    let q = row.raised.clone().map(serde_json::from_value).transpose();
    q.map_err(|_| SdkError::Internal)
}

/// [`Op::refusal`] of a row whose quote was raised: the error's own code.
const RAISED: &str = "QuoteRaised";

/// Whether `row` is a self-relay that waits for a new quote's confirmation: there is no transaction of it to send. One whose quote was
/// raised for another account than the one that sent it has that one's, which is sent as any other.
fn unconfirmed(row: &Row) -> bool {
    row.path == "self" && row.raised.is_some() && row.raw.is_none()
}

/// The payer's transaction `row` carries from here on: `raw`, its `id`, signed over `quote` from the account `from`. It was sent to no
/// endpoint yet, whatever the row's job or its earlier transaction met: `signed`, so that a cut send is resumed and a refused one's nonce
/// goes back ([`move_floor`]). At the nonce of the one the row carried, what is known of that one stands: it may be in a mempool.
fn carry(row: &mut Row, (raw, id): (&[u8], String), quote: &SubmitQuote, from: Address) {
    let (payer, nonce) = (Some(format!("{from:#x}")), Some(quote.tx_nonce));
    if (&row.payer, row.tx_nonce) != (&payer, nonce) {
        row.state = "signed".into();
    }
    row.raw = Some(hex(raw));
    row.tx_id = Some(id);
    row.tx_nonce = nonce;
    row.gas_limit = Some(quote.gas_limit);
    row.payer = payer;
}

/// Whether the verdict `row`'s bytes carry still holds (core-l0 E-1, G-4): its `validUntil` by the chain head's time and the
/// margin (OPL-0003, as the attach checks it) and its epoch the token's at the chain profile's final block.
#[cfg(feature = "pqz")]
async fn verdict_holds(sdk: &Sdk, row: &Row) -> Result<bool, SdkError> {
    let Some(p) = &row.verdict else {
        return Ok(true);
    };
    let Some(v) = p.get("attached").and_then(|a| a.get("pqzVerdict")) else {
        return Ok(false);
    };
    let num = |k: &str| match v.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    };
    let (Some(until), Some(epoch)) = (num("validUntil"), num("pqzVerifierEpoch")) else {
        return Ok(false);
    };
    let (_, _, pool) = evm(sdk, &row.chain)?;
    let (_, head) = super::head(&pool).await?;
    if !crate::confidential::verdict_holds(until, head, sdk.limits.verdict_margin_secs) {
        return Ok(false);
    }
    let token = p
        .get("request")
        .and_then(|r| r.get("token"))
        .and_then(Value::as_str)
        .ok_or(SdkError::Internal)?;
    Ok(crate::confidential::verdict_epoch(sdk, &row.chain, token).await? == epoch)
}

/// No verdict without the PQZ module: a row asking one was written by a build with it.
#[cfg(not(feature = "pqz"))]
async fn verdict_holds(_: &Sdk, _: &Row) -> Result<bool, SdkError> {
    Ok(false)
}

/// The verdict of a stored `at-send` request ([`crate::confidential::PqzVerdictRequest`] as JSON), asked of the chain profile's verifiers
/// and checked by `request_verdict`'s rules. `VerdictRefused`: refused, unreachable or not checking.
#[cfg(feature = "pqz")]
async fn verdict_for(sdk: &Sdk, request: &Value) -> Result<Value, SdkError> {
    let r = serde_json::from_value(request.clone()).map_err(|_| SdkError::Internal)?;
    crate::confidential::verdict_of(sdk, &r).await
}

/// No verdict without the PQZ module: a row asking one was written by a build with it.
#[cfg(not(feature = "pqz"))]
async fn verdict_for(_: &Sdk, _: &Value) -> Result<Value, SdkError> {
    Err(SdkError::VerdictRefused)
}

/// One send of `row`'s bytes on its path; the row then `sent` with the outcome's detail, and the event. A refused simulation
/// sends nothing and leaves the state as it was, with the detail `SimRefused`. A send nothing accepted (review T26 B-6: an
/// error before any post, a simulation that failed in transport, every gateway unreachable) leaves it `signed` with the
/// detail `Signed`, so `resume` sends it again.
pub(crate) async fn send(sdk: &Arc<Sdk>, mut row: Row) {
    // written so before this call: nothing is sent, and a gateway is not its path
    if unconfirmed(&row) {
        let detail = InFlight::SimRefused;
        state::announce(sdk, &row, OpState::InFlight { detail });
        return;
    }
    // a payment's rebuild opens on the refusal of its last send (`super::rebuild`): none stands while this one has no answer
    // not written: it ended meanwhile, and is not sent again
    if row.attempt.is_some()
        && row.refusal.take().is_some()
        && !state::put(sdk, &row).await.unwrap_or(false)
    {
        return;
    }
    let (detail, refusal) = send_once(sdk, &mut row)
        .await
        .unwrap_or((InFlight::Signed, None));
    move_floor(sdk, &row, detail);
    if detail != InFlight::Signed {
        // EXTRA (i): the reason kept, bounded, for `Op::refusal`; a send that was taken leaves none
        row.refusal = refusal.map(|r| r.chars().take(state::REFUSAL_MAX).collect());
    }
    if detail != InFlight::SimRefused && detail != InFlight::Signed {
        row.state = "sent".into();
    }
    row.detail = format!("{detail:?}");
    if state::put(sdk, &row).await.unwrap_or(false) {
        state::announce(sdk, &row, OpState::InFlight { detail });
    }
}

/// The payer's nonce floor after one send of a self-relayed row. A row refused at its simulation and never broadcast (state
/// `signed`) gives its nonce back (wave-2 fix round, EXTRA (l)), so the payer's next quote takes it again instead of stalling
/// behind a gap; only where nothing later was signed from that payer in this session (the floor is still this nonce plus
/// one); the row is then marked given back. A `sent` row refused at a resend's simulation gives nothing back: its
/// transaction may be in a mempool (review R2-X-1). A broadcast holds the nonce again and clears the mark (review R2-B-1:
/// the `resend` of a row whose nonce was given back).
fn move_floor(sdk: &Sdk, row: &Row, detail: InFlight) {
    let (Some(n), Some(payer)) = (row.tx_nonce, row.payer.as_deref()) else {
        return;
    };
    let mut floors = sdk
        .sent_nonces
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let f = floors
        .entry((row.chain.clone(), payer.to_ascii_lowercase()))
        .or_insert(0);
    let mut given = sdk
        .given_back
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match detail {
        InFlight::SimRefused if row.state == "signed" && *f == n.saturating_add(1) => {
            *f = n;
            given.insert(row.op.clone());
        }
        InFlight::Sent => {
            *f = (*f).max(n.saturating_add(1));
            given.remove(&row.op);
        }
        _ => {}
    }
}

/// Whether `row`'s nonce was given back at a refused simulation in this session and a later write of its payer took it
/// since (review R2-B-1): its stored transaction is not broadcast again. A row whose nonce was never given back (a later
/// write was signed before its refusal came) is resent: nothing else can take its nonce (review R3-B-1).
fn nonce_taken(sdk: &Sdk, row: &Row) -> bool {
    let (Some(n), Some(payer)) = (row.tx_nonce, row.payer.as_deref()) else {
        return false;
    };
    row.state == "signed"
        && row.detail == "SimRefused"
        && sdk
            .given_back
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&row.op)
        && sdk
            .sent_nonces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(row.chain.clone(), payer.to_ascii_lowercase()))
            .is_some_and(|f| *f > n)
}

/// The first refusal of gateways that all refused: its code, detail and revert data (its first bytes name the contract's error).
fn refused(outcomes: &[(usize, scaas_rpc::node::NodeOutcome)]) -> Option<String> {
    outcomes.iter().find_map(|(_, o)| match o {
        scaas_rpc::node::NodeOutcome::Refused(scaas_rpc::RpcError::NodeRefused {
            code,
            detail,
            revert_data,
            ..
        }) => {
            // the data before the text, which alone may fill the row's bound
            let data = revert_data.as_deref().and_then(|d| d.get(..10));
            let all = [Some(code.as_str()), data, detail.as_deref()];
            Some(all.into_iter().flatten().collect::<Vec<_>>().join(" "))
        }
        _ => None,
    })
}

/// One send's detail, with a refused simulation's reason (EXTRA (i)) or that of gateways which all refused.
async fn send_once(sdk: &Sdk, row: &mut Row) -> Result<(InFlight, Option<String>), SdkError> {
    // an `OFFCHAIN` debit is never sent without its verdict (CTR-PQZ-0081)
    if awaiting(row) {
        return Err(SdkError::VerdictRefused);
    }
    let (_, chain_id, pool) = evm(sdk, &row.chain)?;
    // the row's path decides (review T26 B-5): a self-relayed row `resend` moved to the gateways keeps its old transaction
    if let (Some(raw), false) = (&row.raw, row.path == "gateway") {
        // sent before and known, in the pool or mined: a simulation over that state would refuse it for having landed
        let mut known = false;
        if let Some(id) = &row.tx_id {
            let id: alloy::primitives::B256 = id.parse().map_err(|_| SdkError::Internal)?;
            let of = &pool;
            let read = |at| async move { of.tx_by_hash_at(&at, id).await };
            use scaas_rpc::pool::BlockChoice;
            use scaas_rpc::Purpose;
            // a chain whose pinned reads are not trusted answers by the sticky read: refused there, nothing would ever be sent
            known = crate::line::read_one(&pool, BlockChoice::Latest, Purpose::Plain, read)
                .await?
                .is_some();
        }
        // a relayed operation's signed calldata simulated from the payer (ruling 1, after the write ahead: ruling A): a revert,
        // a failed simulation or more gas than the confirmed quote sends nothing
        if row.kind != "native" && !known {
            let from: Address = row
                .payer
                .as_deref()
                .and_then(|p| p.parse().ok())
                .ok_or(SdkError::Internal)?;
            let to = Address::from(super::addr20(&row.contract)?);
            let data = alloy::primitives::Bytes::from(unhex(&row.calldata)?);
            match pool.simulate_from(from, to, data).await {
                Ok(g) if row.gas_limit.is_some_and(|l| g <= l) => {}
                Ok(g) => {
                    let limit = row.gas_limit.unwrap_or(0);
                    return Ok((
                        InFlight::SimRefused,
                        Some(format!("needs {g} gas, above the signed gas limit {limit}")),
                    ));
                }
                Err(scaas_rpc::evm::SimError::Revert(reason)) => {
                    return Ok((InFlight::SimRefused, Some(reason)))
                }
                // review T26 B-6: no answer is no refusal
                Err(e) => return Err(super::sim(e)),
            }
        }
        let raw = unhex(raw)?;
        // ZAP-0060: the account and its nonce kept before anything leaves; nothing goes out where that is not written
        if row.tried.is_some() {
            let who = row.payer.as_ref().ok_or(SdkError::Internal)?;
            let (who, nonce) = (
                who.to_ascii_lowercase(),
                row.tx_nonce.ok_or(SdkError::Internal)?,
            );
            let mut noted = row.clone();
            noted.sent_by(who, nonce);
            if !state::put(sdk, &noted).await? {
                return Ok((InFlight::Signed, None));
            }
            row.tried = noted.tried;
        }
        // to every endpoint, known or not (ARCH-POS-0015: one may have dropped it); a known one is sent whatever they answer
        let sent = match pool.broadcast(&raw, Fanout::All).await? {
            BroadcastOutcome::Rejected { .. } if !known => InFlight::BroadcastRejected,
            _ => InFlight::Sent,
        };
        return Ok((sent, None));
    }
    if let Some(e) = pool_door::pool_entry(&row.kind, &row.entry) {
        let outcome = pool_door::post(sdk, row, e, chain_id).await?;
        return Ok(posted(&outcome));
    }
    let node = kept_gateways(sdk, &row.chain).await?;
    let outcome = if row.entry == "mtxExecuteTransfer" {
        // the transfer on ids: `POST /v1/ua-metatx` (owner 2026-11-18, ruling 6)
        let o = &row.op_json;
        let s = |k: &str| o.get(k).and_then(Value::as_str).map(String::from);
        let req = UaMetaTxReq {
            chain: chain_id,
            token: s("token").ok_or(SdkError::Internal)?,
            contract: s("contract"),
            struct_: s("struct"),
            m: o.get("m").cloned().unwrap_or_default(),
            auth: o.get("auth").cloned().unwrap_or_default(),
        };
        node.submit_ua_metatx(&req, Fanout::All).await?
    } else {
        node.submit_op(chain_id, &row.op_json, Fanout::All).await?
    };
    Ok(posted(&outcome))
}

/// The row's detail after a post to its gateways, and the reason of a gateway that refused where every one did.
fn posted(outcome: &SubmitOutcome) -> (InFlight, Option<String>) {
    match outcome {
        SubmitOutcome::Queued { .. } => (InFlight::Queued, None),
        // review T26 B-6 (CLI-RPC-0009): an unreachable gateway may not have it; every gateway refusing has given it up
        SubmitOutcome::NotQueued { outcomes }
            if outcomes
                .iter()
                .any(|(_, o)| matches!(o, scaas_rpc::node::NodeOutcome::Unreachable(_))) =>
        {
            (InFlight::Signed, None)
        }
        SubmitOutcome::NotQueued { outcomes } => (InFlight::GivenUpByEveryNode, refused(outcomes)),
    }
}
