// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The hidden deposit's step 1 as a prepared operation (PQZ anonymity L4 Task 27; PQP-0091, PQP-0114, contract spec §10): its step 2 is
//! priced and has a path before anything is proved; the debit to the pool's sink, its `PqzAuth` and the delivery are one call of
//! `scaas-ua`, the envelope around them is signed at `submit`. The app's next call after its landing is step 2's
//! (`pqz_anon_deposit_complete`): no loop here. PQZ != Zether. UNAUDITED.
use super::availability::Fit;
use super::deposit::{delivery_hash, lines, paths, Ways, STEP_TWO};
use super::door::Handle;
use super::gas::Entry;
use super::ops::{Class, Ends};
use super::price::{signature_len, Availability};
use super::public::{
    batch_of, finish, line, modes, paid, shown, ua_key, At, Built, Keep, Outgoing, Place,
};
use super::records::Kind;
use super::relay::said;
use crate::confidential::pool_shelf::{open_set, Scope};
use crate::confidential::pqz::{field as slot, holder, read};
use crate::confidential::pqz_debit::{binding_of, no_verdict, single_words};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::confidential::Confidential;
use crate::op::gas::{with_margin, Figure, GasFrom, GasSources};
use crate::op::quote::{payer_address, quote_inputs, self_relay};
use crate::op::{dec, evm, field, final_block, hex, unhex, KeyRef, Prepared, Source};
use crate::wallet::{put_envelope, Envelope};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::wallet::Expect;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const NAME: &str = "UAPqzPoolDepositHidden";
const STEP_ONE: &str = "mtxPoolDepositHidden";

/// `pqz_anon_deposit_hidden`: `amount` of the depositor's hidden balance into the pool.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqzAnonDepositHidden {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's own
    pub key: KeyRef,
    pub key_version: u64,
    pub chain: String,
    pub token: String,
    pub amount: String,
    /// none: a deposit for oneself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    /// the payee's terms the person confirmed; with a payee alone
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// the nonce batch of the depositor's UA; none: 0
    #[serde(default)]
    pub batch: Option<String>,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the native key that can send step 2 itself; it counts as a path only where its quote passes both caps
    #[serde(default)]
    pub payer: Option<KeyRef>,
    /// the app hands step 2 to a job-API submitter
    #[serde(default)]
    pub submitter: bool,
}

crate::text::name_only!(PqzAnonDepositHidden);

/// The payer's own quote of a step 2 at its budget, by the function that quotes it (CLI-SDK-0009): `GasAboveTxCap`, `FeeAboveCap`.
pub(super) async fn payer(
    sdk: &Sdk,
    c: &ChainProfile,
    chain: &str,
    key: &KeyRef,
    token: [u8; 20],
    (f, later): (&Fit, &Availability),
) -> Result<(), SdkError> {
    // a key a step 2's own quote refuses is no path (PQP-0091)
    payer_address(sdk, key)?;
    let q = quote_inputs(
        sdk,
        chain,
        crate::op::gas::NATIVE_EVM,
        vec![],
        Address::from(token),
    )
    .await?;
    let (regular, whole, bytes) = f.step_two_figure(sdk, c, later)?;
    let figure = Figure {
        gas: with_margin(whole),
        whole,
        regular,
        from: GasSources::both(GasFrom::Chain),
    };
    let data = vec![0; usize::try_from(bytes).map_err(|_| SdkError::Internal)?];
    let (to, fee) = (Address::from(token), "0".into());
    let (data, figure) = (data.into(), Some(figure));
    self_relay(
        sdk,
        chain,
        key,
        to,
        U256::ZERO,
        data,
        fee,
        true,
        figure,
        Some(&q),
    )
    .await?;
    Ok(())
}

async fn deposit(sdk: &Arc<Sdk>, r: PqzAnonDepositHidden) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = u64::try_from(dec(&json!(r.amount))?).map_err(|_| SdkError::Argument)?;
    let batch = batch_of(r.batch.as_ref())?;
    let (ua, own) = holder(sdk, &r.key, r.key_version)?;
    let (key, _, kind) = ua_key(sdk, &r.key).await?;
    let h = Handle::Spend(open_set(sdk, &r.seed)?.wallet.pqz_pool_spend(ua)?);
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;

    // step 2 first: whether it fits, then who takes it
    let f = Fit::of_deposit(sdk, &r.chain, at.token, Some(kind)).await?;
    super::ask::pathed(sdk, &r.chain, f.side.as_ref())?;
    let sig = signature_len(kind, false).ok_or(SdkError::Argument)?.0;
    let lean = sdk.lean(&r.chain);
    let later = f.step_two(sdk, &chain_profile, lean.as_deref(), &[sig], sdk.now())?;
    if matches!(later, Availability::Unavailable { .. }) {
        return Err(SdkError::AnonDepositUnavailable);
    }
    let own_way = match &r.payer {
        Some(k) => Some(payer(sdk, &chain_profile, &r.chain, k, at.token, (&f, &later)).await),
        None => None,
    };
    // no gateway is configured, or none answers for this chain: another path may be there
    let gateways = said(sdk, &r.chain, &at.token).await.unwrap_or_default();
    let ways = Ways {
        said: &gateways,
        submitter: r.submitter,
        payer: own_way.as_ref(),
    };
    paths(Class::StepTwo, STEP_TWO, &ways)?;

    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let request = paid(&at, &t, r.payee.as_ref(), r.confirmed.as_ref()).await?;
    let pk = own.1.pk();
    // OPL-0005: a debit of the account, held as one and before its words
    let place = (&at.token, "pqz");
    let held = crate::confidential::hold::debit(sdk, &r.chain, place, &ua, Some(batch)).await?;
    let w = read(
        sdk,
        &r.chain,
        &r.token,
        ua,
        r.key_version,
        &pk,
        false,
        Some(&[]),
    )
    .await?;
    let (reads, nonce) = at.reads(&r.key, &ua, batch).await?;
    let reads = reads
        .held_by(held.over(w.block))
        .with_quote(sdk, &r.chain, &r.key, at.token)
        .await?;
    // step 1 with both checks of its signer's key, no calldata yet: what is over here is over whatever its proof's length
    let own_step = (request.is_some(), w.auditor.is_some());
    f.step_one((sdk, &chain_profile), (0, kind), own_step, &later)?;
    // its own row and its step 2's: neither is proved for an item that could not take it
    super::public::room(sdk, 2).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let offchain = slot(&w.slot0, "pqzVerifyMode") == 1;
    let hash = slot(&w.slot0, "disclosureMode") == 1;
    let place = (at.chain_id, &at.chain_uid, &at.token);
    let binding = binding_of(place, ua, (batch, nonce), &r.envelope)?;
    let terms = json!({
        "pool": {"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)},
        "registry": hex(&w.registry), "depositor": hex(&ua), "amount": v,
        "fee": if offchain { w.verifier_fee } else { 0 }, "beneficiary": hex(&[0; 32]), "shieldIn": 0,
        "auditor": w.auditor.is_some(), "mode": if hash { "hash" } else { "bundle" },
        "verification": if offchain { json!({"offchain": {"verifierFee": w.verifier_fee}}) } else { json!("precompile") },
        "envelope": hex(&binding), "validUntilBlock": r.valid_until_block,
    });
    let m = modes(&t);
    let payee = match &request {
        Some(v) => Some(super::deposit::payee(&t.token, v, false)?),
        None => None,
    };
    let mut account = w.words;
    account.as_object_mut().and_then(|o| o.remove("forOp7"));
    let mut body = json!({
        "token": t.token.json(), "account": account, "terms": terms,
        "modes": {"creator": m.creator, "namedAsp": m.named_asp, "readsAgreed": m.reads_agreed},
        "shown": {"terms": terms, "lines": lines(&m, request.is_some(), true)}, "by": {"ua": 0},
    });
    if let Some(p) = payee {
        super::door::set(
            body.pointer_mut("/shown").ok_or(SdkError::Internal)?,
            "payee",
            p,
        )?;
    }
    for (k, x) in [
        ("payee", request.clone()),
        ("auditorKey", w.auditor.as_ref().map(|a| json!(hex(&a.2)))),
    ] {
        if let Some(x) = x {
            super::door::set(&mut body, k, x)?;
        }
    }
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // the proof off the runtime's own threads
    let out = sdk
        .heavy(move || {
            let signers = [key.signer()];
            let keys = PqzPoolHandles {
                signers: &signers,
                pqz: Some(&own.1),
                ..PqzPoolHandles::default()
            };
            h.call("poolDepositHidden", &body, &keys)
        })
        .await?;
    let s = |k: &str| out.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
    let (stmt, proof) = (unhex(s("stmt")?)?, s("proof")?);
    let sealed = match unhex(s("memo")?)? {
        m if m.is_empty() => "0x".into(),
        m => hex(m.get(16..).ok_or(SdkError::Internal)?),
    };
    let mut args = Map::new();
    for (k, x) in [
        (
            "p",
            json!(dec(out.get("p").ok_or(SdkError::Internal)?)?.to_string()),
        ),
        ("validUntilBlock", json!(r.valid_until_block.to_string())),
        ("shieldIn", json!("0")),
        ("fromUA", json!(hex(&ua))),
        ("keyVersion", json!(r.key_version.to_string())),
        ("toUA", json!(hex(&scaas_ua::pqz_pool_sink()))),
        ("beneficiaryUA", json!(hex(&[0; 32]))),
        ("ownTag", json!(s("ownTag")?)),
    ] {
        args.insert(k.into(), x);
    }
    single_words(&mut args, &stmt, w.auditor.is_some(), &sealed)?;
    let salt = args
        .get("salt")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let whole = unhex(s("commitment")?)?;
    let (w0, w1) = whole.split_at_checked(32).ok_or(SdkError::Internal)?;
    let commitment = json!({"w0": hex(w0), "w1": hex(w1)});
    let delivery = out.get("delivery").cloned().ok_or(SdkError::Internal)?;
    let kept = delivery_hash(&delivery)?;

    let mut message = Map::new();
    for (k, x) in [
        ("from", json!(hex(&ua))),
        ("args", json!(args)),
        ("commitment", commitment.clone()),
        ("delivery", delivery.clone()),
        ("proof", json!(proof)),
        ("accHint", json!("0x")),
    ] {
        message.insert(k.into(), x);
    }
    put_envelope(&mut message, &batch.to_string(), &r.envelope);
    message.insert("nonce".into(), json!(nonce.to_string()));
    let auth = out
        .pointer("/signature/ua")
        .cloned()
        .ok_or(SdkError::Internal)?;
    let mut extra = json!({"pqzAuth": auth, "pqzVerdict": no_verdict()});
    let verdict = match offchain {
        false => None,
        // a token whose step 2 fits has a signer its requests reach, so its own request carries its signature (OPL-0005 (b))
        true => {
            super::door::set(&mut extra, "pqz_fee", json!(w.verifier_fee.to_string()))?;
            let op = json!({"entry": STEP_ONE, "binding": hex(&binding),
                "args": {"t": args, "commitment": commitment, "delivery": delivery}});
            let of = (r.chain.as_str(), r.token.as_str());
            Some(super::ask::stored(of, op, (&stmt, proof), &ua))
        }
    };
    let keep = match (request, kept) {
        (Some(request), Some(d)) => Some(Keep {
            seed: r.seed.clone(),
            scope: Scope::Pool {
                chain_uid: at.chain_uid,
                ua,
                token: at.token,
            },
            choice: None,
            of: Some((
                Kind::Outgoing,
                Outgoing {
                    request,
                    value: v,
                    salt,
                    commitment: s("commitment")?.to_owned(),
                    delivery: hex(&d),
                },
            )),
        }),
        (None, None) => None,
        _ => return Err(SdkError::Internal),
    };
    let mut review = shown(
        &t,
        r.confirmed.as_ref(),
        "the depositor and the time, never the amount",
    );
    review.extend([
        field("request.amount", &r.amount, &r.amount, Source::Request),
        line("step2", "a second transaction nobody signs makes the note"),
    ]);
    if verdict.is_some() {
        review.push(line("commitment", "at-request"));
    }
    let for_other = keep.is_some();
    let entry = Entry::DepositHidden {
        delivery: Some(for_other),
    };
    let p = finish(Built {
        at: &at,
        name: NAME,
        class: Class::StepOne,
        args: extra,
        message: Value::Object(message),
        signer: r.key.clone(),
        kind,
        reads,
        review,
        ends: Ends::Shared,
        until: r.valid_until_block,
        from,
        entry,
        modes: t.modes(w.auditor.is_some()),
        place: Place::default(),
        verdict,
    })?;
    // the block and the cap over the calldata as it is; a verdict's bytes come with it at `submit`, whose quote holds them
    let bytes = crate::op::submit::unsigned(&p)?.calldata.len() as u64;
    f.step_one(
        (sdk, &chain_profile),
        (bytes, kind),
        (for_other, w.auditor.is_some()),
        &later,
    )?;
    let kept = keep.is_none_or(|k| p.t.pqz_keep.set(k).is_ok())
        && p.t
            .signs
            .set(("poolSignEnvelope", envelope(&p, &at, &stmt, s("digest")?)?))
            .is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// What the envelope's signature is asked with: the operation's own check, whole.
fn envelope(
    p: &Prepared,
    at: &At<'_>,
    stmt: &[u8],
    digest: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    let Expect::Op {
        op,
        message,
        max_fee,
        fee_recipient,
        relayer,
        now,
        max_window,
        ..
    } = &p.t.expect
    else {
        return Err(SdkError::Internal);
    };
    let domain =
        json!({"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)});
    let mut shown = json!({"op": op, "contract": hex(&at.token), "chainId": at.chain_id,
        "chainUid": hex(&at.chain_uid), "message": message, "maxFee": max_fee, "now": now, "maxWindow": max_window});
    for (k, a) in [("feeRecipient", fee_recipient), ("relayer", relayer)] {
        if let Some(a) = a {
            super::door::set(&mut shown, k, json!(hex(a)))?;
        }
    }
    super::door::bytes(
        &json!({"domain": domain, "stmt": hex(stmt), "message": message, "step1": {"shown": digest},
        "shown": shown, "by": {"ua": 0}}),
    )
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Confidential {
    /// Prepares step 1 of a hidden deposit into the PQZ pool for a request, a payee's UA alone or oneself (PQP-0091, PQP-0116). Once it
    /// landed the note is made by [`Self::pqz_anon_deposit_complete`]. Nothing is sent on a refusal, and nothing is proved or signed
    /// but on `AnonPayeeDepositUnfit`, `AnonBlockTooSmall` and `GasAboveTxCap`, which look at the call as it is assembled:
    /// `SignerPathUnconfigured` (an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for),
    /// `AnonDepositUnavailable` (its step 2 would not fit, could not be priced, or is an `OFFCHAIN` token's, which this build does not
    /// make yet), `SubmitPathNone` (nothing takes its step 2),
    /// `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, those of [`Self::pqz_anon_payee_terms`], and a debit's own.
    pub async fn pqz_anon_deposit_hidden(
        &self,
        req: PqzAnonDepositHidden,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { deposit(&sdk, req).await })
            .await
    }
}
