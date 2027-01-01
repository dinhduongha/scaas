// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The hidden deposit's step 1 as a prepared operation (PQZ anonymity L4 Task 27; PQP-0091, PQP-0114, contract spec §10): its step 2 is
//! priced and has a path before anything is proved; the debit to the pool's sink, its `PqzAuth` and the delivery are one call of
//! `scaas-ua`, the envelope around them is signed at `submit`. The app's next call after its landing is step 2's
//! (`pqz_anon_deposit_complete`): no loop here. PQZ != Zether. UNAUDITED.
use super::availability::Fit;
use super::cosign;
use super::custody::{self, custody_lines, PqzAnonCustodyAttestation};
use super::deposit::{delivery_hash, domain, lines, paths, Ways, STEP_TWO};
use super::door::{free, set, Handle, W};
use super::gas::Entry;
use super::ops::{Class, Ends};
use super::price::Availability;
use super::public::{
    batch_of, finish, line, may_propose, modes, outgoing, paid, payee_of, proposes, seal_keep,
    shown, ua_key, At, Built, By, Keep, Place, PqzAnonDelivery, Terms,
};
use super::relay::said;
use super::viewkey::PqzAnonViewKey;
use crate::confidential::pool_shelf::open_set;
use crate::confidential::pqz::{field as slot, read, OwnPk};
use crate::confidential::pqz_debit::{binding_of, no_verdict, payer_key, salt_of, single_words};
use crate::confidential::pqz_key::{self, AcceptPqzTokenKeyExposure, HolderKey};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::op::gas::{with_margin, Figure, GasFrom, GasSources};
use crate::op::pool_door::{linked, reviewed, ConfirmPayerLink, Way};
use crate::op::quote::{payer_address, quote_inputs, self_relay};
use crate::op::{
    dec, evm, field, final_block, hex, unhex, Key, KeyRef, Prepared, Reads, ReviewField, Source,
};
use crate::wallet::{put_envelope, Envelope};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz::{pqz_auth_message, AcceptTokenKeyExposure, NamedAuditor};
use scaas_ua::facade::pqz_pool::{pqz_key_hash, PqzPoolHandles};
use scaas_ua::wallet::{Expect, Signer};
use serde_json::{json, Map, Value};
use std::sync::Arc;

const NAME: &str = "UAPqzPoolDepositHidden";
const STEP_ONE: &str = "mtxPoolDepositHidden";

/// `pqz_anon_deposit_hidden`: `amount` of the depositor's hidden balance into the pool.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonDepositHidden {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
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
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: step 1 decrypts
    /// its balance under that key. Shown to the holder before; none: not given
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
    /// the user's own native account, a path only of the steps `own_steps` names
    #[serde(default)]
    pub payer: Option<KeyRef>,
    /// which of the deposit's two transactions the person chose `payer` to send, in place of a gateway (PQP-0093 "The own account"). Of
    /// step 2 it counts as a path only where its quote passes both caps, and sends it on a new choice in
    /// [`Confidential::pqz_anon_deposit_complete`]. None: `payer` is no path
    #[serde(default)]
    pub own_steps: Option<PqzAnonOwnSteps>,
    /// the confirmation that names that account, beside `own_steps`
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
    /// the app hands step 2 to a job-API submitter
    #[serde(default)]
    pub submitter: bool,
    /// of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_hidden_propose`])
    #[serde(default)]
    pub group: Option<PqzAnonGroupDepositHidden>,
    /// of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
    #[serde(default)]
    pub attestation: Option<PqzAnonCustodyAttestation>,
}

/// The transactions of a hidden deposit the user's own account sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonOwnSteps {
    One,
    Two,
    Both,
}

/// What a member's wallet made of its `msig`'s hidden deposit; the rest of the operation is the request's own.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonGroupDepositHidden {
    /// the nonce of the `msig` on the request's batch, decimal
    pub nonce: String,
    /// the debit's statement and its proof
    pub statement: String,
    pub proof: String,
    pub own_tag: String,
    /// the salt and the sealed memo; empty where the token's disclosure is by a bundle
    pub memo: String,
    /// `0x` + 128 hex
    pub commitment: String,
    pub delivery: PqzAnonDelivery,
}

crate::text::name_only!(PqzAnonDepositHidden, PqzAnonGroupDepositHidden);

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
        bytes,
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

/// The own account `r` chose for step 1 and for step 2, on the confirmation that names it, before anything is read. `Argument`: steps of
/// no account, or a step 1 of the own account whose envelope pays or binds a relayer.
fn sends(sdk: &Sdk, r: &PqzAnonDepositHidden) -> Result<[Option<Address>; 2], SdkError> {
    let own = match (&r.payer, r.own_steps) {
        (Some(k), Some(steps)) => Some((payer_address(sdk, k)?, steps)),
        (None, Some(_)) => return Err(SdkError::Argument),
        (_, None) => None,
    };
    linked(own.map(|o| o.0), r.own_link.as_ref())?;
    let to = |other| own.filter(|o| o.1 != other).map(|o| o.0);
    let of = [to(PqzAnonOwnSteps::Two), to(PqzAnonOwnSteps::One)];
    let e = &r.envelope;
    let pays = !dec(&json!(e.fee))?.is_zero() || e.relayer.is_some() || e.fee_recipient.is_some();
    match of[0].is_some() && pays {
        true => Err(SdkError::Argument),
        false => Ok(of),
    }
}

/// What a hidden deposit's reads give, before anything is proved or a key is asked.
struct Ready<'a> {
    at: At<'a>,
    by: By,
    amount: u64,
    batch: U256,
    nonce: U256,
    fit: Fit,
    later: Availability,
    from: super::facts::From,
    t: Terms,
    request: Option<Value>,
    /// the request's terms as the row shows them
    payee: Option<Value>,
    /// the depositor's account as the prover takes it
    account: Value,
    /// the auditor's key as the token's class has the prover take it: its name in the body, and its value
    auditor: Option<(&'static str, Value)>,
    verifier_fee: u64,
    offchain: bool,
    binding: W,
    /// the debit's terms, as built and as shown
    terms: Value,
    reads: Reads,
    /// the holder's, of the exposure of the key that decrypts
    accept: Option<AcceptTokenKeyExposure>,
    /// what the depositor's account adds to its row
    parts: [(&'static str, u64); 5],
    /// the own account of step 1 and of step 2, where the person chose it
    sends: [Option<Address>; 2],
}

/// The reads of the deposit `r` of `by`, and its PQZ key of the version the request names and of the class the token reads: `own` gives
/// its bytes and what holds it once the token's own words are known and what they ask of the holder was given, before a word of it.
async fn ready<'a, K>(
    at: At<'a>,
    r: &PqzAnonDepositHidden,
    by: By,
    own: impl FnOnce(&Terms) -> Result<(OwnPk, K), SdkError>,
) -> Result<(Ready<'a>, K), SdkError> {
    let sdk = at.sdk;
    let v = u64::try_from(dec(&json!(r.amount))?).map_err(|_| SdkError::Argument)?;
    let batch = batch_of(r.batch.as_ref())?;
    let ua = by.ua;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let [one, two] = sends(sdk, r)?;
    if one.is_none() && sdk.chain(&r.chain)?.gateways.is_none() {
        return Err(SdkError::SubmitPathNone);
    }

    // step 2 first: whether it fits, then who takes it
    let f = Fit::of_deposit(sdk, &r.chain, at.token, Some(&by)).await?;
    super::ask::pathed(sdk, &r.chain, f.side.as_ref())?;
    let sigs = by.lens().ok_or(SdkError::Argument)?;
    let lean = sdk.lean(&r.chain);
    let later = f.step_two(sdk, &chain_profile, lean.as_deref(), &sigs, sdk.now())?;
    if matches!(later, Availability::Unavailable { .. }) {
        return Err(SdkError::AnonDepositUnavailable);
    }
    let own_way = match r.payer.as_ref().filter(|_| two.is_some()) {
        Some(k) => Some(payer(sdk, &chain_profile, &r.chain, k, at.token, (&f, &later)).await),
        None => None,
    };
    // no gateway is configured, or none answers for this chain: another path may be there; the own account's asks none
    let gateways = match two {
        Some(_) => vec![],
        None => said(sdk, &r.chain, &at.token).await.unwrap_or_default(),
    };
    let ways = Ways {
        said: &gateways,
        submitter: r.submitter,
        payer: own_way.as_ref(),
    };
    paths(Class::StepTwo, STEP_TWO, &ways)?;

    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let accept = r.accept_token_key_exposure.as_ref();
    let accept = pqz_key::accepted(&t.space, (&at.chain_uid, &at.token), accept)?;
    let (pk, own) = own(&t)?;
    let request = paid(&at, &t, r.payee.as_ref(), r.confirmed.as_ref()).await?;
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
        .await?
        .checked(f.check((sdk, &chain_profile))?)?;
    let mut reads = match one {
        Some(a) => reads.by(Way::Own(a)),
        None => reads,
    };
    // step 1 with both checks of its signer, no calldata yet: what is over here is over whatever its proof's length
    let own_step = (request.is_some(), w.auditor.is_some());
    // its row holds the word of its auditor's record and the memo of a compact token already
    let parts = w.gas_parts(false);
    f.step_one((sdk, &chain_profile), (0, &by), own_step, &parts, &later)?;
    let entry = Entry::DepositHidden {
        delivery: Some(own_step.0),
    };
    let variant = entry.variant(&t.modes(own_step.1));
    let shape = json!({"mode": r.envelope.mode, "fee": r.envelope.fee});
    let of = (NAME, "pqz", false);
    reads.debits(sdk, &r.chain, of, Some(&variant), &shape, &parts)?;
    // its own row and its step 2's: neither is proved for an item that could not take it
    super::public::room(sdk, 2).await?;
    let offchain = slot(&w.slot0, "pqzVerifyMode") == 1;
    let hash = slot(&w.slot0, "disclosureMode") == 1;
    let place = (at.chain_id, &at.chain_uid, &at.token);
    let binding = binding_of(place, ua, (batch, nonce), &r.envelope)?;
    let terms = json!({
        "pool": domain(&t.token, at.chain_id),
        "registry": hex(&w.registry), "depositor": hex(&ua), "amount": v,
        "fee": if offchain { w.verifier_fee } else { 0 }, "beneficiary": hex(&[0; 32]), "shieldIn": 0,
        "auditor": w.auditor.is_some(), "mode": if hash { "hash" } else { "bundle" },
        "verification": if offchain { json!({"offchain": {"verifierFee": w.verifier_fee}}) } else { json!("precompile") },
        "envelope": hex(&binding), "validUntilBlock": r.valid_until_block,
    });
    let payee = match &request {
        Some(v) => Some(super::deposit::payee(&t.token, v, false)?),
        None => None,
    };
    let mut account = w.words;
    account.as_object_mut().and_then(|o| o.remove("forOp7"));
    for k in ["pqzOwnKey", "pqzOpening"] {
        set(&mut account, k, slot(&w.slot0, k).into())?;
    }
    let auditor = match (&w.readers, w.auditor) {
        (Some((_, a)), _) => match a {
            Some(a) => Some(("auditor", reader(a, t.space.number())?)),
            None => None,
        },
        (None, a) => a.map(|a| ("auditorKey", json!(hex(&a.2)))),
    };
    let ready = Ready {
        at,
        by,
        amount: v,
        batch,
        nonce,
        fit: f,
        later,
        from,
        t,
        request,
        payee,
        account,
        auditor,
        verifier_fee: w.verifier_fee,
        offchain,
        binding,
        terms,
        reads,
        accept,
        parts,
        sends: [one, two],
    };
    Ok((ready, own))
}

/// The reader `a` of a debit's words with its registry record at the token's scope, as a pool's proof names a reader.
fn reader(a: &Value, scope: u8) -> Result<Value, SdkError> {
    let of = |k: &str| a.get(k).cloned().ok_or(SdkError::Internal);
    let bytes = |k: &str| unhex(of(k)?.as_str().ok_or(SdkError::Internal)?);
    let version = of("version")?.as_u64().ok_or(SdkError::Internal)?;
    Ok(
        json!({"ua": of("ua")?, "pqzKey": of("pqzKey")?, "openKem": of("openKem")?,
        "record": {"scope": scope, "version": version.to_string(), "pqzKeyHash": hex(&pqz_key_hash(&bytes("pqzKey")?)?),
            "openKemHash": hex(&scaas_ua::keccak256(&bytes("openKem")?))}}),
    )
}

impl Ready<'_> {
    /// The rows a signer is shown beside the terms, `more` after the deposit's own.
    fn shown(&self, more: Vec<Value>) -> Result<Value, SdkError> {
        let own = lines(&modes(&self.t), self.request.is_some(), true);
        let rows: Vec<Value> = own.into_iter().map(Value::from).chain(more).collect();
        let mut v = json!({"terms": self.terms, "lines": rows});
        if let Some(p) = &self.payee {
            set(&mut v, "payee", p.clone())?;
        }
        Ok(v)
    }

    fn modes(&self) -> Value {
        let m = modes(&self.t);
        json!({"creator": m.creator, "namedAsp": m.named_asp, "readsAgreed": m.reads_agreed})
    }
}

/// The debit proved, with the pool's own half of the step 1: from the prover, or from the member's wallet that ran it.
struct Out {
    stmt: Vec<u8>,
    proof: String,
    p: String,
    own_tag: String,
    memo: String,
    commitment: String,
    delivery: Value,
    /// on a token with the opening, the auditor's (empty without one)
    opening: Option<Value>,
    /// the debit's own signature
    auth: Value,
}

/// The key of a group's debit as this device can hold one: the registry's, which a `PRECOMPILE` token reads. `PqzOpeningUnsupported`,
/// `PqzKeyMismatch`: a token that reads another.
fn of_group(t: &Terms) -> Result<(), SdkError> {
    match (t.space.scope, t.opening) {
        (None, false) => Ok(()),
        (_, true) => Err(SdkError::PqzOpeningUnsupported),
        _ => Err(scaas_ua::wallet::Error::PqzKeyMismatch.into()),
    }
}

/// The proof of `y` under the PQZ key `own`, sealed by the pool handle `h` and signed by `key`; without one, for an `msig`'s members
/// to sign: the row then names the vault entry the note's recovery needs. The digest signed comes beside it.
async fn prove(
    sdk: &Sdk,
    y: &Ready<'_>,
    r: &PqzAnonDepositHidden,
    (h, own): (Handle, HolderKey),
    key: Option<Key>,
) -> Result<(Out, String), SdkError> {
    let more = match key {
        Some(_) => vec![],
        None => vec![entry(r.key_version, &own.key().pk())?],
    };
    let mut body = json!({
        "token": y.t.token.json(), "account": y.account, "terms": y.terms, "modes": y.modes(),
        "shown": y.shown(more)?,
    });
    for (k, x) in [
        ("payee", y.request.clone()),
        ("by", key.as_ref().map(|_| json!({"ua": 0}))),
        (
            "acceptTokenKeyExposure",
            y.accept.as_ref().map(pqz_key::named),
        ),
    ] {
        if let Some(x) = x {
            set(&mut body, k, x)?;
        }
    }
    if let Some((k, x)) = &y.auditor {
        set(&mut body, k, x.clone())?;
    }
    // the proof off the runtime's own threads
    let out = sdk
        .heavy(move || {
            let signers: Vec<&dyn Signer> = key.iter().map(Key::signer).collect();
            let keys = PqzPoolHandles {
                signers: &signers,
                pqz: Some(own.key()),
                ..PqzPoolHandles::default()
            };
            h.call("poolDepositHidden", &body, &keys)
        })
        .await?;
    let s = |k: &str| {
        let v = out.get(k).and_then(Value::as_str);
        v.map(str::to_owned).ok_or(SdkError::Internal)
    };
    Ok((
        Out {
            stmt: unhex(&s("stmt")?)?,
            proof: s("proof")?,
            p: dec(out.get("p").ok_or(SdkError::Internal)?)?.to_string(),
            own_tag: s("ownTag")?,
            memo: s("memo")?,
            commitment: s("commitment")?,
            delivery: out.get("delivery").cloned().ok_or(SdkError::Internal)?,
            opening: out.get("openingAuditor").filter(|_| y.t.opening).cloned(),
            auth: out.pointer("/signature/ua").cloned().unwrap_or_default(),
        },
        s("digest")?,
    ))
}

/// The row's vault entry of the key `pk`, version `version`.
fn entry(version: u64, pk: &[u8]) -> Result<Value, SdkError> {
    let hash = hex(&pqz_key_hash(pk)?);
    Ok(json!({"vaultEntry": {"keyVersion": version, "pqzKeyHash": hash}}))
}

/// What the wallet of `r.seed` keeps of the deposit `o`.
fn keeping(y: &Ready<'_>, r: &PqzAnonDepositHidden, o: &Out) -> Result<Option<Keep>, SdkError> {
    let of = (
        salt_of(&o.stmt)?,
        o.commitment.clone(),
        delivery_hash(&o.delivery)?,
    );
    outgoing(&y.at, (&r.seed, y.by.ua), y.request.clone(), y.amount, of)
}

/// The step 1 of `o` as a prepared operation, and what its envelope's signature is asked with; `more`: the review's lines of a
/// group's. `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, `GasAboveTxCap`: the call as it is assembled does not fit.
fn assemble(
    y: Ready<'_>,
    r: &PqzAnonDepositHidden,
    o: Out,
    more: Vec<ReviewField>,
) -> Result<(Arc<Prepared>, Value), SdkError> {
    let sdk = y.at.sdk;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let audited = y.auditor.is_some();
    let sealed = match unhex(&o.memo)? {
        m if m.is_empty() => "0x".into(),
        m => hex(m.get(16..).ok_or(SdkError::Argument)?),
    };
    let mut args = Map::new();
    for (k, x) in [
        ("p", json!(o.p)),
        ("validUntilBlock", json!(r.valid_until_block.to_string())),
        ("shieldIn", json!("0")),
        ("fromUA", json!(hex(&y.by.ua))),
        ("keyVersion", json!(r.key_version.to_string())),
        ("toUA", json!(hex(&scaas_ua::pqz_pool_sink()))),
        ("beneficiaryUA", json!(hex(&[0; 32]))),
        ("ownTag", json!(o.own_tag)),
    ] {
        args.insert(k.into(), x);
    }
    single_words(&mut args, &o.stmt, audited, &sealed, o.opening)?;
    let commitment = super::public::pair(&o.commitment)?;
    let for_other = delivery_hash(&o.delivery)?.is_some();

    let mut message = Map::new();
    for (k, x) in [
        ("from", json!(hex(&y.by.ua))),
        ("args", json!(args)),
        ("commitment", commitment.clone()),
        ("delivery", o.delivery.clone()),
        ("proof", json!(o.proof)),
        ("accHint", json!("0x")),
    ] {
        message.insert(k.into(), x);
    }
    put_envelope(&mut message, &y.batch.to_string(), &r.envelope);
    message.insert("nonce".into(), json!(y.nonce.to_string()));
    let mut extra = json!({"pqzAuth": o.auth, "pqzVerdict": no_verdict()});
    let verdict = match y.offchain {
        false => None,
        // a token whose step 2 fits has a signer its requests reach, so its own request carries its signature (OPL-0005 (b))
        true => {
            set(&mut extra, "pqz_fee", json!(y.verifier_fee.to_string()))?;
            let op = json!({"entry": STEP_ONE, "binding": hex(&y.binding),
                "args": {"t": args, "commitment": commitment, "delivery": o.delivery}});
            let of = (r.chain.as_str(), r.token.as_str());
            Some(super::ask::stored(of, op, (&o.stmt, &o.proof), &y.by.ua)?)
        }
    };
    let mut review = shown(
        &y.t,
        r.confirmed.as_ref(),
        "the depositor and the time, never the amount",
    );
    review.extend([
        field("request.amount", &r.amount, &r.amount, Source::Request),
        line("step2", "a second transaction nobody signs makes the note"),
    ]);
    if let Some(a) = &y.accept {
        review.push(pqz_key::shown(a));
    }
    if let Some(a) = y.sends[0] {
        review.extend(Way::Own(a).lines(
            "this account sends step 1: the chain shows it beside the depositor and this deposit for good",
        ));
    }
    if let Some(a) = y.sends[1] {
        let v = format!(
            "{a} is to send step 2, chosen again then: the chain shows it beside that deposit, and so its depositor, for good"
        );
        review.push(line("own-account.step2", &v));
    }
    review.extend(more);
    let p = finish(Built {
        at: &y.at,
        name: NAME,
        class: Class::StepOne,
        args: extra,
        message: Value::Object(message),
        signer: r.key.clone(),
        kind: y.by.kind,
        reads: y.reads.sealed(y.t.opening),
        hash_carry: y.t.hash_carry,
        review,
        ends: Ends::Shared,
        until: r.valid_until_block,
        from: y.from,
        entry: Entry::DepositHidden {
            delivery: Some(for_other),
        },
        modes: y.t.modes(audited),
        place: Place::default(),
        verdict,
    })?;
    if y.accept.is_some() {
        let _ = p.t.exposed.set(());
    }
    // the block and the cap over the calldata as it is, with its signer's checks; a verdict's bytes come with it at
    // `submit`, whose quote holds them
    let bytes = crate::op::submit::unsigned(&p)?.calldata.len() as u64;
    let of = (for_other, audited);
    let (tx, later) = ((bytes, &y.by), &y.later);
    y.fit
        .step_one((sdk, &chain_profile), tx, of, &y.parts, later)?;
    let e = envelope(&p, domain(&y.t.token, y.at.chain_id), &o.stmt)?;
    Ok((p, e))
}

async fn deposit(sdk: &Arc<Sdk>, r: PqzAnonDepositHidden) -> Result<Arc<Prepared>, SdkError> {
    sends(sdk, &r)?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let mut by = ua_key(sdk, &r.chain, &r.key).await?;
    let Some(key) = by.key.take() else {
        return deposit_group(at, &r, by).await;
    };
    if r.group.is_some() || r.attestation.is_some() {
        return Err(SdkError::Argument);
    }
    let h = Handle::Spend(open_set(sdk, &r.seed)?.wallet.pqz_pool_spend(by.ua)?);
    let own = |t: &Terms| {
        let at = (&t.token.pool.0, &t.token.pool.1);
        let (_, k) = HolderKey::open(sdk, (&r.key, r.key_version), &t.space, at)?;
        Ok((k.own_pk(), k))
    };
    let (y, own) = ready(at, &r, by, own).await?;
    // --- no read from here (CLI-SDK-0010) ---
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (o, digest) = prove(sdk, &y, &r, (h, own), Some(key)).await?;
    if o.auth.is_null() {
        return Err(SdkError::Internal);
    }
    let keep = keeping(&y, &r, &o)?;
    let (p, mut e) = assemble(y, &r, o, vec![])?;
    set(&mut e, "step1", json!({"shown": digest}))?;
    set(&mut e, "by", json!({"ua": 0}))?;
    let kept = keep.is_none_or(|k| p.t.pqz_keep.set(k).is_ok())
        && p.t
            .signs
            .set(("poolSignEnvelope", super::door::bytes(&e)?))
            .is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// The PQZ key of version `version` of the `msig` `ua` in the open set `seed`. `Argument`: that wallet was not given it (its members
/// hold it by the group's sealed seed backup).
fn held(sdk: &Sdk, seed: &str, ua: &W, version: u64) -> Result<HolderKey, SdkError> {
    let s = open_set(sdk, seed)?;
    let all = s.wallet.manifest().pqz_held;
    // a key of an opening record is another key's, never the account's (MOK-0003)
    let of = |e: &&scaas_ua::wallet::PqzHeldEntry| {
        e.ua == *ua && e.version == version && e.opening.is_none()
    };
    let hash = all.iter().find(of).ok_or(SdkError::Argument)?.pqz_key_hash;
    let k = s.wallet.pqz_held_key(&hash)?;
    Ok(HolderKey::registry(s, k))
}

async fn propose(
    sdk: &Arc<Sdk>,
    r: PqzAnonDepositHidden,
) -> Result<PqzAnonGroupDepositHidden, SdkError> {
    proposes(&r.key, r.group.is_some() || r.attestation.is_some())?;
    sends(sdk, &r)?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let by = ua_key(sdk, &r.chain, &r.key).await?;
    let own = held(sdk, &r.seed, &by.ua, r.key_version)?;
    let h = Handle::Spend(open_set(sdk, &r.seed)?.wallet.pqz_pool_spend(by.ua)?);
    let (y, own) = ready(at, &r, by, |t| {
        of_group(t)?;
        Ok((own.own_pk(), own))
    })
    .await?;
    // --- no read from here (CLI-SDK-0010) ---
    let (o, _) = prove(sdk, &y, &r, (h, own), None).await?;
    // any member may land it from here on, with this device away
    if let Some(k) = keeping(&y, &r, &o)? {
        seal_keep(sdk, &k, "").await?;
    }
    Ok(PqzAnonGroupDepositHidden {
        nonce: y.nonce.to_string(),
        statement: hex(&o.stmt),
        proof: o.proof,
        own_tag: o.own_tag,
        memo: o.memo,
        commitment: o.commitment,
        delivery: serde_json::from_value(o.delivery).map_err(|_| SdkError::Internal)?,
    })
}

/// The debit's `PqzAuth` message, as its statement and its proof give it.
fn auth_of(g: &PqzAnonGroupDepositHidden) -> Result<Value, SdkError> {
    let (stmt, proof) = (low(&g.statement)?, low(&g.proof)?);
    Ok(pqz_auth_message(
        1,
        &stmt,
        &proof,
        &NamedAuditor::default(),
    )?)
}

fn low(s: &str) -> Result<Vec<u8>, SdkError> {
    unhex(&s.to_ascii_lowercase())
}

/// The deposit `g` as an attestation holds it (role 1): what each member signs, by its named fields.
pub(super) fn recorded(g: &PqzAnonGroupDepositHidden) -> Result<Value, SdkError> {
    let memo = scaas_ua::keccak256(&[low(&g.memo)?, low(&g.own_tag)?].concat());
    Ok(
        json!({"hidden": {"auth": auth_of(g)?, "opMemoHash": hex(&memo),
        "commitment": g.commitment.to_ascii_lowercase(), "delivery": g.delivery}}),
    )
}

/// The amount this wallet recovers from the group's step 1 `stmt`, where it holds the group's PQZ key; `None`: it does not, and the
/// amount is the building member's word (CLI-SGN-0089). Nothing is decrypted, and nothing of the answer leaves this device.
fn amount_of(own: Option<&HolderKey>, stmt: &[u8]) -> Result<Option<u64>, SdkError> {
    let Some(k) = own else {
        return Ok(None);
    };
    let keys = PqzPoolHandles {
        pqz: Some(k.key()),
        ..PqzPoolHandles::default()
    };
    let v = free(
        "poolHiddenDepositAmount",
        &json!({"stmt": hex(stmt)}),
        &keys,
    )?;
    let v = dec(v.get("amount").ok_or(SdkError::Internal)?)?;
    Ok(Some(v.try_into().map_err(|_| SdkError::Internal)?))
}

/// An `msig`'s step 1 that a member's wallet proved, prepared for the members' signatures: its attestation is checked here and again
/// before a slot signs, every word it can rebuild is this device's own, and nothing is proved or decrypted.
async fn deposit_group(
    at: At<'_>,
    r: &PqzAnonDepositHidden,
    by: By,
) -> Result<Arc<Prepared>, SdkError> {
    let (Some(g), Some(a)) = (&r.group, &r.attestation) else {
        return Err(SdkError::Argument);
    };
    let sdk = at.sdk;
    let ua = by.ua;
    let stmt = low(&g.statement)?;
    let (pk, auth, record) = (payer_key(&stmt)?, auth_of(g)?, recorded(g)?);
    let delivery = serde_json::to_value(&g.delivery).map_err(|_| SdkError::Internal)?;
    if delivery_hash(&delivery)?.is_some() != r.payee.is_some() {
        return Err(SdkError::Argument);
    }
    let own = OwnPk {
        pk: pk.clone(),
        open_kem: vec![],
    };
    let (y, ()) = ready(at, r, by, |t| Ok((own, of_group(t)?))).await?;
    let (to, domain) = (
        payee_of(r.confirmed.as_ref())?,
        domain(&y.t.token, y.at.chain_id),
    );
    let asked = custody::Asked::Deposit {
        domain: &domain,
        record: &record,
        payee: to.as_ref(),
        lineage: !y.t.creator,
    };
    let c = custody::verified(sdk, &r.chain, ua, &asked, a).await?;
    // --- no read from here (CLI-SDK-0010) ---
    // another operation of the group took the nonce or debited the account: this deposit can no longer land
    let word = y.account.get("sendCounterWord").and_then(Value::as_str);
    let word = unhex(word.ok_or(SdkError::Internal)?)?;
    let now = word.last_chunk::<8>().map(|b| u64::from_be_bytes(*b));
    let made = dec(auth.get("sendCounter").ok_or(SdkError::Internal)?)?;
    if dec(&json!(g.nonce))? != y.nonce || now.map(U256::from) != Some(made) {
        return Err(SdkError::PreparedStale);
    }
    let own = held(sdk, &r.seed, &ua, r.key_version).ok();
    let read = amount_of(own.as_ref(), &stmt)?;
    if read.is_some_and(|v| v != y.amount) {
        return Err(SdkError::Argument);
    }
    let member = c.member.clone().ok_or(SdkError::Internal)?;
    let rows = vec![
        entry(r.key_version, &pk)?,
        // checked where the slot's own wallet holds the key (`cosign`)
        json!({"amount": {"amount": y.amount, "checked": false}}),
        json!("verificationStated"),
        json!({"attested": {"member": member, "payeeSpends": to.is_some()}}),
    ];
    let sign = json!({"stmt": hex(&stmt), "proof": g.proof, "keyVersion": r.key_version, "modes": y.modes(),
        "shown": y.shown(rows)?});
    let mut more = custody_lines(&c);
    more.push(line(
        "recovery",
        "until step 2 lands, the building member's mnemonic does not recover this deposit alone: it needs the vault or backup entry of the msig's PQZ key of this version too",
    ));
    more.push(line(
        "amount",
        match read {
            Some(_) => "checked on this device with the msig's PQZ key",
            None => "the building member's word: this device does not hold the msig's PQZ key",
        },
    ));
    more.push(line(
        "verification",
        "the token's verification and its verifier fee are the building member's word",
    ));
    let none = json!({"keyData": "0x", "signature": "0x", "members": []});
    let o = Out {
        p: dec(auth.get("p").ok_or(SdkError::Internal)?)?.to_string(),
        stmt,
        proof: g.proof.clone(),
        own_tag: g.own_tag.clone(),
        memo: g.memo.clone(),
        commitment: g.commitment.clone(),
        delivery,
        opening: None,
        auth: none,
    };
    let (p, e) = assemble(y, r, o, more)?;
    let body = json!({"auth": auth, "sign": sign, "envelope": e, "custody": custody::of(&ua, &asked, a)?,
        "held": hex(&pqz_key_hash(&pk)?)});
    let kept = p.t.signs.set((cosign::HIDDEN, super::door::bytes(&body)?));
    kept.map_err(|_| SdkError::Internal)?;
    Ok(p)
}

/// What the envelope's signature is asked with, but for the step 1 it holds and its signer: the operation's own check, whole.
fn envelope(p: &Prepared, domain: Value, stmt: &[u8]) -> Result<Value, SdkError> {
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
    let mut shown = domain.clone();
    for (k, v) in [
        ("op", json!(op)),
        ("message", message.clone()),
        ("maxFee", json!(max_fee)),
        ("now", json!(now)),
        ("maxWindow", json!(max_window)),
        ("feeRecipient", json!(fee_recipient.map(|a| hex(&a)))),
        ("relayer", json!(relayer.map(|a| hex(&a)))),
    ] {
        if !v.is_null() {
            set(&mut shown, k, v)?;
        }
    }
    Ok(json!({"domain": domain, "stmt": hex(stmt), "message": message, "shown": shown}))
}

impl super::super::Confidential {
    /// Prepares step 1 of a hidden deposit into the PQZ pool for a request, a payee's UA alone or oneself (PQP-0091, PQP-0116). Once it
    /// landed the note is made by [`Self::pqz_anon_deposit_complete`]. Nothing is sent on a refusal, and nothing is proved or signed
    /// but on `AnonPayeeDepositUnfit`, `AnonBlockTooSmall` and `GasAboveTxCap`, which look at the call as it is assembled:
    /// `SignerPathUnconfigured` (an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for),
    /// `AnonDepositUnavailable` (its step 2 would not fit, or could not be priced), `TokenKeyExposureNotAccepted` (a token whose verifier can recover the depositor's key of it, without the holder's word
    /// on this token and chain: none of the holder's words read), `SubmitPathNone` (nothing takes its step 1 or its step 2: no gateway, and no own account
    /// chosen for it by `own_steps`), `ConfirmationMissing` (`own_link` does not name that account: nothing read),
    /// `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, those of [`Self::pqz_anon_payee_terms`], and a debit's own. An `msig`'s, each of its
    /// members preparing the same step 1 that one of them proved: `UAPqzHolder`: it may hold no PQZ key as it stands;
    /// `CustodyAttestationRefused`; `PreparedStale`: its nonce or its account moved past the build's; `Argument`: without what the
    /// building member made and attested, or an amount this wallet, holding the `msig`'s PQZ key, finds another. Its slots sign the debit
    /// and the envelope by [`crate::op::Op::member_sign`] or at `submit`, each over the attestation checked again; `PreparedStale` there
    /// too, nothing sent, where its structure changed after a member signed.
    pub async fn pqz_anon_deposit_hidden(
        &self,
        req: PqzAnonDepositHidden,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, deposit(&sdk, req).await?).await })
            .await
    }

    /// Proves the step 1 of an `msig`'s hidden deposit on this member's wallet (PQP-0090), for its members to sign: `req.key` the
    /// `msig`'s, `req.group` and `req.attestation` absent, `req.seed` a wallet that holds the `msig`'s PQZ key of that version. Nothing
    /// is signed or sent. What a payment needs later is sealed into this wallet's store first. Then this member attests the deposit
    /// ([`Self::pqz_anon_custody_attest`]), and every member, this one too, prepares it with [`Self::pqz_anon_deposit_hidden`] over the same
    /// fields, this answer and the attestation. `ConfirmationMissing`, before any read, until the person was told (`told`) that this
    /// wallet's seed alone holds and recovers the note's opening and alone spends a deposit for the `msig` itself. `AnonTierRefused`: on a
    /// view key `from`; `UAPqzHolder`; `Argument`: a key that is no `msig`'s, a wallet without its PQZ key; the reads' refusals of
    /// [`Self::pqz_anon_deposit_hidden`].
    pub async fn pqz_anon_deposit_hidden_propose(
        &self,
        req: PqzAnonDepositHidden,
        told: bool,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<PqzAnonGroupDepositHidden, SdkError> {
        may_propose(told, from.as_ref())?;
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { propose(&sdk, req).await })
            .await
    }
}
