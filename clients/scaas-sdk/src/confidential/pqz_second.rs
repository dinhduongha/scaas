// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The second auditor C of a PQZ payment, on the payer's side (spec 2026-12-27-second-auditor: SAU-0004, SAU-0005, SAU-0022, SAU-0027,
//! SAU-0040, SAU-0070): the option a payment takes, what the payer is told before anything is proven, and the transfer with C. The
//! taxed payment is `pqz_tax.rs`, the pool's payouts `pqz_pool/second.rs`.
//!
//! The SDK never names a second auditor by itself: not from the token's list, not from an assignment, not from a payment before.
//! UNAUDITED.
use super::pqz::{field as word_field, hash_carry, read};
use super::pqz_debit::{binding_of, drawn, no_verdict, owing, PqzTransferMulti};
use super::pqz_key::{Opens, Statement};
use super::pqz_tax::{num, plain_debit, w32};
use super::second_shared::{self as shared, own, paid, visible_fee, Named};
use super::tax_read::{build_read, Ask, Kept};
use crate::op::rebuild::{self, attempt, payment_words, reopened, Owed};
use crate::op::{addr20, dec, evm, field, hex, state, Draft, Op, Prepared, ReviewField, Source};
use crate::tax::fit::{pad, PayeesOverCap};
use crate::wallet::put_envelope;
use crate::{Sdk, SdkError};
use alloy::primitives::U256;
use scaas_ua::facade::pqz::lengths::MAX_PROOF_PQZL;
use scaas_ua::facade::pqz::{
    bind_mode, pqz_set, Mode, SecondTransfer, TokenKeyClass, Verification, V_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;

type W = [u8; 32];

/// A second auditor the payer names on one payment (SAU-0070): it reads that payment beside the token's own auditor, and its UA is
/// public on the payment for good.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditor {
    pub ua: String,
    /// the commitment to the payment's reference (`metaPayId`, `0x` + 64 hex), public on the chain; `None`: 0, no reference. A taxed
    /// payment takes none here: its own reference is the one
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub pay_id: Option<String>,
    /// the word of the review ([`PqzSecondReview`]) the person confirmed. A review takes none; a payment without it is
    /// `ConfirmationMissing`
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub confirm: Option<String>,
}

// CLI-SDK-0002: a log line does not say whom a payment names, nor its reference; nor the word of a review, a hash without a salt over
// the hidden amounts, from which they can be guessed
crate::text::name_only!(PqzSecondAuditor, PqzSecondReview);

/// What a payment with a second auditor will do, for the person to see before anything is proven.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondReview {
    /// the payment, the token's auditor, and every statement on the second one (`secondAuditor.…`)
    pub fields: Vec<ReviewField>,
    /// what [`PqzSecondAuditor::confirm`] takes once the person has seen all of it
    pub confirm: String,
}

impl PqzSecondAuditor {
    /// The option of a payment to build (`review`: of one to show).
    pub(super) fn named(&self, review: bool) -> Result<Named, SdkError> {
        let of = (&*self.ua, self.pay_id.as_deref(), self.confirm.as_ref());
        shared::named(of, review)
    }
}

/// The line of the record mode a payment from a balance is made in (`commit`: by the hash of its ciphertexts), which the caller or the
/// token chose: the word of the one does not build the other.
pub(super) fn record_mode(commit: bool) -> ReviewField {
    let v = match commit {
        true => "compact: the record is the hash of the payment's ciphertexts, which the contract's state keeps",
        false => "inline: the record is the payment's ciphertexts themselves",
    };
    own("payment.recordMode", v.into())
}

/// The review of `fields`; of a payment to build, `ConfirmationMissing` unless it is the one confirmed.
pub(super) fn reviewed(n: &Named, fields: &[ReviewField]) -> Result<PqzSecondReview, SdkError> {
    Ok(PqzSecondReview {
        confirm: n.word(fields)?,
        fields: fields.to_vec(),
    })
}

/// `PoolReleaseUnsupported`: a payment with C on a token whose verdicts are its verifier's (`offchain`). The one place that refuses
/// it: the request of a verdict of an entry with C has no form in `scaas-ua`'s request map yet. Whoever adds it takes this call away
/// with the payments' own request, and with it counts an opening token's own words in [`TransferForm::calldata_at`], which has none of them.
pub(crate) fn verdict_form(offchain: bool) -> Result<(), SdkError> {
    match offchain {
        true => Err(SdkError::PoolReleaseUnsupported),
        false => Ok(()),
    }
}

/// What a payment's form tells its payer of C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    /// the payees of a transfer, the decoys among them
    Transfer(usize),
    Taxed,
    /// a pool's payout: in two steps or merged, taxed or not
    Pool {
        steps: bool,
        taxed: bool,
    },
}

/// C on the payment: with the version of its key, the class of the token's keys, and whether the token logs a debit's proof.
#[derive(Clone, Copy, Debug)]
pub(super) struct Second {
    pub ua: W,
    pub version: u64,
    pub class: TokenKeyClass,
    /// `proofStore` is `LOG`
    pub logged: bool,
}

const PUBLIC: &str =
    "this payment names the second auditor in public, on the chain, and it stays there";
const NO_REFERENCE: &str =
    "none: the second auditor cannot tell two equal payments to one payee apart";
pub(super) const NO_REFERENCE_STEPS: &str =
    "none: without a reference no envelope and no sealed reference can be carried later";
pub(super) const REFERENCE_STEPS: &str = "the reference is public from the first step on";
const POOL_COST: &str = "the second auditor's UA stands beside the public payee: whoever knows who agreed on it with this payee counts you \
among those few, often one, and to everyone else the payments with a second auditor are a small class of their own; the node asked for \
the second auditor's key just before the payment can tie this device to it";
const POOL_PRIVATE: &str = "the private way: pay from the pool without a second auditor and hand it an opening of the payment";
/// SAU-0040's sentence before a step A.
pub(super) const AFTER_STEP_A: &str = "After this step only a payout that names this auditor can follow, and the auditor can delay it by \
changing its key.";
/// A token of its own key without the opening: the excepted class.
const EXPOSED: &str = "this token's verifier can recover the second auditor's key of this token and then read what that key reads in it; the \
second auditor acts on this payment only with the proof of it, which it verifies itself";
const PROOF_FROM_YOU: &str = "the second auditor cannot read this payment without its proof, and the chain keeps no log of it: you hand the \
proof over yourself";
const PROOF_LOGGED: &str =
    "the second auditor cannot read this payment without its proof: it finds it in the token's log, or you hand it over";

impl Second {
    /// Every statement SAU-0040 owes the payer before anything is proven. `pay_id` `None`: the payment shows its reference itself.
    pub(super) fn told(&self, form: Form, pay_id: Option<W>) -> Vec<ReviewField> {
        let opening = self.class.opening();
        let key = match self.class {
            TokenKeyClass::Registry => "its registry key",
            TokenKeyClass::OffchainShared => {
                "its key for this chain's tokens of an off-chain verifier, with its opening key"
            }
            TokenKeyClass::OffchainToken { .. } => "its key of this one token",
        };
        let reads = match (form, opening) {
            (Form::Transfer(1), _) => "it reads the payee, the amount, the time and that this account paid",
            (Form::Transfer(_), _) => {
                "it reads EVERY payee of this transfer with its amount, the decoys' 0 among them, the time and that this account paid"
            }
            (Form::Taxed, true) => {
                "it reads the payee, the net amount, the TAX and the sealed reference, the time and that this account paid; of a hidden fee it \
has no copy"
            }
            (Form::Taxed, false) => {
                "it reads the payee and the net amount, the time and that this account paid; of the tax and of a hidden fee it has no copy"
            }
            (Form::Pool { taxed: false, .. }, _) => {
                "it reads the payee, the amount, the time and the reference; not who paid, and it gets no auditor link"
            }
            (Form::Pool { taxed: true, .. }, true) => {
                "it reads the payee, the net amount, the TAX, the time and the reference; not who paid, no copy of a hidden fee, and it gets no \
auditor link"
            }
            (Form::Pool { taxed: true, .. }, false) => {
                "it reads the payee, the net amount, the time and the reference; not who paid, no copy of the tax or of a hidden fee, and it \
gets no auditor link"
            }
        };
        let mut out = vec![
            own("secondAuditor.ua", hex(&self.ua)),
            own("secondAuditor.keyVersion", self.version.to_string()),
            own("secondAuditor.key", key.into()),
            own("secondAuditor.public", PUBLIC.into()),
            own("secondAuditor.reads", reads.into()),
        ];
        if let Some(id) = pay_id {
            let v = match id == [0; 32] {
                true => NO_REFERENCE.into(),
                false => hex(&id),
            };
            out.push(own("secondAuditor.payId", v));
        }
        if self.class == (TokenKeyClass::OffchainToken { opening: false }) {
            out.push(own("secondAuditor.exposure", EXPOSED.into()));
            // a pool's payout is no debit and logs nothing under either setting
            let logged = self.logged && !matches!(form, Form::Pool { .. });
            let v = if logged { PROOF_LOGGED } else { PROOF_FROM_YOU };
            out.push(own("secondAuditor.proof", v.into()));
        }
        if let Form::Pool { steps, .. } = form {
            out.push(own("secondAuditor.cost", POOL_COST.into()));
            out.push(own("secondAuditor.private", POOL_PRIVATE.into()));
            if steps {
                out.push(own("secondAuditor.after", AFTER_STEP_A.into()));
            }
        }
        out
    }

    /// C is none of `parties` (SAU-0004, step 4): `SecondAuditorAsParty`.
    pub(super) fn apart(&self, parties: &[W]) -> Result<(), SdkError> {
        match parties.contains(&self.ua) {
            true => Err(SdkError::SecondAuditorAsParty(hex(&self.ua))),
            false => Ok(()),
        }
    }
}

const NAME: &str = "UAPqzTransferSecondAuditor";

/// What moves the calldata and the gas of a transfer with C and is known before its proof.
#[derive(Clone, Copy, Debug)]
struct TransferForm {
    legs: usize,
    audited: bool,
    /// the record keeps the ciphertexts' hash
    commit: bool,
    /// the token has the sealed opening
    opening: bool,
    /// on an `OFFCHAIN` token, whether the transaction carries the proof; `None`: the chain checks it itself
    offchain: Option<bool>,
}

impl TransferForm {
    /// The row's key among the entry's.
    fn variant(&self) -> String {
        format!(
            "legs-{}{}.{}.{}{}",
            self.legs,
            if self.opening { ".opening" } else { "" },
            if self.audited { "audited" } else { "no-copy" },
            if self.commit { "commit" } else { "inline" },
            match self.offchain {
                None => "",
                Some(true) => ".offchain",
                Some(false) => ".offchain-hash",
            }
        )
    }

    /// The randomness groups: SAU-0021's legs in one, by the set.
    fn groups(&self) -> usize {
        let each = match (&*pqz_set().name, self.audited) {
            ("n2048-kmax1024", true) => 1,
            (_, true) | ("n2048-kmax1024", false) => 2,
            ("n2304-kmax4096", false) => 3,
            (_, false) => 4,
        };
        self.legs.div_ceil(each)
    }

    /// The bytes of the entry's calldata before it is signed, at a proof of `proof` bytes.
    fn calldata_at(&self, proof: usize) -> usize {
        let (m, u) = (self.legs, pqz_set().pk_len);
        let copies = m * (2 + usize::from(self.audited)) + 1;
        let memo = if self.commit { pad(2 + 40 * m) } else { 0 };
        // the words of the envelope, the numbers, the offsets and the lengths; a group's two; a leg's own, its two copies' and C's
        let words = WORDS + 2 * self.groups() + LEG * m;
        4 + 32 * words + self.groups() * pad(u) + copies * V_BYTES + memo + pad(proof)
    }
}

const WORDS: usize = 89;
const LEG: usize = 8;

/// What a transfer with C comes to: shown, or built.
pub(super) enum Done {
    Shown(PqzSecondReview),
    Built(Arc<Prepared>),
}

/// C's key in the read `k`: `SecondAuditorKeyMissing` where the token's class has none of it (SAU-0027).
pub(super) fn second_of(k: &Kept, ua: W) -> Result<Second, SdkError> {
    Ok(Second {
        ua,
        version: k.second_version(&ua)?,
        class: k.class(),
        logged: k.proof_store == 1,
    })
}

/// The transfer `r` with C; `compact`: kept by its hash on every token; `review`: shown and not built.
///
/// The order is CLI-SDK-0010's: every request, every refusal of SAU-0070's table and the person's word precede the prove call.
pub(super) async fn transfer(
    sdk: &Arc<Sdk>,
    r: PqzTransferMulti,
    compact: bool,
    review: bool,
) -> Result<Done, SdkError> {
    let option = r.second_auditor.as_ref().ok_or(SdkError::Argument)?;
    let named = option.named(review)?;
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    crate::op::kind_enabled(&chain_profile, "pqz")?;
    let (decoy_fee, batch) = (num(&r.decoy_fee)?, dec(&json!(r.batch))?);
    let t = addr20(&r.token.to_ascii_lowercase())?;
    let uid = w32(&chain_profile.chain_uid)?;
    let mut pays = Vec::with_capacity(r.legs.len());
    for l in &r.legs {
        pays.push((w32(&l.to_ua)?, num(&l.amount)?));
    }
    let real: Vec<W> = pays.iter().map(|l| l.0).collect();
    let decoys = usize::try_from(r.decoys).map_err(|_| SdkError::Argument)?;
    let m = pays.len().checked_add(decoys).ok_or(SdkError::Argument)?;
    // SAU-0003: one payee pays no decoy fee
    if pays.is_empty() || (m == 1 && decoy_fee != 0) {
        return Err(SdkError::Argument);
    }
    let on = (r.chain.as_str(), r.token.as_str());
    let opens = Opens::of(sdk, &r.signer, on, r.accept_token_key_exposure.as_ref()).await?;
    // first, whatever else the payment holds (SAU-0030); nor a number of payees the relation has not
    if (m > 1 && opens.opening()) || ![1, 2, 4, 8].contains(&m) {
        return Err(SdkError::OpUnsupported);
    }
    verdict_form(opens.offchain())?;
    let (ua, key) = opens.key(sdk, (&r.signer, r.key_version))?;
    let earlier = match &r.rebuilds {
        Some(op) => Some(rebuild::earlier(sdk, op, &r.chain, &t, &ua, batch, &[NAME]).await?),
        None => None,
    };
    let kept = earlier.as_ref().map(|e| e.kept(&real, r.decoys));
    let kept = kept.transpose()?;
    let legs = match &kept {
        // a review draws nothing: it is over the payees alone
        _ if review => pays.clone(),
        Some(k) => owing(k, &pays),
        None => {
            let of = (r.chain.as_str(), r.token.as_str(), &ua);
            drawn(sdk, &key, of, &pays, r.decoys, &[named.ua]).await?
        }
    };
    let legs_ua: Vec<W> = legs.iter().map(|l| l.0).collect();
    let held = super::hold::debit(sdk, &r.chain, (&t, "pqz"), &ua, Some(batch)).await?;
    let ask = Ask {
        second: Some(named.ua),
        legs: legs_ua.clone(),
        ..Ask::default()
    };
    let b = build_read(sdk, &r.chain, &r.token, &ask).await?;
    let audited = b.auditor_mode != 0;
    let cap = b.both_max.ok_or(SdkError::Internal)?;
    let payees = m as u64;
    // SAU-0022: the token's own value decides, and no other list
    if audited && payees > cap {
        let over = PayeesOverCap { payees, cap };
        return Err(SdkError::SecondAuditorPayeesOverCap(over));
    }
    let second = second_of(&b, named.ua)?;
    let state_auditor = audited.then_some(b.auditor);
    let parties = [ua].into_iter().chain(real.iter().copied());
    second.apart(&parties.chain(state_auditor).collect::<Vec<_>>())?;
    // a kept leg is an auditor now, which no leg may be: one answer for a payee and a decoy, or a node that says so of one leg after
    // another would learn which are real
    if legs_ua.contains(&named.ua) || state_auditor.is_some_and(|a| legs_ua.contains(&a)) {
        return Err(SdkError::PreparedStale);
    }
    // one answer for all of them too
    b.registered(&legs_ua)?;
    let mut fields = vec![
        own("payment.chain", r.chain.clone()),
        own("payment.token", hex(&t)),
        own("payment.from", hex(&ua)),
        own("payment.batch", batch.to_string()),
        own("payment.validUntilBlock", r.valid_until_block.to_string()),
        own("payment.decoyFee", decoy_fee.to_string()),
    ];
    for (i, l) in r.legs.iter().enumerate() {
        for (k, v) in [("to", &l.to_ua), ("amount", &l.amount)] {
            fields.push(field(&format!("request.{k}[{i}]"), v, v, Source::Request));
        }
    }
    let d = r.decoys.to_string();
    fields.push(field("request.decoys", &d, &d, Source::Request));
    let e = &r.envelope;
    if paid(&e.fee) {
        fields.push(visible_fee(&e.fee, e.fee_recipient.as_deref()));
    }
    let (auditor, version) = b.auditor_key().unwrap_or_default();
    fields.push(own(
        "auditor",
        if audited { "include" } else { "omit" }.into(),
    ));
    if audited {
        fields.push(own("auditor.ua", hex(&auditor)));
        fields.push(own("auditor.keyVersion", version.to_string()));
    }
    // the auditor changed since the payment refused before (ABS-0007): shown before it is signed again
    let was = earlier.as_ref().and_then(|e| e.auditor_ua.clone());
    if let Some(was) = was.filter(|w| *w != hex(&auditor)) {
        fields.push(own("auditor.was", was));
    }
    fields.extend(second.told(Form::Transfer(m), Some(named.pay_id)));
    fields.extend(opens.shown());
    // the holder's own words, the lane's nonce, the chain's time and its limits: the last requests before the proof
    let words = read(
        sdk,
        &r.chain,
        &r.token,
        ua,
        r.key_version,
        &key.own_pk(),
        false,
        None,
    )
    .await?;
    let commit = compact || word_field(&words.slot0, "disclosureMode") == 1;
    fields.push(record_mode(commit));
    let shown = reviewed(&named, &fields)?;
    let pqzh = pqz_set().pqzh_id.is_some_and(|i| i == words.psid);
    if pqzh {
        return Err(SdkError::OpUnsupported);
    }
    let reads = Op::reads(sdk, &r.chain, "pqz", &r.signer, Some((t, &ua, batch, None)))
        .await?
        .held_by(held.over(words.block));
    let nonce = reads.nonce().ok_or(SdkError::Internal)?;
    let owed: Vec<Owed> = pays.iter().map(|l| (l.0, l.1.to_string())).collect();
    let lane = (chain_profile.chain_uid.as_str(), &t, &ua, batch, nonce);
    // the reference is a part of the payment: another one is another payment
    let id = (named.pay_id != [0; 32]).then(|| hex(&named.pay_id));
    let what = payment_words(lane, owed, json!(id))?;
    let tag = key.payment_tag(&what)?;
    let (reads, beside) = match &earlier {
        Some(e) => {
            let same = |t: &[u8]| key.is_payment_tag(t, &what);
            reopened(sdk, e, reads, same, |_| false).await?
        }
        None => (reads, vec![]),
    };
    let mut reads = reads.with_quote(sdk, &r.chain, &r.signer, t).await?;
    let form = TransferForm {
        legs: m,
        audited,
        commit,
        opening: opens.opening(),
        offchain: opens.offchain().then_some(true),
    };
    let args = json!({"legs": vec![(); m], "decoyFee": decoy_fee.to_string()});
    let shape = json!({"mode": e.mode, "fee": e.fee, "args": args});
    let calldata = form.calldata_at(MAX_PROOF_PQZL);
    let parts = words.gas_parts(audited);
    let variant = form.variant();
    let of = (NAME, &*variant);
    let limits = reads.limits(sdk, &chain_profile)?;
    let cost = reads.second_cost(sdk, &r.chain, of, (&r.signer, &shape), &parts, calldata)?;
    shared::fits(cost, || Ok(None), &limits)?;
    if review {
        return Ok(Done::Shown(shown));
    }
    state::room(sdk, state::row_room(calldata)).await?;
    let binding = binding_of((chain_id, &uid, &t), ua, (batch, nonce), e)?;
    let mode = if commit { Mode::Hash } else { Mode::Bundle };
    let bound = bind_mode(&binding, mode, Verification::Precompile);
    let fee = decoy_fee.checked_mul(payees).ok_or(SdkError::Argument)?;
    let debit = plain_debit(&words, chain_id, r.valid_until_block, fee, &bound)?;
    let debit = super::json_bytes(&debit)?;
    let pay_id = named.pay_id;
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // off the async workers; the seed stays open meanwhile
    let proven = sdk.heavy(move || {
        let pay = SecondTransfer {
            legs: &legs,
            second_auditor: named.ua,
            audited,
            pay_id,
            decoy_fee,
        };
        Ok(b.with(|b| key.prove_transfer_second_auditor(&debit, b, &pay, mode))??)
    });
    let proven = proven.await?;
    let (args, second) = proven.args()?;
    let mut message = Map::new();
    message.insert("from".into(), json!(hex(&ua)));
    message.insert("args".into(), args);
    message.insert("second".into(), second);
    message.insert("proof".into(), json!(hex(proven.proof())));
    message.insert("accHint".into(), json!("0x"));
    put_envelope(&mut message, &r.batch, e);
    message.insert("nonce".into(), json!(nonce.to_string()));
    let auth = proven.typed_data()?.to_value();
    let auth = auth.get("message").cloned().ok_or(SdkError::Internal)?;
    let d = Draft {
        chain: r.chain,
        name: NAME,
        kind: "pqz",
        contract: t,
        message: Value::Object(message),
        extra: json!({"pqzVerdict": no_verdict()}),
        signer: r.signer,
        expect: None,
        review: fields,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: Some(("PqzSecondAuditorAuth", "pqzAuth", auth)),
        key_index: U256::ZERO,
        target: None,
    };
    let p = Op::build(
        sdk,
        d,
        None,
        reads.hash_carry(hash_carry(&words.slot0)),
        None,
    )?;
    let set = |ok: bool| ok.then_some(()).ok_or(SdkError::Internal);
    set(p.t.tax.set(Statement::Second(Box::new(proven))).is_ok())?;
    let attempt = attempt(earlier.as_ref(), &p, hex(&tag), beside);
    set(p.t.attempt.set(attempt).is_ok())?;
    opens.mark(&p);
    Ok(Done::Built(p))
}

impl super::Confidential {
    /// Everything the transfer `r` with a second auditor will do ([`PqzTransferMulti::second_auditor`]), before anything of it is
    /// drawn, proven or signed: the payees, the token's auditor, who the second one is and under which version of its key, that it is
    /// public on the payment, what it reads, and its reference. The payment ([`Self::prepare_pqz_transfer_multi`], or with `compact`
    /// [`Self::prepare_pqz_transfer_multi_compact`]) takes the word of it in [`PqzSecondAuditor::confirm`]. `Argument`: no second
    /// auditor. The token's own names: `SecondAuditorRequired`, `SecondAuditorKeyMissing`, `SecondAuditorAsParty`, `OpUnsupported`
    /// (several payees on a token with the opening, or another number than 1, 2, 4 and 8), `SecondAuditorPayeesOverCap` (more payees
    /// with both auditors than the token's view gives: a larger payment is several payments, each of its own; none is split here).
    /// `ReceiverUnregistered`: a payee without a key the token reads. `GasUnquoted` on a chain without a measured row of this form; `TX_EXCEEDS_CHAIN_LIMIT`. `PoolReleaseUnsupported`: a token of an
    /// off-chain verifier, whose request of a payment with a second auditor is not built yet.
    pub async fn pqz_transfer_second_auditor_review(
        &self,
        r: PqzTransferMulti,
        compact: bool,
    ) -> Result<PqzSecondReview, SdkError> {
        let sdk = self.sdk.clone();
        let done = self
            .sdk
            .spawn(async move { transfer(&sdk, r, compact, true).await });
        match done.await? {
            Done::Shown(s) => Ok(s),
            Done::Built(_) => Err(SdkError::Internal),
        }
    }
}

#[cfg(test)]
#[path = "pqz_second_tests.rs"]
mod tests;
