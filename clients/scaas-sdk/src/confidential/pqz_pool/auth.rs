// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `requestSig` (VS-0003, PQP-0104, PQP-0143 point 4): who signs the verifier request of a pool operation that no signature of its own
//! authenticates, and the one place where it is signed. The first request and every renewal go this way, over the row's statement and
//! proof, which are never made again. The party is the struct's relayer, the caller's own account that sends it; the payout's
//! recipient, by its own key or by what it hands over; for a hidden deposit's step 2 the depositor. The signer sets the times at its
//! own head and trusts nothing handed: the operation's words are read from the chain, the statement is rebuilt and the proof verified by
//! `scaas-ua` before it signs. UNAUDITED.
use super::ask;
use super::door::{free, Tier};
use super::gas::Entry;
use super::handoff::{acted, opened, request_auth, review, shown, Act, Acted, PqzAnonAskedSigner};
use super::handoff::{PqzAnonHandoff, PqzAnonRequestAuth, PqzAnonRequestReview};
use super::handoff::{REQUEST_MAX, VALID_MAX};
use super::pages::{Payout, Reader};
use super::price::max_proof;
use super::public::{reader, At, Terms};
use super::scan::{spend_handle, On, PqzAnonScanRequest};
use super::spend::modes_of;
use super::verifier::{read, request, About, Side, Verified};
use crate::confidential::words::{pad, W};
use crate::op::quote::payer_address;
use crate::op::{addr20, evm, hex, unhex, Key, KeyRef};
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::wallet::Signer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// The party of a row's request and how its signature comes, kept with the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum By {
    /// the struct's relayer: the caller's own account, the payer of the row's path
    Sender,
    /// the UA the request names, by its key: the payout's recipient or the deposit's depositor
    Key(PqzAnonScanRequest),
    /// the recipient's, handed over ([`PqzAnonPayoutHandoff`]): the operation waits for it (`RequestAuthDue`)
    Handed,
}

/// The party that signs the request of a payout to `recipient` and how: `own`, an account of the caller's that is its `relayer`; else the
/// recipient, by the key of `r` where that is its UA. Never the note's owner as such (VS-0003).
pub(super) fn party(
    own: bool,
    relayer: &[u8; 20],
    recipient: &W,
    r: &PqzAnonScanRequest,
) -> Result<(W, By), SdkError> {
    if own && *relayer != [0; 20] {
        return Ok((pad(relayer), By::Sender));
    }
    let single = matches!(r.signer, Some(KeyRef::Ua { .. }));
    let by = match single && super::scan::word32(&r.ua)? == *recipient {
        true => By::Key(r.clone()),
        false => By::Handed,
    };
    Ok((*recipient, by))
}

/// What only the send gives an entry's arguments: no part of the request's.
const NOT_ARGS: [&str; 3] = ["proof", "poolAuth", "pqzVerdict"];

/// The verdict's request of a pool operation on an `OFFCHAIN` token, as its row keeps it (`None`: a token that asks no verifier): `entry`
/// with its call's `args`, the statement and the proof its proving call `built`, and the party that authenticates it. A ragequit's `by`
/// is `None`: its own `poolAuth` does. `to`: the recipient a record names, where the struct does not (VS-0003).
pub(super) fn verdict(
    (at, t): (&At<'_>, &Terms),
    (entry, args): (&str, &Value),
    built: &Value,
    (subject, by): (&W, Option<By>),
    to: Option<&W>,
) -> Result<Option<Value>, SdkError> {
    if !t.offchain {
        return Ok(None);
    }
    let of = |k: &str| built.get(k).and_then(Value::as_str);
    let (stmt, proof) = of("stmt").zip(of("proof")).ok_or(SdkError::Internal)?;
    let mut args = args.as_object().cloned().ok_or(SdkError::Internal)?;
    NOT_ARGS.iter().for_each(|k| drop(args.remove(*k)));
    let op = json!({"entry": entry, "args": args});
    let mut v = ask::stored(
        (at.chain, &hex(&at.token)),
        op,
        (&unhex(stmt)?, proof),
        subject,
    )?;
    if let Some(by) = by {
        let by = serde_json::to_value(by).map_err(|_| SdkError::Internal)?;
        super::door::set(&mut v, "by", by)?;
    }
    if let Some(to) = to {
        super::door::set(&mut v, "recipient", hex(to).into())?;
    }
    Ok(Some(v))
}

/// A verifier request of a payout that its recipient is asked to sign (PQP-0143 point 4): what the spender holds of its operation, public
/// data, none of it trusted.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonPayoutHandoff {
    /// the token's entry, and its arguments as JSON by their names
    pub entry: String,
    pub args: String,
    /// `0x` + hex, and the hash of each
    pub statement: String,
    pub proof: String,
    pub statement_hash: String,
    pub proof_hash: String,
    /// the operation's last block
    pub valid_until_block: u64,
    /// the token's verifier (`0x` + 64 hex) and its epoch as the sender read them
    pub verifier: String,
    pub pqz_verifier_epoch: u32,
    pub signers: Vec<PqzAnonAskedSigner>,
    /// the last one posted for this operation: the parts held for it count on
    pub verdict_valid_until: Option<u64>,
    /// the sender's own name of the operation, given back as it is
    pub origin: String,
}

crate::text::name_only!(PqzAnonPayoutHandoff);

/// The operation's last block, in the struct its arguments hold.
pub(crate) fn last_block(args: &Value) -> Option<u64> {
    let structs = args.as_object()?.values();
    let mut l = structs.filter_map(|s| s.get("validUntilBlock"));
    crate::op::dec(l.next()?).ok()?.try_into().ok()
}

/// The proof's op byte and what bounds it, of an entry whose request the relayer or the recipient signs.
fn relation(entry: &str) -> Result<(&'static str, u8, Entry), SdkError> {
    Ok(match entry {
        "mtxPoolWithdraw" => ("mtxPoolWithdraw", 9, Entry::Withdraw { delivery: None }),
        "mtxPoolWithdrawStepA" => ("mtxPoolWithdrawStepA", 9, Entry::StepA { delivery: None }),
        "mtxPoolWithdrawStepB" => ("mtxPoolWithdrawStepB", 11, Entry::StepB),
        "mtxPoolPayWithTax" => ("mtxPoolPayWithTax", 17, Entry::PayWithTax),
        "mtxPoolLink" => ("mtxPoolLink", 14, Entry::Link),
        // the merged withdraw is no `OFFCHAIN` token's
        _ => return Err(SdkError::Argument),
    })
}

/// The request of `h` signed for `subject` by its single key `by`, or what it is shown as before; the key is opened once every read is
/// made. `HandoffMismatch`: a subject that is neither the operation's relayer nor its recipient, told before a byte of the proof is parsed,
/// or a last block that is not the struct's.
async fn payout_auth(
    sdk: &Sdk,
    (chain, token): (&str, [u8; 20]),
    h: &PqzAnonPayoutHandoff,
    subject: &W,
    by: &KeyRef,
    act: Act<'_>,
) -> Result<Acted, SdkError> {
    let hash = act.handed(h)?;
    let (chain_profile, chain_id, pool) = evm(sdk, chain)?;
    let (entry, op, priced) = relation(&h.entry)?;
    let args: Value = serde_json::from_str(&h.args).map_err(|_| SdkError::HandoffMismatch)?;
    if last_block(&args) != Some(h.valid_until_block) {
        return Err(SdkError::HandoffMismatch);
    }
    let reads: Reader<'_> = reader(&chain_profile, &pool, token)?;
    let t = reads.terms(scaas_rpc::pool::BlockChoice::Latest).await?;
    let Payout {
        of,
        relayer,
        recipient,
    } = reads.payout(entry, &args).await?;
    if *subject != recipient && *subject != relayer {
        return Err(SdkError::HandoffMismatch);
    }
    let max = max_proof(priced, &modes_of(&t));
    let hashes = (h.statement_hash.as_str(), h.proof_hash.as_str());
    let (statement, proof) = opened((h.statement.as_str(), h.proof.as_str()), hashes, max)?;
    let (side, line) = read(sdk, chain, &hex(&token)).await?;
    let (t0, head) = (&t.token, crate::op::head(&pool).await?.1);
    let times = handed_times(sdk, h, &side, head, act)?;
    let about = About {
        chain_id,
        token,
        entry,
        args,
        named: Map::new(),
        statement,
        proof,
        subject: *subject,
    };
    let d = line.domain(None, chain_id, t0.pool.0);
    let shown = shown("poolNoteOut", &about, &side, times, *subject == recipient);
    let asked = request(&about, &side, times);
    let parties = json!({"relayer": hex(&relayer), "recipient": hex(&recipient)});
    let now = review(("poolNoteOut", &parties, t.opening), &asked, times, hash)?;
    let body = json!({"domain": super::deposit::domain(t0, chain_id), "token": t0.json(),
        "request": asked, "of": of,
        "verifier": {"ua": hex(&side.ua), "epoch": side.epoch, "now": head, "requestMaxSecs": REQUEST_MAX,
            "validMaxSecs": VALID_MAX, "readsAgreed": true},
        "shown": shown, "by": {"ua": 0}, "registry": super::handoff::registry(&d)});
    // --- no read from here ---
    let key = crate::op::key(sdk, by)?;
    let signer: &dyn Signer = match &key {
        Key::Native(_, k) => k,
        Key::Ua(_, k) => k,
        _ => return Err(SdkError::Argument),
    };
    let sign = |verified: &Verified| {
        act.run(signer, now.clone(), |signer| {
            let keys = PqzPoolHandles {
                signers: &[signer],
                verified: Some(verified),
                ..PqzPoolHandles::default()
            };
            free("poolSignVerifyRequest", &body, &keys)
        })
    };
    let held = sdk.handed.lock();
    let mut held = held.unwrap_or_else(std::sync::PoisonError::into_inner);
    let of = (&t0.pool_psid, op);
    let signed = held.check(of, &about.statement, &about.proof, max, sign)?;
    drop(held);
    acted(signed, now, &side, &h.origin)
}

/// The request's times at the signer's own head; `HandoffMismatch`: another verifier or epoch than this read's.
fn handed_times(
    sdk: &Sdk,
    h: &PqzAnonPayoutHandoff,
    side: &Side,
    head: u64,
    act: Act<'_>,
) -> Result<super::verifier::Times, SdkError> {
    let ua = super::scan::word32(&h.verifier).map_err(|_| SdkError::HandoffMismatch)?;
    if (ua, h.pqz_verifier_epoch) != (side.ua, side.epoch) {
        return Err(SdkError::HandoffMismatch);
    }
    let margin = sdk.limits.verdict_margin_secs;
    act.times(&h.signers, h.verdict_valid_until, head, margin)
}

/// A row's request signed by its own party. `None`: that party is another's, which hands its signature over. `payer`: the account of the
/// row's own path.
pub(super) async fn signed(
    sdk: &Sdk,
    (chain, token): (&str, [u8; 20]),
    h: &PqzAnonPayoutHandoff,
    (subject, by): (&W, &By),
    payer: Option<&KeyRef>,
) -> Result<Option<PqzAnonRequestAuth>, SdkError> {
    let at = (chain, token);
    // the operation's own review, with this request's line, was confirmed (`crate::op::Op::build`)
    let act = Act::Sign(None);
    let acted = match by {
        By::Handed => return Ok(None),
        By::Sender => {
            let key = payer.ok_or(SdkError::Argument)?;
            payout_auth(sdk, at, h, subject, key, act).await?
        }
        By::Key(r) if h.entry == super::deposit::STEP_TWO => {
            let handle = spend_handle(sdk, r)?;
            let on = On::of(sdk, r, &handle, Tier::Spend)?;
            request_auth(&on, &step_two(h)?, act).await?
        }
        By::Key(r) => {
            let key = r.signer.as_ref().ok_or(SdkError::Argument)?;
            payout_auth(sdk, at, h, subject, key, act).await?
        }
    };
    acted.signed().map(Some)
}

/// The recipient's own call over a handed payout.
async fn recipients(
    sdk: &Sdk,
    req: &PqzAnonScanRequest,
    h: &PqzAnonPayoutHandoff,
    act: Act<'_>,
) -> Result<Acted, SdkError> {
    let at = (req.chain.as_str(), addr20(&req.token.to_ascii_lowercase())?);
    let ua = super::scan::word32(&req.ua)?;
    let key = req.signer.as_ref().ok_or(SdkError::Argument)?;
    // another UA's signer is refused before anything is read; a recipient may be of any kind, one that holds no PQZ key too
    let own = match crate::op::key(sdk, key)? {
        Key::Ua(_, k) => k.ua(),
        Key::Native(..) => Some(pad(&payer_address(sdk, key)?.into_array())),
        _ => None,
    };
    if own != Some(ua) {
        return Err(SdkError::Argument);
    }
    payout_auth(sdk, at, h, &ua, key, act).await
}

/// `h` of a step 2 as its depositor's own call takes it.
fn step_two(h: &PqzAnonPayoutHandoff) -> Result<PqzAnonHandoff, SdkError> {
    let args: Value = serde_json::from_str(&h.args).map_err(|_| SdkError::Internal)?;
    let n = args.get("n").ok_or(SdkError::Internal)?;
    Ok(PqzAnonHandoff {
        deposit_no: super::withdraw::units(n, "depositNo")?,
        leaf: hex(&super::withdraw::field(n, "leaf")?),
        valid_until_block: h.valid_until_block,
        statement: h.statement.clone(),
        proof: h.proof.clone(),
        statement_hash: h.statement_hash.clone(),
        proof_hash: h.proof_hash.clone(),
        verifier: h.verifier.clone(),
        pqz_verifier_epoch: h.pqz_verifier_epoch,
        signers: h.signers.clone(),
        verdict_valid_until: h.verdict_valid_until,
        origin: h.origin.clone(),
    })
}

impl crate::confidential::Confidential {
    /// What the recipient of a payout signs, for the operation `op` of this install that waits for its signature (`RequestAuthDue`): to be
    /// given to the recipient off the node, and again after each request that expired. No proof is made. `Argument`: another operation,
    /// or one whose verdict still holds; `PreparedStale`: its last block is reached or its statement moved; `RecipientUnverified`: the first
    /// spend it follows is not final yet (`Op::refusal` says where it stands).
    pub async fn pqz_anon_payout_handoff(
        &self,
        op: String,
    ) -> Result<PqzAnonPayoutHandoff, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { crate::op::submit::handoff_of(&sdk, &op).await })
            .await
    }

    /// What [`Self::pqz_anon_payout_auth`] would sign for `handoff` (PQP-0172): the request's terms and what the verifier learns from it, to be
    /// shown before the recipient confirms. It makes every check of the signing and has its refusals; nothing is signed, asked, sent or kept,
    /// and nothing the handoff carries is decrypted. A refusal is the caller's alone: a front end never hands its name to the spender.
    pub async fn pqz_anon_payout_review(
        &self,
        req: PqzAnonScanRequest,
        handoff: PqzAnonPayoutHandoff,
    ) -> Result<PqzAnonRequestReview, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { recipients(&sdk, &req, &handoff, Act::Show).await?.shown() })
            .await
    }

    /// Authorizes the verifier request of a payout to `req.ua` that its spender built and does not relay itself (PQP-0104): the signature of
    /// `req.signer`, the recipient, over `review`: what [`Self::pqz_anon_payout_review`] answered for this handoff, with the times it set,
    /// and the recipient confirmed (`HandoffMismatch` for anything else, `VerdictRefused` once its times no longer stand: review again).
    /// The verifier learns from it that this UA asks for the payout it is named by.
    /// Nothing is sent. `HandoffMismatch`: a payout of another recipient, told before the proof is parsed, another statement, hash, verifier
    /// or epoch; `ProofNotValid`: a proof longer than the relation's or that fails; `VerdictRefused`: the signers' limits leave no time;
    /// `Argument`: no signer, one that is no single key, or an entry whose request this build does not sign.
    pub async fn pqz_anon_payout_auth(
        &self,
        req: PqzAnonScanRequest,
        handoff: PqzAnonPayoutHandoff,
        review: PqzAnonRequestReview,
    ) -> Result<PqzAnonRequestAuth, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let act = Act::Sign(Some(&review));
                recipients(&sdk, &req, &handoff, act).await?.signed()
            })
            .await
    }

    /// The recipient's signature `auth` for the operation `op` that waits for it, checked at this device's own head (PQP-0143 point 4), then
    /// its request asked as by `Op::resume`. `RequestAuthRefused`, nothing asked and nothing sent: times that are past, beyond the caps
    /// held for the signers or no multiples of 60, another verifier or epoch, an operation whose last block is not ahead, or a signature
    /// that is not the recipient's over this statement and proof; ask the recipient again. Else as [`Self::pqz_anon_payout_handoff`].
    pub async fn pqz_anon_payout_attach(
        &self,
        op: String,
        auth: PqzAnonRequestAuth,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { crate::op::submit::attach_auth(&sdk, &op, &auth).await })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "auth_tests.rs"]
mod tests;
