// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_request_auth` (PQZ anonymity L4 Task 24; PQP-0104, PQP-0094's submitter handoff): the depositor's signature of the
//! verifier request of its own step 2, which a submitter holds and cannot sign. Nothing handed is trusted: the deposit, its
//! commitment and its step-1 credit are the last scan's, the verifier and its epoch this call's read, the times its own; `scaas-ua`
//! rebuilds the statement and the leaf from the seed and verifies the proof before it signs. UNAUDITED.
use super::door::{Restricted, Tier};
use super::gas::{Entry, Modes};
use super::kept::Kept;
use super::lines::Words;
use super::pages::{token_json, Reader, HIDDEN, SUNK};
use super::price::max_proof;
use super::scan::{spend_handle, On, PqzAnonScanRequest};
use super::verifier::{read, request, times, About, Side, Times, Verified};
use crate::op::{evm, hex, unhex, KeyRef};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::wallet::{SignRequest, Signer, StoreId};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};

/// Op 8, step 2's relation.
const NOTE_IN: u8 = 8;
/// VS-0004's defaults and its longest `valid_max_secs`: what a signer named without its own, or with longer ones, is taken at.
pub(super) const REQUEST_MAX: u64 = 600;
pub(super) const VALID_MAX: u64 = 3_600;

/// Longer than op 8's statement at any set: `scaas-ua` holds it to its own length.
pub(super) const STATEMENT_MAX: usize = 1 << 20;

/// A signer the submitter will ask, with the limits its operator gave (VS-0004).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAskedSigner {
    /// `0x` + 64 hex
    pub ua: String,
    pub request_max_secs: u64,
    pub valid_max_secs: u64,
}

/// What a submitter kept of its step-2 job and hands the depositor (PQP-0094): public data, none of it trusted.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonHandoff {
    /// the step-2 struct: its deposit, its leaf (`0x` + 128 hex) and its last block
    pub deposit_no: u64,
    pub leaf: String,
    pub valid_until_block: u64,
    /// `0x` + hex, and the hash of each
    pub statement: String,
    pub proof: String,
    pub statement_hash: String,
    pub proof_hash: String,
    /// the token's verifier (`0x` + 64 hex) and its epoch as the submitter read them
    pub verifier: String,
    pub pqz_verifier_epoch: u32,
    pub signers: Vec<PqzAnonAskedSigner>,
    /// the last one the submitter posted for this job: the parts held for it count on
    pub verdict_valid_until: Option<u64>,
    /// the submitter's own name of its job, given back as it is
    pub origin: String,
}

crate::text::name_only!(PqzAnonHandoff);

/// The five fields the submitter attaches to its job, with the job's name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRequestAuth {
    pub verifier: String,
    pub pqz_verifier_epoch: u32,
    pub verdict_valid_until: u64,
    pub expires_at: u64,
    /// a `UASig` as JSON
    pub request_sig: String,
    pub origin: String,
}

/// What the signer of a handed request is shown before it signs (PQP-0172): all of it is this SDK's own reading of the checked handoff and
/// of the chain, none of it a word of whoever handed it. The signing call takes it back as it was shown.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRequestReview {
    /// every field of the request that would be signed, as JSON by its name: the class, the entry with its arguments and its last block, the
    /// chain and the token, the UA that signs (`subject`), the verifier and its epoch, the times, the request's id and the hashes of its
    /// statement and proof, a payout's relayer and recipient, and whether it links the recipient to the payout
    pub terms: String,
    /// what the verifier asked learns from the request, and who sends it there
    pub learns: String,
    /// the times this wallet set at its own head
    pub expires_at: u64,
    pub verdict_valid_until: u64,
    /// the handoff it was read from, whole
    pub handoff_hash: String,
}

/// What a call over a handed request does with it once it is checked.
#[derive(Clone, Copy)]
pub(crate) enum Act<'a> {
    /// show it: nothing is signed
    Show,
    /// sign what was shown; `None`: this wallet's own operation, whose review its caller confirmed
    Sign(Option<&'a PqzAnonRequestReview>),
}

pub(crate) enum Acted {
    Shown(PqzAnonRequestReview),
    Signed(PqzAnonRequestAuth),
}

impl Acted {
    pub(crate) fn shown(self) -> Result<PqzAnonRequestReview, SdkError> {
        match self {
            Acted::Shown(r) => Ok(r),
            Acted::Signed(_) => Err(SdkError::Internal),
        }
    }
    pub(crate) fn signed(self) -> Result<PqzAnonRequestAuth, SdkError> {
        match self {
            Acted::Signed(a) => Ok(a),
            Acted::Shown(_) => Err(SdkError::Internal),
        }
    }
}

/// The key of a read that signs nothing: `scaas-ua` checks the whole request, and at the signature this ends the call.
struct NoSignature<'a>(&'a dyn Signer, AtomicBool);

impl Signer for NoSignature<'_> {
    fn key_ref(&self) -> scaas_ua::wallet::KeyRef {
        self.0.key_ref()
    }
    fn sign_request(&self, _: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.1.store(true, Ordering::Relaxed);
        Err(scaas_ua::wallet::Error::Argument)
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.0.wallet_store()
    }
}

impl Act<'_> {
    /// The hash of the whole `handoff`. `HandoffMismatch`: it is not the one that was shown.
    pub(super) fn handed(self, handoff: &impl serde::Serialize) -> Result<String, SdkError> {
        let b = serde_json::to_vec(handoff).map_err(|_| SdkError::Internal)?;
        let hash = hex(&scaas_ua::keccak256(&b));
        match self {
            Act::Sign(Some(shown)) if shown.handoff_hash != hash => Err(SdkError::HandoffMismatch),
            _ => Ok(hash),
        }
    }

    /// The request's times: those shown, while they still stand (`VerdictRefused`: read it again), else ones picked now.
    pub(super) fn times(
        self,
        signers: &[PqzAnonAskedSigner],
        last: Option<u64>,
        head: u64,
        margin: u64,
    ) -> Result<Times, SdkError> {
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
        let pick = |n: u64| u64::from_le_bytes(b) % n.max(1);
        let Act::Sign(Some(r)) = self else {
            return within(signers, last, head, margin, pick);
        };
        let t = within(signers, Some(r.verdict_valid_until), head, margin, pick)?;
        let most = signers
            .iter()
            .fold(REQUEST_MAX, |m, s| m.min(s.request_max_secs));
        let stands = t.valid_until == r.verdict_valid_until
            && r.expires_at > head
            && r.expires_at <= head.saturating_add(most).min(t.valid_until);
        let shown = Times {
            expires_at: r.expires_at,
            valid_until: r.verdict_valid_until,
        };
        stands.then_some(shown).ok_or(SdkError::VerdictRefused)
    }

    /// `sign` (`scaas-ua`'s whole check, then the signature) with `key`, or with the key that never signs. `HandoffMismatch`: what would
    /// be signed is not what was shown; the key is not used.
    pub(super) fn run(
        self,
        key: &dyn Signer,
        now: PqzAnonRequestReview,
        sign: impl FnOnce(&dyn Signer) -> Result<Value, SdkError>,
    ) -> Result<Option<Value>, SdkError> {
        match self {
            Act::Show => {
                let none = NoSignature(key, AtomicBool::new(false));
                match sign(&none) {
                    Err(_) if none.1.load(Ordering::Relaxed) => Ok(None),
                    Err(e) => Err(e),
                    Ok(_) => Err(SdkError::Internal),
                }
            }
            Act::Sign(Some(shown)) if *shown != now => Err(SdkError::HandoffMismatch),
            Act::Sign(_) => sign(key).map(Some),
        }
    }
}

/// The review of `request`, the value `scaas-ua` is given to sign, of the class `class`; `parties`: the operation's relayer and recipient
/// as the chain and the checked struct give them, `sealed`: the token's requests carry the sealed opening.
pub(super) fn review(
    (class, parties, sealed): (&str, &Value, bool),
    request: &Value,
    t: Times,
    handoff_hash: String,
) -> Result<PqzAnonRequestReview, SdkError> {
    let of = |v: &Value, k: &str| v.get(k).cloned().ok_or(SdkError::Internal);
    let hash = |k: &str| {
        let b = unhex(of(request, k)?.as_str().ok_or(SdkError::Internal)?)?;
        Ok::<_, SdkError>(hex(&scaas_ua::keccak256(&b)))
    };
    let (op, subject) = (of(request, "op")?, of(request, "subject")?);
    let (entry, args) = (of(&op, "entry")?, of(&op, "args")?);
    let id = scaas_ua::facade::pqz_pool::pqz_request_id(request)?;
    let mut terms = json!({"class": class, "entry": entry, "chainId": of(request, "chainId")?, "token": of(request, "token")?,
        "subject": subject, "verifier": of(request, "verifier")?, "pqzVerifierEpoch": of(request, "pqzVerifierEpoch")?,
        "expiresAt": of(request, "expiresAt")?, "verdictValidUntil": of(request, "verdictValidUntil")?, "requestId": hex(&id),
        "statementHash": hash("statement")?, "proofHash": hash("proof")?, "args": args,
        "validUntilBlock": super::auth::last_block(&args),
        "linksRecipient": parties.get("recipient") == Some(&subject)});
    for (k, v) in parties.as_object().into_iter().flatten() {
        super::door::set(&mut terms, k, v.clone())?;
    }
    let entry = entry.as_str().ok_or(SdkError::Internal)?;
    Ok(PqzAnonRequestReview {
        terms: terms.to_string(),
        learns: super::learns::handed(entry, parties, request, sealed)?,
        expires_at: t.expires_at,
        verdict_valid_until: t.valid_until,
        handoff_hash,
    })
}

/// Hex of `N` bytes, whatever its case; `HandoffMismatch`: anything else.
fn handed<const N: usize>(s: &str) -> Result<[u8; N], SdkError> {
    let b = unhex(&s.to_ascii_lowercase()).ok();
    b.and_then(|b| b.try_into().ok())
        .ok_or(SdkError::HandoffMismatch)
}

/// The request's times within every signer's limits, the handed `verdictValidUntil` kept where it still is within them (R9-1).
/// `VerdictRefused`: the limits leave no time a verdict could be used at.
pub(super) fn within(
    signers: &[PqzAnonAskedSigner],
    last: Option<u64>,
    head: u64,
    margin: u64,
    pick: impl FnOnce(u64) -> u64,
) -> Result<Times, SdkError> {
    let least =
        |of: fn(&PqzAnonAskedSigner) -> u64, max: u64| signers.iter().map(of).fold(max, u64::min);
    let caps = (
        least(|s| s.request_max_secs, REQUEST_MAX),
        least(|s| s.valid_max_secs, VALID_MAX),
    );
    let t = times(head, caps, None, margin, pick).ok_or(SdkError::VerdictRefused)?;
    let usable = |v: &u64| {
        v.is_multiple_of(60)
            && *v >= head.saturating_add(margin).saturating_add(60)
            && *v <= head.saturating_add(caps.1)
    };
    Ok(match last.filter(usable) {
        Some(valid_until) => Times {
            expires_at: t.expires_at.min(valid_until),
            valid_until,
        },
        None => t,
    })
}

/// A handed statement and proof, each within its bound (`max`, the relation's) before it is parsed, and of the hash handed with it.
/// `ProofNotValid`: a proof that is none; `HandoffMismatch`: another statement or hash.
pub(super) fn opened(
    (statement, proof): (&str, &str),
    (statement_hash, proof_hash): (&str, &str),
    max: Option<usize>,
) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    if max.is_none_or(|m| proof.len() / 2 > m.saturating_add(1)) {
        return Err(SdkError::ProofNotValid);
    }
    if statement.len() > 2 * STATEMENT_MAX + 2 {
        return Err(SdkError::HandoffMismatch);
    }
    let bytes = |s: &str, e: SdkError| unhex(&s.to_ascii_lowercase()).map_err(|_| e);
    let statement = bytes(statement, SdkError::HandoffMismatch)?;
    let proof = bytes(proof, SdkError::ProofNotValid)?;
    let hashes = [scaas_ua::keccak256(&statement), scaas_ua::keccak256(&proof)];
    match hashes == [handed::<32>(statement_hash)?, handed(proof_hash)?] {
        true => Ok((statement, proof)),
        false => Err(SdkError::HandoffMismatch),
    }
}

/// The terms of the request of `a` as `scaas-ua` compares them before it signs; a step 2 adds its deposit.
pub(super) fn shown(class: &str, a: &About, side: &Side, t: Times, links: bool) -> Value {
    json!({"class": class, "entry": a.entry, "token": hex(&a.token), "verifier": hex(&side.ua), "epoch": side.epoch,
        "expiresAt": t.expires_at, "verdictValidUntil": t.valid_until, "statementHash": hex(&scaas_ua::keccak256(&a.statement)),
        "proofHash": hex(&scaas_ua::keccak256(&a.proof)), "linksRecipient": links, "amountInClear": false})
}

/// The domain a native account signs a request in.
pub(super) fn registry(d: &scaas_ua::Domain) -> Value {
    json!({"generation": d.generation, "chainId": d.chain_id, "registry": hex(&d.registry), "chainUid": hex(&d.chain_uid)})
}

/// The five fields for the job of `h`, over the pool `on` reads, or what they are shown as before.
pub(crate) async fn request_auth(
    on: &On<'_>,
    h: &PqzAnonHandoff,
    act: Act<'_>,
) -> Result<Acted, SdkError> {
    on.who.tier.may(Restricted::RequestAuth)?;
    let hash = act.handed(h)?;
    let (sdk, ua) = (on.who.sdk, on.who.ua);
    let Some(KeyRef::Ua {
        seed,
        kind,
        account,
        index,
    }) = on.who.signer
    else {
        return Err(SdkError::Argument);
    };
    let (_, chain_id, pool) = evm(sdk, on.chain)?;
    let (kept, st) = Kept::load(&on.at, &pool, false).await?;
    // a wallet that has not scanned this pool knows no deposit of its own
    let seen = kept.seen.clone().ok_or(SdkError::HandoffMismatch)?;
    let reader = Reader {
        pool: &pool,
        factory: Address::ZERO,
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua,
    };
    let f = &seen.facts;
    let token = token_json(&reader, f);
    let w = Words::new(&on.who, (&kept, &st.held, f), token.clone());
    let own = w
        .deposit(h.deposit_no)
        .filter(|d| d.depositor.0 == ua && (d.source, d.status) == (HIDDEN, SUNK));
    own.ok_or(SdkError::HandoffMismatch)?;

    // before a byte of the proof is parsed
    let modes = Modes {
        creator: f.creator,
        poseidon2: f.matrix == 1,
        ..Modes::default()
    };
    let max = max_proof(Entry::DepositComplete, &modes);
    let hashes = (h.statement_hash.as_str(), h.proof_hash.as_str());
    let (statement, proof) = opened((h.statement.as_str(), h.proof.as_str()), hashes, max)?;
    let leaf = handed::<64>(&h.leaf)?;

    let (side, line) = read(sdk, on.chain, &hex(&on.token)).await?;
    if (handed::<32>(&h.verifier)?, h.pqz_verifier_epoch) != (side.ua, side.epoch) {
        return Err(SdkError::HandoffMismatch);
    }
    let (_, head) = crate::op::head(&pool).await?;
    let margin = sdk.limits.verdict_margin_secs;
    let t = act.times(&h.signers, h.verdict_valid_until, head, margin)?;

    let (w0, w1) = leaf.split_at(32);
    let note_in = json!({"chainUid": hex(&on.chain_uid), "token": hex(&on.token), "depositNo": h.deposit_no,
        "leaf": {"w0": hex(w0), "w1": hex(w1)}, "validUntilBlock": h.valid_until_block});
    let about = About {
        chain_id,
        token: on.token,
        entry: super::deposit::STEP_TWO,
        args: json!({ "n": note_in }),
        named: Map::new(),
        statement,
        proof,
        subject: ua,
    };
    let (of, key) = w.step_one(h.deposit_no).await?;
    let d = line.domain(None, chain_id, on.chain_uid);
    let mut shown = shown("poolNoteIn", &about, &side, t, false);
    let deposit = json!({"depositNo": h.deposit_no, "leaf": hex(&leaf)});
    super::door::set(&mut shown, "deposit", deposit)?;
    let asked = request(&about, &side, t);
    let now = review(("poolNoteIn", &Value::Null, f.opening), &asked, t, hash)?;
    let body = json!({"domain": {"contract": hex(&on.token), "chainId": chain_id, "chainUid": hex(&on.chain_uid)},
        "token": token, "request": asked, "of": {"noteIn": of},
        "verifier": {"ua": hex(&side.ua), "epoch": side.epoch, "now": head, "requestMaxSecs": REQUEST_MAX,
            "validMaxSecs": VALID_MAX, "readsAgreed": true},
        "shown": shown, "by": {"ua": 0}, "registry": registry(&d)});
    let signer = sdk
        .open_seed(seed)?
        .wallet
        .ua_key(*kind, *account, *index)?;
    // `scaas-ua` signs over nothing it has not verified itself, once a proof
    let sign = |verified: &Verified| {
        act.run(&signer, now.clone(), |signer| {
            let keys = PqzPoolHandles {
                signers: &[signer],
                pqz: Some(key.key()),
                verified: Some(verified),
                ..PqzPoolHandles::default()
            };
            on.who.h.call("poolSignVerifyRequest", &body, &keys)
        })
    };
    let mut handed = sdk
        .handed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let of = (&f.psid, NOTE_IN);
    let signed = handed.check(of, &about.statement, &about.proof, max, sign)?;
    drop(handed);
    acted(signed, now, &side, &h.origin)
}

/// `signed`, what [`Act::run`] gave, as the call's answer.
pub(super) fn acted(
    signed: Option<Value>,
    now: PqzAnonRequestReview,
    side: &Side,
    origin: &str,
) -> Result<Acted, SdkError> {
    let Some(mut signed) = signed else {
        return Ok(Acted::Shown(now));
    };
    let sig = signed.get_mut("ua").map(Value::take);
    let sig = sig.ok_or(SdkError::Internal)?;
    Ok(Acted::Signed(PqzAnonRequestAuth {
        verifier: hex(&side.ua),
        pqz_verifier_epoch: side.epoch,
        verdict_valid_until: now.verdict_valid_until,
        expires_at: now.expires_at,
        request_sig: sig.to_string(),
        origin: origin.into(),
    }))
}

impl crate::confidential::Confidential {
    /// What [`Self::pqz_anon_request_auth`] would sign for `handoff` (PQP-0172): the request's terms and what the verifier learns from it, to be
    /// shown before the user confirms. It makes every check of the signing and has its refusals; nothing is signed, asked, sent or kept, and
    /// nothing the handoff carries is decrypted. A refusal is the caller's alone: a front end never hands its name to whoever handed this.
    pub async fn pqz_anon_request_review(
        &self,
        req: PqzAnonScanRequest,
        handoff: PqzAnonHandoff,
    ) -> Result<PqzAnonRequestReview, SdkError> {
        let sdk: std::sync::Arc<Sdk> = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                let on = On::of(&sdk, &req, &h, Tier::Spend)?;
                request_auth(&on, &handoff, Act::Show).await?.shown()
            })
            .await
    }

    /// Authorizes the verifier request of an own hidden deposit's step 2 that a submitter holds as a job without one (`handoff`, off
    /// the node; PQP-0104), for `req.signer`, the depositor: the five fields the submitter attaches. `review`: what
    /// [`Self::pqz_anon_request_review`] answered for this handoff and the user confirmed. No job is read or sent here and
    /// no amount leaves the wallet. Scan first: the deposit is the last scan's.
    ///
    /// `HandoffMismatch` too where the handoff or anything read since is not what was shown; `VerdictRefused` where the times shown no
    /// longer stand: read it again.
    ///
    /// `HandoffMismatch`: a deposit that is not this UA's hidden one still without its step 2, another leaf, statement, hash, verifier
    /// or epoch; `ProofNotValid`: a proof longer than the relation's or that fails; `VerdictRefused`: the signers' limits leave no
    /// time; `RecipientUnverified`: a token without a verifier; `PqzOpeningUnsupported`: a token whose step 1 has no such read yet;
    /// `Argument`: no signer, or one that is no single key. Nothing is signed then, and a refusal is this call's caller's alone.
    pub async fn pqz_anon_request_auth(
        &self,
        req: PqzAnonScanRequest,
        handoff: PqzAnonHandoff,
        review: PqzAnonRequestReview,
    ) -> Result<PqzAnonRequestAuth, SdkError> {
        let sdk: std::sync::Arc<Sdk> = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                let on = On::of(&sdk, &req, &h, Tier::Spend)?;
                let act = Act::Sign(Some(&review));
                request_auth(&on, &handoff, act).await?.signed()
            })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "handoff_tests.rs"]
pub(super) mod tests;
