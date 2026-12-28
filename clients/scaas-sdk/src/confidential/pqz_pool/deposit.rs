// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The deposits (PQZ anonymity L4 Tasks 27, 28, 29; PQP-0091 with its Change of 2026-12-08, PQP-0092, PQP-0114, PQP-0038): which
//! path takes a step 2 before a step 1 is sent, which deposit is one's own, the payer's kept hash of its delivery, what a step 2
//! that did not land does next; the public deposit and the ASP's root, each built, confirmed and signed by `scaas-ua` with the
//! facts that end it. UNAUDITED.
use super::door::{free, set, Handle, Restricted, Tier, Token, W};
use super::ops::{Class, Digest, Ends, Path};
use super::relay::Announced;
use crate::text::{hex, unhex};
use crate::SdkError;
use alloy::primitives::U256;
use scaas_rpc::node::{NodeClient, SubmitOutcome};
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::wallet::Signer;
use serde_json::{json, Value};

pub(crate) const STEP_TWO: &str = "mtxPoolDepositComplete";

/// What a transaction can go by, as read before anything is sent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ways<'a> {
    /// what the gateways of the SDK's list announce of the token
    pub said: &'a [Announced],
    /// a job-API submitter is configured
    pub submitter: bool,
    /// the native payer's own quote of the transaction, its margin in: `None`, no payer
    pub payer: Option<&'a Result<(), SdkError>>,
}

/// The paths that take the fee-0 entry `entry` of `class` now: a gateway that lists it, a submitter, a payer whose quote passes
/// both caps. `SubmitPathNone`: none, nothing sent. A hidden deposit asks it of [`STEP_TWO`] before its step 1.
pub(crate) fn paths(class: Class, entry: &str, w: &Ways<'_>) -> Result<Vec<Path>, SdkError> {
    let lists = |(_, _, t): &Announced| t.fee0_entries.iter().any(|e| e == entry);
    let has = |p: &Path| match p {
        Path::Gateway => w.said.iter().any(lists),
        Path::Submitter => w.submitter,
        Path::SelfRelay => w.payer.is_some_and(Result::is_ok),
    };
    let out: Vec<Path> = class.paths().iter().copied().filter(has).collect();
    if out.is_empty() {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(out)
}

/// One of the UA's own deposit records, by `poolDepositAt(ua, i)`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OwnRecord {
    pub no: u64,
    pub commitment: Digest,
    pub salt: [u8; 16],
}

crate::text::name_only!(OwnRecord);

/// The `depositNo` of the step 1 built with `commitment` and `salt`; never the last of the list: another wallet of the UA may
/// have landed one in the same block. `None`: not there yet.
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn deposit_no(own: &[OwnRecord], commitment: &Digest, salt: &[u8; 16]) -> Option<u64> {
    let mut of = own.iter();
    let r = of.find(|r| r.commitment == *commitment && r.salt == *salt)?;
    Some(r.no)
}

/// What the payer keeps of a delivery `{kemScheme, kemCt, sealedNote, creatorMemo}` before it is sent; after a restart the bytes
/// on the chain are held to it, and nothing is opened again. `None`: the entry delivers nothing.
pub(crate) fn delivery_hash(d: &Value) -> Result<Option<W>, SdkError> {
    let of = |k: &str| unhex(d.get(k).and_then(Value::as_str).ok_or(SdkError::Internal)?);
    let (ct, note) = (of("kemCt")?, of("sealedNote")?);
    let whole = [ct, note].concat();
    Ok((!whole.is_empty()).then(|| scaas_ua::keccak256(&whole)))
}

/// Where a step 2 of an `OFFCHAIN` token was put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// `Submitter` has no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum At {
    Submitter,
    Door,
    /// no live job of it is known: none, or one read `dead`, which ends no credit (PQP-0092)
    Nowhere,
}

/// A step 2 that has not landed, at an app's call (no loop, no deadline of the SDK's own).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pending<'a> {
    /// the proof is kept, and so is the statement it was made for
    pub proved: bool,
    /// the struct's `validUntilBlock` against the final block
    pub until: u64,
    pub block: u64,
    /// an input the proof binds changed since
    pub moved: bool,
    pub offchain: bool,
    /// the attached verdict still holds (OPL-0003)
    pub verdict_holds: bool,
    pub at: At,
    /// the waiting reason its gateway or its submitter reports: it starts a renewal, and nothing else rests on it
    pub reason: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Do {
    /// a new proof, on a new row of the group
    Prove,
    /// ask a verdict over the same proof, attach it and send
    AskAndSend,
    /// the retained request of the submitter's job, signed again over the same proof, back to that submitter
    RenewAtSubmitter,
    /// the verdict asked here and the same entry posted again with it alone changed
    RenewAtDoor,
    /// the same entry again
    Send,
    /// a job holds it: nothing is sent
    Wait,
}

/// The waiting reason of a step 2 whose verdict expired in the queue (NODE-JOB-0031).
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const REQUEST_AUTH: &str = "POOL_REQUEST_AUTH";

/// What a step 2 does next (PQP-0091): proved again only when its struct expired or an input its proof binds changed; never
/// refused, a quorum above the cap waits.
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn step_two(p: &Pending<'_>) -> Do {
    if !p.proved || p.block > p.until || p.moved {
        return Do::Prove;
    }
    let asks = p.offchain && p.reason == Some(REQUEST_AUTH);
    match p.at {
        At::Submitter if asks => Do::RenewAtSubmitter,
        At::Door if asks => Do::RenewAtDoor,
        At::Submitter | At::Door => Do::Wait,
        At::Nowhere if p.offchain && !p.verdict_holds => Do::AskAndSend,
        At::Nowhere => Do::Send,
    }
}

/// The node's job of a pool entry, by its named fields. It names its `contract`: the Zether pool has entries of the same names.
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn job(entry: &str, token: &str, args: Value) -> Value {
    json!({"entry": entry, "contract": "pqz", "token": token, "args": args})
}

/// `op` with its verdict argument replaced and nothing else: the same entry, so the same id (PQP-0129).
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
fn with_verdict(op: &Value, verdict: Value) -> Result<Value, SdkError> {
    let mut op = op.clone();
    let at = op.pointer_mut("/args/pqzVerdict");
    *at.ok_or(SdkError::Internal)? = verdict;
    Ok(op)
}

/// A step 2 posted at the gateway `i` of `c` as `op` under the id `id`, at an app's call: its job is read there, then at most one post
/// goes out, to that gateway (PQP-0091's renewal at a door, PQP-0130). `verdict`: the PQP-0104 request signed and answered over the
/// same proof, asked only when one is due. `p.at` and `p.reason` are the job's and are not read. The gateway's answer to the post is
/// the node's to give and is shown as it is; none: nothing was sent.
// no caller yet: a step 2's verdict of an `OFFCHAIN` token
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn at_door(
    c: &NodeClient,
    i: usize,
    chain: u64,
    (op, id): (&Value, &str),
    p: &Pending<'_>,
    verdict: impl AsyncFnOnce() -> Result<Value, SdkError>,
) -> Result<(Do, Option<SubmitOutcome>), SdkError> {
    let job = c.intent_at(i, id).await?;
    let live = job.as_ref().filter(|j| j.state != "dead");
    let what = step_two(&Pending {
        at: live.map_or(At::Nowhere, |_| At::Door),
        reason: live
            .filter(|j| j.state == "queued")
            .and_then(|j| j.reason.as_deref()),
        ..*p
    });
    let op = match what {
        Do::RenewAtDoor | Do::AskAndSend => with_verdict(op, verdict().await?)?,
        Do::Send => op.clone(),
        Do::Prove | Do::Wait | Do::RenewAtSubmitter => return Ok((what, None)),
    };
    let sent = c.submit_pool_op(chain, &op, id, &[i]).await?;
    Ok((what, Some(sent)))
}

/// The token's pool rules a deposit is built under.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Modes {
    pub creator: bool,
    pub named_asp: bool,
    pub reads_agreed: bool,
}

/// What a deposit's row shows beside its terms, in the order `scaas-ua` holds it to. `other`: a request is paid; `step1`: the
/// hidden deposit.
pub(crate) fn lines(m: &Modes, other: bool, step1: bool) -> Vec<&'static str> {
    let l = [
        (step1, "step2Unsigned"),
        (other && m.creator, "revocable"),
        (other && !m.creator, "noLoneRagequit"),
        (other && !m.creator && m.named_asp, "associationLock"),
    ];
    l.into_iter().filter(|x| x.0).map(|x| x.1).collect()
}

/// `request` once it is a payable one of the token `t`, its terms as the row shows them; `published`: read from the registry.
/// `AnonRequestForeign`, `KemHashMismatch`, nothing built.
pub(crate) fn payee(t: &Token, request: &Value, published: bool) -> Result<Value, SdkError> {
    let origin = if published { "published" } else { "offchain" };
    let body = json!({"token": t.json(), "request": request, "origin": origin, "payout": "note"});
    let mut r = free("poolPayerCheck", &body, &PqzPoolHandles::default())?;
    r.as_object_mut()
        .ok_or(SdkError::Internal)?
        .remove("bundle");
    Ok(r)
}

/// A signed direct entry's place on its signer's UA nonce, and its last block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub ua: W,
    pub batch: U256,
    pub nonce: U256,
    pub until: u64,
}

pub(super) fn domain(t: &Token, chain_id: u64) -> Value {
    json!({"contract": hex(&t.pool.1), "chainId": chain_id, "chainUid": hex(&t.pool.0)})
}

/// A signed direct entry: its struct, its signature, and what ends its row.
#[derive(Clone)]
pub(crate) struct Signed {
    pub message: Value,
    pub signature: Value,
    pub ends: Ends,
    /// [`delivery_hash`] of a deposit
    pub delivery: Option<W>,
}

crate::text::name_only!(Signed);

/// `pqz_anon_deposit_public`'s terms.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Public<'a> {
    pub token: &'a Token,
    pub chain_id: u64,
    pub modes: Modes,
    pub denomination: u64,
    /// the request paid, checked by [`payee`]; `None`: the depositor itself
    pub request: Option<&'a Value>,
    pub at: Slot,
}

impl Public<'_> {
    /// The terms the user confirms.
    pub(crate) fn shown(&self) -> Result<Value, SdkError> {
        let p = self.request.map(|r| payee(self.token, r, false));
        let t = &self.token.pool;
        Ok(
            json!({"token": hex(&t.1), "chainId": self.chain_id, "chainUid": hex(&t.0),
            "depositor": hex(&self.at.ua), "denomination": self.denomination, "creator": self.modes.creator,
            "payee": p.transpose()?, "batch": self.at.batch.to_string(), "nonce": self.at.nonce.to_string(),
            "validUntilBlock": self.at.until}),
        )
    }
}

/// The public deposit of `p`, sealed and signed by `key` once `confirmed` is [`Public::shown`]; without a key it is built for a
/// group's members to sign, its signature null. A view handle: `AnonTierRefused`.
pub(crate) fn public(
    h: &Handle,
    tier: Tier,
    key: Option<&dyn Signer>,
    p: &Public<'_>,
    confirmed: &Value,
) -> Result<Signed, SdkError> {
    tier.may(Restricted::DepositPublic)?;
    let m = &p.modes;
    let mut body = json!({"token": p.token.json(), "domain": domain(p.token, p.chain_id),
        "modes": {"creator": m.creator, "namedAsp": m.named_asp, "readsAgreed": m.reads_agreed},
        "denomination": p.denomination, "batch": p.at.batch.to_string(), "nonce": p.at.nonce.to_string(),
        "validUntilBlock": p.at.until, "shown": confirmed, "lines": lines(m, p.request.is_some(), false)});
    if let Some(r) = p.request {
        set(&mut body, "payee", r.clone())?;
    }
    if key.is_some() {
        set(&mut body, "by", json!({"ua": 0}))?;
    }
    let signers: Vec<&dyn Signer> = key.into_iter().collect();
    let keys = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let mut out = h.call("poolDepositPublic", &body, &keys)?;
    let message = out.get_mut("deposit").ok_or(SdkError::Internal)?.take();
    let (ends, delivery) = ends_of(&message, &p.at)?;
    Ok(Signed {
        signature: match key {
            Some(_) => single(&mut out)?,
            None => Value::Null,
        },
        message,
        ends,
        delivery,
    })
}

/// What ends the public deposit `message` at `at`, and its [`delivery_hash`].
pub(crate) fn ends_of(message: &Value, at: &Slot) -> Result<(Ends, Option<W>), SdkError> {
    let of = |k: &str| message.get(k).ok_or(SdkError::Internal);
    let salt = unhex(of("salt")?.as_str().ok_or(SdkError::Internal)?)?;
    let ends = Ends::PublicDeposit {
        depositor: at.ua,
        batch: at.batch.to_be_bytes(),
        nonce: at.nonce.to_be_bytes(),
        salt: salt.try_into().map_err(|_| SdkError::Internal)?,
        commitment: digest(of("precommitment")?)?,
    };
    Ok((ends, delivery_hash(of("delivery")?)?))
}

/// A struct's `{w0, w1}` as the 64 bytes.
fn digest(v: &Value) -> Result<Digest, SdkError> {
    let w = |k: &str| unhex(v.get(k).and_then(Value::as_str).ok_or(SdkError::Internal)?);
    let d = [w("w0")?, w("w1")?].concat();
    (d.len() == 64).then_some(d).ok_or(SdkError::Internal)
}

fn single(out: &mut Value) -> Result<Value, SdkError> {
    let s = out.pointer_mut("/signature/ua").map(Value::take);
    s.ok_or(SdkError::Internal)
}

/// `admin::pqz_anon_post_asp_root`'s terms: the token named here is the one confirmed, signed and posted to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AspPost<'a> {
    pub token: &'a Token,
    pub chain_id: u64,
    /// 64 bytes
    pub root: &'a [u8],
    pub at: Slot,
    /// `aspSeq` as this read has it
    pub seq: u64,
}

impl AspPost<'_> {
    /// The terms the user confirms; the sequence the post takes is shown beside them ([`AspPost::next`]).
    pub(crate) fn shown(&self) -> Value {
        let t = &self.token.pool;
        json!({"token": hex(&t.1), "chainId": self.chain_id, "chainUid": hex(&t.0), "root": hex(self.root),
            "batch": self.at.batch.to_string(), "nonce": self.at.nonce.to_string(), "validUntilBlock": self.at.until})
    }

    pub(crate) fn next(&self) -> Result<u64, SdkError> {
        self.seq.checked_add(1).ok_or(SdkError::Argument)
    }
}

impl AspPost<'_> {
    /// The struct `mtxPoolPostAspRoot` takes. `Argument`: a root that is no pool element.
    pub(crate) fn message(&self) -> Result<Value, SdkError> {
        let (w0, w1) = self.root.split_at_checked(32).ok_or(SdkError::Argument)?;
        let t = &self.token.pool;
        Ok(
            json!({"chainUid": hex(&t.0), "token": hex(&t.1), "root": {"w0": hex(w0), "w1": hex(w1)},
            "batch": self.at.batch.to_string(), "nonce": self.at.nonce.to_string(), "validUntilBlock": self.at.until}),
        )
    }

    /// What [`asp_root`] signs once `confirmed` is [`AspPost::shown`].
    pub(crate) fn body(&self, confirmed: &Value) -> Result<Value, SdkError> {
        Ok(
            json!({"domain": domain(self.token, self.chain_id), "root": self.message()?, "shown": confirmed,
            "by": {"ua": 0}}),
        )
    }

    pub(crate) fn ends(&self) -> Ends {
        Ends::AspRoot {
            asp: self.at.ua,
            batch: self.at.batch.to_be_bytes(),
            nonce: self.at.nonce.to_be_bytes(),
            root: self.root.to_vec(),
            seq: self.seq,
        }
    }
}

/// The signature of `key` over `body` by the pool's signing call `cmd`.
pub(crate) fn signature(cmd: &str, key: &dyn Signer, body: &Value) -> Result<Value, SdkError> {
    let signers = [key];
    let keys = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let mut out = free(cmd, body, &keys)?;
    let s = out.get_mut("ua").map(Value::take);
    s.ok_or(SdkError::Internal)
}

#[cfg(test)]
#[path = "deposit_tests.rs"]
mod tests;
