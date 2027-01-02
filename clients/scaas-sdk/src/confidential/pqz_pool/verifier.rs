// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's client of a token's verifier (spec §20, PQP-0097 to PQP-0105): who signs, read from the chain at one block; the request, its
//! times and its life across a restart; what each answer makes the client do; the verdict it expects, rebuilt from its own request and
//! never taken from the answer; the parts of an `msig` assembled by `scaas-ua` and checked by the chain before use. A refusal never makes
//! the client prove again. The operations and the sealed store that keeps a [`Life`] call these. UNAUDITED.
use super::pages::{spend_slot, step_a_slot};
use super::price::{lists, Admission, Cost, Encoding, Reach, Signer, Verifier};
use crate::confidential::verdict::{holds, slot_of};
use crate::confidential::words::{add, word};
use crate::line::{call_at, read_line, At, Line};
use crate::op::{addr20, final_block, hex};
use crate::records::MSIG;
use crate::records::{records, Recs};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, Bytes};
use alloy::sol_types::SolCall;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::verify::{self, PqzOutcome, PqzResult, PqzVerdictFields, VerifyAnswer};
use scaas_rpc::verify::{VerifyClient, VerifyStore};
use scaas_rpc::Purpose;
use scaas_ua::facade::pqz_pool::{
    assemble_verdict, pqz_request_abi, pqz_request_id, pqz_request_row_abi,
    verify_request_typed_data, PqzPoolDomain, PqzPoolVerifiedProof, PqzPoolVerifyClass,
};
use scaas_ua::ua_portable::{MemberSig, MsigAt, MsigStructure, UASig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

type W = [u8; 32];

alloy::sol! {
    struct Inner { uint16 index; bytes sig; }
    struct Member { uint16 index; Inner[] members; bytes sig; }
    struct Sig { bytes keyData; bytes signature; Member[] members; }
    function requireAuthorized(bytes32 ua, bytes32 purposeTag, bytes32 digest, Sig auth);
}

/// The token's verifier and what a verdict of it names, read at one block.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Side {
    pub ua: W,
    pub epoch: u32,
    /// `proofSystemId()` and `poolPsid()`
    pub psid: W,
    pub pool_psid: W,
    /// `proofSystemIdTax()` and `poolTaxPsid()`, where the token has them
    pub tax_psid: Option<W>,
    pub pool_tax_psid: Option<W>,
    pub verifier: Verifier,
    pub recs: Recs,
}

/// PQP-0097: the keys come from the chain. `RecipientUnverified`: a read that cannot be made, or a token that names no verifier; nothing
/// is asked then.
pub(crate) async fn read(sdk: &Sdk, chain: &str, token: &str) -> Result<(Side, Line), SdkError> {
    let ((side, ..), line) = read_with(sdk, chain, token, None, None).await?;
    Ok((side, line))
}

/// What the token's statement view answered: its bytes as they came, or its revert's text.
pub(super) type Viewed = Result<Bytes, String>;

/// The record before a continuation: its recipient is a party of the continuation's request (VS-0003).
pub(super) struct Before {
    /// its nullifier's key
    key: W,
    /// the entry is a link: the spend itself may name the recipient
    link: bool,
}

impl Before {
    /// Of `op`, `{entry, args}`; `None`: an entry whose party no record names.
    pub(super) fn of(op: &Value) -> Result<Option<Before>, SdkError> {
        let (arg, link) = match op.get("entry").and_then(Value::as_str) {
            Some("mtxPoolWithdrawStepB" | "mtxPoolPayWithTax") => ("/args/b", false),
            Some("mtxPoolLink") => ("/args/l", true),
            _ => return Ok(None),
        };
        let of = op.pointer(arg).ok_or(SdkError::Internal)?;
        let nf = super::withdraw::field(of, "nullifier")?;
        let key = super::withdraw::nullifier_key(&nf);
        Ok(Some(Before { key, link }))
    }

    /// The recipient it names on the token `t` at `at`'s block; zero: there is no such record there.
    async fn recipient(&self, pool: &EvmPool, at: &At, t: Address) -> Result<W, ReadError> {
        let to = word(pool, at, t, &add(&step_a_slot(&self.key), 2)).await?;
        match self.link && to == W::default() {
            true => word(pool, at, t, &add(&spend_slot(&self.key), 3)).await,
            false => Ok(to),
        }
    }

    /// The first block above `above` and up to `head` that has it, by the record alone; `None`: none has, or a node does not say.
    pub(super) async fn block(
        &self,
        pool: &EvmPool,
        t: Address,
        (above, head): (u64, u64),
    ) -> Option<u64> {
        let has = async |n| {
            let read = |at| async move { self.recipient(pool, &at, t).await };
            let to = pool.read_at_block(BlockChoice::Number(n), Purpose::Plain, read);
            Some(to.await.ok()?.value != W::default())
        };
        let (mut without, mut with) = (above, head);
        if !has(with).await? {
            return None;
        }
        while with - without > 1 {
            let mid = without + (with - without) / 2;
            match has(mid).await? {
                true => with = mid,
                false => without = mid,
            }
        }
        Some(with)
    }
}

/// [`read`] with the number of the final block it was read at and, at the same block, of `view` (a block, the calldata of a statement
/// view) that view's answer (`None`: no view, or the final block is not above the one named), and the recipient `before` names.
#[allow(clippy::type_complexity)]
pub(super) async fn read_with(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    view: Option<(u64, Bytes)>,
    before: Option<&Before>,
) -> Result<((Side, u64, Option<Viewed>, Option<W>), Line), SdkError> {
    let t = Address::from(addr20(&token.to_ascii_lowercase())?);
    let (chain_profile, ..) = crate::op::evm(sdk, chain)?;
    let view = &view;
    let side = |pool: Arc<EvmPool>, at: At, line: Line| async move {
        let side = side_at(&pool, &at, t, &line).await?;
        let viewed = match view {
            Some((above, call)) if at.number > *above => {
                match pool.call_at(&at, t, call.clone()).await {
                    Ok(b) => Some(Ok(b)),
                    Err(ReadError::Revert { reason, .. }) => Some(Err(reason)),
                    Err(e) => return Err(e),
                }
            }
            _ => None,
        };
        let to = match before {
            Some(b) => Some(b.recipient(&pool, &at, t).await?),
            None => None,
        };
        Ok((side, at.number, viewed, to))
    };
    let read = read_line(
        sdk,
        chain,
        final_block(&chain_profile),
        Purpose::Plain,
        side,
    )
    .await;
    read.map_err(|_| SdkError::RecipientUnverified)
}

/// [`Side`] of the token `t` at `at`'s block.
pub(super) async fn side_at(
    pool: &EvmPool,
    at: &At,
    t: Address,
    line: &Line,
) -> Result<Side, ReadError> {
    let bad = |why| crate::line::malformed(at, why);
    let ua = word(pool, at, t, &slot_of("pqzVerifierUA").0).await?;
    let (slot, b, w) = slot_of("pqzVerifierEpoch");
    let epoch = word(pool, at, t, &slot).await?;
    let epoch = epoch.get(32 - b - w..32 - b).unwrap_or_default();
    let epoch = epoch.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b));
    let psid = word(pool, at, t, &slot_of("psid").0).await?;
    let pool_psid = call_at(pool, at, t, "poolPsid()", &[]).await?;
    let pool_psid = pool_psid
        .try_into()
        .map_err(|_| bad("a poolPsid that is no word"))?;
    // the kinds without the tax round have no such view, a pool-less token no pool's: no id, so no taxed entry is asked for
    let tax = |view| {
        let (pool, at) = (pool, &at);
        async move {
            match call_at(pool, at, t, view, &[]).await {
                Ok(w) => Ok(W::try_from(w).ok().filter(|w| *w != [0; 32])),
                Err(ReadError::Revert { .. }) => Ok(None),
                Err(e) => Err(e),
            }
        }
    };
    let tax_psid = tax("proofSystemIdTax()").await?;
    let pool_tax_psid = tax("poolTaxPsid()").await?;
    let recs = records(pool, at, line, ua).await?;
    let one = |kind| {
        let (index, weight) = (0, 1);
        Verifier::Single(Signer {
            index,
            ua,
            kind,
            weight,
        })
    };
    let verifier = match recs.members(ua) {
        None if ua != [0; 32] && scaas_ua::in_native_space(&ua) => one(0),
        None => return Err(ReadError::Failure(no_verifier(at))),
        Some((MSIG, first)) => {
            let now = recs.msig_at(ua, None);
            let (now, enabled, version) = now.unwrap_or((first, [0xff; 32], 0));
            let s = MsigStructure::from_key_data(&now)
                .map_err(|_| bad("an msig that does not parse"))?;
            let on = |i: u16| {
                let byte = enabled.get(31 - usize::from(i) / 8);
                byte.is_some_and(|b| b >> (i % 8) & 1 == 1) && recs.accepted(ua, i)
            };
            let slots = s
                .members
                .iter()
                .zip(0u16..)
                .filter(|(_, i)| *i < 256 && on(*i));
            let slots = slots.map(|(m, index)| Signer {
                index,
                ua: m.id,
                kind: m.kind,
                weight: u64::from(m.weight),
            });
            Verifier::Msig {
                version,
                threshold: u64::from(s.threshold),
                slots: slots.collect(),
            }
        }
        Some((kind, _)) => one(kind),
    };
    Ok(Side {
        ua,
        epoch,
        psid,
        pool_psid,
        tax_psid,
        pool_tax_psid,
        verifier,
        recs,
    })
}

fn no_verifier(at: &At) -> scaas_rpc::EndpointFailure {
    let kind = scaas_rpc::FailureKind::AnswerMalformed;
    scaas_rpc::EndpointFailure::new(at.endpoint, kind, "the token names no registered verifier")
}

impl Side {
    /// The proof system id a verdict on `entry` names (PQP-0101, D-V13): `poolPsid()` for an entry a pool proof is in, the token's tax id
    /// for a taxed payment, the pool's for the pool's (PPX-0063), the value id for every other one, step 1 included. `None`: a taxed
    /// entry of a token that has no such id.
    fn psid_of(&self, entry: &str) -> Option<W> {
        match entry {
            "mtxConfidentialPayWithTax" => self.tax_psid,
            "mtxPoolPayWithTax" => self.pool_tax_psid,
            e if POOL_PROOFS.contains(&e) => Some(self.pool_psid),
            _ => Some(self.psid),
        }
    }
}

/// The entries a pool proof is in, the taxed payment's apart.
const POOL_PROOFS: [&str; 7] = [
    "mtxPoolDepositComplete",
    "mtxPoolWithdraw",
    "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden",
    "mtxPoolWithdrawStepB",
    "mtxPoolRagequit",
    "mtxPoolLink",
];

/// The entries of VS-0003's map a verifier is asked about here, a disclosure apart.
pub(super) const ENTRIES: [&str; 16] = [
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
    "mtxConfidentialPayWithTax",
    "mtxPoolDepositHidden",
    "mtxPoolDepositComplete",
    "mtxPoolWithdraw",
    "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden",
    "mtxPoolWithdrawStepB",
    "mtxPoolPayWithTax",
    "mtxPoolRagequit",
    "mtxPoolLink",
];

/// What a request asks about.
#[derive(Clone)]
pub(crate) struct About {
    pub chain_id: u64,
    pub token: [u8; 20],
    pub entry: &'static str,
    pub args: Value,
    /// the fields of `op` the entry names beside its arguments (VS-0001): a debit's or step 1's `binding`, a burn's `amount` and
    /// `recipient` or its `unwrap`; empty for any other entry
    pub named: Map<String, Value>,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    /// the party VS-0003 lets authenticate it
    pub subject: W,
}

crate::text::name_only!(About, Life);

/// A request's two times, multiples of 60 in Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Times {
    pub expires_at: u64,
    pub valid_until: u64,
}

fn minute(t: u64) -> u64 {
    t - t % 60
}

/// PQP-0105's times at the head time `head`, within a signer's caps `(request_max_secs, valid_max_secs)`. `pick(n)` draws one of `0..n`.
/// `None`: the caps leave no time a verdict could still be used at; that signer is not asked.
pub(crate) fn times(
    head: u64,
    (request_max, valid_max): (u64, u64),
    expires_at: Option<u64>,
    margin: u64,
    pick: impl FnOnce(u64) -> u64,
) -> Option<Times> {
    let latest = minute(head.saturating_add(valid_max));
    let expires = |t: u64| t > head && t <= head.saturating_add(request_max) && t <= latest;
    let expires_at =
        expires_at.unwrap_or_else(|| minute(head.saturating_add(request_max.min(600))).min(latest));
    if !expires(expires_at) || !expires_at.is_multiple_of(60) {
        return None;
    }
    // used for a minute at least, the margin kept (OPL-0003)
    let least = head
        .checked_add(margin)?
        .checked_add(60)?
        .checked_next_multiple_of(60)?;
    let (next, last) = (expires_at.checked_add(60)?, expires_at.checked_add(600)?);
    let (from, to) = (least.max(next), latest.min(last));
    let valid_until = if from <= to {
        from + 60 * pick((to - from) / 60 + 1)
    } else {
        // never a time outside the caps: the last they allow, `expiresAt` itself included
        latest
    };
    (valid_until >= least && valid_until >= expires_at).then_some(Times {
        expires_at,
        valid_until,
    })
}

/// A signer asked, and where its answer stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AskedOf {
    pub ua: W,
    pub index: u16,
    /// what it is asked in: ABI where its result fits no JSON answer (PQP-0098), at an endpoint or in a store row
    pub encoding: Encoding,
    /// the endpoints it was sent to, each by its name in the chain profile, with the head's time it took the request at (`None`: its
    /// answer may have been lost): its result is fetched there by id, after the expiry too
    sent: BTreeMap<String, Option<u64>>,
    /// the endpoints that failed since the turn began (PQP-0143 point 3): a renewal goes on behind them
    passed: BTreeSet<String>,
    /// those that answered that they do not serve this request
    not_served: BTreeSet<String>,
    /// of those, the ones on a release without the entry
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unknown: BTreeSet<String>,
    /// the stores its request row is put on, by name; one not here is never read
    puts: BTreeMap<String, Put>,
    state: State,
}

/// A put, on the row before it is made: a kill between the two costs one read that finds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    /// the head's time
    at: u64,
    made: bool,
    /// recorded in this call: [`Life::put`] makes it
    #[serde(skip)]
    now: bool,
}

/// How long a path that has the request may stay without a result, by the head's time (PQP-0105, PQP-0143 point 3).
const PATIENCE: u64 = 60;

impl AskedOf {
    /// The first of `names` this request may be posted to in this turn.
    fn turn(&self, names: &[String]) -> Option<usize> {
        let out = |n: &String| self.passed.contains(n) || self.not_served.contains(n);
        names.iter().position(|n| !out(n))
    }

    /// Whether the endpoint `name` took the request at the head's time `head` and is not passed over.
    fn has(&self, name: &str, head: u64) -> bool {
        self.sent.get(name) == Some(&Some(head)) && !self.passed.contains(name)
    }

    /// The endpoints a renewal at `head` does not begin with: those that failed, and one that took the request and gave nothing in time.
    fn behind(&self, head: u64) -> BTreeSet<String> {
        let late = |t: &Option<u64>| t.is_some_and(|t| head >= t.saturating_add(PATIENCE));
        let late = self.sent.iter().filter(|(_, t)| late(t)).map(|(n, _)| n);
        self.passed.iter().chain(late).cloned().collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// asked, or to be asked
    Due,
    /// its verdict or part is held: it verified
    Held,
    /// this request is never sent to it again; its stores are read on, and a valid part there still wins (PQP-0100)
    Ended,
}

/// What the client does on an answer (PQP-0100).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// the same request again, unchanged, after a back-off or at the next endpoint
    SameAgain,
    /// a new request with shorter times
    ShorterTimes,
    /// this endpoint does not serve it
    NextEndpoint,
    /// the request is wrong: never sent again as it is
    FixRequest,
    /// a final record: another `requestId` after a back-off, or another member
    NewRequest,
    /// the chain is read again, and a new request made once the statement rebuilt there is this one
    ReadChain,
    /// no new request over this statement to this signer
    EndStatement,
    /// no new request over this proof to this signer; the proof is kept
    EndProof,
    /// a new request in ABI, and where it was in ABI the signer is not counted
    AskInAbi,
}

/// The endpoint's release has no such entry in its map: its own limit, no fault of the request (PQP-0100).
pub(super) const UNKNOWN_ENTRY: &str = "UNKNOWN_ENTRY";

/// The action for `code`; `recorded`: it is a final record's, which answers the same request the same for ever. An unknown code ends the
/// request, as a wrong one does.
pub(crate) fn action(code: &str, recorded: bool) -> Action {
    match code {
        "RATE_LIMITED" | "BUSY" | "BODY_TIMEOUT" | "UNKNOWN_REQUEST" => Action::SameAgain,
        "RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" if !recorded => Action::SameAgain,
        "REQUEST_EXPIRED" | "VALID_UNTIL_RANGE" => Action::ShorterTimes,
        "CHAIN_MISMATCH" | "NOT_THIS_VERIFIER" | "OP_NOT_SERVED" | "NOT_A_TOKEN"
        | "UNKNOWN_RELEASE" | "FOREIGN_REGISTRY" | "FOREIGN_CHAIN_UID" | UNKNOWN_ENTRY => {
            Action::NextEndpoint
        }
        "BODY_TOO_LARGE"
        | "JSON_TOO_DEEP"
        | "BAD_REQUEST"
        | "STATEMENT_LENGTH"
        | "PROOF_TOO_LARGE"
        | "SUBJECT_MISMATCH"
        | "SUBJECT_SIG_INVALID" => Action::FixRequest,
        "STATEMENT_VIEW_REVERTED"
        | "STATEMENT_MISMATCH"
        | "AUDITOR_REFUSED"
        | "AUDITOR_KEY_MOVED"
        | "SECOND_AUDITOR_REFUSED"
        | "SECOND_AUDITOR_KEY_MOVED" => Action::ReadChain,
        "VERDICT_ZERO" => Action::EndProof,
        "RESULT_TOO_LARGE" => Action::AskInAbi,
        "KEY_RECORD_FULL" => Action::NewRequest,
        c if c.starts_with("KEY_") || c.starts_with("POP_") => Action::EndStatement,
        // `VERIFIER_FAULT`, `RPC_*` and a quota hook's code
        _ if recorded => Action::NewRequest,
        _ => Action::FixRequest,
    }
}

/// A signer's endpoints and their names in the chain profile, in one order.
#[derive(Clone)]
pub(crate) struct Direct {
    pub names: Vec<String>,
    pub client: VerifyClient,
}

/// A signer's store and its name in the chain profile.
pub(crate) type Named = (String, Arc<dyn VerifyStore>);

/// The endpoints and the stores this configuration names per signer.
#[derive(Clone, Default)]
pub(crate) struct Paths {
    pub endpoints: BTreeMap<W, Direct>,
    pub stores: BTreeMap<W, Vec<Named>>,
}

impl Paths {
    fn stores(&self, ua: &W) -> &[Named] {
        self.stores.get(ua).map_or(&[], Vec::as_slice)
    }
    /// Whether any signer is asked at an endpoint, and any by a store.
    pub(crate) fn kinds(&self) -> (bool, bool) {
        let stores = self.stores.values().any(|s| !s.is_empty());
        (!self.endpoints.is_empty(), stores)
    }
}

/// The rows of one store read at a time (VS-0036 `list_max`).
const LIST_MAX: usize = 16;

/// A request with everything kept of it (PQP-0105): the bytes every signer was sent, who was asked, what came back. It holds no secret of
/// the wallet, and it is kept across a restart while a verdict over it can still be used.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Life {
    pub(super) request: Value,
    pub(super) entry: String,
    /// of `request`, and not kept with it (VS-0002): the row's reader makes it again
    #[serde(skip)]
    pub(super) id: W,
    /// `{envelope, auth}` beside the request on a store, for a carrier (VS-0032; [`super::carrier::signed_form`])
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) signed_form: Option<Value>,
    /// the verifier asked, its epoch in the verdict expected
    verifier: W,
    pub(super) expected: Verdict,
    pub(super) expires_at: u64,
    asked: Vec<AskedOf>,
    /// `(slot, signature)`, verified
    parts: Vec<(u16, Vec<u8>)>,
    /// a single key's `(keyData, signature)`, the chain's own check passed
    verdicts: Vec<(Vec<u8>, Vec<u8>)>,
}

/// What a result brings over the verdict expected, its signature not judged yet.
enum Brought {
    Part(u16, Vec<u8>),
    Verdict(Vec<u8>, Vec<u8>),
}

/// The seven fields of `PqzVerdict`, rebuilt from the client's own request (PQP-0101).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verdict {
    token: [u8; 20],
    chain_id: u64,
    psid: W,
    statement_hash: W,
    proof_hash: W,
    epoch: u32,
    valid_until: u64,
}

impl Verdict {
    /// `Argument`: a taxed entry of a token without that tax id.
    fn expected(a: &About, side: &Side, valid_until: u64) -> Result<Self, SdkError> {
        Ok(Verdict {
            token: a.token,
            chain_id: a.chain_id,
            psid: side.psid_of(a.entry).ok_or(SdkError::Argument)?,
            statement_hash: scaas_ua::keccak256(&a.statement),
            proof_hash: scaas_ua::keccak256(&a.proof),
            epoch: side.epoch,
            valid_until,
        })
    }

    fn is(&self, v: &PqzVerdictFields) -> bool {
        let of = Verdict {
            token: v.token,
            chain_id: v.chain_id,
            psid: v.proof_system_id,
            statement_hash: v.statement_hash,
            proof_hash: v.proof_hash,
            epoch: v.epoch,
            valid_until: v.valid_until,
        };
        *self == of
    }

    pub(crate) fn json(&self) -> Value {
        json!({"token": hex(&self.token), "chainId": self.chain_id, "proofSystemId": hex(&self.psid),
            "statementHash": hex(&self.statement_hash), "proofHash": hex(&self.proof_hash),
            "pqzVerifierEpoch": self.epoch, "validUntil": self.valid_until.to_string()})
    }

    pub(super) fn valid_until(&self) -> u64 {
        self.valid_until
    }

    fn digest(&self, chain_uid: &W) -> Result<W, SdkError> {
        let v = self.json();
        let td =
            scaas_ua::wallet::pqz_verdict_typed_data(&self.token, self.chain_id, chain_uid, &v)?;
        Ok(td.digest()?)
    }
}

/// The request of `a` to `side`'s verifier (VS-0001), its authentication left out.
pub(crate) fn request(a: &About, side: &Side, t: Times) -> Value {
    let mut op = a.named.clone();
    op.insert("entry".into(), a.entry.into());
    op.insert("args".into(), a.args.clone());
    json!({"v": 1, "chainId": a.chain_id, "token": hex(&a.token), "verifier": hex(&side.ua), "pqzVerifierEpoch": side.epoch,
        "op": op, "statement": hex(&a.statement), "proof": hex(&a.proof),
        "verdictValidUntil": t.valid_until.to_string(), "expiresAt": t.expires_at.to_string(), "subject": hex(&a.subject)})
}

/// Where a request stands at the head's time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// sent and fetched
    Open,
    /// nothing is sent any more, results are still fetched; a replacement is due where no verdict is held
    Expired,
    /// another verifier or epoch, or no verdict over it can be used: dropped whole
    Over,
}

impl Life {
    /// `auth`: the `UASig` over the request ([`request`] of the same three), under the field VS-0003 names. `admitted`: the signers
    /// that are counted; no other is ever asked. `Argument`: an entry outside VS-0003's map, or `named` that is not the fields it names.
    // no caller yet: a step 2's verdict of an `OFFCHAIN` token
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        a: &About,
        side: &Side,
        t: Times,
        auth: (&str, &UASig),
        admitted: &Admission,
    ) -> Result<Self, SdkError> {
        Self::with_auth(a, side, t, (auth.0, sig_json(auth.1)), admitted)
    }

    /// [`Life::new`] with the `UASig` in its named form, as an operation holds its own.
    pub(crate) fn with_auth(
        a: &About,
        side: &Side,
        t: Times,
        auth: (&str, Value),
        admitted: &Admission,
    ) -> Result<Self, SdkError> {
        let mut request = request(a, side, t);
        let id = pqz_request_id(&request)?;
        let fields = request.as_object_mut().ok_or(SdkError::Internal)?;
        fields.insert(auth.0.into(), auth.1);
        // whoever signed it, also a store's row: a signature no verifier reads (VS-0005) is `Argument` here, before any request
        pqz_request_abi(&request)?;
        let counted = |s: &Signer| {
            let of = admitted.signers.iter().find(|(i, _)| *i == s.index)?;
            Some(AskedOf {
                ua: s.ua,
                index: s.index,
                encoding: of.1,
                sent: BTreeMap::new(),
                passed: BTreeSet::new(),
                not_served: BTreeSet::new(),
                unknown: BTreeSet::new(),
                puts: BTreeMap::new(),
                state: State::Due,
            })
        };
        Ok(Life {
            entry: a.entry.into(),
            id,
            signed_form: None,
            verifier: side.ua,
            expected: Verdict::expected(a, side, t.valid_until)?,
            expires_at: t.expires_at,
            asked: side.verifier.signers().iter().filter_map(counted).collect(),
            parts: vec![],
            verdicts: vec![],
            request,
        })
    }

    /// `verifier`, `epoch`: the token's at the block read; `head` its time.
    pub(crate) fn phase(&self, head: u64, verifier: &W, epoch: u32, margin: u64) -> Phase {
        let same = *verifier == self.verifier && epoch == self.expected.epoch;
        if !same || !holds(self.expected.valid_until, head, margin) {
            return Phase::Over;
        }
        if head < self.expires_at {
            Phase::Open
        } else {
            Phase::Expired
        }
    }

    /// What `r` brings of the signer `i` over the verdict expected; `None`: another's, another request's or another verdict's. Every
    /// field compared is public, so it is no answer before [`Life::hold`] judged its signature. `Err`: its refusal's code.
    fn take(&self, i: usize, r: PqzResult) -> Result<Option<Brought>, String> {
        let Some(a) = self.asked.get(i) else {
            return Ok(None);
        };
        let ours = r.request_id == self.id && r.writer == a.ua;
        Ok(match r.outcome {
            PqzOutcome::Refusal { code } if ours => return Err(code),
            PqzOutcome::Verdict {
                verdict,
                key_data,
                signature,
            } if ours && a.ua == self.verifier && self.expected.is(&verdict) => {
                Some(Brought::Verdict(key_data, signature))
            }
            PqzOutcome::Part {
                verdict,
                index,
                sig,
            } if ours
                && a.ua != self.verifier
                && index == a.index
                && self.expected.is(&verdict) =>
            {
                Some(Brought::Part(index, sig))
            }
            _ => None,
        })
    }

    /// Holds `b` for the signer `i` once its signature verifies, a part's here and a single key's verdict by the chain; `false`: it does
    /// not, and is dropped. `None`: the chain could not be asked, which says nothing of `b`.
    async fn hold(
        &mut self,
        i: usize,
        b: Brought,
        on: &On<'_>,
        chain: (&Sdk, &str),
    ) -> Option<bool> {
        match b {
            Brought::Part(index, sig) => {
                if !on.part_ok(&self.expected, index, &sig) {
                    return Some(false);
                }
                self.parts.push((index, sig));
            }
            Brought::Verdict(key_data, signature) => {
                let sig = single(&key_data, &signature);
                let ok = on.authorized(chain.0, chain.1, self, &sig).await;
                if !ok.ok()? {
                    return Some(false);
                }
                self.verdicts.push((key_data, signature));
            }
        }
        self.set(i, |a| a.state = State::Held);
        Some(true)
    }

    /// Its store row, in the encoding its signer answers in.
    fn row(&self, e: Encoding) -> Result<(Vec<u8>, verify::Encoding), SdkError> {
        // VS-0032: the verifier and the expiry copied beside the request, so that a store can list and expire it
        let r = &self.request;
        let mut row =
            json!({"v": 1, "verifier": r["verifier"], "expiresAt": r["expiresAt"], "request": r});
        if let (Some(f), Some(o)) = (&self.signed_form, row.as_object_mut()) {
            o.insert("signedForm".into(), f.clone());
        }
        Ok(match e {
            Encoding::Json => (row.to_string().into_bytes(), verify::Encoding::Json),
            Encoding::Abi => (pqz_request_row_abi(&row)?, verify::Encoding::Abi),
        })
    }

    /// Reads on as a carrier does: the request is on its way already, on whichever of `paths`, so nothing is put or posted before a signer
    /// says that it does not hold it.
    // no caller yet: the custody and carrier calls (L6 Tasks 20 and 21)
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn carried(&mut self, paths: &Paths) {
        for a in &mut self.asked {
            let names = paths.endpoints.get(&a.ua).map_or(&[][..], |d| &d.names);
            a.sent = names.iter().map(|n| (n.clone(), Some(u64::MAX))).collect();
            let put = Put {
                at: 0,
                made: true,
                now: false,
            };
            let stores = paths.stores(&a.ua).iter();
            a.puts = stores.map(|(n, _)| (n.clone(), put)).collect();
        }
    }

    /// The endpoints each signer's next request does not begin with ([`AskedOf::behind`]).
    pub(super) fn behind(&self, head: u64) -> Vec<(W, BTreeSet<String>)> {
        let of = |a: &AskedOf| (a.ua, a.behind(head));
        self.asked.iter().map(of).collect()
    }

    /// A renewal goes on where the last request stopped, not at the first endpoint again (PQP-0143 point 3).
    pub(super) fn goes_on_behind(&mut self, last: Vec<(W, BTreeSet<String>)>) {
        for (ua, passed) in last {
            if let Some(a) = self.asked.iter_mut().find(|a| a.ua == ua) {
                a.passed = passed;
            }
        }
    }

    /// Whether some signer may still answer this request.
    pub(super) fn goes_on(&self) -> bool {
        let ended = |a: &AskedOf| matches!(a.state, State::Held | State::Ended);
        !self.asked.iter().all(ended)
    }

    /// The signers not reached because every endpoint of theirs is on a release without this entry (PQP-0100).
    pub(super) fn unserved(&self, paths: &Paths) -> Vec<W> {
        let none = |a: &&AskedOf| {
            let names = paths.endpoints.get(&a.ua).map_or(&[][..], |d| &d.names);
            let all = !names.is_empty() && names.iter().all(|n| a.unknown.contains(n));
            all && a.state == State::Ended
        };
        self.asked.iter().filter(none).map(|a| a.ua).collect()
    }

    /// What the signer `ua` was asked in.
    pub(super) fn encoding(&self, ua: &W) -> Option<Encoding> {
        self.asked.iter().find(|a| a.ua == *ua).map(|a| a.encoding)
    }

    /// One round with every signer that has not answered (PQP-0143 point 3): what was sent is fetched, then, before the expiry by the
    /// head's time `head`, the request goes to its endpoints in turn until one takes it; where every one failed its stores are due, each put
    /// recorded here and made by [`Life::put`] once the row is written. `on`, `chain`: what a result's signature is checked by. What each
    /// answer asks of the caller beyond the next round, by signer.
    pub(crate) async fn round(
        &mut self,
        on: &On<'_>,
        chain: (&Sdk, &str),
        paths: &Paths,
        head: u64,
    ) -> Vec<(W, Action)> {
        let mut out = vec![];
        for i in 0..self.asked.len() {
            let Some(ua) = self.asked.get(i).map(|a| a.ua) else {
                continue;
            };
            let stores = paths.stores(&ua);
            self.read_stores(i, stores, on, chain).await;
            let direct = paths.endpoints.get(&ua);
            let names = direct.map_or(&[][..], |d| &d.names);
            for (n, name) in names.iter().enumerate() {
                let Some(d) = direct.filter(|_| self.waits(i, name)) else {
                    continue;
                };
                let answer = d.client.fetch(n, &self.id).await;
                let at = (i, name.as_str(), None);
                out.extend(self.answered(at, answer, on, chain).await);
            }
            let Some(a) = self.asked.get_mut(i) else {
                continue;
            };
            if a.state != State::Due || head >= self.expires_at {
                continue;
            }
            let waits = |t: u64| head < t.saturating_add(PATIENCE);
            let mut on_its_way = a.sent.iter().filter(|(n, _)| !a.passed.contains(*n));
            if on_its_way.any(|(n, t)| names.contains(n) && t.is_some_and(waits)) {
                continue;
            }
            a.passed = a.behind(head);
            if a.puts.values().any(|p| p.made && waits(p.at)) {
                continue;
            }
            let put = a.puts.values().any(|p| p.made);
            if a.turn(names).is_none() && (stores.is_empty() || put) {
                a.passed.clear();
            }
            let mut taken = false;
            while let Some((d, n, name)) = self.next(i, direct) {
                let encoding = self.asked.get(i).map(|a| a.encoding);
                let sent = match encoding {
                    Some(Encoding::Abi) => {
                        pqz_request_abi(&self.request).map(|b| (b, verify::Encoding::Abi))
                    }
                    _ => Ok((
                        self.request.to_string().into_bytes(),
                        verify::Encoding::Json,
                    )),
                };
                let Ok((body, encoding)) = sent else {
                    self.set(i, |a| a.state = State::Ended);
                    out.push((ua, Action::FixRequest));
                    break;
                };
                let answer = d.client.post(n, &body, encoding).await;
                let at = (i, name, Some(head));
                out.extend(self.answered(at, answer, on, chain).await);
                taken = self.asked.get(i).is_some_and(|a| a.has(name, head));
                if taken {
                    break;
                }
            }
            let Some(a) = self.asked.get_mut(i) else {
                continue;
            };
            if taken || a.state != State::Due {
                continue;
            }
            // every endpoint failed in this round, or there is none
            let unmade = |n: &&Named| !a.puts.get(&n.0).is_some_and(|p| p.made);
            let due: Vec<_> = stores
                .iter()
                .filter(unmade)
                .map(|(n, _)| n.clone())
                .collect();
            let unserved = names.iter().all(|n| a.not_served.contains(n));
            if !due.is_empty() {
                let now = Put {
                    at: head,
                    made: false,
                    now: true,
                };
                a.puts.extend(due.into_iter().map(|n| (n, now)));
            } else if unserved && put {
                out.push((ua, Action::NewRequest));
            } else if unserved && !names.is_empty() {
                a.state = State::Ended;
                out.push((ua, Action::NextEndpoint));
            }
        }
        out
    }

    /// Whether the signer `i` is still asked and the endpoint `name` has the request.
    fn waits(&self, i: usize, name: &str) -> bool {
        let a = self.asked.get(i);
        a.is_some_and(|a| a.state == State::Due && a.sent.contains_key(name))
    }

    /// The endpoint the signer `i` is asked at next in this turn, its place and its name.
    fn next<'a>(
        &self,
        i: usize,
        direct: Option<&'a Direct>,
    ) -> Option<(&'a Direct, usize, &'a str)> {
        let (a, d) = (self.asked.get(i)?, direct?);
        let n = a.turn(&d.names).filter(|_| a.state == State::Due)?;
        Some((d, n, d.names.get(n)?))
    }

    /// Takes the answer of the signer `i`'s endpoint `name`: to a post at the head's time, or (`None`) to a fetch.
    async fn answered(
        &mut self,
        (i, name, posted): (usize, &str, Option<u64>),
        answer: Result<VerifyAnswer, scaas_rpc::EndpointFailure>,
        on: &On<'_>,
        chain: (&Sdk, &str),
    ) -> Option<(W, Action)> {
        let ua = self.asked.get(i)?.ua;
        let name = name.to_owned();
        let refused = match answer {
            Ok(VerifyAnswer::Pending) => {
                // taken once; a fetch that finds it pending is no new taking
                if let Some(head) = posted {
                    self.set(i, |a| {
                        a.sent.insert(name, Some(head));
                    });
                }
                return None;
            }
            Ok(VerifyAnswer::Final(r)) => match self.take(i, *r) {
                Ok(b) => {
                    let held = match b {
                        Some(b) => self.hold(i, b, on, chain).await,
                        None => Some(false),
                    };
                    self.set(i, |a| match (held, posted) {
                        (Some(true), _) | (None, None) => {}
                        // another request's, another verdict or a signature that does not verify: not an answer
                        (Some(false), _) => {
                            a.sent.remove(&name);
                            a.passed.insert(name);
                        }
                        // it has the request, and its answer is fetched once the chain can be asked about it
                        (None, Some(head)) => {
                            a.sent.insert(name, Some(head));
                        }
                    });
                    return None;
                }
                Err(code) => action(&code, true),
            },
            Ok(VerifyAnswer::Refused { code, .. }) => {
                if code == "UNKNOWN_REQUEST" {
                    self.set(i, |a| {
                        a.sent.remove(&name);
                        a.passed.insert(name);
                    });
                    return None;
                }
                if code == UNKNOWN_ENTRY {
                    self.set(i, |a| {
                        a.unknown.insert(name.clone());
                    });
                }
                action(&code, false)
            }
            Err(_) => {
                if posted.is_some() {
                    self.set(i, |a| {
                        a.sent.insert(name.clone(), None);
                    });
                }
                Action::SameAgain
            }
        };
        match refused {
            Action::SameAgain | Action::NextEndpoint => {
                self.set(i, |a| {
                    if refused == Action::NextEndpoint {
                        a.sent.remove(&name);
                        a.not_served.insert(name.clone());
                    }
                    // a fetch that fails leaves what was taken where it is, for its minute
                    if posted.is_some() || refused == Action::NextEndpoint {
                        a.passed.insert(name);
                    }
                });
                None
            }
            _ => {
                self.set(i, |a| a.state = State::Ended);
                Some((ua, refused))
            }
        }
    }

    /// Reads the results of the signer `i` on those of `stores` its row is put on.
    async fn read_stores(&mut self, i: usize, stores: &[Named], on: &On<'_>, chain: (&Sdk, &str)) {
        for (name, s) in stores {
            let Some(a) = self.asked.get(i) else { return };
            if a.state == State::Held {
                return;
            }
            if !a.puts.contains_key(name) {
                continue;
            }
            let rows = verify::results(s.as_ref(), &a.ua, &self.id, LIST_MAX).await;
            for r in rows.unwrap_or_default() {
                // a refusal read from a store is anyone's: no answer
                if let Ok(Some(b)) = self.take(i, r) {
                    if self.hold(i, b, on, chain).await == Some(true) {
                        return;
                    }
                }
            }
        }
    }

    /// Whether [`Life::round`] recorded a put that is not made yet.
    pub(crate) fn due(&self) -> bool {
        let mut puts = self.asked.iter().flat_map(|a| a.puts.values());
        puts.any(|p| p.now)
    }

    /// Makes the puts the last round recorded, the row written since, and reads those stores.
    pub(crate) async fn put(&mut self, on: &On<'_>, chain: (&Sdk, &str), paths: &Paths) {
        for i in 0..self.asked.len() {
            let Some(a) = self.asked.get(i) else { return };
            if !a.puts.values().any(|p| p.now) {
                continue;
            }
            let (row, stores) = (self.row(a.encoding), paths.stores(&a.ua));
            for (name, s) in stores {
                let now = |a: &AskedOf| a.puts.get(name).is_some_and(|p| p.now);
                if !self.asked.get(i).is_some_and(now) {
                    continue;
                }
                let made = match &row {
                    Ok((row, e)) => verify::put(s.as_ref(), &self.entry, row, *e).await.is_ok(),
                    Err(_) => false,
                };
                self.set(i, |a| {
                    if let Some(p) = a.puts.get_mut(name) {
                        (p.made, p.now) = (made, false);
                    }
                });
            }
            self.set(i, |a| {
                // no store took it: the endpoints again
                if !a.puts.values().any(|p| p.made) {
                    a.passed.clear();
                }
            });
            self.read_stores(i, stores, on, chain).await;
        }
    }

    fn set(&mut self, i: usize, f: impl FnOnce(&mut AskedOf)) {
        if let Some(a) = self.asked.get_mut(i) {
            f(a);
        }
    }
}

/// A single key's `UASig`.
fn single(key_data: &[u8], signature: &[u8]) -> UASig {
    UASig {
        key_data: key_data.to_vec(),
        signature: signature.to_vec(),
        members: vec![],
    }
}

fn sig_json(s: &UASig) -> Value {
    let members = s.members.iter().map(|m| {
        let inner = m
            .members
            .iter()
            .map(|x| json!({"index": x.index, "sig": hex(&x.sig)}));
        json!({"index": m.index, "members": inner.collect::<Vec<_>>(), "sig": hex(&m.sig)})
    });
    json!({"keyData": hex(&s.key_data), "signature": hex(&s.signature), "members": members.collect::<Vec<_>>()})
}

/// The chain a verdict is checked on.
pub(crate) struct On<'a> {
    pub domain: &'a PqzPoolDomain,
    pub registry: &'a scaas_ua::Domain,
    pub side: &'a Side,
}

impl On<'_> {
    fn assembled(&self, v: &Verdict, parts: &[MemberSig]) -> Result<Option<UASig>, SdkError> {
        self.assembled_over(v, parts, &|id, v| self.side.recs.msig_at(id, v))
    }

    /// Whether `sig` is slot `index`'s signature of `v`: the assembly's own check of that part, over the verifier's structure in force
    /// with that member's weight for its threshold.
    fn part_ok(&self, v: &Verdict, index: u16, sig: &[u8]) -> bool {
        let (ua, recs) = (self.side.ua, &self.side.recs);
        let alone = |id: W, at: Option<u64>| {
            if id != ua {
                return recs.msig_at(id, at);
            }
            let first = || Some((recs.members(ua)?.1, [0xff; 32], 0));
            let (now, enabled, version) = recs.msig_at(ua, None).or_else(first)?;
            let mut s = MsigStructure::from_key_data(&now).ok()?;
            s.threshold = s.members.get(usize::from(index))?.weight;
            // never version 0, whose structure is the UA's own key data
            Some((s.key_data(), enabled, version.max(1)))
        };
        let part = MemberSig {
            index,
            members: vec![],
            sig: sig.to_vec(),
        };
        matches!(self.assembled_over(v, &[part], &alone), Ok(Some(_)))
    }

    fn assembled_over(
        &self,
        v: &Verdict,
        parts: &[MemberSig],
        at: &MsigAt<'_>,
    ) -> Result<Option<UASig>, SdkError> {
        let recs = &self.side.recs;
        let Some((MSIG, first)) = recs.members(self.side.ua) else {
            return Ok(None);
        };
        let members = |id| recs.members(id);
        let accepted = |id, i| recs.accepted(id, i);
        let v = v.json();
        let (d, r) = (self.domain, self.registry);
        Ok(assemble_verdict(
            d, &v, &first, at, &members, &accepted, r, parts,
        )?)
    }

    /// PQP-0099 over the held parts of every request that expects the same verdict (`lives`: the newest first; parts combine by the
    /// verdict's digest, never by the request). `Some(admission)`: the client that priced the continuation uses the signers it counted alone.
    /// Else a carrier's: the first list, by its encoded length and then by its slots, whose whole transaction `fits` its `UASig`.
    pub(crate) fn verdict(
        &self,
        lives: &[Life],
        admission: Option<&Admission>,
        fits: impl Fn(&UASig) -> bool,
    ) -> Result<Option<(Value, UASig)>, SdkError> {
        let Some(newest) = lives.first() else {
            return Ok(None);
        };
        for v in lives.iter().map(|l| &l.expected) {
            let same = || {
                lives
                    .iter()
                    .filter(|l| l.expected == *v && l.verifier == newest.verifier)
            };
            let mut held = same().flat_map(|l| &l.verdicts).map(|(k, s)| single(k, s));
            if let Some(sig) = held.find(&fits) {
                return Ok(Some((v.json(), sig)));
            }
            let counted = |i: u16| admission.is_none_or(|a| a.signers.iter().any(|(k, _)| *k == i));
            let mut parts: Vec<MemberSig> = same()
                .flat_map(|l| &l.parts)
                .filter(|(i, _)| counted(*i))
                .map(|(index, sig)| MemberSig {
                    index: *index,
                    members: vec![],
                    sig: sig.clone(),
                })
                .collect();
            parts.sort_by_key(|p| p.index);
            let prefix = self.assembled(v, &parts)?;
            let found = match prefix {
                Some(s) if fits(&s) => Some(s),
                Some(s) if admission.is_none() => self.search(v, &parts, &s.signature, &fits)?,
                _ => None,
            };
            if let Some(s) = found {
                return Ok(Some((v.json(), s)));
            }
        }
        Ok(None)
    }

    /// PQP-0099's search of a caller without the admission: every list the predicate admits over the verified parts, one a slot, by its
    /// encoded length and then by its slots; the first whose whole transaction fits. `tag`: the structure's version tag.
    fn search(
        &self,
        v: &Verdict,
        parts: &[MemberSig],
        tag: &[u8],
        fits: &impl Fn(&UASig) -> bool,
    ) -> Result<Option<UASig>, SdkError> {
        let Verifier::Msig {
            threshold, slots, ..
        } = &self.side.verifier
        else {
            return Ok(None);
        };
        let mut one: BTreeMap<u16, (&MemberSig, Cost)> = BTreeMap::new();
        for p in parts {
            let Some(s) = slots.iter().find(|s| s.index == p.index) else {
                continue;
            };
            if !one.contains_key(&p.index) && self.part_ok(v, p.index, &p.sig) {
                let bytes = 192 + p.sig.len().next_multiple_of(32) as u64;
                one.insert(p.index, (p, Cost::of_part(p.index, s.weight, bytes)));
            }
        }
        let costs: Vec<Cost> = one.values().map(|x| x.1).collect();
        let mut all: Vec<(u64, Vec<u16>)> = vec![];
        lists(&costs, *threshold, &mut |l| {
            let bytes = l.iter().map(|m| m.bytes).sum();
            all.push((bytes, l.iter().map(|m| m.index).collect()));
        });
        all.sort();
        for (_, l) in all {
            let part = |i: &u16| one.get(i).map(|x| x.0.clone());
            let sig = UASig {
                key_data: vec![],
                signature: tag.to_vec(),
                members: l.iter().filter_map(part).collect(),
            };
            // assembled and verified once more, then the same list
            if fits(&sig) && self.assembled(v, &sig.members)?.as_ref() == Some(&sig) {
                return Ok(Some(sig));
            }
        }
        Ok(None)
    }

    /// The verdict `lives` hold, once the chain takes it: `{pqzVerdict, sig}`, as an entry takes it last. `None`: none yet.
    pub(crate) async fn usable(
        &self,
        sdk: &Sdk,
        chain: &str,
        lives: &[Life],
    ) -> Result<Option<Value>, SdkError> {
        let Some((v, sig)) = self.verdict(lives, None, |_| true)? else {
            return Ok(None);
        };
        let of = lives.iter().find(|l| l.expected.json() == v);
        let of = of.ok_or(SdkError::Internal)?;
        let ok = self.authorized(sdk, chain, of, &sig).await?;
        Ok(ok.then(|| signed(v, &sig)))
    }

    /// Whether the chain itself takes `sig` over the expected verdict of `life`: `requireAuthorized(verifier, pqz-verdict, digest, sig)` on
    /// the bound registry at the latest block. Asked of every verdict before its use, whoever it came from.
    pub(crate) async fn authorized(
        &self,
        sdk: &Sdk,
        chain: &str,
        life: &Life,
        sig: &UASig,
    ) -> Result<bool, SdkError> {
        let digest = life.expected.digest(&self.domain.chain_uid)?;
        let purpose = scaas_ua::purpose_tag("pqz-verdict").map_err(|_| SdkError::Internal)?;
        let auth = sig_of(&sig_json(sig)).ok_or(SdkError::Internal)?;
        required((sdk, chain), &life.verifier, (purpose, digest), auth).await
    }

    /// Whether the chain takes the `requestSig` of `life` as `subject`'s over the whole request, its times, statement and proof among it
    /// (VS-0006).
    pub(super) async fn asked_by(
        &self,
        chain: (&Sdk, &str),
        life: &Life,
        subject: &W,
    ) -> Result<bool, SdkError> {
        let Some(auth) = life.request.get("requestSig").and_then(sig_of) else {
            return Ok(false);
        };
        let r = &life.request;
        let class = match class(&life.entry)? {
            Renewal::Depositor => PqzPoolVerifyClass::NoteIn,
            _ => PqzPoolVerifyClass::NoteOut,
        };
        let digest = verify_request_typed_data(self.domain, class, &life.id, r)?.digest()?;
        let purpose = scaas_ua::pqz_verify_request_purpose_tag();
        required(chain, subject, (purpose, digest), auth).await
    }
}

/// A `UASig` in its named form, as the registry's call takes it; `None`: it is none.
fn sig_of(v: &Value) -> Option<Sig> {
    let bytes = |v: &Value, k: &str| {
        let b = crate::text::unhex(&v.get(k)?.as_str()?.to_ascii_lowercase());
        Some(Bytes::from(b.ok()?))
    };
    let index = |v: &Value| v.get("index")?.as_u64()?.try_into().ok();
    let list = |v: &Value| match v.get("members") {
        None => Some(vec![]),
        Some(l) => l.as_array().cloned(),
    };
    let inner = |v: &Value| {
        Some(Inner {
            index: index(v)?,
            sig: bytes(v, "sig")?,
        })
    };
    let member = |v: &Value| {
        Some(Member {
            index: index(v)?,
            members: list(v)?.iter().map(inner).collect::<Option<_>>()?,
            sig: bytes(v, "sig")?,
        })
    };
    Some(Sig {
        keyData: bytes(v, "keyData")?,
        signature: bytes(v, "signature")?,
        members: list(v)?.iter().map(member).collect::<Option<_>>()?,
    })
}

/// Whether the bound registry takes `auth` as `ua`'s over `digest` under `purpose`, at the latest block.
async fn required(
    (sdk, chain): (&Sdk, &str),
    ua: &W,
    (purpose, digest): (W, W),
    auth: Sig,
) -> Result<bool, SdkError> {
    let call = requireAuthorizedCall {
        ua: (*ua).into(),
        purposeTag: purpose.into(),
        digest: digest.into(),
        auth,
    };
    let data = call.abi_encode();
    let latest = scaas_rpc::pool::BlockChoice::Latest;
    let ask = |pool: Arc<scaas_rpc::evm::EvmPool>, at, line: Line| {
        let data = data.clone();
        async move {
            match pool.call_at(&at, line.bound(), data.into()).await {
                Ok(_) => Ok(true),
                Err(ReadError::Revert { .. }) => Ok(false),
                Err(e) => Err(e),
            }
        }
    };
    let (ok, _) = read_line(sdk, chain, latest, Purpose::Plain, ask).await?;
    Ok(ok)
}

/// VS-0003's classes by who renews them (PQP-0104).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Renewal {
    /// the operation's own `pqzAuth` or `poolAuth`, unchanged: whoever holds the operation
    Own(&'static str),
    /// a fresh `requestSig` of the struct's relayer or of the recipient
    RelayerOrRecipient,
    /// a fresh `requestSig` of the depositor's own signer, on the wallet's side alone
    Depositor,
}

/// The renewal of `entry`'s request to `side`'s verifier; `Argument`: an entry no verifier is asked for here, or a taxed one of a token
/// whose tax id, which its verdict names (PQP-0101), `side` does not hold.
pub(crate) fn renewal(entry: &str, side: &Side) -> Result<Renewal, SdkError> {
    side.psid_of(entry).ok_or(SdkError::Argument)?;
    class(entry)
}

/// [`renewal`]'s table: VS-0003's class of `entry`, whatever the token.
pub(super) fn class(entry: &str) -> Result<Renewal, SdkError> {
    Ok(match entry {
        "mtxPoolDepositComplete" => Renewal::Depositor,
        "mtxPoolWithdraw"
        | "mtxPoolWithdrawStepA"
        | "mtxPoolWithdrawHidden"
        | "mtxPoolWithdrawStepB"
        | "mtxPoolPayWithTax"
        | "mtxPoolLink" => Renewal::RelayerOrRecipient,
        "mtxPoolRagequit" => Renewal::Own("poolAuth"),
        "mtxPoolDepositHidden"
        | "mtxConfidentialTransfer"
        | "mtxConfidentialTransferCompact"
        | "mtxConfidentialTransferSingle"
        | "mtxConfidentialTransferSingleCompact"
        | "mtxConfidentialPayWithTax"
        | "mtxUnshield"
        | "mtxUnshieldUnwrap" => Renewal::Own("pqzAuth"),
        _ => return Err(SdkError::Argument),
    })
}

/// The field of a request of `entry` its authentication is under (VS-0003).
// no caller yet: the custody and carrier calls (L6 Tasks 20 and 21)
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn sig_field(entry: &str) -> Result<&'static str, SdkError> {
    Ok(match class(entry)? {
        Renewal::Own(f) => f,
        Renewal::RelayerOrRecipient | Renewal::Depositor => "requestSig",
    })
}

/// The outcomes kept at once.
const OUTCOMES: usize = 4_096;

/// What `scaas-ua` says of a proof it verified, taken back by it alone.
pub(crate) type Verified = OnceLock<PqzPoolVerifiedProof>;

/// The verification of proofs this wallet did not make, each outcome kept: a proof is checked once, by what was checked (its system, its
/// op, its statement, itself), whatever is sent again. `None`: it failed.
#[derive(Default)]
pub(crate) struct Proofs(BTreeMap<(W, u8, W, W), Option<Verified>>);

impl Proofs {
    /// `max`: the longest proof of the entry's own relation ([`super::price::max_proof`]); a longer one is refused before `sign` runs.
    /// `sign` is given what an earlier call verified of this proof, or an empty cell to fill, and its `ProofNotValid` is kept as the proof's.
    /// `ProofNotValid`: nothing is signed over it.
    pub(crate) fn check<T>(
        &mut self,
        (psid, op): (&W, u8),
        statement: &[u8],
        proof: &[u8],
        max: Option<usize>,
        sign: impl FnOnce(&Verified) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        if proof.is_empty() || max.is_none_or(|m| proof.len() > m) {
            return Err(SdkError::ProofNotValid);
        }
        let key = (
            *psid,
            op,
            scaas_ua::keccak256(statement),
            scaas_ua::keccak256(proof),
        );
        let held = match self.0.get(&key) {
            Some(None) => return Err(SdkError::ProofNotValid),
            Some(Some(v)) => v.clone(),
            None => Verified::new(),
        };
        let r = sign(&held);
        // a verifier that could not run, and a refusal before it ran, say nothing of the proof: not kept
        let failed = matches!(r, Err(SdkError::ProofNotValid));
        if failed || held.get().is_some() {
            // one submitter's junk never fills the memory: what is forgotten is verified once more
            if self.0.len() >= OUTCOMES {
                self.0.clear();
            }
            self.0.insert(key, (!failed).then_some(held));
        }
        r
    }
}

/// The members of a request's own signature: the first list counted at admission (PQP-0098) whose every member has signed; a contribution
/// of a member outside it is not used. `None`: none is whole yet.
// no caller yet: an msig that signs a request
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn signing_list(counted: &[Vec<u16>], signed: &[u16]) -> Option<Vec<u16>> {
    counted
        .iter()
        .find(|l| l.iter().all(|i| signed.contains(i)))
        .cloned()
}

/// What this configuration reaches of `side`'s signers: a signer with an endpoint or a store, its operator's caps as configured.
pub(crate) fn reach(
    side: &Side,
    paths: &Paths,
    caps: impl Fn(&W) -> (usize, u64, u64),
) -> Vec<Reach> {
    let of = |s: &Signer| {
        let (sig_max, request_max_secs, valid_max_secs) = caps(&s.ua);
        let store = paths.stores.get(&s.ua).is_some_and(|s| !s.is_empty());
        Reach {
            ua: s.ua,
            path: store || paths.endpoints.contains_key(&s.ua),
            sig_max,
            request_max_secs,
            valid_max_secs,
        }
    };
    side.verifier.signers().iter().map(of).collect()
}

/// `(pqzVerdict, sig)` as an entry takes it last.
pub(crate) fn signed(verdict: Value, sig: &UASig) -> Value {
    let mut m = Map::new();
    m.insert("pqzVerdict".into(), verdict);
    m.insert("sig".into(), sig_json(sig));
    Value::Object(m)
}

#[cfg(test)]
#[path = "verifier_tests.rs"]
pub(super) mod tests;
