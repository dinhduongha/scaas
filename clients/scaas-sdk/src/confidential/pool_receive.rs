// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a payee does before it is paid (Zether anonymity L4 Tasks 11, 13 and 14; ZAP-0077's payment KEM, payment-request,
//! published-request and first-receive rows; ZAP-0078's owed-step record): a payment KEM version published, a payment
//! request issued off chain, a payment request published, and the payer's read of one.
//!
//! Each of the three calls returns a plan ([`ZetherAnonReceive`]): the steps in the order they must land, and the terms the
//! user is shown. Nothing is signed for it. [`super::Confidential::zether_anon_receive_submit`] takes the plan with the terms
//! the user confirmed, runs every check again, signs the first step alone and sends it. The later steps are **owed**: one
//! sealed record per call, which holds no signature and no confirmation; a step is planned again once the record it waits
//! for is final. The confirmation lives in this process: after a restart an owed step is shown and confirmed again.
//! UNAUDITED.
use super::pool::{free, on_handle, open_record, open_set, seal_record, spend, Door};
use super::pool_dedications::{self as dedications, Held, Listed};
use super::pool_dedications::{
    ZetherAnonDedication, ZetherAnonPaymentNotice, ZetherAnonVersion, ZetherAnonVersionUse,
};
use super::pool_notes::{open, scanned_k, seal};
use super::pool_read::{registered, Versions};
use super::pool_store::{get, names, put, remove, replace, Name, Scope, Shelf};
use super::words::{add, be, code_within, held_at, map_slot, pad, word, PURPOSE, W};
use crate::account::{request_hash, standalone, Landed, RegistryWrite};
use crate::op::{evm, final_block, hex, unhex, Key, KeyRef, SubmitQuote};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{ReadAt, ReadError};
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::published::{PUB_CODE_LEN_MAX, PUB_CODE_MAX, PUB_WORDS_MAX};
use scaas_ua::ua_portable::PaymentRequestRecord;
use scaas_ua::wallet::{PaymentKemRecord, ZetherPoolSpend};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The pool's payment KEM family (ZAP-0054).
const FAMILY: u8 = 1;
/// ZAP-0053's gap limit: a request's `k` is at most this far above the highest a scanned note of its version used.
const GAP: u32 = 20;
/// `ua-rs`'s record types (ZAP-0074): the issued indices, a signed request that did not land yet, an owed step.
const ISSUED: u8 = 3;
const PENDING: u8 = 5;
const OWED: u8 = 9;
/// `UAStore.Layout`'s `payReq[ua][family][token]`, a list of 4-word requests.
const PAY_REQ: u64 = 30;
/// The kinds that sign by several holders (CTR-UA-0011): their records are the custody calls'.
const GROUPS: [u16; 6] = [0x0110, 0x0111, 0x0112, 0x0113, 0x0120, 0x0121];

/// What one receive call is asked for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonReceiveRequest {
    /// the open set whose pool keys receive
    pub seed: String,
    /// the UA's own key: it names the UA and signs its registry records
    pub key: KeyRef,
    pub chain: String,
    /// the Zether token, `0x` + 40 hex
    pub token: String,
    /// the payment KEM version (1: the shared one)
    pub version: u64,
    /// the request's index; none: one above every index of the version issued here or used by a scanned note
    #[serde(default)]
    pub k: Option<u32>,
    /// dedicates `version` to `token` (ZAP-0087). Each entry is another chain's token the version is dedicated to as well,
    /// chosen by the user (one key on every chain links them); empty: this token alone. None: no new dedication
    #[serde(default)]
    pub dedicate: Option<Vec<ZetherAnonDedication>>,
    /// a published request that names no key (`kemPkHash` zero): a payment made on it can be undeliverable (ZAP-0054)
    #[serde(default)]
    pub unnamed_key: bool,
    /// a late dedication without the republication of the token's request: payers by UA then keep the old version
    #[serde(default)]
    pub no_republication: bool,
    /// the native payer of the registry writes (no gateway takes them); none: `SubmitPathNone` once one is due
    #[serde(default)]
    pub payer: Option<KeyRef>,
}

/// Which call a plan is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonReceiveCall {
    PublishKem,
    Request,
    PublishRequest,
}

/// A step of a receive call, in the order it must land.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonReceiveStep {
    /// the registry's `setPaymentKemKey` of the version
    PublishKem { version: u64, kem_pk_hash: String },
    /// the request given to the payer off chain; nothing sent
    Request { version: u64, k: u32 },
    /// the registry's `setPaymentRequest` under the version; `kem_pk_hash` zero for one that names no key
    PublishRequest {
        version: u64,
        k: u32,
        kem_pk_hash: String,
    },
}

/// What the user confirms before anything is signed or given out (ZAP-0075).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonReceiveTerm {
    /// the version receives for these tokens alone, every pair named
    Dedicated {
        version: u64,
        tokens: Vec<ZetherAnonDedication>,
    },
    /// the request names no key: a payment made on it can be undeliverable
    KeyUnnamed,
    /// anyone may land the signed request once it left this wallet
    AnyoneMayLand,
    /// payers by UA use this until a new request lands (ARCH-POS-0031)
    Notice(ZetherAnonPaymentNotice),
}

/// A receive call planned and not signed: an opaque value of this process, submitted once.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct ZetherAnonReceive {
    call: ZetherAnonReceiveCall,
    req: ZetherAnonReceiveRequest,
    group: String,
    steps: Vec<ZetherAnonReceiveStep>,
    terms: Vec<ZetherAnonReceiveTerm>,
    /// the first step's write with a placeholder for its signature; none: the first step sends nothing
    write: Option<Arc<RegistryWrite>>,
    used: AtomicBool,
}

impl std::fmt::Debug for ZetherAnonReceive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZetherAnonReceive")
            .field("group", &self.group)
            .field("steps", &self.steps)
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl ZetherAnonReceive {
    /// The id its steps' owed record is kept under.
    pub fn group(&self) -> String {
        self.group.clone()
    }
    pub fn call(&self) -> ZetherAnonReceiveCall {
        self.call
    }
    /// The steps left, the first the one a submit signs.
    pub fn steps(&self) -> Vec<ZetherAnonReceiveStep> {
        self.steps.clone()
    }
    pub fn terms(&self) -> Vec<ZetherAnonReceiveTerm> {
        self.terms.clone()
    }
    /// The rows of the registry write the first step sends.
    pub fn review(&self) -> Vec<crate::op::ReviewField> {
        self.write.as_ref().map(|w| w.review()).unwrap_or_default()
    }
}

/// What a submit did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherAnonReceived {
    /// the operation of the registry write sent
    pub op: Option<String>,
    /// the payment request issued (ZAP-0055's named fields as JSON text), for the payer over any channel
    pub request: Option<String>,
    /// the group id its later steps are owed under; none: nothing is left
    pub owed: Option<String>,
}

/// A call whose later steps wait (ZAP-0078's owed-step record).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherAnonOwed {
    pub group: String,
    pub call: ZetherAnonReceiveCall,
    pub chain: String,
    pub token: String,
    pub version: u64,
    /// the version whose record the next step waits for
    pub waits_for: u64,
    /// this process holds the user's confirmation: the next step needs no new one
    pub confirmed: bool,
}

/// The owed-step record: the call's named inputs and what its next step waits for. No signature, no built write, no
/// confirmation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Owed {
    call: ZetherAnonReceiveCall,
    req: ZetherAnonReceiveRequest,
    waits_for: u64,
    /// what the call's last write lands, written before its operation row: a stop between the two leaves the row to say
    /// whether the call is done ([`next`])
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent: Option<String>,
}

/// A signed request that did not land yet (ZAP-0077): public data, which anyone may land while the token's count is `seq`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    seq: u32,
    version: u64,
    k: u32,
    kem_pk_hash: String,
    a_k: String,
    signature: String,
}

/// What the registry of one chain holds of the UA for this pool at its final block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Facts {
    pub versions: Versions,
    /// the versions in the order of their publication
    pub order: Vec<u64>,
    /// the token's published requests, and the version of the last one
    count: u64,
    latest: Option<u64>,
}

fn list_slot(ua: &W, token: &[u8; 20]) -> W {
    let of = map_slot(ua, &be(PAY_REQ));
    map_slot(&pad(token), &map_slot(&be(FAMILY.into()), &of))
}

/// `n` as a count a node could mean.
fn small(w: &W) -> u64 {
    u64::try_from(alloy::primitives::U256::from_be_bytes(*w)).unwrap_or(u64::MAX)
}

/// The UA's [`Facts`] on `chain` under the decryption-read rule at the final block: what they decide is which key a payer
/// encrypts to.
pub(super) async fn facts(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    token: [u8; 20],
) -> Result<Facts, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let p = &pool;
    let got = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
            let at = &at;
            let Some(r) = registered(p, at, reg, &ua).await? else {
                return Ok(None);
            };
            let (held, _) = held_at(p, at, reg, &ua).await?;
            let slot = list_slot(&ua, &token);
            let count = small(&word(p, at, held, &slot).await?);
            let mut out = Facts {
                order: r.order,
                versions: r.versions,
                count,
                latest: None,
            };
            if let Some(last) = count.checked_sub(1) {
                let first = scaas_ua::keccak256(&slot);
                let at_last = last.checked_mul(4).map(|n| add(&first, n));
                let w = match at_last {
                    Some(s) => word(p, at, held, &s).await?,
                    None => return Ok(None),
                };
                out.latest = w.last_chunk::<8>().map(|b| u64::from_be_bytes(*b));
            }
            Ok(Some(out))
        })
        .await?;
    got.value.ok_or(SdkError::Argument)
}

/// The EVM chains whose registry this wallet uses, by `chainUid`.
fn registries(sdk: &Sdk) -> Vec<(W, String)> {
    let all = sdk.chains.read().unwrap_or_else(PoisonError::into_inner);
    let of = all.iter().map(|c| c.chain_profile.key.clone());
    let keys: Vec<String> = of.collect();
    drop(all);
    keys.into_iter()
        .filter_map(|key| {
            let (p, _, _) = evm(sdk, &key).ok()?;
            p.registry.as_ref()?;
            Some((unhex(&p.chain_uid).ok()?.try_into().ok()?, key))
        })
        .collect()
}

/// The receiver of one call: its open set, its spend handle, its shelves.
struct Me<'a> {
    sdk: &'a Arc<Sdk>,
    req: &'a ZetherAnonReceiveRequest,
    signer: Key,
    kind: u16,
    h: ZetherPoolSpend,
    /// the UA's items: the dedications, the owed steps
    ua_at: Shelf<'a>,
    /// the pool's: the issued indices, the pending requests, the scanned lines
    pool_at: Shelf<'a>,
}

impl<'a> Me<'a> {
    async fn of(sdk: &'a Arc<Sdk>, req: &'a ZetherAnonReceiveRequest) -> Result<Me<'a>, SdkError> {
        let (chain_profile, _, _) = evm(sdk, &req.chain)?;
        let chain_uid: W = unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        let token = crate::op::addr20(&req.token.to_ascii_lowercase())?;
        let signer = crate::op::key_opened(sdk, &req.key).await?;
        let (ua, kind) = match &signer {
            Key::Ua(_, k) => (k.ua().ok_or(SdkError::Argument)?, k.kind()),
            Key::Zether(_, z) => (z.ua(), super::ZETHER_KIND),
            Key::External(row, _) => (row.ua, row.kind),
            Key::Native(..) => return Err(SdkError::Argument),
        };
        if GROUPS.contains(&kind) || req.version == 0 {
            return Err(SdkError::Argument);
        }
        let (set, h) = spend(sdk, &req.seed, ua, chain_uid, token)?;
        let pool = Scope::Pool {
            chain_uid,
            ua,
            token,
        };
        Ok(Me {
            sdk,
            req,
            signer,
            kind,
            h,
            ua_at: Shelf::of(sdk, &req.seed, &set, &Scope::Ua { ua })?,
            pool_at: Shelf::of(sdk, &req.seed, &set, &pool)?,
        })
    }

    fn pair(&self) -> Pair {
        (self.h.chain_uid(), self.h.token())
    }

    /// The pairs a new dedication names, this token's first.
    fn pairs(&self) -> Result<Option<Vec<Pair>>, SdkError> {
        let Some(others) = &self.req.dedicate else {
            return Ok(None);
        };
        let mut out = vec![self.pair()];
        for e in others {
            let uid = unhex(&e.chain_uid)?
                .try_into()
                .map_err(|_| SdkError::Argument)?;
            let p = (uid, crate::op::addr20(&e.token.to_ascii_lowercase())?);
            if e.version != self.req.version || out.contains(&p) {
                return Err(SdkError::Argument);
            }
            out.push(p);
        }
        Ok(Some(out))
    }

    /// The signed requests kept, those the token's `count` passed dropped.
    async fn pending(&self, count: u64) -> Result<Vec<Pending>, SdkError> {
        let mut out = vec![];
        for n in names(&self.pool_at).await? {
            if !matches!(&n, Name::Record { kind: PENDING, .. }) {
                continue;
            }
            let Some(sealed) = get(&self.pool_at, &n).await? else {
                continue;
            };
            let p: Pending = open(&self.h, PENDING, &sealed)?;
            match u64::from(p.seq) < count {
                true => remove(&self.pool_at, &n).await?,
                false => out.push(p),
            }
        }
        Ok(out)
    }

    fn record(&self, version: u64) -> Result<PaymentKemRecord, SdkError> {
        let k = open_set(self.sdk, &self.req.seed)?.wallet.payment_kem_key(
            self.h.ua(),
            FAMILY,
            version,
        )?;
        Ok(PaymentKemRecord {
            ua: k.ua(),
            family: k.family(),
            version: k.version(),
            kem_pk: k.kem_pk(),
            kem_pk_hash: k.kem_pk_hash(),
        })
    }
}

fn issued_name(version: u64) -> Name {
    Name::Record {
        kind: ISSUED,
        key: format!("issued-{version}"),
    }
}

fn owed_name(group: &str) -> Name {
    Name::Record {
        kind: OWED,
        key: format!("owed-{group}"),
    }
}

/// The index of the next request under `version` on the handle `h` whose records `at` keeps: the caller's `k`, or one above
/// every issued one and every one a scanned note used. `Argument`: 0, or more than [`GAP`] above the highest used one,
/// the default too. With `take` it is kept as issued before it is returned.
pub(crate) async fn index<H: Door>(
    h: &H,
    at: &Shelf<'_>,
    tier: u8,
    version: u64,
    k: Option<u32>,
    take: bool,
) -> Result<u32, SdkError> {
    let used = scanned_k(h, at, tier, version).await?;
    let next = |was: Option<&str>| -> Result<(u32, u32), SdkError> {
        let issued: u32 = match was {
            Some(t) => open(h, ISSUED, t)?,
            None => 0,
        };
        let k = match k {
            Some(k) => k,
            None => issued.max(used).checked_add(1).ok_or(SdkError::Argument)?,
        };
        if k == 0 || k > used.saturating_add(GAP) {
            return Err(SdkError::Argument);
        }
        Ok((k, issued.max(k)))
    };
    let name = issued_name(version);
    if !take {
        return Ok(next(get(at, &name).await?.as_deref())?.0);
    }
    replace(at, &name, |was| {
        let (k, top) = next(was)?;
        Ok((seal(h, ISSUED, &top)?, k))
    })
    .await
}

/// ZAP-0053's issuance on `h`: the request form of `(version, k)` under the registry's `kemPkHash`. `KemKeyNotOwn`: that
/// hash is not this seed's.
pub(crate) fn issue<H: Door>(h: &H, version: u64, k: u32, hash: &W) -> Result<Value, SdkError> {
    let body = json!({"version": version, "k": k, "registered": hex(hash)});
    on_handle(h, "poolIssueRequest", &body).map_err(not_own)
}

fn not_own(e: SdkError) -> SdkError {
    match e.code() {
        "KemHashMismatch" => SdkError::KemKeyNotOwn,
        _ => e,
    }
}

/// Everything a call decides from the store and the registries, before anything is signed.
struct Plan {
    steps: Vec<ZetherAnonReceiveStep>,
    terms: Vec<ZetherAnonReceiveTerm>,
    facts: Facts,
    /// whether a registry the wallet uses lists the version; the pairs it is dedicated to by this call
    listed: bool,
    any: bool,
    /// the versions of the registries read, in the order of their publication
    orders: BTreeMap<W, Vec<u64>>,
}

/// The versions this call publishes, applied to the kept list.
fn publishes(
    held: Held,
    me: &Me<'_>,
    (listed, any, orders): (bool, bool, &BTreeMap<W, Vec<u64>>),
    v1_missing: bool,
) -> Result<Held, SdkError> {
    let mut held = held.known_here(any)?;
    if v1_missing {
        held = held.share(1)?;
    }
    match me.pairs()? {
        Some(pairs) => held.dedicate(me.req.version, &pairs, listed, orders),
        // a version of its own published before under a dedication keeps it
        None if listed || !held.pairs(me.req.version).is_empty() => Ok(held),
        None => held.share(me.req.version),
    }
}

async fn plan(call: ZetherAnonReceiveCall, me: &Me<'_>) -> Result<Plan, SdkError> {
    use ZetherAnonReceiveCall as C;
    let (req, version) = (me.req, me.req.version);
    let (ua, token) = (me.h.ua(), me.h.token());
    let facts_here = facts(me.sdk, &req.chain, ua, token).await?;
    let has = |v: u64| facts_here.versions.contains_key(&v);
    let v1_missing = !has(1);
    let missing = version != 1 && !has(version);
    let (mut listed, mut any) = (has(version), !facts_here.versions.is_empty());
    // a version's key is one on every chain: what publishes or dedicates one looks at every registry the wallet uses
    let mut orders = BTreeMap::from([(me.h.chain_uid(), facts_here.order.clone())]);
    if v1_missing || missing || req.dedicate.is_some() {
        let mut others = vec![];
        for (uid, chain) in registries(me.sdk) {
            if uid != me.h.chain_uid() {
                let f = facts(me.sdk, &chain, ua, token).await?;
                orders.insert(uid, f.order.clone());
                others.push(f);
            }
        }
        listed |= others.iter().any(|f| f.versions.contains_key(&version));
        any |= others.iter().any(|f| !f.versions.is_empty());
    }
    let was = dedications::held(&me.ua_at, &me.h).await?;
    let held = publishes(was, me, (listed, any, &orders), v1_missing)?;
    let own = |v: u64| -> Result<W, SdkError> { Ok(me.h.kem_pk_hash(v)?) };
    // the record a request is issued under is this seed's own (ZAP-0053)
    if let Some(hash) = facts_here.versions.get(&version) {
        if own(version)? != *hash {
            return Err(SdkError::KemKeyNotOwn);
        }
    }
    let mut steps = vec![];
    for (v, due) in [(1, v1_missing), (version, missing)] {
        if due {
            steps.push(ZetherAnonReceiveStep::PublishKem {
                version: v,
                kem_pk_hash: hex(&own(v)?),
            });
        }
    }
    let pending = me.pending(facts_here.count).await?;
    let seqs: Vec<u64> = pending.iter().map(|p| p.seq.into()).collect();
    let notice = dedications::payment_notice(facts_here.count, facts_here.latest, &seqs);
    let mut terms = vec![];
    if let Some(pairs) = me.pairs()? {
        let tokens = pairs.into_iter().map(|(uid, t)| ZetherAnonDedication {
            chain_uid: hex(&uid),
            token: hex(&t),
            version,
        });
        terms.push(ZetherAnonReceiveTerm::Dedicated {
            version,
            tokens: tokens.collect(),
        });
        terms.push(ZetherAnonReceiveTerm::Notice(notice.clone()));
    }
    // a late dedication republishes the token's request under its version, once
    let stale = notice.published.is_some_and(|v| v != version)
        || pending.iter().any(|p| p.version != version);
    let republish = call == C::PublishKem && req.dedicate.is_some() && stale;
    let publish = call == C::PublishRequest || (republish && !req.no_republication);
    if call == C::Request || publish {
        held.may_issue(&me.h.chain_uid(), &token, version)?;
        let k = index(&me.h, &me.pool_at, 8, version, req.k, false).await?;
        steps.push(match publish {
            false => ZetherAnonReceiveStep::Request { version, k },
            true => ZetherAnonReceiveStep::PublishRequest {
                version,
                k,
                kem_pk_hash: match req.unnamed_key {
                    true => hex(&[0; 32]),
                    false => hex(&own(version)?),
                },
            },
        });
        if publish {
            terms.push(ZetherAnonReceiveTerm::AnyoneMayLand);
        }
        if publish && req.unnamed_key {
            terms.push(ZetherAnonReceiveTerm::KeyUnnamed);
        }
    }
    // a write of the first step that may still land is not signed twice
    let first = match steps.first() {
        Some(ZetherAnonReceiveStep::PublishKem { version, .. }) => {
            Some(Landed::PaymentKem(FAMILY, *version))
        }
        Some(ZetherAnonReceiveStep::PublishRequest { .. }) => {
            let seq = u32::try_from(facts_here.count).map_err(|_| SdkError::Argument)?;
            Some(Landed::PaymentRequest(FAMILY, token, seq, [0; 32]))
        }
        _ => None,
    };
    if let Some(l) = first {
        if in_flight(me.sdk, &req.chain, &ua, l).await?.is_some() {
            return Err(SdkError::PreparedStale);
        }
    }
    Ok(Plan {
        steps,
        terms,
        facts: facts_here,
        listed,
        any,
        orders,
    })
}

/// The registry write of `step`, signed by the UA's key when `sign`, else with a blank in the signature's place. The
/// request's form is `ua-rs`'s own (its `a_k` from the seed).
async fn write_of(
    me: &Me<'_>,
    p: &Plan,
    step: &ZetherAnonReceiveStep,
    sign: bool,
) -> Result<(Arc<RegistryWrite>, Option<Pending>), SdkError> {
    let payer = me.req.payer.as_ref().ok_or(SdkError::SubmitPathNone)?;
    let (ua, blank) = (me.h.ua(), standalone::blank(me.kind)?);
    let (entry, args, landed, kept) = match step {
        ZetherAnonReceiveStep::PublishKem { version, .. } => {
            let r = me.record(*version)?;
            let sig = match sign {
                true => {
                    let s = standalone::sign_kem(me.sdk, &me.signer, &me.req.seed, &r).await?;
                    hex(&s)
                }
                false => blank,
            };
            let l = Landed::PaymentKem(FAMILY, *version);
            ("setPaymentKemKey", standalone::kem_args(&r, &sig)?, l, None)
        }
        ZetherAnonReceiveStep::PublishRequest {
            version,
            k,
            kem_pk_hash,
        } => {
            let hash = (p.facts.versions.get(version)).copied();
            let hash = match (hash, sign) {
                (Some(h), _) => h,
                (None, true) => return Err(SdkError::Internal),
                (None, false) => me.h.kem_pk_hash(*version)?,
            };
            let form = issue(&me.h, *version, *k, &hash)?;
            let a_k = form.get("aK").and_then(Value::as_str);
            let a_k = a_k.ok_or(SdkError::Internal)?.to_owned();
            let seq = u32::try_from(p.facts.count).map_err(|_| SdkError::Argument)?;
            let record = PaymentRequestRecord {
                ua,
                family: FAMILY,
                chain_uid: me.h.chain_uid(),
                token: me.h.token(),
                seq,
                kem_version: *version,
                kem_pk_hash: unhex(kem_pk_hash)?
                    .try_into()
                    .map_err(|_| SdkError::Internal)?,
                k: *k,
                a_k: unhex(&a_k)?,
            };
            let sig = match sign {
                true => hex(&sign_request(me, &record, &hash).await?),
                false => blank,
            };
            let args = json!({"ua": hex(&ua), "family": FAMILY, "chainUid": hex(&record.chain_uid),
                "token": hex(&record.token), "seq": seq, "kemVersion": version.to_string(),
                "kemPkHash": kem_pk_hash, "k": k, "aK": a_k, "sig": standalone::sig_of(&sig)});
            let kept = Pending {
                seq,
                version: *version,
                k: *k,
                kem_pk_hash: kem_pk_hash.clone(),
                a_k,
                signature: sig,
            };
            let own = request_hash(*version, &record.kem_pk_hash, *k, &record.a_k);
            let l = Landed::PaymentRequest(FAMILY, record.token, seq, own);
            ("setPaymentRequest", args, l, Some(kept))
        }
        ZetherAnonReceiveStep::Request { .. } => return Err(SdkError::Internal),
    };
    let of = (ua, me.kind);
    let w = standalone::held(me.sdk, &me.req.chain, entry, of, &args, payer, landed).await?;
    Ok((w, kept))
}

/// The UA's signature of the request record `r`: a seed's key by `ua-rs`'s checked call, a stored key row's by its device
/// over the record's digest. A Zether UA's key has no such call in `ua-rs`: `Argument`.
async fn sign_request(
    me: &Me<'_>,
    r: &PaymentRequestRecord,
    registered: &W,
) -> Result<Vec<u8>, SdkError> {
    let k = match &me.signer {
        Key::Ua(_, k) => k,
        Key::External(row, _) => {
            let d = r.digest().map_err(|_| SdkError::Argument)?;
            return standalone::external(me.sdk, row, d).await;
        }
        _ => return Err(SdkError::Argument),
    };
    let body = json!({
        "record": {"ua": hex(&r.ua), "family": r.family, "chainUid": hex(&r.chain_uid), "token": hex(&r.token),
            "seq": r.seq, "kemVersion": r.kem_version, "kemPkHash": hex(&r.kem_pk_hash), "k": r.k, "aK": hex(&r.a_k)},
        "registered": hex(registered),
        "shown": {"chainUid": hex(&r.chain_uid), "token": hex(&r.token), "version": r.kem_version, "k": r.k,
            "kemPkHash": hex(&r.kem_pk_hash), "zeroLimit": r.kem_pk_hash == [0; 32]},
        "count": r.seq,
    });
    let b = super::pool::json_bytes(&body)?;
    let handles = PoolHandles {
        ua: Some(k),
        ..PoolHandles::default()
    };
    let out = me.h.pool_call("poolSignPaymentRequest", &b, &handles);
    let out = out.map_err(|e| not_own(e.into()))?;
    let v: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
    unhex((v.get("signature").and_then(Value::as_str)).ok_or(SdkError::Internal)?)
}

/// The plan of `call` as the user is shown it. `SubmitPathNone`: a registry write is due and `req` names no payer.
async fn prepare(
    sdk: &Arc<Sdk>,
    call: ZetherAnonReceiveCall,
    req: &ZetherAnonReceiveRequest,
    group: String,
) -> Result<Arc<ZetherAnonReceive>, SdkError> {
    let me = Me::of(sdk, req).await?;
    let p = plan(call, &me).await?;
    let sends = |s: &&ZetherAnonReceiveStep| !matches!(s, ZetherAnonReceiveStep::Request { .. });
    if p.steps.iter().any(|s| sends(&s)) && req.payer.is_none() {
        return Err(SdkError::SubmitPathNone);
    }
    let write = match p.steps.first().filter(sends) {
        Some(s) => Some(write_of(&me, &p, s, false).await?.0),
        None => None,
    };
    Ok(Arc::new(ZetherAnonReceive {
        call,
        req: req.clone(),
        group,
        steps: p.steps,
        terms: p.terms,
        write,
        used: AtomicBool::new(false),
    }))
}

fn confirmed(sdk: &Sdk) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<String>> {
    let g: &Mutex<_> = &sdk.receives;
    g.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Signs and sends the first step of `r` once the user confirmed `terms`, all of them as shown (`ConfirmationMissing`).
/// Every check runs again first (`PreparedUnknown`: the steps are no longer those shown, or `r` was submitted before).
async fn submit(
    sdk: &Arc<Sdk>,
    r: &ZetherAnonReceive,
    quote: Option<SubmitQuote>,
    terms: &[ZetherAnonReceiveTerm],
) -> Result<ZetherAnonReceived, SdkError> {
    if terms != r.terms {
        return Err(SdkError::ConfirmationMissing);
    }
    let me = Me::of(sdk, &r.req).await?;
    let p = plan(r.call, &me).await?;
    if p.steps != r.steps || p.terms != r.terms || r.used.swap(true, Ordering::AcqRel) {
        return Err(SdkError::PreparedUnknown);
    }
    let mut out = ZetherAnonReceived {
        op: None,
        request: None,
        owed: None,
    };
    let owed_at = owed_name(&r.group);
    let Some(step) = p.steps.first() else {
        // nothing left to do (the version is there already): the dedication is what the call keeps
        keep_versions(&me, &p).await?;
        remove(&me.ua_at, &owed_at).await?;
        return Ok(out);
    };
    if let ZetherAnonReceiveStep::Request { version, k } = step {
        let hash = p.facts.versions.get(version).ok_or(SdkError::Internal)?;
        let form = issue(&me.h, *version, *k, hash)?;
        index(&me.h, &me.pool_at, 8, *version, Some(*k), true).await?;
        remove(&me.ua_at, &owed_at).await?;
        out.request = Some(form.to_string());
        return Ok(out);
    }
    let quote = quote.ok_or(SdkError::Argument)?;
    let (w, kept) = write_of(&me, &p, step, true).await?;
    keep_versions(&me, &p).await?;
    let mut pending = None;
    if let (Some(kept), ZetherAnonReceiveStep::PublishRequest { version, k, .. }) = (kept, step) {
        index(&me.h, &me.pool_at, 8, *version, Some(*k), true).await?;
        let name = Name::Record {
            kind: PENDING,
            key: format!("request-{}", kept.seq),
        };
        put(&me.pool_at, &name, &seal(&me.h, PENDING, &kept)?).await?;
        pending = Some(name);
    }
    if let (ZetherAnonReceiveStep::PublishKem { version, .. }, true) = (step, p.steps.len() > 1) {
        let o = Owed {
            call: r.call,
            req: r.req.clone(),
            waits_for: *version,
            sent: None,
        };
        put(&me.ua_at, &owed_at, &seal_owed(&me.h, &o)?).await?;
        confirmed(sdk).insert(r.group.clone());
        out.owed = Some(r.group.clone());
    } else if let Some(t) = get(&me.ua_at, &owed_at).await? {
        let o = Owed {
            sent: Some(w.landed.name()),
            ..open_owed(&me.h, &t)?
        };
        put(&me.ua_at, &owed_at, &seal_owed(&me.h, &o)?).await?;
    }
    match sdk.account().submit_registry_write(w, quote).await {
        Ok(op) => {
            if out.owed.is_none() {
                remove(&me.ua_at, &owed_at).await?;
            }
            out.op = Some(op);
            Ok(out)
        }
        // no row was made: nothing waits, and the signed request never left
        Err(e) => {
            remove(&me.ua_at, &owed_at).await?;
            if let Some(n) = pending {
                remove(&me.pool_at, &n).await?;
            }
            Err(e)
        }
    }
}

/// The versions this call publishes and their dedications into the sealed list, before the write leaves.
async fn keep_versions(me: &Me<'_>, p: &Plan) -> Result<(), SdkError> {
    let v1 = !p.facts.versions.contains_key(&1);
    dedications::change(&me.ua_at, &me.h, |h| {
        publishes(h, me, (p.listed, p.any, &p.orders), v1)
    })
    .await
}

fn seal_owed(h: &ZetherPoolSpend, o: &Owed) -> Result<String, SdkError> {
    seal_record(h, OWED, true, o)
}

fn open_owed(h: &ZetherPoolSpend, sealed: &str) -> Result<Owed, SdkError> {
    open_record(h, OWED, true, sealed)
}

/// The owed records of `req`'s UA.
async fn owed(me: &Me<'_>) -> Result<Vec<(String, Owed)>, SdkError> {
    let mut out = vec![];
    for n in names(&me.ua_at).await? {
        let Name::Record { kind: OWED, key } = &n else {
            continue;
        };
        let Some(group) = key.strip_prefix("owed-") else {
            continue;
        };
        if let Some(t) = get(&me.ua_at, &n).await? {
            out.push((group.to_owned(), open_owed(&me.h, &t)?));
        }
    }
    Ok(out)
}

/// The next step of the owed call `group`, planned again. `None`: the record it waits for is not final yet, or its write
/// ended without it (the owed record is then deleted and the call is made again). A step that fails a check is refused by
/// name and its record deleted; a failed read leaves it.
async fn next(
    sdk: &Arc<Sdk>,
    at: &ZetherAnonReceiveRequest,
    group: &str,
) -> Result<Option<Arc<ZetherAnonReceive>>, SdkError> {
    let me = Me::of(sdk, at).await?;
    let sealed = get(&me.ua_at, &owed_name(group)).await?;
    let o = open_owed(&me.h, &sealed.ok_or(SdkError::Argument)?)?;
    // the last write's own row, landed or able to land: the call is done, nothing is offered again
    if let Some(name) = &o.sent {
        // the name alone is shared by every UA's and chain's write of that version
        let (rows, ua) = (crate::op::state::rows(sdk).await?, hex(&me.h.ua()));
        let own =
            |r: &crate::op::state::Row| r.batch == *name && r.from == ua && r.chain == o.req.chain;
        for r in rows.into_iter().filter(own) {
            let st = sdk.op().state(r.op).await?;
            if !st.is_terminal() || matches!(st, crate::op::OpState::Landed { .. }) {
                remove(&me.ua_at, &owed_name(group)).await?;
                return Ok(None);
            }
        }
    }
    let here = facts(sdk, &o.req.chain, me.h.ua(), me.h.token()).await?;
    if !here.versions.contains_key(&o.waits_for) {
        let l = Landed::PaymentKem(FAMILY, o.waits_for);
        let alive = in_flight(sdk, &o.req.chain, &me.h.ua(), l).await?;
        if alive.is_none() {
            remove(&me.ua_at, &owed_name(group)).await?;
        }
        return Ok(None);
    }
    match prepare(sdk, o.call, &o.req, group.to_owned()).await {
        Ok(r) => Ok(Some(r)),
        Err(e) => {
            if refused(&e) {
                remove(&me.ua_at, &owed_name(group)).await?;
            }
            Err(e)
        }
    }
}

/// The operation of this wallet that writes `l` of `ua` on `chain` (a request at its place, whichever) and may still land.
async fn in_flight(
    sdk: &Arc<Sdk>,
    chain: &str,
    ua: &W,
    l: Landed,
) -> Result<Option<String>, SdkError> {
    let ua = hex(ua);
    let same = |b: &str| match (Landed::parse(b), l) {
        (Some(Landed::PaymentRequest(f, t, n, _)), Landed::PaymentRequest(g, u, m, _)) => {
            (f, t, n) == (g, u, m)
        }
        (of, l) => of == Some(l),
    };
    let mut alive = None;
    for r in crate::op::state::rows(sdk).await? {
        if same(&r.batch) && r.from == ua && r.chain == chain {
            let live = !sdk.op().state(r.op.clone()).await?.is_terminal();
            alive = live.then_some(r.op).or(alive);
        }
    }
    Ok(alive)
}

/// A check of ZAP-0077's row refused the step, not a read, a lock or the store.
fn refused(e: &SdkError) -> bool {
    matches!(
        e,
        SdkError::KemKeyNotOwn
            | SdkError::KemVersionDedicated
            | SdkError::KemDedicationsUnconfirmed
            | SdkError::Argument
            | SdkError::SubmitPathNone
    )
}

fn group_id() -> Result<String, SdkError> {
    crate::vault::uuid4()
}

/// ZAP-0077's `zether_anon_dedications_confirm` and what it is shown over: the UA's versions on every registry the wallet
/// uses.
pub(super) async fn listed_of(
    sdk: &Sdk,
    ua: W,
    token: [u8; 20],
) -> Result<BTreeMap<W, Listed>, SdkError> {
    let mut out = BTreeMap::new();
    for (uid, chain) in registries(sdk) {
        let f = facts(sdk, &chain, ua, token).await?;
        // ponytail: the publication blocks come from logs, display data alone; read them here when a chain serves them
        let l = Listed {
            versions: f.order,
            points: BTreeMap::new(),
        };
        out.insert(uid, l);
    }
    Ok(out)
}

/// A UA's versions and what each is for on one chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherAnonVersions {
    pub versions: Vec<ZetherAnonVersion>,
    pub notice: ZetherAnonPaymentNotice,
    /// the last published version where it is a token's own (ZTX-0004): until a shared one is published after it, whoever is
    /// given its key also reads `payNo` in the envelopes of taxed payments on every other token
    pub taxed_envelopes: Option<u64>,
}

async fn versions(me: &Me<'_>) -> Result<ZetherAnonVersions, SdkError> {
    let (uid, token) = me.pair();
    let f = facts(me.sdk, &me.req.chain, me.h.ua(), token).await?;
    let pending: Vec<u64> = me
        .pending(f.count)
        .await?
        .iter()
        .map(|p| p.seq.into())
        .collect();
    let l = Listed {
        versions: f.order,
        points: BTreeMap::new(),
    };
    let versions = dedications::held(&me.ua_at, &me.h).await?.uses(&uid, &l);
    let own = |v: &&ZetherAnonVersion| {
        matches!(
            v.used,
            ZetherAnonVersionUse::Dedicated { .. } | ZetherAnonVersionUse::DedicatedElsewhere
        )
    };
    let last = l.versions.last();
    let last = versions.iter().find(|v| Some(&v.version) == last);
    Ok(ZetherAnonVersions {
        taxed_envelopes: last.filter(own).map(|v| v.version),
        versions,
        notice: dedications::payment_notice(f.count, f.latest, &pending),
    })
}

// --- the payer's read ---

/// The words and the pointer code [`published_request_step`] takes, read at one block, each noted as it is read.
struct Reads<'a> {
    pool: &'a EvmPool,
    at: &'a ReadAt<alloy::primitives::B256>,
    held: Address,
    words: Vec<(W, W)>,
    code: Vec<([u8; 20], Vec<u8>)>,
}

impl Reads<'_> {
    fn full(&self) -> ReadError {
        super::pool_read::malformed(self.at, "a published request past its read bounds")
    }
    async fn word(&mut self, slot: W) -> Result<W, ReadError> {
        if let Some((_, w)) = self.words.iter().find(|(s, _)| *s == slot) {
            return Ok(*w);
        }
        if self.words.len() >= PUB_WORDS_MAX {
            return Err(self.full());
        }
        let w = word(self.pool, self.at, self.held, &slot).await?;
        self.words.push((slot, w));
        Ok(w)
    }
    async fn code(&mut self, ptr: [u8; 20]) -> Result<Vec<u8>, ReadError> {
        if ptr == [0; 20] {
            return Ok(vec![]);
        }
        if let Some((_, c)) = self.code.iter().find(|(p, _)| *p == ptr) {
            return Ok(c.clone());
        }
        if self.code.len() >= PUB_CODE_MAX {
            return Err(self.full());
        }
        let c = code_within(self.pool, self.at, Address::from(ptr), PUB_CODE_LEN_MAX).await?;
        self.code.push((ptr, c.clone()));
        Ok(c)
    }
    /// The pointer list at `slot`, its length held to `max` before any piece is read; past it the check refuses.
    async fn list(&mut self, slot: W, max: u64) -> Result<Vec<u8>, ReadError> {
        let n = small(&self.word(slot).await?);
        let mut out = vec![];
        if n > max {
            return Ok(out);
        }
        let base = scaas_ua::keccak256(&slot);
        for i in 0..n {
            let p = self.word(add(&base, i)).await?;
            let c = self.code(last20(&p)).await?;
            out.extend_from_slice(c.get(1..).unwrap_or(&[]));
        }
        Ok(out)
    }
}

fn last20(w: &W) -> [u8; 20] {
    w.last_chunk::<20>().copied().unwrap_or_default()
}

/// The pieces a payment KEM record takes at most: 67 for an `msig`, one else (`ua-rs`'s bound, which it applies again).
const PIECES_MSIG: u64 = 67;
const MSIG: u16 = 0x0120;
/// A payment KEM key (ZAP-0055): its scheme byte, ML-KEM-1024's and X25519's keys.
const KEM_PK: usize = 1_601;

/// What a published request's check reads of `payee` (ZAP-0056 "Paying by UA alone"), at one block: its registration, the
/// request `seq`, its version's record; for an `msig` its structures down to the first. `None`: no request is published.
/// Nothing of it says whether it holds: that is `ua-rs`'s.
async fn published_reads(
    pool: &EvmPool,
    at: &ReadAt<alloy::primitives::B256>,
    reg: Address,
    payee: &W,
    token: &[u8; 20],
) -> Result<Option<Published>, ReadError> {
    let (held, _) = held_at(pool, at, reg, payee).await?;
    let mut r = Reads {
        pool,
        at,
        held,
        words: vec![],
        code: vec![],
    };
    let list = list_slot(payee, token);
    let count = small(&r.word(list).await?);
    let Some(seq) = count.checked_sub(1).and_then(|n| u32::try_from(n).ok()) else {
        return Ok(None);
    };
    let record = r.word(map_slot(payee, &be(0))).await?;
    let kind = u16::from_be_bytes([record[30], record[31]]);
    let key_ptr: [u8; 20] = record[5..25].try_into().unwrap_or_default();
    r.list(map_slot(payee, &be(6)), PUB_CODE_MAX as u64).await?;
    let blob = r.code(key_ptr).await?;
    let e = add(&scaas_ua::keccak256(&list), 4 * u64::from(seq));
    let w0 = r.word(e).await?;
    r.word(add(&e, 1)).await?;
    r.word(add(&e, 3)).await?;
    r.code(w0[..20].try_into().unwrap_or_default()).await?;
    let version = w0.last_chunk::<8>().map_or(0, |b| u64::from_be_bytes(*b));
    let kem = |slot: u64| {
        let of = map_slot(&be(FAMILY.into()), &map_slot(payee, &be(slot)));
        map_slot(&be(version), &of)
    };
    r.word(kem(28)).await?;
    let max = if kind == MSIG { PIECES_MSIG } else { 1 };
    let kem_record = r.list(kem(27), max).await?;
    if kind == MSIG {
        r.word(map_slot(payee, &be(15))).await?;
        // ponytail: every structure back to the first, within one call's bounds; `ua-rs`'s resumable step takes a longer
        // chain, and a member that is an `msig` itself, once a payee has one
        let mut next = blob;
        let mut seen = vec![key_ptr];
        while let Some(prev) = next.last_chunk::<20>().filter(|p| **p != [0; 20]) {
            // no write makes a structure its own ancestor: a node's answer alone does
            if seen.contains(prev) {
                return Err(super::pool_read::malformed(
                    at,
                    "a cycle of msig structures",
                ));
            }
            seen.push(*prev);
            next = r.code(*prev).await?;
        }
        let members = r.list(map_slot(payee, &be(6)), PUB_CODE_MAX as u64).await?;
        for id in member_ids(&members) {
            let rec = r.word(map_slot(&id, &be(0))).await?;
            r.list(map_slot(&id, &be(6)), PUB_CODE_MAX as u64).await?;
            r.code(rec[5..25].try_into().unwrap_or_default()).await?;
        }
    }
    Ok(Some(Published {
        seq,
        kem_pk: kem_record.into_iter().take(KEM_PK).collect(),
        words: r.words,
        code: r.code,
    }))
}

/// The member ids of an `msig`'s registration blob `abi.encode(bytes structure, bytes)`: `threshold, count`, then
/// `kind (2) ‖ id (32) ‖ weight (2)` each.
fn member_ids(blob: &[u8]) -> Vec<W> {
    let at = |o: usize| {
        let w: W = blob.get(o..o.checked_add(32)?)?.try_into().ok()?;
        usize::try_from(small(&w)).ok()
    };
    let d = at(0).and_then(|o| {
        let s = o.checked_add(32)?;
        blob.get(s..s.checked_add(at(o)?)?)
    });
    let slots = d.and_then(|d| d.get(4..)).unwrap_or(&[]);
    slots
        .as_chunks::<36>()
        .0
        .iter()
        .filter_map(|m| m.get(2..34)?.try_into().ok())
        .collect()
}

/// A chain word and a token there.
type Pair = (W, [u8; 20]);

#[derive(Clone, PartialEq)]
struct Published {
    seq: u32,
    /// the head of the version's record: held to the verified request's hash before it is used
    kem_pk: Vec<u8>,
    words: Vec<(W, W)>,
    code: Vec<([u8; 20], Vec<u8>)>,
}

/// `payee`'s latest published request for `token` on `chain`, verified (ZAP-0054's payer rule), in the form an off-chain
/// request has (ZAP-0055), its chain word the registry's own. With three nodes or more the whole read is one strict majority's at one block, for every
/// payee; an `msig` payee needs it. `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`.
pub(crate) async fn published(
    sdk: &Sdk,
    chain: &str,
    payee: W,
    token: [u8; 20],
) -> Result<Value, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let agreed = pool.pool().len() >= 3;
    let p = &pool;
    let read = |at: ReadAt<_>| async move { published_reads(p, &at, reg, &payee, &token).await };
    let block = final_block(&chain_profile);
    let got = match agreed {
        true => pool.read_at_block_agreed(block, PURPOSE, read).await?,
        false => pool.read_at_block(block, PURPOSE, read).await?,
    };
    let r = got.value.ok_or(SdkError::AnonRequestNone)?;
    let words: Vec<_> = r.words.iter().map(|(s, w)| [hex(s), hex(w)]).collect();
    let code: Vec<_> = r.code.iter().map(|(a, c)| [hex(a), hex(c)]).collect();
    let body = json!({"words": words, "code": code, "chainUid": hex(&uid), "payee": hex(&payee),
        "token": hex(&token), "seq": r.seq, "agreed": agreed});
    let v = free("poolPublishedRequestCheck", &body)?;
    let of = |k: &str| v.get(k).cloned().ok_or(SdkError::Internal);
    let int = |k: &str| of(k)?.as_u64().ok_or(SdkError::Internal);
    let request = json!({"chainUid": hex(&uid), "token": hex(&token), "recipient": of("recipient")?,
        "family": "0x01", "kemVersion": hex(&int("kemVersion")?.to_be_bytes()), "kemPkHash": of("kemPkHash")?,
        "kemPk": hex(&r.kem_pk), "k": hex(&(int("k")? as u32).to_be_bytes()), "aK": of("aK")?});
    request_check(&request, &uid, &token)?;
    Ok(request)
}

/// The terms of the request `v` once it is one of the pool `(chain_uid, token)` (ZAP-0055's checks, by `ua-rs`):
/// `KemHashMismatch`, `AnonRequestForeign`; `Argument`: not a request.
pub(crate) fn request_check(v: &Value, chain_uid: &W, token: &[u8; 20]) -> Result<Value, SdkError> {
    let body = json!({"request": v, "chainUid": hex(chain_uid), "token": hex(token)});
    free("poolRequestCheck", &body)
}

// --- the calls ---

impl super::Confidential {
    /// Plans the publication of the payment KEM version `req.version` (ZAP-0077), dedicated to `req.token` or shared:
    /// version 1 first on a UA without it; with a published or pending request of the token under another version, its
    /// republication. Nothing is signed. `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`,
    /// `SubmitPathNone`, `WalletLocked`, a read's failure.
    pub async fn zether_anon_publish_kem(
        &self,
        req: ZetherAnonReceiveRequest,
    ) -> Result<Arc<ZetherAnonReceive>, SdkError> {
        self.receive(ZetherAnonReceiveCall::PublishKem, req).await
    }

    /// Plans a payment request under `req.version` (ZAP-0077): the versions missing first, then the request itself, issued by
    /// the submit of its step once its version's record is final. As [`Self::zether_anon_publish_kem`]; `Argument`: `k` 0
    /// or more than 20 above the highest a scanned note of the version used.
    pub async fn zether_anon_request(
        &self,
        req: ZetherAnonReceiveRequest,
    ) -> Result<Arc<ZetherAnonReceive>, SdkError> {
        self.receive(ZetherAnonReceiveCall::Request, req).await
    }

    /// Plans the registry's `setPaymentRequest` (ZAP-0077): as [`Self::zether_anon_request`], the request signed and landed
    /// on the registry, from which anyone pays the UA by its id alone.
    pub async fn zether_anon_publish_request(
        &self,
        req: ZetherAnonReceiveRequest,
    ) -> Result<Arc<ZetherAnonReceive>, SdkError> {
        self.receive(ZetherAnonReceiveCall::PublishRequest, req)
            .await
    }

    async fn receive(
        &self,
        call: ZetherAnonReceiveCall,
        req: ZetherAnonReceiveRequest,
    ) -> Result<Arc<ZetherAnonReceive>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { prepare(&sdk, call, &req, group_id()?).await })
            .await
    }

    /// The quote of the registry write the plan's first step sends; `None`: the step sends nothing.
    pub async fn zether_anon_receive_quote(
        &self,
        plan: Arc<ZetherAnonReceive>,
    ) -> Result<Option<SubmitQuote>, SdkError> {
        match &plan.write {
            Some(w) => self.sdk.account().quote_registry_write(w.clone()).await,
            None => Ok(None),
        }
    }

    /// Signs and sends the plan's first step, `terms` the plan's own as the user confirmed them; the later steps are owed
    /// under [`ZetherAnonReceived::owed`]. `ConfirmationMissing`: other terms; `PreparedUnknown`: the steps changed since
    /// the plan was shown, or it was submitted before.
    pub async fn zether_anon_receive_submit(
        &self,
        plan: Arc<ZetherAnonReceive>,
        quote: Option<SubmitQuote>,
        terms: Vec<ZetherAnonReceiveTerm>,
    ) -> Result<ZetherAnonReceived, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { submit(&sdk, &plan, quote, &terms).await })
            .await
    }

    /// The calls of `req`'s UA whose later steps wait; reads nothing from the chain.
    pub async fn zether_anon_receive_owed(
        &self,
        req: ZetherAnonReceiveRequest,
    ) -> Result<Vec<ZetherAnonOwed>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let me = Me::of(&sdk, &req).await?;
                let all = owed(&me).await?;
                let held = confirmed(&sdk).clone();
                Ok(all
                    .into_iter()
                    .map(|(group, o)| ZetherAnonOwed {
                        confirmed: held.contains(&group),
                        group,
                        call: o.call,
                        chain: o.req.chain,
                        token: o.req.token,
                        version: o.req.version,
                        waits_for: o.waits_for,
                    })
                    .collect())
            })
            .await
    }

    /// The next step of the owed call `group` as a plan to show and submit; `None`: it waits still, or its write ended
    /// without a record and nothing is owed any more.
    pub async fn zether_anon_receive_next(
        &self,
        req: ZetherAnonReceiveRequest,
        group: String,
    ) -> Result<Option<Arc<ZetherAnonReceive>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { next(&sdk, &req, &group).await })
            .await
    }

    /// The next step of the owed call `group` signed and sent on the confirmation this process holds from the call's own
    /// submit (an unlock within the session). `ConfirmationMissing`: after a restart, the step is planned by
    /// [`Self::zether_anon_receive_next`], shown and confirmed again.
    pub async fn zether_anon_receive_resume(
        &self,
        req: ZetherAnonReceiveRequest,
        group: String,
    ) -> Result<Option<ZetherAnonReceived>, SdkError> {
        if !confirmed(&self.sdk).contains(&group) {
            return Err(SdkError::ConfirmationMissing);
        }
        let Some(plan) = self.zether_anon_receive_next(req, group).await? else {
            return Ok(None);
        };
        let quote = self.zether_anon_receive_quote(plan.clone()).await?;
        let terms = plan.terms();
        self.zether_anon_receive_submit(plan, quote, terms)
            .await
            .map(Some)
    }

    /// `payee`'s latest published request for `token` (ZAP-0077), verified, as ZAP-0055's named fields in JSON text.
    /// `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`; a read's failure.
    pub async fn zether_anon_published_request(
        &self,
        chain: String,
        payee: String,
        token: String,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let payee = unhex(&payee)?.try_into().map_err(|_| SdkError::Argument)?;
                let token = crate::op::addr20(&token.to_ascii_lowercase())?;
                Ok(published(&sdk, &chain, payee, token).await?.to_string())
            })
            .await
    }

    /// What each payment KEM version of `req`'s UA is for on `req.chain`, and the payment notice of `req.token`.
    pub async fn zether_anon_versions(
        &self,
        req: ZetherAnonReceiveRequest,
    ) -> Result<ZetherAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { versions(&Me::of(&sdk, &req).await?).await })
            .await
    }

    /// Confirms the dedications of `req`'s UA (ZAP-0077, ZAP-0087), `entries` as the user was shown them: a version the
    /// registries list and no entry names is a shared one. `Argument`: an entry that does not hold, 1,025 of them.
    pub async fn zether_anon_dedications_confirm(
        &self,
        req: ZetherAnonReceiveRequest,
        entries: Vec<ZetherAnonDedication>,
    ) -> Result<ZetherAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let me = Me::of(&sdk, &req).await?;
                let l = listed_of(&sdk, me.h.ua(), me.h.token()).await?;
                dedications::confirm(&me.ua_at, &me.h, &entries, &l).await?;
                versions(&me).await
            })
            .await
    }
}

#[cfg(test)]
#[path = "pool_receive_tests.rs"]
pub(crate) mod tests;
