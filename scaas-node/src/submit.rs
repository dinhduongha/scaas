//! Mô-đun `submit`: MỘT task mỗi chain, sở hữu duy nhất nonce vỏ (`_USER-DECISIONS` §23.1).
//!
//! Bất biến: không bao giờ bỏ một nonce (R18) — tx kẹt được thay thế với phí cao hơn; job phải
//! bỏ thì nonce của nó được lấp bằng tx 0-value tự chuyển. `final` của job KHÔNG đến từ đây mà từ
//! indexer (`MetaTransactionExecuted`), nên một meta-tx được người khác thực thi vẫn thành `final`.
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionReceipt;
use alloy::sol_types::SolValue;
use anyhow::Result;
use tracing::{info, warn};

use crate::adapter::NoReading;
use crate::breaker::Breaker;
use crate::chain::{Chain, SimError};
use crate::config::ChainCfg;
use crate::external_pull::{ExternalPull, InflightJob, Job, Report, Sent as SentBefore};
use crate::guard::{self, Guard, Refusal};
use crate::mark::Mark;
use crate::metatx::{Mtx, UaMtx};
use crate::nonce::{bump, plan, replaceable, Inflight};
use crate::store::{State, Store};
use crate::typed::{hex_refused, parse, Op, Typed};

/// A 0-value self-transfer: 21,000 before Amsterdam, 12,000 under EIP-2780 (no recipient charge for the sender
/// itself; the SCaaS testnet's value transfer to another account used 21,000 = 12,000 + 3,000 + 6,000), so 21,000 fits both.
pub const GAP_FILL_GAS: u64 = 21_000;
/// Nhịp lấy mẫu base fee + số dư lane cho cầu dao (R55).
const SAMPLE_EVERY: Duration = Duration::from_secs(15);
/// §8.5: số khối gần nhất tìm `MetaTransactionExecuted` khi phân loại một meta-tx đã bị tiêu thụ.
/// ponytail: cửa sổ cố định; ghi khối lúc claim vào `Sent` nếu tx kẹt lâu hay ra `unknown`.
const CLASSIFY_LOOKBACK: u64 = 1_000;

/// `scaas_submit_bump_skipped_consumed_total`: lần `track()` KHÔNG bump vì meta-tx đã bị tiêu thụ (R80).
pub static BUMP_SKIPPED_CONSUMED: AtomicU64 = AtomicU64::new(0);

/// Một việc cần lên chain: job outbox ExternalPull (`job_id`) hoặc việc của gateway (`None`).
#[derive(Debug, Clone)]
pub struct Work {
    pub job_id: Option<i64>,
    pub to: Address,
    pub data: Bytes,
    /// The deadline the work is sent under: the op's own, or for a PQZ debit the sooner of it and its verdict's `validUntil`.
    pub valid_until: u64,
    /// The op's own deadline (its envelope's), never narrowed by a verdict: a renewed verdict extends `valid_until` up to it
    /// (Fable recheck R-1, E N-3).
    pub envelope_until: u64,
    /// The deadline the chain enforces on the bytes (NODE-LANE-0009): `envelope_until` stops the sends and ends the job, this one
    /// says how: "expired" past it, `SEND_WINDOW_CLOSED` before it or when it is `None` (a cancel, a registration).
    pub enforced_until: Option<crate::typed::Bound>,
    /// `None` cho job `call`.
    pub meta: Option<MetaRef>,
    /// The one-shot marks of a job without `meta` ([`crate::typed::Op::marks`]).
    pub marks: Vec<Mark>,
    /// A named entry ([`crate::typed::Op`]): the guard reads its row; else a transfer struct (`meta`).
    pub entry: bool,
    /// What the calldata signs and the rule's contract kind, built with `data`; `None` only for a job with no `data` yet.
    pub typed: Option<Typed>,
}

impl Work {
    /// What says that nobody can land this job any more: its nonce, or the record that its row names; a relay fee's inner call's
    /// second. None: the row is in [`crate::mark::NO_MARK`].
    pub fn marks(&self) -> Vec<Mark> {
        match &self.meta {
            Some(m) => vec![Mark::nonce(m)],
            None => self.marks.clone(),
        }
    }

    /// The view that [`Work::marks`] asks first, for a read that failed.
    pub fn mark_view(&self) -> &'static str {
        self.marks.first().map_or("mtxNonce", |m| m.view)
    }

    /// The typed digest once `guard::fill_digest` has run.
    pub fn digest(&self) -> Option<B256> {
        self.typed.as_ref()?.digest
    }

    /// The second half of the in-flight key: the bytes sent. The typed digest depends on `contract`, which the calldata does
    /// not carry, and on two digest-only fields of the Zether owner ops; one call never flies twice under another claim.
    pub fn call_key(&self) -> B256 {
        alloy::primitives::keccak256(
            [&b"scaas.node.call"[..], self.to.as_slice(), &self.data].concat(),
        )
    }
}

/// Meta-tx bên trong `Work`: đủ để đọc nonce chủ thể (R80) và nhận ra digest trong event (§8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaRef {
    pub token: Address,
    /// The subject as an id: an address zero-padded (`MetaTxLib.pad`), or a derived UA (`ua_metatx`).
    pub from: B256,
    pub batch: U256,
    pub nonce: U256,
    /// The typed digest, computed here (`guard::fill_digest`); `None` until then.
    pub digest: Option<B256>,
    /// A `ua_metatx` job: a merged entry or a struct on ids (`UaMtx`), its `UAMetaTransactionExecuted`.
    pub ua: bool,
    /// The subject's nonce is `mtxNonce(address, batch)` (`SmartKeyAccount`, `IMetaTxAddress`); else `mtxNonce(bytes32, batch)`
    /// (tokens, the router, the mandate wallets: one nonce map on ids, ua-mtx-merge plan T14).
    pub addr_nonce: bool,
    /// A router op's `target` (G1, CTR-GOV-0033): a derived subject's nonce is `mtxNonceFor(target, from, batch)` on the router,
    /// keyed by the registry the router checks it on; `None` elsewhere and for a router's `UACancelNonce` (no target).
    pub gov_target: Option<Address>,
}

impl MetaRef {
    pub fn of(token: Address, m: &Mtx, digest: Option<B256>) -> Self {
        Self {
            token,
            from: m.from().into_word(),
            batch: m.batch(),
            nonce: m.nonce(),
            digest,
            ua: false,
            addr_nonce: false,
            gov_target: None,
        }
    }

    pub fn of_ua(token: Address, m: &UaMtx, digest: Option<B256>) -> Self {
        Self {
            token,
            from: m.from(),
            batch: m.batch(),
            nonce: m.nonce(),
            digest,
            ua: true,
            addr_nonce: false,
            gov_target: None,
        }
    }
}

/// G2 (§8.4): digest đang có tx vỏ sống trên MỘT chain, chung cho mọi lane `Submitter` (gateway đi qua lane 0) và
/// mọi `lane_runner`. Giữ bằng guard RAII nên mọi lối ra không để lại `Sent` đều nhả digest (review N2). Fix 1 (review
/// I2): the same set holds subjects: `(relay-fee jobs, other jobs)` in flight per [`crate::guard::subject_key`].
#[derive(Clone, Default)]
pub struct InflightSet(
    Arc<Mutex<HashSet<B256>>>,
    Arc<Mutex<HashMap<B256, (u32, u32)>>>,
);

impl InflightSet {
    /// `None` = digest đã có đường khác giữ.
    pub fn try_acquire(&self, d: B256) -> Option<InflightGuard> {
        self.0.lock().ok()?.insert(d).then(|| InflightGuard {
            set: self.clone(),
            d: Some(d),
            call: None,
            _hold: None,
        })
    }

    /// G2 for a typed op: the typed digest and the bytes sent, both free or neither taken.
    pub fn try_acquire_op(&self, d: B256, call: B256) -> Option<InflightGuard> {
        let mut s = self.0.lock().ok()?;
        if s.contains(&d) || s.contains(&call) {
            return None;
        }
        s.insert(d);
        s.insert(call);
        Some(InflightGuard {
            set: self.clone(),
            d: Some(d),
            call: Some(call),
            _hold: None,
        })
    }

    /// How many keys are held: at least the digests in flight.
    pub fn held(&self) -> usize {
        self.0.lock().map_or(0, |s| s.len())
    }

    pub fn contains(&self, d: &B256) -> bool {
        self.0.lock().is_ok_and(|s| s.contains(d))
    }

    /// Review I2: a relay-fee job of a subject runs alone (no other job of it in flight); any other job of the subject
    /// waits while a relay-fee job of it is in flight. `None` = held.
    pub fn hold_subject(&self, key: B256, relay: bool) -> Option<SubjectHold> {
        let mut m = self.1.lock().ok()?;
        let e = m.entry(key).or_default();
        let free = if relay { *e == (0, 0) } else { e.0 == 0 };
        if !free {
            return None;
        }
        if relay {
            e.0 += 1
        } else {
            e.1 += 1
        }
        Some(SubjectHold {
            set: self.clone(),
            key,
            relay,
        })
    }

    /// `g` (if any) carrying the subject hold `h` too, so both end with the job.
    pub fn with_hold(
        &self,
        g: Option<InflightGuard>,
        h: Option<SubjectHold>,
    ) -> Option<InflightGuard> {
        match (g, h) {
            (g, None) => g,
            (Some(mut g), h) => {
                g._hold = h;
                Some(g)
            }
            (None, h) => Some(InflightGuard {
                set: self.clone(),
                d: None,
                call: None,
                _hold: h,
            }),
        }
    }
}

pub struct InflightGuard {
    set: InflightSet,
    d: Option<B256>,
    call: Option<B256>,
    _hold: Option<SubjectHold>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.set.0.lock() {
            for k in [self.d, self.call].into_iter().flatten() {
                s.remove(&k);
            }
        }
    }
}

pub struct SubjectHold {
    set: InflightSet,
    key: B256,
    relay: bool,
}

impl Drop for SubjectHold {
    fn drop(&mut self) {
        if let Ok(mut m) = self.set.1.lock() {
            if let Some(e) = m.get_mut(&self.key) {
                if self.relay {
                    e.0 -= 1
                } else {
                    e.1 -= 1
                }
                if *e == (0, 0) {
                    m.remove(&self.key);
                }
            }
        }
    }
}

/// Digest của job outbox (`metatx`: `digest`, `signed_op`: `op.digest`); không parse được ⇒ `None`.
pub fn job_digest(job: &Job) -> Option<B256> {
    job.digest
        .as_deref()
        .or_else(|| job.op.as_ref()?.get("digest")?.as_str())
        .and_then(|d| d.parse().ok())
}

struct Sent {
    work: Option<Work>,
    /// Mọi hash đã gửi ở nonce này, cũ → mới: một bản đã bị thay thế vẫn có thể là bản vào khối.
    hashes: Vec<B256>,
    gas: u64,
    fees: (u128, u128),
    at: Instant,
    _guard: Option<InflightGuard>,
    /// A job tracked after a restart whose payload is not re-signed (refused by the guard, or unreadable): reported
    /// from its own hash (`hashes[0]`) or from the gap-fill that takes its nonce (review P5 m7).
    orphan: Option<i64>,
    /// A stuck PQZ debit's re-fill was refused, or a stuck job's deadline is over (why): nothing but gap-fillers follows at this
    /// nonce, `hashes` from this index on. The job stays `broadcast`, for its own transactions may still land; the receipt at the
    /// nonce settles it (review M-11, M-13).
    refused: Option<(usize, String)>,
    /// A priced relay-fee job's fee ceiling (review I1): replacements never sign a max fee above it.
    ceiling: Option<u128>,
    /// T21 L63b: the store row (`uid`, namespace [`OWN_NAMESPACE`]) of the lane's own job at this nonce.
    own: Option<i64>,
    /// T21 L81: a `call`-share send's fee exposure (the largest gas limit x max fee any of its versions was signed at, a restart's
    /// read of the tracked transaction), counted by [`Submitter::calls_stopped`] until the nonce settles; 0 for every other send.
    reserve: u128,
}

impl Sent {
    /// The lane's 0-value self-transfer at a nonce, `hashes` those sent.
    fn filler(fees: (u128, u128), hashes: Vec<B256>) -> Self {
        Self {
            work: None,
            hashes,
            gas: GAP_FILL_GAS,
            fees,
            at: Instant::now(),
            _guard: None,
            orphan: None,
            refused: None,
            ceiling: None,
            own: None,
            reserve: 0,
        }
    }
}

const NOT_SHOWN: &str = "not shown by the chain at node start; nonce gap-filled";
/// The most rows a round takes from the outbox, and the most expired ones it reads.
const WINDOW: u32 = 10;

fn hashes_of(kept: &[String]) -> Result<Vec<B256>> {
    Ok(kept
        .iter()
        .map(|h| h.parse())
        .collect::<std::result::Result<_, _>>()?)
}

/// T21 L81 (owner O7): the EVM lane's `call` share: a cache part (NODE-JOB-0029), the lane's own or a producer's named job.
fn in_call_share(w: &Work) -> bool {
    use alloy::sol_types::SolCall;
    w.meta.is_none()
        && w.data.get(..4) == Some(&crate::abi::IUARegistry::cacheExpandedKeyCall::SELECTOR[..])
}

/// T21 L63b (owner O8, 2026-11-16): the node store's namespace of the lane's own jobs, the ML-DSA cache parts it sends for a
/// `register` (NODE-JOB-0029): each has a journal row of its own, so after a restart the lane tracks and bumps its nonce.
pub const OWN_NAMESPACE: &str = "~node";

/// NODE-JOB-0029: a cache part whose simulation reads "over the 2^24 regular gas of a transaction or the RPC gas cap" this many times
/// in a row is taken as the chain's limit (Nethermind answers EIP-7825's cap with the RPC cap's words): the registration is `dead`.
pub const PART_CAP_WAITS: u32 = 3;

/// PWR-0014 step 4: the waiting reason of a direct public-wraps job `queued` between its sends or while one is unsettled; such
/// a put-back counts no attempt (`store::Fields::uncounted`).
pub const PUBLIC_WRAPS_PENDING: &str = "PUBLIC_WRAPS_PENDING";
/// A public-wraps job's tie to its send rows: a store job's uid (its cancel reads it), else the pull path's id.
fn pw_tie(id: i64) -> String {
    match id {
        i if i < 0 => crate::store::sends_ref(-i),
        i => format!("sends-of-pull:{i}"),
    }
}

/// A put-back's reason as reported (review G-3, Fable): only the lane's own wait ([`Submitter::pw_wait`]) starts with
/// `PUBLIC_WRAPS_PENDING`, which the pull path counts as no attempt; any other reason that would (an endpoint's text) is marked.
fn put_back_reason(reason: String) -> String {
    if reason.starts_with(PUBLIC_WRAPS_PENDING) {
        return format!("put back: {reason}");
    }
    reason
}

/// PWR-0014 step 1: a `publicWraps` answer whose non-zero place is not PWR-0004's address: nothing sent, the job `queued`.
pub const PUBLIC_WRAP_ADDRESS_MISMATCH: &str = "PUBLIC_WRAP_ADDRESS_MISMATCH";
/// PWR-0014 step 3: the sends of one direct public-wraps job, at most.
const PUBLIC_WRAPS_SENDS: usize = 3;

/// PWR-0014: a direct `createPublicWraps(underlying, wrapKind)` job's named fields, when `w` is exactly that call (the bytes
/// `ua-rs` builds from them); a relay fee's inner call is an ordinary relay job, never this.
fn public_wraps_call(w: &Work) -> Option<([u8; 20], scaas_ua::factory::WrapKind)> {
    use scaas_ua::factory::{create_public_wraps_calldata, WrapKind};
    let u: [u8; 20] = w.data.get(16..36)?.try_into().ok()?;
    [WrapKind::Zether, WrapKind::Pqz]
        .into_iter()
        .find(|k| w.meta.is_none() && create_public_wraps_calldata(&u, *k) == w.data[..])
        .map(|k| (u, k))
}

/// PWR-0014 step 1: `publicWraps(underlying)`'s answer of `factory`, decoded by `ua-rs` (exactly six address words), every
/// non-zero place PWR-0004's address the lane computes itself; else `PUBLIC_WRAP_ADDRESS_MISMATCH`.
fn public_wraps_checked(
    factory: Address,
    underlying: &[u8; 20],
    ret: &[u8],
) -> Result<scaas_ua::factory::PublicWraps, String> {
    use scaas_ua::factory::{decode_public_wraps, public_wrap_address, WrapKind};
    let pw = decode_public_wraps(ret)
        .map_err(|e| format!("{PUBLIC_WRAP_ADDRESS_MISMATCH}: publicWraps answered {e:?}"))?;
    for (kind, p) in [(WrapKind::Zether, pw.zether), (WrapKind::Pqz, pw.pqz)] {
        for (d, a) in [(0, p.d0), (2, p.d2), (6, p.d6)] {
            if a != [0; 20] && public_wrap_address(&factory.0 .0, underlying, kind, d) != Ok(a) {
                return Err(format!(
                    "{PUBLIC_WRAP_ADDRESS_MISMATCH}: {kind:?} d {d} answered {}, not PWR-0004's address",
                    Address::from(a)
                ));
            }
        }
    }
    Ok(pw)
}

/// T21 L81: why a `call`-share send waits ([`Submitter::calls_stopped`]).
const CALL_SHARE_SPENT: &str = "the call share of this hour's gas budget is spent (breaker.call_budget_pct; the parts in flight count at \
    their gas limit x max fee)";

/// CTR-MTX-0086, one rule on every family (the EVM lanes here, the other adapters' `step_once`): a job carrying `receiver_fee`
/// (the old name) or `payee_fee` is refused by name, never relayed without the payee's fee authorization. The node builds no
/// payee fee: it goes as the named EVM entry `mtxPayWithPayeeFee` (an `op`); the other families have no such entry.
pub fn refuse_payee_fee_fields(job: &Job) -> Result<()> {
    if job.receiver_fee.is_some() {
        anyhow::bail!("RECEIVER_FEE_REFUSED: the job field receiver_fee is now payee_fee (owner 2026-11-12); a payee fee goes as \
            the named entry mtxPayWithPayeeFee");
    }
    if job.payee_fee.is_some() {
        anyhow::bail!("PAYEE_FEE_REFUSED: the payee fee (payee_fee) goes as the named EVM entry mtxPayWithPayeeFee; refused, never \
            relayed without it");
    }
    Ok(())
}

/// A job this node refuses by a rule of its own though its payload reads: with the work it says, for the read of its nonce alone. It is
/// never sent.
#[derive(Debug)]
pub struct PolicyRefused {
    pub why: String,
    pub work: Box<Work>,
}

impl PolicyRefused {
    fn new(why: impl std::fmt::Display, work: Work) -> Self {
        let (why, work) = (why.to_string(), Box::new(work));
        Self { why, work }
    }
}

impl std::fmt::Display for PolicyRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for PolicyRefused {}

/// How a job ends that gives no `Work`: `dead` where it carries no operation at all and was never sent, unknown where it carries one whose
/// nonce this build cannot find ([`NoReading`]).
fn unread_work(sent: &SentBefore, e: &anyhow::Error, why: String) -> (&'static str, String) {
    match crate::adapter::unread_claim(sent, &why) {
        Some(e) => ("consumed", e),
        None if e.is::<NoReading>() => ("consumed", sent.unknown(&why)),
        None => ("dead", why),
    }
}

/// One job, one `Work` (job-api.md): a named `op`, or a transfer struct. NODE-LANE-0010 (R84): the unbound `relayer` /
/// `feeRecipient` are normalized here (`fee_recipient` = `[[chains]] fee_recipient`), never relayed as the job carries them.
/// The dedup key is the typed digest of what is built here (`guard::fill_digest`), never the job's `digest` field.
pub fn work_from_job(job: &Job, fee_recipient: Option<Address>) -> Result<Work> {
    work_from_job_with(job, fee_recipient, &crate::service::Types::default())
}

/// [`work_from_job`] with the chain's services (`Guard::work`): a `service` job (proposed NODE-JOB-0025) is built only here. A job
/// refused for its shape is read all the same: [`PolicyRefused`] where it says an operation.
pub fn work_from_job_with(
    job: &Job,
    fee_recipient: Option<Address>,
    services: &crate::service::Types,
) -> Result<Work> {
    let Err(why) = refuse_shape(job) else {
        return job_work(job, fee_recipient, services);
    };
    Err(match job_work(job, fee_recipient, services) {
        Ok(w) => PolicyRefused::new(why, w).into(),
        Err(e) => match e.downcast::<PolicyRefused>() {
            Ok(p) => PolicyRefused::new(why, *p.work).into(),
            Err(e) if e.is::<NoReading>() => NoReading::whole(why).into(),
            Err(_) => why,
        },
    })
}

/// T17 (one job-kind rule): an EVM job is `metatx`, `ua_metatx` or `call`; any other kind is refused, never guessed.
fn known_kind(job: &Job) -> bool {
    matches!(
        job.kind.as_deref(),
        None | Some("metatx" | "ua_metatx" | "call")
    )
}

/// What this node refuses a job for whatever its op or struct says.
fn refuse_shape(job: &Job) -> Result<()> {
    refuse_payee_fee_fields(job)?;
    if !known_kind(job) {
        let k = job.kind.as_deref().unwrap_or_default();
        anyhow::bail!("unknown job kind {k:?} (metatx | ua_metatx | call)");
    }
    if job.call.is_some() || job.calldata.is_some() || job.data.is_some() {
        return Err(hex_refused("call"));
    }
    if job.struct_.as_deref() == Some("call") {
        return Err(hex_refused("struct = call"));
    }
    if [&job.metatx, &job.m]
        .into_iter()
        .flatten()
        .any(|m| m.get("data").is_some())
    {
        return Err(hex_refused("data"));
    }
    if job.op.is_some()
        && (job.metatx.is_some()
            || job.m.is_some()
            || job.signature.is_some()
            || job.auth.is_some()
            || job.token.is_some())
    {
        anyhow::bail!(
            "BAD_PAYLOAD: an op job is {{kind, op}}: token, signature and auth live in the op"
        );
    }
    Ok(())
}

fn job_work(
    job: &Job,
    fee_recipient: Option<Address>,
    services: &crate::service::Types,
) -> Result<Work> {
    if let Some(op) = &job.op {
        return op_work(job, op, fee_recipient, services);
    }
    struct_work(job, fee_recipient).map_err(|e| {
        let carried = [&job.m, &job.metatx, &job.call, &job.calldata, &job.data];
        if e.is::<PolicyRefused>() || carried.iter().all(|x| x.is_none()) {
            return e;
        }
        let why = format!("{e:#}");
        match unbuilt_struct(job) {
            Some(w) => PolicyRefused::new(why, w).into(),
            None => NoReading::whole(why).into(),
        }
    })
}

/// What a transfer struct that is refused says of its nonce, whatever else is wrong with it: a later release may land it. Never sent.
fn unbuilt_struct(job: &Job) -> Option<Work> {
    let m = match (&job.m, &job.metatx) {
        (Some(m), None) | (None, Some(m)) => m,
        _ => return None,
    };
    let (token, from) = (job.token?, m.get("from")?);
    let from = parse("bytes32", from, "from").or_else(|_| parse("address", from, "from"));
    let from = crate::typed::word_of(&from.ok()?)?;
    let num = |n: &str| Some(parse("uint256", m.get(n)?, n).ok()?.as_uint()?.0);
    let until = num("validUntil").map(|u| u.saturating_to());
    let meta = MetaRef {
        token,
        from,
        batch: num("batch")?,
        nonce: num("nonce")?,
        digest: None,
        ua: true,
        addr_nonce: false,
        gov_target: None,
    };
    Some(Work {
        job_id: Some(job.id),
        to: token,
        data: Bytes::new(),
        valid_until: until.unwrap_or(u64::MAX),
        envelope_until: until.unwrap_or(u64::MAX),
        enforced_until: until.map(crate::typed::Bound::Time),
        meta: Some(meta),
        marks: vec![],
        entry: false,
        typed: None,
    })
}

fn struct_work(job: &Job, fee_recipient: Option<Address>) -> Result<Work> {
    // a transfer struct under a kind this node does not know (refused by `refuse_shape`) still says its nonce
    if job.kind.as_deref() == Some("ua_metatx") || !known_kind(job) {
        return ua_work(job, fee_recipient);
    }
    if job.metatx.is_some() {
        // R43 / CTR-MTX-0030: an address `MetaTransfer` names the token's `mtxExecuteTransfer(MetaTransfer, bytes)` (or the address
        // `mtxPayMeta`), which no token has left; refused by name, never relayed to a revert (legacy/ua-mtx-merge/submit.rs)
        anyhow::bail!("OP_KIND_MISMATCH: a metatx job's MetaTransfer names the address mtxExecuteTransfer, no token entry since the \
            merged entries: send ua_metatx with m (UAMetaTransfer, from / to bytes32 ids) and auth (UASig)");
    }
    anyhow::bail!("job {} has neither an op nor a transfer struct", job.id)
}

/// The domain of a transfer struct: the job's `contract`, a token kind.
pub fn transfer_typed(
    contract: Option<&str>,
    token: Address,
    struct_hash: B256,
    signer: Option<(Address, Bytes)>,
) -> Result<Typed> {
    let contract = match contract.unwrap_or("token") {
        "token" => "token",
        "zether" => "zether",
        "pqz" => "pqz",
        c => anyhow::bail!("BAD_PAYLOAD: contract {c:?} (token | zether | pqz)"),
    };
    Ok(Typed {
        pay_meta_len: 0,
        pqz_parties: vec![],
        pqz_auditor: false,
        pqz_verdict: None,
        pqz_fee: None,
        proof_hash: None,
        contract,
        domain_of: token,
        struct_hash: Some(struct_hash),
        lane_hash: None,
        signer,
        payee: None,
        digest: None,
        derived_signer: false,
        derived_side: false,
    })
}

/// A named entry: everything comes out of one [`Op::parse`]; a job carries it or a transfer struct, never both.
fn op_work(
    job: &Job,
    op: &serde_json::Value,
    fee_recipient: Option<Address>,
    services: &crate::service::Types,
) -> Result<Work> {
    let (w, ua) = work_of_op_with(Some(job.id), op, fee_recipient, services)?;
    // R43: the per-kind call table: a merged entry (a `UA*` struct) is a `ua_metatx` job, an address entry a `metatx` one
    if (job.kind.as_deref() == Some("ua_metatx")) != ua {
        let want = if ua { "ua_metatx" } else { "metatx" };
        let why = format!("OP_KIND_MISMATCH: {} ({}) is no entry of a {:?} job: the call table lists it for {want}", op["entry"], op["struct"], job.kind);
        return Err(PolicyRefused::new(why, w).into());
    }
    Ok(w)
}

/// `(work, a ua* entry)`, one [`Op::parse`]: the job path and the gateway.
/// CTR-CHAT-0027: the tree entry `data` calls on `PqChat` (`commit` and its pieces, `addWraps`), from the node's rows.
fn tree_entry(data: &[u8]) -> Option<&'static str> {
    const TREE: [&str; 5] = [
        "commit",
        "addPathList",
        "addPathKeys",
        "addPath",
        "addWraps",
    ];
    let sel = data.get(..4)?;
    crate::typed::rows()
        .iter()
        .find(|r| {
            r.contracts.contains(&"pqchat") && r.selector[..] == *sel && TREE.contains(&r.entry)
        })
        .map(|r| r.entry)
}

/// NODE-GW-0009: a signed `PqChat` topic record, which has no typed digest: its call key is its intent and its in-flight key.
fn topic_record(data: &[u8]) -> bool {
    let Some(sel) = data.get(..4) else {
        return false;
    };
    crate::typed::rows().iter().any(|r| {
        r.selector[..] == *sel
            && r.contracts.contains(&"pqchat")
            && crate::gateway::PQCHAT_TOPIC_ENTRIES.contains(&r.entry)
    })
}

/// The in-flight keys of a work: its typed digest and its call key; without a digest the call key alone, for a row of the own queue
/// and for a topic record on any path.
fn flight_keys(w: &Work) -> Option<(B256, B256)> {
    let call = w.call_key();
    let by_call = w.job_id.is_some_and(|id| id < 0) || topic_record(&w.data);
    Some((w.digest().or(by_call.then_some(call))?, call))
}

/// A tree part's named op on the job's target, under the job's deadline.
fn tree_op(w: &Work, entry: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"entry": entry, "contract": "pqchat", "token": format!("{:#x}", w.to),
        "validUntil": w.valid_until.to_string(), "args": args})
}

/// A gas refusal that means "does not fit one transaction": the lane's cap, the block's, the 2^24 regular gas or the RPC's cap.
fn tree_over(r: &str) -> bool {
    guard::over_cap(r) || guard::rpc_cap(r) || r.starts_with(guard::TX_EXCEEDS_CHAIN_LIMIT)
}

/// A-1 of the TreeKEM T4-T9 review: a tree set's revert that another sender's landing explains (the record already stored,
/// a piece landed first): no verdict, the next pass reads the state.
fn tree_race(r: &str) -> bool {
    [
        "PqChatNonceUsed",
        "PqChatPathList",
        "PqChatPathStored",
        "PqChatWrapStored",
    ]
    .iter()
    .any(|n| r.contains(n))
}

pub fn work_of_op(
    job_id: Option<i64>,
    op: &serde_json::Value,
    fee_recipient: Option<Address>,
) -> Result<(Work, bool)> {
    work_of_op_with(job_id, op, fee_recipient, &crate::service::Types::default())
}

fn work_of_op_with(
    job_id: Option<i64>,
    op: &serde_json::Value,
    fee_recipient: Option<Address>,
    services: &crate::service::Types,
) -> Result<(Work, bool)> {
    let (p, refused) = match Op::parse_with(op, fee_recipient, services) {
        Ok(p) => (p, None),
        Err(e) => {
            let r = e.downcast::<crate::typed::OpRefused>()?;
            (*r.op, Some(r.why))
        }
    };
    let ua = p.row.ua();
    let meta = p.meta();
    let w = Work {
        job_id,
        to: p.to,
        data: p.data,
        valid_until: p.valid_until,
        envelope_until: p.valid_until,
        enforced_until: p.enforced_until,
        meta,
        marks: p.marks,
        entry: true,
        typed: Some(p.typed),
    };
    match refused {
        Some(why) => Err(PolicyRefused::new(why, w).into()),
        None => Ok((w, ua)),
    }
}

/// A `ua_metatx` struct job (job-api.md, CTR-UA-0026, CTR-MTX-0030): `{token, m, auth}`, relayed as `mtxExecuteTransfer` of the
/// normalized struct on ids (pay-meta-tax O12: the generic path, any `entryRef`, no metadata); `auth` the `UASig` object. A
/// pay with its `PayMeta` is the named entry `mtxPay` (`{op}`, spec §7.1): the old `salt` + hex `meta` form is refused
/// `HEX_ARGS_REFUSED` (`legacy/ua-mtx-merge/3e/submit.rs`). A native `from` and `to` run at `registry() == 0` (R9); a derived
/// side needs the UA ledger (R44, the guard).
fn ua_work(job: &Job, fee_recipient: Option<Address>) -> Result<Work> {
    if job.metatx.is_some() || job.signature.is_some() {
        anyhow::bail!("a ua_metatx job is {{token, m, auth}} or {{op}}: no metatx or signature");
    }
    let (Some(m), Some(token), Some(auth)) = (&job.m, job.token, &job.auth) else {
        anyhow::bail!("ua_metatx job {} without op, or token, m and auth", job.id);
    };
    let mut m = UaMtx::from_wire(job.struct_.as_deref(), m)?;
    m.normalize(fee_recipient);
    let auth = crate::abi::UASig::abi_decode(&parse("UASig", auth, "auth")?.abi_encode())?;
    let native_sig =
        (auth.keyData.is_empty() && auth.members.is_empty()).then(|| auth.signature.clone());
    let signer = crate::metatx::native(&m.from()).zip(native_sig);
    let mut typed = transfer_typed(job.contract.as_deref(), token, m.struct_hash(), signer)?;
    let to = match &m {
        UaMtx::Transfer(t) => Some(t.to),
        UaMtx::Call(_) => None,
    };
    typed.derived_signer = crate::metatx::native(&m.from()).is_none();
    typed.derived_side =
        typed.derived_signer || to.is_some_and(|t| crate::metatx::native(&t).is_none());
    let typed = Some(typed);
    let data = m.calldata(auth);
    let meta = Some(MetaRef::of_ua(token, &m, None));
    let until = m.valid_until().saturating_to();
    let w = Work {
        job_id: Some(job.id),
        to: token,
        data,
        valid_until: until,
        envelope_until: until,
        enforced_until: Some(crate::typed::Bound::Time(until)),
        meta,
        marks: vec![],
        entry: false,
        typed,
    };
    if job.salt.is_some() || job.meta.is_some() || job.meta_offchain.is_some() {
        let why = "HEX_ARGS_REFUSED: salt / meta: a pay goes as its named entry {op: {entry: \"mtxPay\", args: {…, meta: \
            {salt, payNo, save, schema, body: named fields}}}}, never a hex meta";
        return Err(PolicyRefused::new(why, w).into());
    }
    Ok(w)
}

/// The relayer of a landed meta-transaction is this lane's, or, for a service pull (its token not the target), the
/// service: the service calls the token, so its `UAMetaTransactionExecuted` names the service (spec §8).
fn ours(m: &MetaRef, to: Address, relayer: Address, lane: Address) -> bool {
    relayer == lane || (m.token != to && relayer == to)
}

#[cfg(test)]
thread_local! {
    /// A test's pinned clock for [`now`] (a deadline boundary, cx B-2); `None`: [`since_epoch`].
    pub(crate) static CLOCK: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub fn now() -> u64 {
    #[cfg(test)]
    if let Some(t) = CLOCK.with(|c| c.get()) {
        return t;
    }
    since_epoch().as_secs()
}

/// The machine's clock, as the time since the epoch; 0 before it.
#[cfg(not(test))]
pub(crate) fn since_epoch() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// The unit tests' clock: it runs from a fixed day before 1800000300 (2027-01-15), the deadline that the signed vectors carry,
/// so that no test turns red by the day it runs on.
#[cfg(test)]
pub(crate) fn since_epoch() -> Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    Duration::from_secs(1_799_000_000) + START.get_or_init(std::time::Instant::now).elapsed()
}

pub struct Submitter {
    chain: Chain,
    external_pull: ExternalPull,
    cfg: ChainCfg,
    node_id: String,
    next: u64,
    inflight: BTreeMap<u64, Sent>,
    /// Việc chưa ghi được journal `signed` vào ExternalPull: chưa gửi, thử lại vòng sau (review I5) — vẫn giữ digest.
    retry: VecDeque<(Work, Option<InflightGuard>)>,
    digests: InflightSet,
    breaker: Arc<Mutex<Breaker>>,
    sampled: Option<Instant>,
    tripped: Option<&'static str>,
    /// PAY-FIX2, NODE-GW-0007, NODE-JOB-0020: checked before every simulation.
    guard: Guard,
    /// Fable recheck 4 R4-1: [`Chain::failover_answers`] when the job in hand started ([`Submitter::submit`]); [`Submitter::fail`]
    /// requeues when it moved.
    failover_mark: u64,
    /// The job last claimed and what its row says of an earlier send.
    claimed: Option<(i64, SentBefore)>,
    /// T21 L63b: the node store and this lane's label in it, the journal of the lane's own jobs ([`OWN_NAMESPACE`]); `None`: none.
    journal: Option<(Store, String)>,
    /// NODE-JOB-0029: [`guard::rpc_cap`] refusals in a row per cache part (its call key), bounded by [`PART_CAP_WAITS`].
    cap_waits: HashMap<B256, u32>,
    /// A-2 of the TreeKEM T4-T9 review: tree commit jobs tracked after a restart, never re-signed from their payload (their
    /// transaction may be a part of the set): their receipt or gap-fill puts them back in the queue, never a verdict.
    tree_orphans: std::collections::HashSet<i64>,
    /// cx B-1 (NODE-JOB-0022): PQZ debits tracked after a restart without a verdict to re-sign with, and the verdict's reason:
    /// the gap-fill winning their lane nonce leaves the subject's nonce unused, so they go back in the queue, never `dead`. So does a
    /// job of [`Submitter::track_beside`] whose payload the node cannot rebuild, and a priced one its fee no longer covers.
    requeued_orphans: HashMap<i64, String>,
    /// The work of an orphan whose payload was rebuilt (refused by the guard, unpriced, a debit without its verdict): never signed
    /// again, kept for its consumption read (NODE-LANE-0009: no `reverted` or `dead` before it).
    orphan_works: HashMap<i64, Work>,
    /// Every nonce below has a receipt, and no hash is kept for it any more (NODE-STO-0011).
    settled: u64,
}

impl Submitter {
    /// `digests`: tập in-flight CHUNG của chain (G2) — mọi lane của chain nhận cùng một bản.
    pub async fn start(
        chain: Chain,
        external_pull: ExternalPull,
        cfg: ChainCfg,
        node_id: String,
        digests: InflightSet,
    ) -> Result<Self> {
        Self::start_with(chain, external_pull, cfg, node_id, digests, None).await
    }

    /// [`Submitter::start`] with the lane's own journal (`store`, this lane's label there): its rows in flight are tracked too.
    pub async fn start_with(
        chain: Chain,
        external_pull: ExternalPull,
        cfg: ChainCfg,
        node_id: String,
        digests: InflightSet,
        journal: Option<(Store, String)>,
    ) -> Result<Self> {
        // `worker` lọc job đã claim mà chưa ký về đúng lane này (nhiều lane cùng chain — R62).
        let nc = external_pull
            .node_config_ref(
                serde_json::json!(cfg.evm_chain_number),
                Some(format!("{:#x}", chain.address())),
                Some(node_id.clone()),
            )
            .await?;
        // NODE-GW-0007: a lane of a chain whose block 0 does not derive the configured chain_uid (NET-ALL-0022) never starts.
        let uid = chain.uid().await?;
        // NET-ALL-0025 over the resolved word: an `evm` lane starts here, never through an adapter's `start_check` (review E-1)
        crate::config::check_resolved_pair(&cfg.chain_key(), cfg.evm_chain_number, uid)?;
        let pending = chain.pending_nonce().await?;
        let jobs: Vec<Inflight> = nc
            .inflight
            .iter()
            .map(|j| Inflight {
                job_id: j.job_id,
                nonce: j.nonce,
                state: j.state.clone(),
            })
            .collect();
        // T21 L63b: the lane's own journal beside the legacy path's
        let (own_max, own) = match &journal {
            Some((st, label)) => (
                st.journal_max(&cfg.chain_key(), label).await?,
                st.lane_journal(&cfg.chain_key(), label).await?,
            ),
            None => (None, Vec::new()),
        };
        let own_max = own_max.map(u64::try_from).transpose()?;
        let p = plan(pending, nc.journal_max_nonce.max(own_max), &jobs);
        let breaker = Arc::new(Mutex::new(Breaker::new(cfg.breaker.clone())));
        let tokens = std::sync::RwLock::new(
            nc.tokens
                .iter()
                .filter_map(crate::external_pull::TokenCfg::evm)
                .collect(),
        );
        let guard = Guard::new(&cfg, Arc::new(tokens))?;
        // proposed NODE-JOB-0025: a configured service whose entries or domain are not the contract's stops the lane
        guard.load_services(&chain).await?;
        let mut me = Self {
            chain,
            external_pull,
            cfg,
            node_id,
            next: p.next,
            inflight: BTreeMap::new(),
            retry: VecDeque::new(),
            digests,
            breaker,
            sampled: None,
            tripped: None,
            guard,
            failover_mark: 0,
            claimed: None,
            journal,
            cap_waits: HashMap::new(),
            tree_orphans: Default::default(),
            requeued_orphans: HashMap::new(),
            orphan_works: HashMap::new(),
            settled: 0,
        };
        for n in &p.gap_fill {
            // an EVM door row's nonce: the gap-filler's hash is kept before it is sent, and only gap-fillers follow
            let door = nc.inflight.iter().find(|j| {
                j.nonce == Some(*n) && p.beside.contains(&j.job_id) && !j.sent.is_empty()
            });
            let why = |j: &InflightJob| j.gap_only.clone().unwrap_or_else(|| NOT_SHOWN.into());
            me.gap_fill(*n, door.map(|j| (j.job_id, why(j)))).await?;
        }
        for id in &p.requeue {
            let _ = me
                .report(
                    *id,
                    "queued",
                    None,
                    None,
                    Some("requeued at node start".into()),
                )
                .await;
        }
        let live = |id| p.track.contains(id) || p.beside.contains(id);
        for j in nc.inflight.iter().filter(|j| live(&j.job_id)) {
            let (Some(n), Some(h)) = (j.nonce, j.tx_hash.as_deref()) else {
                continue;
            };
            let Ok(hash) = h.parse::<B256>() else {
                continue;
            };
            let door = !j.sent.is_empty();
            if p.beside.contains(&j.job_id) || j.gap_only.is_some() {
                me.track_beside(j, n, hash).await?;
                continue;
            }
            // every hash of an EVM door row: a first transaction may have landed under its replacement (NODE-GW-0011)
            let hashes = match door {
                true => hashes_of(&j.sent)?,
                false => vec![hash],
            };
            let fees = me.chain.fees().await?;
            let read = me.guard.work(&j.payload, me.cfg.fee_recipient);
            let read = read.map_err(|e| e.downcast::<PolicyRefused>());
            let work = match read {
                // A-2: a tree commit job's tracked transaction may be its record alone or its held piece, not the payload's
                // whole commit: tracked by its hash only, never replaced with the payload's calldata
                Ok(w) if tree_entry(&w.data) == Some("commit") => {
                    me.tree_orphans.insert(j.job_id);
                    None
                }
                Ok(mut w) => {
                    if let Err(e) = guard::fill_digest(&me.chain, &mut w).await {
                        anyhow::bail!("typed digest: {e:?}");
                    }
                    Some(w)
                }
                // refused whole, so never signed again; its nonce tells how the job ends
                Err(Ok(p)) => {
                    me.orphan_works.insert(j.job_id, *p.work);
                    None
                }
                Err(Err(_)) => None,
            };
            // review T4 m2: a rebuilt payload is re-signed by `track`, so it passes the guard too; refused ⇒ that
            // nonce is only ever gap-filled
            // Fable recheck 5 R5-2: a refusal read while a failover endpoint answered is no verdict: the start fails (and is
            // retried) as on a transport error, never a gap-fill and `dead`
            let mark = me.chain.failover_answers();
            let moved = |me: &Self| me.chain.failover_answers() != mark;
            let rebuilt = work.clone();
            let work = match work {
                Some(mut w) => match me.guard.check(&me.chain, &w).await {
                    // group 3f: a replacement re-signs the bytes, so a PQZ debit gets its verdict again; none ⇒ gap-filled only
                    Ok(()) => match me.guard.pqz_fill(&me.chain, &mut w).await {
                        Ok(()) => Some(w),
                        Err(r) if moved(&me) => anyhow::bail!("{}", crate::adapters::evm::failover_answer(&format!("tracked job {}: {r:?}; the lane does not start: the node exits, its supervisor restarts it", j.job_id))),
                        Err(r) => {
                            warn!(job = j.job_id, nonce = n, "tracked PQZ job without a verdict ({r:?}); its nonce is only gap-filled");
                            if let Refusal::Transport(why) = r {
                                me.requeued_orphans.insert(j.job_id, why);
                            }
                            None
                        }
                    },
                    Err(Refusal::Policy(r)) if moved(&me) => {
                        anyhow::bail!("{}", crate::adapters::evm::failover_answer(&format!("tracked job {}: {r}; the lane does not start: the node exits, its supervisor restarts it", j.job_id)))
                    }
                    Err(Refusal::Policy(r)) => {
                        warn!(job = j.job_id, nonce = n, "tracked job refused by the guard: {r}; its nonce is only gap-filled");
                        None
                    }
                    Err(Refusal::Transport(r)) => anyhow::bail!("guard: {r}"),
                },
                None => None,
            };
            // its replacements reuse the original transaction's gas limit (review M3); only when the RPC cannot tell,
            // the cap: the operator's, never past what the chain's blocks take (an unreadable block fails the start)
            // Fable recheck 6 R6-2: an unread transaction fails the start (as `fees()` above); only an unknown one (`None`) takes
            // the cap and, priced, leaves the nonce to the gap-fill
            let sent = me.chain.tx_fees(hash).await.map_err(|e| anyhow::anyhow!("tracked job {}: eth_getTransactionByHash: {e:#}; the lane does not start: the node exits, its supervisor restarts it", j.job_id))?;
            let gas = match sent {
                Some((g, _)) => g,
                None => guard::total_cap(me.cfg.max_gas_per_tx, me.chain.block_gas().await?),
            };
            // review I1: a priced relay-fee job is re-checked before it is ever re-signed: its ceiling is now the tracked
            // transaction's max fee (the first send's ceiling is not journaled, and this one was signed under it); a
            // fee that does not cover gas x that fee, an unknown fee, or an OP-stack chain (the L1 fee of the tracked
            // bytes is not re-read) leaves the nonce to the gap-fill
            let (work, ceiling) = match work {
                Some(w) => match me.guard.priced(&me.chain, &w).await {
                    Ok(None) => (Some(w), None),
                    // a view of the token not read (`tax_priced`) fails the start, as `tx_fees` above
                    Err(Refusal::Transport(e)) => anyhow::bail!(
                        "tracked job {}: {e}; the lane does not start: the node exits, its supervisor restarts it",
                        j.job_id
                    ),
                    priced => {
                        let covered = match (priced, sent.and_then(|s| s.1)) {
                            (Ok(Some(p)), Some(max_fee)) if !me.guard.op_stack() => {
                                p.covers(gas, max_fee, 0).is_ok().then_some(max_fee)
                            }
                            _ => None,
                        };
                        if covered.is_none() {
                            let why = "tracked relay-fee job not covered at its signed fee; its nonce is only gap-filled";
                            warn!(job = j.job_id, nonce = n, "{why}");
                            // RC-6: a price is a retry, never a kill: the gap-filler's receipt puts the job back in the queue
                            me.requeued_orphans.insert(j.job_id, why.into());
                        }
                        (covered.map(|_| w), covered)
                    }
                },
                None => (None, None),
            };
            // Tập in-flight dựng lại từ việc đang theo dõi (§8.6).
            let guard = work.as_ref().and_then(|w| {
                let (d, call) = flight_keys(w)?;
                me.digests.try_acquire_op(d, call)
            });
            let hold = work
                .as_ref()
                .and_then(|w| me.guard.subject(w))
                .and_then(|(k, relay)| me.digests.hold_subject(k, relay));
            let guard = me.digests.with_hold(guard, hold);
            let orphan = work.is_none().then_some(j.job_id);
            if let (Some(id), Some(w)) = (orphan, rebuilt) {
                me.orphan_works.insert(id, w);
            }
            // an EVM door row ends only by a receipt of its own: the gap-filler's puts it back, never `dead`
            let refused = orphan.filter(|_| door).map(|id| {
                let why = "not signed again after a restart; nonce gap-filled".to_string();
                (
                    hashes.len(),
                    me.requeued_orphans.entry(id).or_insert(why).clone(),
                )
            });
            // T21 L81: a producer's cache part keeps its reservation across the restart
            let reserve = match &work {
                Some(w) if in_call_share(w) => u128::from(gas)
                    .saturating_mul(sent.and_then(|s| s.1).unwrap_or(fees.0).max(fees.0)),
                _ => 0,
            };
            me.inflight.insert(
                n,
                Sent {
                    work,
                    hashes,
                    gas,
                    fees,
                    at: Instant::now(),
                    _guard: guard,
                    orphan,
                    refused,
                    ceiling,
                    own: None,
                    reserve,
                },
            );
        }
        for r in own.into_iter().filter(|r| r.namespace == OWN_NAMESPACE) {
            me.track_own(r, pending).await?;
        }
        info!(chain = me.cfg.evm_chain_number, chain_uid = %uid, next = me.next, tracked = me.inflight.len(), "submit ready");
        Ok(me)
    }

    pub fn address(&self) -> Address {
        self.chain.address()
    }

    /// Cầu dao của lane này (đọc bởi cổng quản trị cho `/metrics`).
    pub fn breaker(&self) -> Arc<Mutex<Breaker>> {
        self.breaker.clone()
    }

    /// Lấy mẫu base fee + số dư (tối đa mỗi `SAMPLE_EVERY`). Lỗi RPC: giữ mẫu cũ, không nhảy cầu dao.
    pub async fn sample(&mut self) {
        if self.sampled.is_some_and(|t| t.elapsed() < SAMPLE_EVERY) {
            return;
        }
        self.sampled = Some(Instant::now());
        let base = match self
            .chain
            .primary()
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
        {
            Ok(b) => b.and_then(|b| b.header.base_fee_per_gas),
            Err(e) => {
                warn!("breaker sample (block): {e:#}");
                None
            }
        };
        let bal = match self.chain.primary().get_balance(self.chain.address()).await {
            Ok(b) => Some(b.saturating_to::<u128>()),
            Err(e) => {
                warn!("breaker sample (balance): {e:#}");
                None
            }
        };
        // review T4 m1: the guard's registered tokens follow the client (same cadence as the breaker sample)
        match self
            .external_pull
            .node_config(self.cfg.evm_chain_number, None)
            .await
        {
            Ok(nc) => {
                if let Ok(mut t) = self.guard.tokens.write() {
                    *t = nc
                        .tokens
                        .iter()
                        .filter_map(crate::external_pull::TokenCfg::evm)
                        .collect();
                }
            }
            Err(e) => warn!("token refresh: {e:#}"),
        }
        if let Ok(mut k) = self.breaker.lock() {
            if let Some(f) = base {
                k.base_fee(now(), f.into());
            }
            if let Some(b) = bal {
                k.balance(b);
                k.below_cost(b, self.inflight_cost());
            }
        }
    }

    /// Cầu dao đang mở ⇒ không nhận việc mới (vẫn theo dõi/thay thế tx đã ký). Log khi đổi trạng thái.
    pub fn accepting(&mut self) -> bool {
        let open = self
            .breaker
            .lock()
            .map(|mut k| k.open(now()))
            .unwrap_or(None);
        if open != self.tripped {
            match open {
                Some(b) => {
                    warn!(chain = self.cfg.evm_chain_number, lane = %self.node_id, breaker = b, "circuit breaker open: new work paused")
                }
                None => {
                    info!(chain = self.cfg.evm_chain_number, lane = %self.node_id, "circuit breakers closed")
                }
            }
            self.tripped = open;
        }
        open.is_none()
    }

    async fn report(
        &self,
        job: i64,
        state: &str,
        hash: Option<B256>,
        nonce: Option<u64>,
        err: Option<String>,
    ) -> bool {
        // closing review C2b: a final verdict drops the job's auditor hold, if any (a requeue never does)
        if let (Some((st, _)), true) = (
            &self.journal,
            matches!(state, "dead" | "consumed" | "mined" | "reverted"),
        ) {
            let held = st.auditor_hold(&self.cfg.chain_key(), job).await;
            if let Err(e) = match held {
                Ok(None) => Ok(()),
                _ => st.release_auditor(&self.cfg.chain_key(), job).await,
            } {
                warn!(job, state, "auditor hold not released: {e}");
            }
        }
        let r = Report {
            job_id: job,
            chain_state: state.into(),
            tx_hash: hash.map(|h| format!("{h:#x}")),
            outer_nonce: nonce,
            signer_address: nonce.map(|_| format!("{:#x}", self.chain.address())),
            error: err,
        };
        match self.external_pull.relay_report(&r).await {
            Ok(()) => true,
            Err(e) => {
                warn!(job, state, "relay_report failed: {e:#}");
                false
            }
        }
    }

    /// Tx 0-value tự chuyển ở đúng `nonce` — lấp lỗ, không bao giờ bỏ nonce (R18).
    /// `door`: the EVM door row whose nonce this is, and why it is not signed again.
    async fn gap_fill(&mut self, nonce: u64, door: Option<(i64, String)>) -> Result<()> {
        let fees = self.chain.fees().await?;
        let (raw, hash) = self
            .chain
            .sign(
                nonce,
                self.chain.address(),
                Bytes::new(),
                GAP_FILL_GAS,
                fees,
            )
            .await?;
        if let Some((id, why)) = door {
            self.keep(id, nonce, hash, Some(&why)).await?;
        }
        if let Err(e) = self.chain.send_raw(&raw).await {
            warn!(nonce, "gap-fill send: {e:#}");
        }
        self.inflight.insert(nonce, Sent::filler(fees, vec![hash]));
        warn!(nonce, "gap-filled");
        Ok(())
    }

    /// NODE-STO-0011: no row, no send: `hash` of an EVM door row's nonce kept, `filler` the reason of a gap-filler.
    async fn keep(&self, id: i64, nonce: u64, hash: B256, filler: Option<&str>) -> Result<()> {
        let hash = format!("{hash:#x}");
        self.external_pull
            .keep_hash(id, &self.node_id, nonce, &hash, filler)
            .await
    }

    /// The guard first (PAY-FIX2, NODE-GW-0007: before any simulation or signature; its refusal reads the target's nonce,
    /// [`Submitter::fail`]), then the typed digest, computed here; G2: a digest or the same bytes with a live transaction on another path (another lane, the
    /// gateway) is not signed twice.
    pub async fn submit(&mut self, w: Work) {
        self.failover_mark = self.chain.failover_answers();
        // NODE-GW-0011 "At lease": an own-queue row's consumption read, then its deadline, before the guard
        let own = w.job_id.is_some_and(|id| id < 0);
        if own {
            if w.envelope_until < now() {
                return self.refused(&w, guard::EXPIRED.into()).await;
            }
            match self.consumed(&w).await {
                Ok(Some(used)) => return self.report_consumed(&w, used).await,
                Ok(None) => {}
                // the contract answers none later either
                Err(e) if e.is::<NoReading>() => {
                    let v = self.unread(&w, format!("{e:#}"));
                    return self.end(&w, v).await;
                }
                Err(e) => {
                    let why = format!("{}: {e:#}", w.mark_view());
                    return self.unanswered(&w, why).await;
                }
            }
        }
        match self.guard.check(&self.chain, &w).await {
            Ok(()) => {}
            // spec §11: a liquidity order the DEX already pulled landed (here or by another relayer): consumed, never dead (G6)
            Err(Refusal::Policy(reason)) if reason.starts_with(guard::LIQUIDITY_ORDER_CLOSED) => {
                if let Some(id) = w.job_id {
                    self.report(id, "consumed", None, None, Some(reason)).await;
                }
                return;
            }
            // review B-2: a public-wraps job whose send may still land waits for it, never `dead` by a later refusal
            Err(Refusal::Policy(reason)) if public_wraps_call(&w).is_some() => {
                return match self.pw_live(&w).await {
                    Ok(Some(why)) => self.pw_wait(&w, why).await,
                    Ok(None) => self.fail(&w, reason).await,
                    // review R1-4: rows unread may hide a live send: an uncounted put-back, never toward `dead`
                    Err(e) => {
                        self.pw_wait(&w, format!("{PUBLIC_WRAPS_PENDING}: {e}"))
                            .await
                    }
                };
            }
            Err(Refusal::Policy(reason)) => return self.fail(&w, reason).await,
            Err(Refusal::Transport(reason)) => return self.unanswered(&w, reason).await,
        }
        // PWR-0014: a direct public-wraps job runs the lane's own steps (its sends are the lane's rows; its deadline waits for them)
        if let Some(call) = public_wraps_call(&w) {
            return self.public_wraps(w, call).await;
        }
        let mut w = w;
        // Fable recheck S-2: past the op's own deadline nothing can land: `dead` before the fill, whose refusals would requeue
        // without end (after the guard, so a pulled liquidity order stays `consumed`); a landed op is `consumed`, never `dead`
        // (NODE-LANE-0009).
        // cx B-2: every deadline is inclusive, as the contracts' (`block.timestamp > validUntil` refuses): live at `T`
        if w.envelope_until < now() {
            return self.refused(&w, guard::EXPIRED.into()).await;
        }
        // closing review C2 / C2b (set-auditor spec §13): a held bit-32 confirm (its hold in the node store) is sent again only
        // while the held proposal is confirmable; still waiting stays queued; gone (cancelled, expired, void, replaced) is `dead`
        // with zero sends: sent, it would propose afresh (§5.1)
        if let (Some(id), Some(p), Some((st, _))) =
            (w.job_id, guard::auditor_proposal(&w.data), &self.journal)
        {
            let held = match st.auditor_hold(&self.cfg.chain_key(), id).await {
                Ok(h) => h,
                Err(e) => return self.requeue(&w, format!("auditor hold unread: {e}")).await,
            };
            if let Some(h) = held {
                let verdict = if h == p {
                    guard::auditor_confirm(&self.chain, &h).await
                } else {
                    Ok(None)
                };
                match verdict {
                    Ok(Some(true)) => {}
                    Ok(Some(false)) => return self.requeue(&w, "AUDITOR_NOT_READY: the proposal still waits for its eta".into()).await,
                    // a confirm that landed (another relayer, a lost report) is `consumed`, never `dead`
                    Ok(None) => return self.fail(&w, "AUDITOR_PROPOSAL_GONE: the held confirm's proposal is no longer confirmable".into()).await,
                    Err(e) => return self.requeue(&w, format!("auditorState: {e:#}")).await,
                }
            }
        }
        // group 3f (spec §11.1): a PQZ debit's verdict, rebuilt by the node, before the digest and any simulation
        if let Err(refusal) = self.guard.pqz_fill(&self.chain, &mut w).await {
            // Fable recheck S-1: the fill runs before any simulation, so a debit that already landed (a first transaction
            // mined after a gap-filled re-fill, another relayer) is `consumed` first, never refused by its stale verdict
            let reason = match refusal {
                Refusal::Policy(reason) => return self.fail(&w, reason).await,
                Refusal::Transport(reason) => reason,
            };
            return match self.consumed(&w).await {
                Ok(Some(used)) => self.report_consumed(&w, used).await,
                Ok(None) => self.requeue(&w, reason).await,
                Err(e) => self.unanswered(&w, format!("mtxNonce: {e:#}")).await,
            };
        }
        match guard::fill_digest(&self.chain, &mut w).await {
            Ok(()) => {}
            Err(SimError::Revert(r)) => return self.fail(&w, r).await,
            Err(SimError::Transport(r)) => {
                return self.unanswered(&w, format!("chain_uid: {r}")).await
            }
        }
        let guard = match flight_keys(&w) {
            None => None,
            Some((d, call)) => match self.digests.try_acquire_op(d, call) {
                Some(g) => Some(g),
                None => return self.requeue(&w, "in flight on another path".into()).await,
            },
        };
        // review I2: a relay-fee job of a subject and the jobs that can lower its balance never fly together
        let hold = match self.guard.subject(&w) {
            None => None,
            Some((key, relay)) => match self.digests.hold_subject(key, relay) {
                Some(h) => Some(h),
                None => return self
                    .requeue(
                        &w,
                        "SUBJECT_HELD: a relay-fee job and another job of its payer are never in \
                                                 flight together"
                            .into(),
                    )
                    .await,
            },
        };
        let guard = self.digests.with_hold(guard, hold);
        // CTR-CHAT-0027 (plan T4, fable-r3-6, C37): a tree commit's whole set, or a tree piece on its own
        if let Some(entry) = tree_entry(&w.data) {
            return self.tree(w, guard, entry).await;
        }
        self.send(w, guard).await
    }

    /// CTR-CHAT-0027 (spec 2026-11-23-pqchat-treekem §8, §15; C37; plan T4): a `commit` job is a tree commit's whole set, checked
    /// whole ([`crate::tree_set::whole`]) and sent in C37's order; a piece on its own is relayed only when it completes its
    /// stored record ([`crate::tree_set::piece`]). Every refusal before a send is named and sends nothing.
    async fn tree(&mut self, w: Work, guard: Option<InflightGuard>, entry: &'static str) {
        use crate::tree_set::{self as ts, Step};
        let args = match crate::typed::call_op("pqchat", w.to, &w.data, &w.valid_until.to_string())
        {
            Ok(op) => op["args"].clone(),
            Err(e) => {
                return self
                    .fail(&w, format!("{}: {e:#}", ts::TREE_SET_REFUSED))
                    .await
            }
        };
        if entry != "commit" {
            return self.tree_piece(w, guard, entry, &args).await;
        }
        let s = match ts::whole(&args) {
            Ok(s) => s,
            Err(e) => return self.fail(&w, e).await,
        };
        let shape = (s.eid, s.cts, s.keys, s.adds);
        let latest = match self.tree_landed(w.to, shape, false).await {
            Ok(l) => l,
            Err(e) => {
                return self
                    .requeue(&w, format!("{}: state unread: {e}", ts::TREE_SET_SENDING))
                    .await
            }
        };
        let fin = match latest.record {
            true => self
                .tree_landed(w.to, shape, true)
                .await
                .unwrap_or_default(),
            false => ts::Landed::default(),
        };
        let sending = |why: String| format!("{}: {why}", ts::TREE_SET_SENDING);
        // A-7: the record stored at this epoch id is the job's (an author's two commits share an id by nonce)
        if latest.record && latest.signed != ts::signed_of(&s) {
            return self
                .fail(
                    &w,
                    format!(
                        "{}: another record holds epoch {:#x}; nothing sent",
                        ts::TREE_SET_SUPERSEDED,
                        s.eid
                    ),
                )
                .await;
        }
        match ts::step(&s, &latest, &fin) {
            // A-7: `consumed` once the final block shows the set complete too
            Step::Done if ts::step(&s, &fin, &fin) != Step::Done => {
                self.requeue(&w, sending("complete at the head, not final yet".into()))
                    .await
            }
            Step::Done => {
                if let Some(id) = w.job_id {
                    let why = "TREE_SET_COMPLETE: every piece of the set is in state";
                    self.report(id, "consumed", None, None, Some(why.into()))
                        .await;
                }
            }
            Step::Wait(why) => self.requeue(&w, sending(why)).await,
            // ARCH-POS-0033: a list of more than one page is no part of `commit`'s calldata: the record alone first
            Step::Record => {
                let why = format!("its list of {} entries goes by pages", s.cts);
                self.tree_record(&w, &s, why).await
            }
            Step::Whole => {
                match guard::gas(&self.chain, &w, self.cfg.max_gas_per_tx).await {
                    Ok(g) => {
                        self.dispatch(w, guard, g, None, None).await;
                    }
                    Err(SimError::Revert(r)) if tree_over(&r) => {
                        // D-12: before the record goes alone, the record with its list simulated: a list whose targets the
                        // contract refuses is refused here, before the relayer pays for a record that cannot complete (when the
                        // two do not fit one simulation, the contract checks the list when it lands)
                        if s.cts > 0 {
                            let op = tree_op(&w, "commit", ts::record_and_list(&s));
                            if let Ok((p, _)) = work_of_op(None, &op, None) {
                                if let Err(SimError::Revert(r2)) =
                                    guard::gas(&self.chain, &p, self.cfg.max_gas_per_tx).await
                                {
                                    // R2-D-4 of the T4-T9 re-check: another sender's record landed between the two
                                    // simulations is no verdict (A-1): the next pass reads the state
                                    if tree_race(&r2) {
                                        let why = format!("the record with its list: {r2} (another sender's part)");
                                        return self.requeue(&w, sending(why)).await;
                                    }
                                    if !tree_over(&r2) {
                                        return self
                                        .fail(&w, format!("{}: the record with its list: {r2}; nothing sent", ts::TREE_SET_REFUSED))
                                        .await;
                                    }
                                }
                            }
                        }
                        let why = format!("the whole commit does not fit one transaction ({r})");
                        self.tree_record(&w, &s, why).await
                    }
                    Err(SimError::Revert(r)) if tree_race(&r) => {
                        self.requeue(&w, sending(format!("the whole commit: {r}")))
                            .await
                    }
                    Err(SimError::Revert(r)) => self.refused(&w, r).await,
                    Err(SimError::Transport(r)) => self.requeue(&w, format!("simulate: {r}")).await,
                }
            }
            Step::Parts(parts) => {
                let names: Vec<&str> = parts.iter().map(|p| p.0).collect();
                for (e, a) in parts {
                    match self.tree_part(&w, e, a).await {
                        Ok(()) => {}
                        Err((true, e)) => return self.requeue(&w, sending(e)).await,
                        Err((false, e)) => {
                            return self
                                .fail(&w, format!("{}: {e}", ts::TREE_SET_REFUSED))
                                .await
                        }
                    }
                }
                self.requeue(
                    &w,
                    sending(format!("sent {names:?}; the held piece goes last")),
                )
                .await
            }
            Step::Last(e, a) => {
                let (last, _) = match work_of_op(w.job_id, &tree_op(&w, e, a), None) {
                    Ok(p) => p,
                    Err(err) => {
                        return self
                            .fail(&w, format!("{}: {e}: {err:#}", ts::TREE_SET_REFUSED))
                            .await
                    }
                };
                // the held piece: estimated on the state now, so it carries the completion's gas
                match guard::gas(&self.chain, &last, self.cfg.max_gas_per_tx).await {
                    Ok(g) => {
                        self.dispatch(last, guard, g, None, None).await;
                    }
                    Err(SimError::Revert(r)) if tree_race(&r) => {
                        self.requeue(&last, sending(format!("the held piece: {r}")))
                            .await
                    }
                    Err(SimError::Revert(r)) => self.refused(&last, r).await,
                    Err(SimError::Transport(r)) => {
                        self.requeue(&last, format!("simulate: {r}")).await
                    }
                }
            }
        }
    }

    /// C37's first part of a set that does not go whole: the record alone (`why`: the reason), the job waits.
    async fn tree_record(&mut self, w: &Work, s: &crate::tree_set::Set, why: String) {
        use crate::tree_set as ts;
        match self.tree_part(w, "commit", ts::record_alone(s)).await {
            Ok(()) => {
                let why = format!("{}: {why}: the record first, alone", ts::TREE_SET_SENDING);
                self.requeue(w, why).await
            }
            Err((true, e)) => {
                self.requeue(w, format!("{}: {e}", ts::TREE_SET_SENDING))
                    .await
            }
            Err((false, e)) => {
                self.fail(w, format!("{}: {e}; nothing sent", ts::TREE_SET_REFUSED))
                    .await
            }
        }
    }

    /// A tree piece job on its own: against its stored record (`commitOf`), or, for an epoch that is no tree commit (mode 0's
    /// `addWraps`, epoch 0's wraps), the contract's own answer.
    async fn tree_piece(
        &mut self,
        w: Work,
        guard: Option<InflightGuard>,
        entry: &str,
        args: &serde_json::Value,
    ) {
        use crate::abi::IPqChatTree::{commitOfCall, pathListOfCall};
        use crate::tree_set as ts;
        let Some(eid) = args["epochId"]
            .as_str()
            .and_then(|e| e.parse::<B256>().ok())
        else {
            return self.send(w, guard).await;
        };
        let c = match self
            .chain
            .call_view(w.to, commitOfCall { epochId: eid })
            .await
        {
            Ok(r) => r.c,
            // A-4: the record not stored yet waits (another sender may land it); an epoch of the other mode is the contract's
            Err(SimError::Revert(r)) if r.contains("PqChatUnknown") => {
                return self
                    .requeue(
                        &w,
                        format!("{}: its record is not stored yet", ts::TREE_SET_WAITING),
                    )
                    .await
            }
            Err(SimError::Revert(_)) => return self.send(w, guard).await,
            Err(SimError::Transport(e)) => return self.requeue(&w, format!("commitOf: {e}")).await,
        };
        let r = ts::Rec {
            cts: c.ctCount as usize,
            list_hash: c.ctListHash,
            key_hashes: c.nodeKeyHashes.clone(),
            wrap_hashes: c.wrapHashes.clone(),
        };
        let list = match r.cts {
            0 => Vec::new(),
            _ => match self
                .chain
                .call_view(w.to, pathListOfCall { epochId: eid })
                .await
            {
                Ok(l) => l.ctHashes,
                Err(SimError::Revert(e) | SimError::Transport(e)) => {
                    return self.requeue(&w, format!("pathListOf: {e}")).await
                }
            },
        };
        // A-6: the piece's own hashes first, on nothing in state: a piece that cannot be the record's costs no state read
        if let Err(e) = ts::piece(entry, args, &r, &list, &ts::Landed::default()) {
            return self.fail(&w, e).await;
        }
        let shape = (eid, r.cts, r.key_hashes.len(), r.wrap_hashes.len());
        let latest = match self.tree_landed(w.to, shape, false).await {
            Ok(l) => l,
            Err(e) => {
                return self
                    .requeue(&w, format!("{}: state unread: {e}", ts::TREE_SET_WAITING))
                    .await
            }
        };
        match ts::piece(entry, args, &r, &list, &latest) {
            Ok(None) => self.send(w, guard).await,
            Ok(Some(wait)) => self.requeue(&w, wait).await,
            Err(e) => self.fail(&w, e).await,
        }
    }

    /// What of a tree commit `(epochId, ctCount, node keys, adds)` is in state, at the head or (`fin`) at the final block. At
    /// the head an unread answer is an error; at the final block it reads as not there yet (the job waits).
    async fn tree_landed(
        &self,
        to: Address,
        (eid, cts, keys, adds): (B256, usize, usize, usize),
        fin: bool,
    ) -> std::result::Result<crate::tree_set::Landed, String> {
        use crate::abi::IPqChatTree::{
            commitOfCall, pathCtAtCall, pathKeysCall, pathListOfCall, wrapAtCall,
        };
        macro_rules! rd {
            ($call:expr) => {
                if fin {
                    self.chain
                        .call_final(to, $call)
                        .await
                        .map_err(|e| SimError::Revert(format!("{e:#}")))
                } else {
                    self.chain.call_view(to, $call).await
                }
            };
        }
        let mut l = crate::tree_set::Landed {
            cts: vec![false; cts],
            wraps: vec![false; adds],
            ..Default::default()
        };
        l.record = match rd!(commitOfCall { epochId: eid }) {
            Ok(r) => {
                l.signed = vec![r.c.treeHash, r.c.ctListHash];
                true
            }
            Err(SimError::Revert(_)) => false,
            Err(SimError::Transport(e)) => return Err(e),
        };
        if !l.record {
            return Ok(l);
        }
        let unread = |e: SimError| match e {
            SimError::Revert(_) if fin => Ok(false),
            SimError::Revert(e) | SimError::Transport(e) => Err(e),
        };
        // ARCH-POS-0033: `pathListOf` answers the landed pages, in order: their count
        if cts > 0 {
            l.pages = match rd!(pathListOfCall { epochId: eid }) {
                Ok(v) => crate::tree_set::pages_of(v.ctTargets.len()),
                // not read at the final block: no page there yet
                Err(e) => usize::from(unread(e)?),
            };
        }
        if keys > 0 {
            l.keys = match rd!(pathKeysCall { epochId: eid }) {
                Ok(v) => !v.is_empty(),
                Err(e) => unread(e)?,
            };
        }
        for (i, slot) in l.cts.iter_mut().enumerate() {
            *slot = match rd!(pathCtAtCall {
                epochId: eid,
                i: U256::from(i)
            }) {
                Ok(v) => !v.mlkemCt.is_empty(),
                Err(e) => unread(e)?,
            };
        }
        for (i, slot) in l.wraps.iter_mut().enumerate() {
            *slot = match rd!(wrapAtCall {
                epochId: eid,
                i: U256::from(i)
            }) {
                Ok(v) => !v.mlkemCt.is_empty(),
                Err(e) => unread(e)?,
            };
        }
        Ok(l)
    }

    /// One job-less part of a tree set (C37), at most once node-wide while in flight (its receipt comes, the next lease reads
    /// the state); a part over the transaction cap goes as halves. `Err((retry, why))`: back in the queue, or the set refused.
    async fn tree_part(
        &mut self,
        w: &Work,
        entry: &str,
        args: serde_json::Value,
    ) -> std::result::Result<(), (bool, String)> {
        let mut todo = vec![args];
        while let Some(a) = todo.pop() {
            let op = tree_op(w, entry, a.clone());
            let (p, _) =
                work_of_op(None, &op, None).map_err(|e| (false, format!("{entry}: {e:#}")))?;
            let Some(g) = self.digests.try_acquire(p.call_key()) else {
                continue;
            };
            match guard::gas(&self.chain, &p, self.cfg.max_gas_per_tx).await {
                Ok(gas) => {
                    self.dispatch(p, Some(g), gas, Some(&op), None).await;
                }
                Err(SimError::Revert(r)) if tree_over(&r) => {
                    match crate::tree_set::halve(entry, &a) {
                        Some((lo, hi)) => {
                            drop(g);
                            todo.push(hi);
                            todo.push(lo);
                        }
                        // A-3 (NODE-JOB-0029's rule): a piece over this lane's own cap, or the RPC's (bounded), waits: another
                        // sender may land it; only the chain's own limit refuses the set
                        None if guard::lane_cap(&r) => {
                            let key = p.call_key();
                            let n = self.cap_waits.entry(key).or_default();
                            *n += 1;
                            if !guard::rpc_cap(&r) || *n < PART_CAP_WAITS {
                                return Err((true, format!("{entry} does not fit this lane: {r}")));
                            }
                            self.cap_waits.remove(&key);
                            return Err((
                                false,
                                format!("{entry} does not fit one transaction: {PART_CAP_WAITS} simulations in a row: {r}"),
                            ));
                        }
                        None => {
                            return Err((
                                false,
                                format!("{entry} does not fit one transaction: {r}"),
                            ))
                        }
                    }
                }
                Err(SimError::Revert(r)) if tree_race(&r) => {
                    return Err((true, format!("{entry}: {r} (another sender's piece)")))
                }
                Err(SimError::Revert(r)) => return Err((false, format!("{entry}: {r}"))),
                Err(SimError::Transport(r)) => {
                    return Err((true, format!("{entry}: simulate: {r}")))
                }
            }
        }
        Ok(())
    }

    /// `guard` theo `w` vào `Sent` khi tx được gửi; mọi lối ra khác thả nó (nhả digest).
    async fn send(&mut self, w: Work, guard: Option<InflightGuard>) {
        if w.valid_until < now() {
            // E N-3: past a PQZ verdict's life only, the envelope may still land with a fresh verdict: back in the queue
            if w.envelope_until >= now() {
                return self.requeue(&w, "PQZ_VERDICT_EXPIRED: the verdict ran out before the send; the envelope is live".into()).await;
            }
            return self.refused(&w, guard::EXPIRED.into()).await;
        }
        let gas = match guard::gas_capped(
            &self.chain,
            &w,
            self.cfg.max_gas_per_tx,
            self.cfg.ua_tx_gas_cap,
        )
        .await
        {
            Ok(g) => g,
            // NODE-JOB-0029: an ML-DSA registration on a registry without the precompile needs its cache parts first
            Err(SimError::Revert(reason)) if reason.starts_with("UAKeyNotCached") => {
                if let (None, Some((kind, pk))) = (&w.meta, guard::mldsa_register(&w.data)) {
                    return self.cache_parts(w, kind, pk, reason).await;
                }
                // NODE-JOB-0029 (CTR-UA-0065): through a later generation, the parts belong in the holding generation; the job waits
                let at = self.cache_holder(&reason).await;
                return self
                    .requeue(
                        &w,
                        format!(
                            "{}: {reason}; the parts belong in {at} (cacheExpandedKey there)",
                            guard::UA_KEY_NOT_CACHED
                        ),
                    )
                    .await;
            }
            Err(SimError::Revert(reason)) => return self.refused(&w, reason).await,
            Err(SimError::Transport(reason)) => {
                return self.unanswered(&w, format!("simulate: {reason}")).await
            }
        };
        self.dispatch(w, guard, gas, None, None).await;
    }

    /// NODE-JOB-0029 (CTR-UA-0065): the generation whose cache a `UAKeyNotCached(ua)` waits for: `holderOf(ua)` through the line's
    /// newest generation; unread, "the holding generation".
    async fn cache_holder(&self, reason: &str) -> String {
        let ua = reason
            .split("ua: ")
            .nth(1)
            .and_then(|r| r.get(..66))
            .and_then(|h| h.parse::<B256>().ok());
        let (Some(ua), Some(newest)) = (ua, self.cfg.ua_registries.last()) else {
            return "the holding generation".into();
        };
        match self
            .chain
            .call_view(*newest, crate::abi::IUARegistry::holderOfCall { ua })
            .await
        {
            Ok(h) if h.holder != Address::ZERO => {
                format!("{:#x}, the generation that holds {ua:#x}", h.holder)
            }
            _ => "the holding generation".into(),
        }
    }

    /// NODE-JOB-0029: the `register` of an ML-DSA key whose simulation reverted `UAKeyNotCached` (the registry reverts it only when
    /// its verifier of the kind has no precompile, CTR-UA-0023). Each part `expandedKeyOf` shows missing is sent as the node's own
    /// `cacheExpandedKey` job (named fields, explicit gas, once node-wide while in flight); the `register` waits `queued` under
    /// `UA_KEY_NOT_CACHED` and is sent only once its simulation passes, i.e. after every part landed. A part the chain refuses
    /// (it can never land) makes the registration `dead` by name.
    async fn cache_parts(&mut self, w: Work, kind: u16, pk: Bytes, reason: String) {
        use crate::abi::IUARegistry::{expandedKeyOfCall, uaOfCall};
        // owner O7: the lane pays a part only for a registration that can pass once cached (its entries checked against the
        // families the target lists: one read)
        let families = match self
            .chain
            .call_view(w.to, crate::abi::IUARegistry::paymentKemFamiliesCall {})
            .await
        {
            Ok(f) => f,
            Err(SimError::Revert(e) | SimError::Transport(e)) => {
                return self
                    .requeue(
                        &w,
                        format!(
                            "{}: paymentKemFamilies unread: {e}; {reason}",
                            guard::UA_KEY_NOT_CACHED
                        ),
                    )
                    .await;
            }
        };
        if let Err(e) = guard::register_pop(&w.data, families) {
            return self
                .fail(
                    &w,
                    format!(
                        "{}: off-chain check refused the record: {e}; no cache part sent",
                        guard::UA_REGISTER_POP_REFUSED
                    ),
                )
                .await;
        }
        // owner O7: the parts are the `call` share of the breaker's budget, so registry writes cannot stop payments (T21 L81: the
        // parts in flight count; `dispatch` asks again before each part)
        if self.calls_stopped() {
            return self
                .requeue(
                    &w,
                    format!(
                        "{}: {CALL_SHARE_SPENT}; no part sent; {reason}",
                        guard::UA_KEY_NOT_CACHED
                    ),
                )
                .await;
        }
        let parts = guard::mldsa_cache(kind).map_or(0, |(_, n)| n);
        let stored = match self
            .chain
            .call_view(
                w.to,
                uaOfCall {
                    kind,
                    keyData: pk.clone(),
                },
            )
            .await
        {
            Ok(ua) => self.chain.call_view(w.to, expandedKeyOfCall { ua }).await,
            Err(e) => Err(e),
        };
        let stored = match stored {
            Ok(s) => s,
            Err(SimError::Revert(e) | SimError::Transport(e)) => {
                return self
                    .requeue(
                        &w,
                        format!(
                            "{}: expandedKeyOf unread: {e}; {reason}",
                            guard::UA_KEY_NOT_CACHED
                        ),
                    )
                    .await;
            }
        };
        let (mut sent, mut flying) = (Vec::new(), Vec::new());
        for part in (0..parts).filter(|p| stored[*p as usize] == Address::ZERO) {
            let op = guard::cache_part_op(w.to, kind, &pk, part, w.valid_until);
            let p = match work_of_op(None, &op, None) {
                Ok((p, _)) => p,
                Err(e) => {
                    return self
                        .fail(
                            &w,
                            format!("{}: part {part}: {e:#}", guard::UA_KEY_NOT_CACHED),
                        )
                        .await
                }
            };
            // in flight on this or another lane: its receipt comes, the register's next simulation tells
            let Some(g) = self.digests.try_acquire(p.call_key()) else {
                flying.push(part);
                continue;
            };
            let key = p.call_key();
            let gas = match guard::gas(&self.chain, &p, self.cfg.max_gas_per_tx).await {
                Ok(gas) => {
                    self.cap_waits.remove(&key);
                    gas
                }
                // Nethermind answers EIP-7825's 2^24 with the RPC cap's words: a few in a row are the chain's limit, not a cap of ours
                Err(SimError::Revert(r))
                    if guard::rpc_cap(&r) && {
                        // ponytail: cleared wholesale past 1,024 parts (registers that expired keep their counts until then)
                        if self.cap_waits.len() > 1024 {
                            self.cap_waits.clear();
                        }
                        let n = self.cap_waits.entry(key).or_default();
                        *n += 1;
                        *n >= PART_CAP_WAITS
                    } =>
                {
                    self.cap_waits.remove(&key);
                    return self.fail(&w, format!("{}: part {part} refused: {}: {PART_CAP_WAITS} simulations in a row over the 2^24 \
                        regular gas of a transaction or the RPC gas cap ({r}); {reason}", guard::UA_KEY_NOT_CACHED, guard::TX_EXCEEDS_CHAIN_LIMIT)).await;
                }
                // owner O8: anyone may still send the part; NODE-JOB-0024's precedent (`PROOF_STORE_OVER_LANE_CAP`)
                // CTR-UA-0065: the holding generation refuses the cache (its verifier has a precompile): never completes
                Err(SimError::Revert(r)) if r.starts_with("UAKeyCache") => {
                    return self
                        .fail(
                            &w,
                            format!(
                                "{}: part {part} refused: {r}; {reason}",
                                guard::UA_KEY_NOT_CACHEABLE
                            ),
                        )
                        .await;
                }
                Err(SimError::Revert(r)) if guard::lane_cap(&r) => {
                    return self.requeue(&w, format!("{}: part {part} over this lane's cap ({r}); the register waits for the part from \
                        another sender; {reason}", guard::UA_KEY_NOT_CACHED)).await;
                }
                Err(SimError::Revert(r)) => {
                    return self
                        .fail(
                            &w,
                            format!(
                                "{}: part {part} refused: {r}; {reason}",
                                guard::UA_KEY_NOT_CACHED
                            ),
                        )
                        .await;
                }
                Err(SimError::Transport(r)) => {
                    return self
                        .requeue(
                            &w,
                            format!(
                                "{}: part {part}: simulate: {r}; {reason}",
                                guard::UA_KEY_NOT_CACHED
                            ),
                        )
                        .await;
                }
            };
            // T21 batch G: listed only when sent (a job-less part's give-up is only logged)
            if self.dispatch(p, Some(g), gas, Some(&op), None).await {
                sent.push(part);
            }
        }
        self.requeue(&w, format!("{}: {reason}; parts sent now {sent:?} of {parts}, in flight {flying:?}; the register waits for every part",
            guard::UA_KEY_NOT_CACHED)).await
    }

    /// PWR-0014 steps 1-4, one pass of a direct `createPublicWraps` job (the guard passed: the configured `token_factory`, the
    /// flag on). Its sends are the lane's own journaled rows tied to the job (NODE-JOB-0029's form), counted from the store; the job
    /// itself is never `signed`, `broadcast`, `mined` or `reverted`. While a send is unsettled the job waits `queued` under
    /// `PUBLIC_WRAPS_PENDING` (also past its deadline). Then: (1) `publicWraps` read through the node list, address-checked;
    /// (2) one `eth_call` at the direct-send limit, and on `PublicWrapsComplete` a second, address-checked `publicWraps` read on
    /// the simulation's endpoint and block: `consumed` with that read's places; another revert: `dead`; (3) otherwise `dead` if a
    /// send reverted, three were made or the deadline passed, else one more send at that limit, the job back under
    /// `PUBLIC_WRAPS_PENDING`. One send in flight per `(chain, underlying, wrapKind)` (the call's key).
    async fn public_wraps(
        &mut self,
        w: Work,
        (underlying, kind): ([u8; 20], scaas_ua::factory::WrapKind),
    ) {
        use crate::abi::IOpenFactory::publicWrapsCall;
        use alloy::sol_types::SolCall;
        let Some(id) = w.job_id else {
            return warn!(
                "a public-wraps call without a job: not sent (door A takes no factory job)"
            );
        };
        let Some((st, _)) = self.journal.clone() else {
            return self
                .fail(
                    &w,
                    "public wraps: the lane has no node store (no send row, no send); nothing sent"
                        .into(),
                )
                .await;
        };
        // the tie: a store job's uid (its cancel reads it), else the pull path's id
        let (tie, parent) = (pw_tie(id), (id < 0).then_some(-id));
        let wait = |sends: &[String], why: String| {
            format!("{PUBLIC_WRAPS_PENDING}: {why}; sends made {sends:?}")
        };
        let rows = match st.sends(&self.cfg.chain_key(), &tie).await {
            Ok(r) => r,
            // review R1-4: rows unread may hide a live send: an uncounted put-back
            Err(e) => {
                return self
                    .pw_wait(&w, wait(&[], format!("send rows unread: {e}")))
                    .await
            }
        };
        let sends: Vec<String> = rows.iter().filter_map(|r| r.tx_hash.clone()).collect();
        if let Some(r) = rows.iter().find(|r| r.state.is_live()) {
            let h = r.tx_hash.clone().unwrap_or_default();
            return self
                .pw_wait(&w, wait(&sends, format!("send {h} in flight")))
                .await;
        }
        // review B-4: another job's send of this underlying and kind in flight: wait before any read or simulation
        if self.digests.contains(&w.call_key()) {
            return self
                .pw_wait(
                    &w,
                    wait(
                        &sends,
                        "a send of this underlying and kind is in flight on another job".into(),
                    ),
                )
                .await;
        }
        let (factory, view) = (
            w.to,
            Bytes::from(
                publicWrapsCall {
                    underlying: underlying.into(),
                }
                .abi_encode(),
            ),
        );
        // step 1: the node list's answer, checked; its places are never the result
        let first = match self.chain.call_raw(factory, view.clone()).await {
            Ok(b) => b,
            Err(SimError::Revert(r) | SimError::Transport(r)) => {
                return self.requeue(&w, format!("publicWraps: {r}")).await
            }
        };
        if let Err(why) = public_wraps_checked(factory, &underlying, &first) {
            return self.requeue(&w, why).await;
        }
        // step 2 at the direct-send limit of PWR-0013: 2^24, the chain's tx_gas_cap (the registry line's `txGasCap()`), the lane's
        // `max_gas_per_tx` and the block gas limit, the lowest; no estimate, no step-down
        let limit = match self.chain.block_gas().await {
            Ok(b) => guard::total_cap(self.cfg.max_gas_per_tx, b)
                .min(guard::MAX_TX_GAS)
                .min(self.cfg.ua_tx_gas_cap.unwrap_or(guard::MAX_TX_GAS)),
            Err(e) => return self.requeue(&w, format!("block gas limit: {e:#}")).await,
        };
        let complete = |r: &str| r.starts_with("PublicWrapsComplete");
        let read = self
            .chain
            .call_then_view(factory, w.data.clone(), limit, view, complete)
            .await;
        let ret = match read {
            Err(SimError::Revert(r) | SimError::Transport(r)) => {
                return self.requeue(&w, format!("simulate: {r}")).await
            }
            Ok((Err(_), Some(second))) => {
                return match public_wraps_checked(factory, &underlying, &second) {
                    Ok(pw) => {
                        let p = match kind {
                            scaas_ua::factory::WrapKind::Zether => pw.zether,
                            scaas_ua::factory::WrapKind::Pqz => pw.pqz,
                        };
                        let why = format!(
                            "public wraps complete ({kind:?}): d0 {}, d2 {}, d6 {}; sends made {sends:?}",
                            Address::from(p.d0),
                            Address::from(p.d2),
                            Address::from(p.d6)
                        );
                        _ = self.report(id, "consumed", None, None, Some(why)).await;
                    }
                    Err(why) => self.requeue(&w, why).await,
                };
            }
            Ok((Err(r), None)) => return self.fail(&w, format!("{r}; sends made {sends:?}")).await,
            Ok((Ok(ret), _)) => ret,
        };
        // step 3: something is left to create; review B-6: a return that is not three addresses is this endpoint's wrong
        // answer, put back (counted)
        if let Err(e) = scaas_ua::factory::decode_created_public_wraps(&ret) {
            return self
                .requeue(
                    &w,
                    format!("createPublicWraps returned {e:?}; sends made {sends:?}"),
                )
                .await;
        }
        if let Some(r) = rows.iter().find(|r| r.state == State::Reverted) {
            let h = r.tx_hash.clone().unwrap_or_default();
            return self
                .fail(
                    &w,
                    format!(
                        "send {h} reverted and the wraps are not complete; sends made {sends:?}"
                    ),
                )
                .await;
        }
        if rows.len() >= PUBLIC_WRAPS_SENDS {
            return self
                .fail(&w, format!("{PUBLIC_WRAPS_SENDS} sends made and something is still to create; sends made {sends:?}"))
                .await;
        }
        if w.envelope_until < now() {
            // NODE-LANE-0009: the simulation was this job's consumption read, and none of its sends is open
            return self
                .fail(
                    &w,
                    format!(
                        "{}; sends made {sends:?}",
                        guard::window_closed(w.enforced_until)
                    ),
                )
                .await;
        }
        let Some(g) = self.digests.try_acquire(w.call_key()) else {
            return self
                .pw_wait(
                    &w,
                    wait(
                        &sends,
                        "a send of this underlying and kind is in flight on another job".into(),
                    ),
                )
                .await;
        };
        let op = match crate::typed::call_op(
            "open_factory",
            factory,
            &w.data,
            &w.valid_until.to_string(),
        ) {
            Ok(op) => op,
            Err(e) => return self.fail(&w, format!("public wraps: {e:#}")).await,
        };
        let send = Work {
            job_id: None,
            ..w.clone()
        };
        let gas = limit;
        if !self
            .dispatch(send, Some(g), gas, Some(&op), Some((tie, parent)))
            .await
        {
            // review B-4: no send in flight, so a counted put-back (an outage ends at the attempt cap)
            return self
                .requeue(
                    &w,
                    format!("the send was not made (see the lane log); sends made {sends:?}"),
                )
                .await;
        }
        let h = self
            .inflight
            .get(&(self.next - 1))
            .map(|s| format!("{:#x}", s.hashes[0]));
        self.pw_wait(
            &w,
            wait(&sends, format!("send {} in flight", h.unwrap_or_default())),
        )
        .await
    }

    /// Sign and send `w` at `gas` (sized by [`guard::gas`]); `guard` follows it into `Sent`. `true` once the transaction is
    /// journaled and handed to the RPC (tracked from then on); every other exit reported (a job) or only logged (job-less work).
    /// `own`: the lane's own job's named op, journaled in the node store first (T21 L63b); `tie`: a public-wraps send's
    /// ([`Submitter::journal_own`]).
    async fn dispatch(
        &mut self,
        w: Work,
        guard: Option<InflightGuard>,
        gas: u64,
        own: Option<&serde_json::Value>,
        tie: Option<(String, Option<i64>)>,
    ) -> bool {
        // T21 L81: every `call`-share send is admitted here (the lane's own parts and a producer's named job), against the settled
        // spend plus the exposure of those in flight; replacements of a signed one never come here
        let share = in_call_share(&w);
        if share && self.calls_stopped() {
            self.requeue(
                &w,
                format!("{}: {CALL_SHARE_SPENT}; not sent", guard::UA_KEY_NOT_CACHED),
            )
            .await;
            return false;
        }
        let fees = match self.chain.fees().await {
            Ok(f) => f,
            Err(e) => {
                self.requeue(&w, format!("fees: {e:#}")).await;
                return false;
            }
        };
        let priced = match self.guard.priced(&self.chain, &w).await {
            Ok(p) => p,
            Err(Refusal::Policy(r)) => {
                self.fail(&w, r).await;
                return false;
            }
            Err(Refusal::Transport(r)) => {
                self.requeue(&w, r).await;
                return false;
            }
        };
        let nonce = self.next;
        let (raw, hash) = match self
            .chain
            .sign(nonce, w.to, w.data.clone(), gas, fees)
            .await
        {
            Ok(x) => x,
            Err(e) => {
                self.requeue(&w, format!("{e:#}")).await;
                return false;
            }
        };
        // review I1 / I3: a priced relay fee covers the quote at the job's fee ceiling (FEE_HEADROOM x this max fee,
        // which every replacement stays under) plus the L1 data fee of this very transaction; nothing is sent otherwise
        let ceiling = guard::fee_ceiling(fees.0);
        if let Some(p) = priced {
            let covered = match self.guard.l1_fee(&self.chain, &raw).await {
                Ok(l1) => p.covers(gas, ceiling, l1),
                Err(e) => Err(e),
            };
            match covered {
                Ok(()) => {}
                Err(Refusal::Policy(r)) => {
                    self.fail(&w, r).await;
                    return false;
                }
                Err(Refusal::Transport(r)) => {
                    self.requeue(&w, r).await;
                    return false;
                }
            }
        }
        let ceiling = priced.map(|_| ceiling);
        // Journal TRƯỚC khi gửi (review F5): crash giữa hai bước không dẫn tới ký lại. Không ghi
        // được journal thì KHÔNG gửi, không tiêu nonce: thử lại vòng sau (review I5).
        if let Some(id) = w.job_id {
            if !self
                .report(id, "signed", Some(hash), Some(nonce), None)
                .await
            {
                self.retry.push_back((w, guard));
                return false;
            }
            self.claimed = None;
        }
        // T21 L63b: the lane's own job journals its row first; no row, no send (its register sends it again)
        let own = match own {
            None => None,
            Some(op) => match self.journal_own(op, &w, nonce, hash, tie).await {
                Ok(uid) => uid,
                Err(e) => {
                    warn!(nonce, "own journal: {e:#}; not sent");
                    return false;
                }
            },
        };
        self.next += 1;
        match self.chain.send_raw(&raw).await {
            Ok(()) => {
                if let Some(id) = w.job_id {
                    self.report(id, "broadcast", None, None, None).await;
                }
                if let Some(uid) = own {
                    self.own_to(uid, State::Broadcast, None, None).await;
                }
            }
            // Không trả nonce lại: tx đã ký nằm trong journal; vòng `track` sẽ thay thế nó.
            Err(e) => warn!(nonce, "send failed, will replace: {e:#}"),
        }
        let reserve = if share {
            u128::from(gas).saturating_mul(fees.0)
        } else {
            0
        };
        self.inflight.insert(
            nonce,
            Sent {
                work: Some(w),
                hashes: vec![hash],
                gas,
                fees,
                at: Instant::now(),
                _guard: guard,
                orphan: None,
                refused: None,
                ceiling,
                own,
                reserve,
            },
        );
        true
    }

    /// T21 L81: the fee exposure of this lane's `call`-share transactions in flight ([`Sent::reserve`]).
    fn reserved(&self) -> u128 {
        self.inflight
            .values()
            .fold(0, |a, s| a.saturating_add(s.reserve))
    }

    /// T21 L81 (owner O7): the `call` share is spent: the window's settled spend plus [`Submitter::reserved`].
    fn calls_stopped(&self) -> bool {
        let reserved = self.reserved();
        self.breaker
            .lock()
            .is_ok_and(|mut k| k.calls_stopped(now(), reserved))
    }

    /// T21 L63b: the journal row of the lane's own job `op` (`~node`, a `call`), `signed` at `nonce` / `hash` on this lane; `None`
    /// without a journal. A row left behind by a failed step is closed `dead`. PWR-0014 step 4: with `tie` (the job's
    /// `client_ref` and its store uid, if any), a public-wraps send row, written in one store transaction only while that job is
    /// `leased`; else an error, and nothing is sent.
    async fn journal_own(
        &self,
        op: &serde_json::Value,
        w: &Work,
        nonce: u64,
        hash: B256,
        tie: Option<(String, Option<i64>)>,
    ) -> Result<Option<i64>> {
        use crate::store::{Accept, Fields, NewJob, Origin, Transition};
        let Some((st, label)) = &self.journal else {
            return Ok(None);
        };
        let payload = serde_json::to_vec(op)?;
        let job = NewJob {
            namespace: OWN_NAMESPACE.into(),
            origin: Origin {
                scope: "node".into(),
                producer: label.clone(),
                key: format!("{nonce}:{hash:#x}"),
                generation: 0,
            },
            client_ref: None,
            chain_key: self.cfg.chain_key(),
            kind: "call".into(),
            digest: None,
            payload_hash: alloy::primitives::keccak256(&payload).0,
            payload,
            valid_until: i64::try_from(w.valid_until)?,
            valid_until_block: None,
            lane_hint: Some(label.clone()),
            bus_scope: "restricted".into(),
            private_window_secs: 0,
        };
        let now = crate::store::now_ms();
        if let Some((client_ref, parent)) = tie {
            let job = NewJob {
                client_ref: Some(client_ref),
                ..job
            };
            let n = i64::try_from(nonce)?;
            return match st
                .journal_send(&job, parent, label, n, &format!("{hash:#x}"), now)
                .await?
            {
                Some(uid) => Ok(Some(uid)),
                None => anyhow::bail!("the job is no longer leased"),
            };
        }
        let uid = match st.accept(&job, now).await? {
            Accept::Created(r) => r.uid,
            a => anyhow::bail!("accept: {a:?}"),
        };
        let lease = Fields {
            lane_label: Some(label.clone()),
            ..Default::default()
        };
        let sign = Fields {
            lane_label: Some(label.clone()),
            outer_nonce: Some(i64::try_from(nonce)?),
            tx_hash: Some(format!("{hash:#x}")),
            ..Default::default()
        };
        for (from, to, f) in [
            (State::Queued, State::Leased, lease),
            (State::Leased, State::Signed, sign),
        ] {
            let t = st.transition(uid, from, to, &f, now).await;
            if !matches!(t, Ok(Transition::Ok { .. })) {
                self.own_to(
                    uid,
                    State::Dead,
                    Some("journal not written; not sent".into()),
                    None,
                )
                .await;
                anyhow::bail!("{} -> {}: {t:?}", from.as_str(), to.as_str());
            }
        }
        Ok(Some(uid))
    }

    /// T21 L63b: the own row `uid` to `to` from the live state it is in; a store error is only logged (the chain stays the truth,
    /// the next start reads the row again).
    async fn own_to(&self, uid: i64, to: State, error: Option<String>, hash: Option<B256>) {
        use crate::store::{Fields, StoreError, Transition};
        let Some((st, _)) = &self.journal else { return };
        let f = Fields {
            error,
            tx_hash: hash.map(|h| format!("{h:#x}")),
            ..Default::default()
        };
        for from in [
            State::Broadcast,
            State::Signed,
            State::Leased,
            State::Queued,
        ] {
            match st
                .transition(uid, from, to, &f, crate::store::now_ms())
                .await
            {
                Ok(Transition::Moved { .. }) | Err(StoreError::Illegal { .. }) => continue,
                Ok(Transition::Ok { .. }) => return,
                r => return warn!(uid, to = to.as_str(), "own journal: {r:?}"),
            }
        }
    }

    /// Review M-12: a journaled job at nonce `n`, just gap-filled at start because this endpoint does not show its transaction `hash`:
    /// another peer may still land it. It stays in flight with the gap-filler, never signed again, as a job whose re-fill was
    /// refused ([`Sent::refused`]): its own receipt settles it, the gap-filler's puts it back in the queue (a payload that cannot be
    /// read: `consumed`, unknown).
    async fn track_beside(
        &mut self,
        j: &crate::external_pull::InflightJob,
        n: u64,
        hash: B256,
    ) -> Result<()> {
        let why = j.gap_only.clone().unwrap_or_else(|| NOT_SHOWN.into());
        let mut work = self.guard.work(&j.payload, self.cfg.fee_recipient).ok();
        if let Some(w) = work.as_mut() {
            if let Err(e) = guard::fill_digest(&self.chain, w).await {
                anyhow::bail!("typed digest: {e:?}");
            }
        }
        if work
            .as_ref()
            .is_some_and(|w| tree_entry(&w.data) == Some("commit"))
        {
            // A-2: its transaction may be a part of the set: whatever settles the nonce, the set's state decides
            self.tree_orphans.insert(j.job_id);
            work = None;
        }
        let held = work.as_ref().and_then(|w| {
            let (d, call) = flight_keys(w)?;
            let g = self.digests.try_acquire_op(d, call);
            let hold = self.guard.subject(w);
            let hold = hold.and_then(|(k, relay)| self.digests.hold_subject(k, relay));
            self.digests.with_hold(g, hold)
        });
        // an EVM door row's own hashes and the gap-fillers of an earlier run, which may be in the pool with none sent now
        let (own, fillers) = match j.sent.is_empty() {
            true => (vec![hash], vec![]),
            false => (hashes_of(&j.sent)?, hashes_of(&j.fillers)?),
        };
        let fees = self.chain.fees().await?;
        let s = self
            .inflight
            .entry(n)
            .or_insert_with(|| Sent::filler(fees, vec![]));
        s.refused = Some((own.len(), why));
        s.hashes = [own, fillers, std::mem::take(&mut s.hashes)].concat();
        s.orphan = work.is_none().then_some(j.job_id);
        (s.work, s._guard) = (work, held);
        Ok(())
    }

    /// T21 L63b: a row of the lane's own journal at start. Below `pending` the chain holds its transaction (a block or the mempool):
    /// tracked as a job is (receipt, bump, settle). T21 L80: at or above it this endpoint has none, but the original may still land
    /// (another peer, behind a gap): [`plan`] gap-fills the nonce and the row is tracked beside the gap-fill, its hash kept, until a
    /// receipt settles it ([`Submitter::settle`]); never `dead` here.
    async fn track_own(&mut self, r: crate::store::JobRow, pending: u64) -> Result<()> {
        let n = u64::try_from(r.outer_nonce.unwrap_or(-1)).ok();
        let h = r.tx_hash.as_deref().and_then(|h| h.parse::<B256>().ok());
        let (Some(n), Some(h)) = (n, h) else {
            warn!(
                uid = r.uid,
                "own journal row without a nonce or hash; skipped"
            );
            return Ok(());
        };
        let fees = self.chain.fees().await?;
        let (gas, max_fee) = match self.chain.tx_fees(h).await? {
            Some((g, f)) => (g, f),
            None => (
                guard::total_cap(self.cfg.max_gas_per_tx, self.chain.block_gas().await?),
                None,
            ),
        };
        // T21 L81: the part's reservation, restored from its row (a part whose fee is unknown: at this round's)
        let reserve = u128::from(gas).saturating_mul(max_fee.unwrap_or(fees.0).max(fees.0));
        let work = r
            .payload
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|op| work_of_op(None, &op, None).ok())
            .map(|(w, _)| w);
        let g = work
            .as_ref()
            .and_then(|w| self.digests.try_acquire(w.call_key()));
        if n >= pending {
            let s = self
                .inflight
                .entry(n)
                .or_insert_with(|| Sent::filler(fees, vec![]));
            s.hashes.insert(0, h);
            (s.own, s.reserve) = (Some(r.uid), s.reserve.max(reserve));
            // review Codex G-3: the original may still land beside the gap-fill: its call key held until a receipt settles it
            if s._guard.is_none() {
                s._guard = g;
            }
            return Ok(());
        }
        self.inflight.insert(
            n,
            Sent {
                work,
                hashes: vec![h],
                gas,
                fees,
                at: Instant::now(),
                _guard: g,
                orphan: None,
                refused: None,
                ceiling: None,
                own: Some(r.uid),
                reserve,
            },
        );
        Ok(())
    }

    /// A refused simulation, classified by [`guard::revert_verdict`] (the one classifier of every EVM runner, Fable E N-1):
    /// done on chain (`consumed`), back in the queue by name, or `dead`.
    async fn refused(&self, w: &Work, reason: String) {
        let sent = self.sent_before(w);
        let v = guard::revert_verdict(&self.chain, w, reason, Some(&sent)).await;
        self.end(w, v).await
    }

    /// What the claim of `w` said of an earlier send.
    fn sent_before(&self, w: &Work) -> SentBefore {
        match &self.claimed {
            Some((id, sent)) if Some(*id) == w.job_id => sent.clone(),
            // signed since its claim, or found at a restart
            _ => SentBefore::Yes(vec![]),
        }
    }

    /// The contract gives no reading of `w`'s nonce, `why` with its answer: never `dead`, which says that the nonce is unused.
    fn unread(&self, w: &Work, why: String) -> guard::Verdict {
        guard::Verdict::Consumed(Some(self.sent_before(w).unknown(&why)))
    }

    /// Reports `w` as `verdict` ends it.
    async fn end(&self, w: &Work, verdict: guard::Verdict) {
        match verdict {
            guard::Verdict::Consumed(None) => self.report_consumed(w, "unknown".into()).await,
            // no reading of the nonce: the refusal alone ends the job, so one of a failover endpoint is asked again (`fail`)
            guard::Verdict::Consumed(Some(why))
                if why.starts_with("unknown: ")
                    && self.chain.failover_answers() != self.failover_mark =>
            {
                self.requeue(w, crate::adapters::evm::failover_answer(&why))
                    .await
            }
            guard::Verdict::Consumed(Some(label)) => {
                if let Some(id) = w.job_id {
                    self.report(id, "consumed", None, None, Some(label)).await;
                }
            }
            guard::Verdict::Requeue(r) => {
                // closing review C2b: the hold is the node's own (store.md §4 `auditor_hold`), written before the requeue;
                // unwritten, the confirm is never queued (a later send could propose afresh): `dead`, zero sends
                if let (Some(id), true) = (w.job_id, r.starts_with("AUDITOR_NOT_READY")) {
                    let held = match (&self.journal, guard::auditor_proposal(&w.data)) {
                        (Some((st, _)), Some(p)) => st
                            .hold_auditor(&self.cfg.chain_key(), id, &p, crate::store::now_ms())
                            .await
                            .map_err(|e| e.to_string()),
                        _ => Err("no node store on this lane".into()),
                    };
                    if let Err(e) = held {
                        return self
                            .dead(
                                w,
                                format!("AUDITOR_HOLD_UNSTORED: {e}; send the confirm at eta"),
                            )
                            .await;
                    }
                }
                self.requeue(w, r).await
            }
            guard::Verdict::Hold(r, next) => {
                if let Some(id) = w.job_id {
                    self.external_pull.hold(id, next);
                }
                self.requeue(w, r).await
            }
            guard::Verdict::Dead(r) => self.dead(w, r).await,
        }
    }

    /// R80, [`guard::consumed`]; an RPC error is `Err`: the caller does not bump and concludes nothing (fail closed). A tree commit's
    /// mark is its record's, used by the first of its transactions: the set's own state says when it is complete.
    async fn consumed(&self, w: &Work) -> Result<Option<String>> {
        if tree_entry(&w.data) == Some("commit") {
            return Ok(None);
        }
        guard::consumed(&self.chain, w).await
    }

    /// §8.5 — chỉ là nhãn cho `last_error` ở ExternalPull; `landed_elsewhere` do indexer quyết khi `final`.
    /// `superseded` tells the payer that this operation did not happen: only of a digest in a domain that was checked.
    async fn classify(&self, m: &MetaRef, w: &Work) -> &'static str {
        match self.chain.meta_executed(m, CLASSIFY_LOOKBACK).await {
            Ok(Some((d, r))) if Some(d) == m.digest && ours(m, w.to, r, self.chain.address()) => {
                "landed"
            }
            Ok(Some((d, _))) if Some(d) == m.digest => "landed_elsewhere",
            Ok(Some(_)) if m.digest.is_some() && self.guard.own_domain(&self.chain, w).await => {
                "superseded"
            }
            _ => "unknown",
        }
    }

    /// G6: job của ta không bao giờ `dead`/`reverted` chỉ vì người khác đã thực thi nó.
    async fn report_consumed(&self, w: &Work, used: String) {
        let mut w = w.clone();
        // a refusal before the lane's own fill: without the digest every landing reads "unknown"
        _ = guard::fill_digest(&self.chain, &mut w).await;
        let Some(m) = &w.meta else {
            warn!(job = ?w.job_id, "{used}");
            if let Some(id) = w.job_id {
                self.report(id, "consumed", None, None, Some(used)).await;
            }
            return;
        };
        let kind = self.classify(m, &w).await;
        warn!(job = ?w.job_id, from = %m.from, nonce = %m.nonce, kind, "meta-tx nonce consumed");
        if let Some(id) = w.job_id {
            self.report(id, "consumed", None, None, Some(kind.into()))
                .await;
        }
    }

    /// Ends a job by a refusal that asked nothing of its nonce (the guard's, a price's, a fill's). `dead` says that the nonce is unused,
    /// so it is read first: used, `consumed`; no reading of it, `consumed` as unknown. A read that failed puts the job back, looked at
    /// again after [`guard::UNREAD_WAIT`] seconds, as often as it takes: the polls read past it.
    async fn fail(&self, w: &Work, reason: String) {
        let v = match guard::consumed(&self.chain, w).await {
            Ok(Some(used)) => guard::landed(w, used),
            Ok(None) => guard::waits(&self.chain, w, &reason, Some(&self.sent_before(w)))
                .await
                .unwrap_or(guard::Verdict::Dead(reason)),
            Err(e) if e.is::<NoReading>() => self.unread(w, format!("{reason}; {e:#}")),
            Err(e) => guard::Verdict::Hold(
                format!("{}: {e:#}; {reason}", w.mark_view()),
                now() + guard::UNREAD_WAIT,
            ),
        };
        self.end(w, v).await
    }

    /// `dead` by `reason`, for a job whose nonce was read, or that has none.
    async fn dead(&self, w: &Work, reason: String) {
        // Fable recheck 4 R4-1: one rule for every refusal of the submit path (the guard's reads, the fill, the simulation, the
        // nonce read behind `consumed`): a failover endpoint answered a read of this job, so the refusal may be of a block behind
        // the head; back in the queue, final once the first endpoint answers
        if self.chain.failover_answers() != self.failover_mark {
            return self
                .requeue(w, crate::adapters::evm::failover_answer(&reason))
                .await;
        }
        warn!(job = ?w.job_id, "simulation refused: {reason}");
        // a job that was sent, or may have been by an earlier build: its transaction may still land on a mark read unused, but not past
        // the deadline of the latest block, nor where its registry can never hold the key's cache. `SEND_WINDOW_CLOSED`
        // stays: it tells the payer how long the bytes stay valid and to sign again on the same nonce, so at most one of them lands
        let over = [
            guard::EXPIRED,
            crate::adapter::EXPIRED,
            guard::SEND_WINDOW_CLOSED,
            "MetaTxExpired",
            guard::UA_KEY_NOT_CACHEABLE,
        ];
        let sent = self.sent_before(w);
        let open = sent != SentBefore::No && !over.iter().any(|r| reason.starts_with(r));
        let (state, reason) = match (crate::mark::of_many(&w.data), open) {
            // each order keeps its own record, and nobody read them
            (true, _) => {
                let why = format!("{reason}; {}", crate::adapter::NO_NONCE);
                ("consumed", sent.unknown(&why))
            }
            (false, true) => ("consumed", sent.unknown(&reason)),
            (false, false) => ("dead", reason),
        };
        if let Some(id) = w.job_id {
            self.report(id, state, None, None, Some(reason)).await;
        }
    }

    /// A read at a contract that `w` names got no answer: past its deadline the job ends all the same; before, it is held as
    /// [`Submitter::fail`] holds one, so that jobs no endpoint answers for do not take every poll.
    async fn unanswered(&self, w: &Work, reason: String) {
        if w.envelope_until < now() {
            return self.refused(w, guard::EXPIRED.into()).await;
        }
        let next = now() + guard::UNREAD_WAIT;
        self.end(w, guard::Verdict::Hold(reason, next)).await
    }

    async fn requeue(&self, w: &Work, reason: String) {
        let reason = put_back_reason(reason);
        warn!(job = ?w.job_id, "transient, requeue: {reason}");
        if let Some(id) = w.job_id {
            self.report(id, "queued", None, None, Some(reason)).await;
        }
    }

    /// PWR-0014 step 4: a public-wraps job put back while its sends are unsettled, reported under `reason` (it starts with
    /// `PUBLIC_WRAPS_PENDING`, an uncounted put-back).
    async fn pw_wait(&self, w: &Work, reason: String) {
        warn!(job = ?w.job_id, "public wraps, waits: {reason}");
        if let Some(id) = w.job_id {
            self.report(id, "queued", None, None, Some(reason)).await;
        }
    }

    /// Review B-2 (PWR-0014 step 4): the wait reason of a public-wraps job with a live send row, before any terminal report;
    /// `Err` when the rows cannot be read.
    async fn pw_live(&self, w: &Work) -> Result<Option<String>, String> {
        let (Some(id), Some((st, _))) = (w.job_id, self.journal.clone()) else {
            return Ok(None);
        };
        let rows = st
            .sends(&self.cfg.chain_key(), &pw_tie(id))
            .await
            .map_err(|e| format!("send rows unread: {e}"))?;
        let sends: Vec<String> = rows.iter().filter_map(|r| r.tx_hash.clone()).collect();
        Ok(rows.iter().find(|r| r.state.is_live()).map(|r| {
            let h = r.tx_hash.clone().unwrap_or_default();
            format!("{PUBLIC_WRAPS_PENDING}: send {h} in flight; sends made {sends:?}")
        }))
    }

    /// N2: the job's typed digest or bytes are in flight on another path.
    async fn held(&self, job: &Job) -> bool {
        let Ok(mut w) = self.guard.work(job, self.cfg.fee_recipient) else {
            return false;
        };
        // an unreadable chain_uid: not known to be held, the submit path answers for it
        let _ = guard::fill_digest(&self.chain, &mut w).await;
        flight_keys(&w)
            .is_some_and(|(d, call)| self.digests.contains(&d) || self.digests.contains(&call))
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    /// The in-flight transactions' cost an EVM pool checks the balance against: Σ gas limit × max fee per gas (no value).
    fn inflight_cost(&self) -> u128 {
        self.inflight
            .values()
            .map(|s| u128::from(s.gas).saturating_mul(s.fees.0))
            .fold(0, u128::saturating_add)
    }

    /// NODE-LANE-0024: a slot below `max_inflight` is free.
    fn room(&self) -> bool {
        self.inflight.len() < self.cfg.max_inflight
    }

    /// Việc đang chờ ghi journal được thử lại trước việc mới.
    pub async fn drain_retry(&mut self) {
        for _ in 0..self.retry.len() {
            if let Some((w, g)) = self.retry.pop_front() {
                self.send(w, g).await;
            }
        }
    }

    /// Receipt (của BẤT KỲ hash nào đã gửi ở nonce đó) → mined/reverted/consumed; kẹt → kiểm tiêu thụ (R80) rồi mới
    /// thay thế cùng nonce. Meta-tx hết hạn hoặc đã bị tiêu thụ ⇒ lấp lỗ, không bao giờ gửi lại nó.
    pub async fn track(&mut self) {
        let nonces: Vec<u64> = self.inflight.keys().copied().collect();
        for n in nonces {
            let Some(s) = self.inflight.get(&n) else {
                continue;
            };
            match self.receipt_of(s.hashes.clone()).await {
                Ok(Some((h, rc))) => {
                    self.settle(n, h, rc).await;
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(nonce = n, "receipt: {e:#}");
                    continue;
                }
            }
            let Some(s) = self.inflight.get(&n) else {
                continue;
            };
            if s.at.elapsed() < Duration::from_secs(self.cfg.stuck_after_secs) {
                continue;
            }
            // R80, fail closed: một lần đọc hỏng ⇒ không bump vòng này.
            let count = match self.chain.nonce_at().await {
                Ok(c) => c,
                Err(e) => {
                    warn!(nonce = n, "nonce_at: {e:#}; no bump this round");
                    continue;
                }
            };
            if count > n {
                // RC-3: the lane's own transaction may have been mined since its receipt was asked: every hash once more
                match self.receipt_of(s.hashes.clone()).await {
                    Ok(Some((h, rc))) => {
                        self.settle(n, h, rc).await;
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(nonce = n, "nonce used, receipt unread; retry: {e:#}");
                        continue;
                    }
                }
                // Nonce vỏ đã dùng bởi một tx ta không còn giữ hash (vd. bản thay thế trước khi khởi động lại), or a gap-filler
                // sent before it (review M-12): the subject's nonce says which
                let seen = s.orphan.and_then(|id| self.orphan_works.get(&id).cloned());
                let read = s.work.clone().or(seen);
                let read = read.filter(|w| !w.marks().is_empty());
                let (read, spent) = match read {
                    Some(w) => match self.consumed(&w).await {
                        Ok(c) => (Some(w), c),
                        // the contract answers none of it, now or later
                        Err(e) if e.is::<NoReading>() => (None, None),
                        Err(e) => {
                            warn!(nonce = n, "nonce used, mtxNonce unreadable; retry: {e:#}");
                            continue;
                        }
                    },
                    None => (None, None),
                };
                let s = self.inflight.remove(&n).expect("present");
                let unheld = "nonce used by a transaction this lane does not hold";
                if let Some(uid) = s.own {
                    self.own_to(uid, State::Consumed, Some(unheld.into()), None)
                        .await;
                }
                let job = s.orphan.or(s.work.as_ref().and_then(|w| w.job_id));
                let Some(id) = job else {
                    continue;
                };
                let tree = self.tree_orphans.remove(&id);
                let why = self.requeued_orphans.remove(&id);
                self.orphan_works.remove(&id);
                let why = s.refused.map(|r| r.1).or(why);
                match (read, spent) {
                    (Some(w), Some(used)) => self.report_consumed(&w, used).await,
                    // unspent, or a tree set, whose state its next pass reads: back in the queue
                    (r, _)
                        if r.is_some()
                            || tree
                            || s.work.is_some_and(|w| tree_entry(&w.data).is_some()) =>
                    {
                        let why = put_back_reason(why.unwrap_or_else(|| unheld.into()));
                        _ = self.report(id, "queued", None, None, Some(why)).await;
                    }
                    // no such read: one of its own may have landed unseen, so neither `dead` nor sent again (NODE-LANE-0009)
                    _ => {
                        let why =
                            format!("unknown: {unheld}, no receipt seen; sent {:?}", s.hashes);
                        warn!(job = id, nonce = n, "{why}");
                        _ = self.report(id, "consumed", None, None, Some(why)).await;
                    }
                }
                continue;
            }
            if let Some(w) = s.work.clone().filter(|w| !w.marks().is_empty()) {
                match self.consumed(&w).await {
                    Err(e) if e.is::<NoReading>() => {}
                    Err(e) => {
                        warn!(nonce = n, "{}: {e:#}; no bump this round", w.mark_view());
                        continue;
                    }
                    Ok(Some(used)) => {
                        BUMP_SKIPPED_CONSUMED.fetch_add(1, Ordering::Relaxed);
                        self.report_consumed(&w, used).await;
                        // Từ giờ nonce này chỉ còn là gap-filler: meta-tx KHÔNG bao giờ được gửi lại (G3, R18).
                        if let Some(s) = self.inflight.get_mut(&n) {
                            s.work = None;
                        }
                    }
                    Ok(None) => {}
                }
            }
            let Some(s) = self.inflight.get(&n) else {
                continue;
            };
            // a PQZ debit lives to its envelope's deadline: past its verdict's alone, the fill below renews the verdict or only
            // gap-fillers follow, never `dead` (Fable recheck R-1, E N-3); once they do, no version of the job is signed again
            let mut live = s
                .work
                .as_ref()
                .filter(|_| s.refused.is_none())
                .filter(|w| {
                    w.valid_until >= now() || (crate::pqz::is_debit(w) && w.envelope_until >= now())
                })
                .cloned();
            // review I1: a live priced job never signs above its fee ceiling, renewed verdict or not (at it, it waits and expires;
            // the gap-fill that then takes the nonce is the operator's cap, it runs no job)
            let cap = u128::from(self.cfg.max_fee_cap_gwei) * 1_000_000_000;
            let cap = match s.ceiling.filter(|_| live.is_some()) {
                Some(c) => cap.min(c),
                None => cap,
            };
            let fees = (bump(s.fees.0, cap), bump(s.fees.1, cap));
            if !replaceable(s.fees, fees) {
                // Ở trần phí: một bản thay thế cùng giá (or a clamped step under +10 %, fix 2) bị node từ chối
                // (underpriced). Chờ, không spam RPC; vẫn không bỏ nonce (review I10).
                warn!(nonce = n, "stuck at the fee cap; waiting");
                if let Some(s) = self.inflight.get_mut(&n) {
                    s.at = Instant::now();
                }
                continue;
            }
            let expired_job = s.refused.is_none()
                && live.is_none()
                && s.work.as_ref().is_some_and(|w| w.job_id.is_some());
            // T21 L80: a part stuck past its register's deadline is gap-filled, its row live (the cache entry has no deadline: the
            // original may still land); the gap-fill's hash is never journaled as the part's
            let own = s.own;
            let stuck_gas = s.gas;
            // Fable 3r3s3t P3-3 (spec 3t §10, the fee pre-check "again before every send"): a stuck PQZ debit's replacement
            // runs the fill first (the fee word, the verdict; a renewed verdict extends the work's deadline, R-1); refused by
            // name, the nonce is gap-filled and the job waits for the receipt at it, never `dead`: the first transaction may still
            // land (recheck R-2, review M-11); an unreadable chain waits a round, no bump
            if let Some(w) = live.as_mut().filter(|w| crate::pqz::is_debit(w)) {
                let filled = match self.guard.pqz_fill(&self.chain, w).await {
                    // Fable recheck S-3: a fill that renewed nothing (the view refused the op) leaves an expired verdict: never
                    // re-sent as it is
                    Ok(()) if w.valid_until < now() => Err(Refusal::Transport(
                        "PQZ_VERDICT_EXPIRED: the re-fill renewed no \
                        verdict"
                            .into(),
                    )),
                    r => r,
                };
                match filled {
                    Ok(()) => {}
                    Err(Refusal::Transport(r)) if !r.starts_with("PQZ_") => {
                        warn!(nonce = n, "PQZ fill: {r}; no bump this round");
                        if let Some(s) = self.inflight.get_mut(&n) {
                            s.at = Instant::now();
                        }
                        continue;
                    }
                    Err(Refusal::Policy(r) | Refusal::Transport(r)) => {
                        warn!(nonce = n, "PQZ re-fill refused: {r}; gap-fillers only");
                        live = None;
                        if let Some(s) = self.inflight.get_mut(&n) {
                            s.refused = Some((s.hashes.len(), format!("{r}; nonce gap-filled")));
                        }
                    }
                }
            }
            let (to, data, gas) = match &live {
                Some(w) => (w.to, w.data.clone(), stuck_gas),
                None => (self.chain.address(), Bytes::new(), GAP_FILL_GAS),
            };
            // NODE-LANE-0009, review M-11 and M-13: past its deadline only gap-fillers follow, and the job stays `broadcast`: its own
            // transaction may still land. The receipt at the nonce settles it; back in the queue, the read past the deadline ends it
            if let (true, Some(s)) = (expired_job, self.inflight.get_mut(&n)) {
                let why = "expired while stuck; nonce gap-filled".to_string();
                s.refused = Some((s.hashes.len(), why));
            }
            let door = self.inflight.get(&n).and_then(|s| {
                let id = s.orphan.or_else(|| s.work.as_ref()?.job_id)?;
                let why = s.refused.as_ref().map(|r| r.1.clone());
                (id < 0).then_some((id, why))
            });
            let signed = match (self.chain.sign(n, to, data, gas, fees).await, &door) {
                (Ok((raw, h)), Some((id, why))) => {
                    let kept = self.keep(*id, n, h, why.as_deref()).await;
                    kept.map(|()| (raw, h))
                }
                (s, _) => s,
            };
            let mut unsent = None;
            let replaced = match signed {
                Ok((raw, h)) => match self.chain.send_raw(&raw).await {
                    Ok(()) => Some(h),
                    Err(e) => {
                        warn!(nonce = n, "replace send: {e:#}");
                        // an error does not say that the endpoint did not take it
                        unsent = door.is_some().then_some(h);
                        None
                    }
                },
                Err(e) => {
                    warn!(nonce = n, "replace sign: {e:#}");
                    None
                }
            };
            if let Some(h) = replaced {
                if let Some(id) = live.as_ref().and_then(|w| w.job_id) {
                    self.report(id, "broadcast", Some(h), None, None).await;
                }
                if let Some(uid) = own.filter(|_| live.is_some()) {
                    self.own_to(uid, State::Broadcast, None, Some(h)).await;
                }
                info!(nonce = n, "replaced");
            }
            if let Some(s) = self.inflight.get_mut(&n) {
                s.hashes.extend(unsent);
                // Chỉ thêm hash khi bản thay thế THỰC SỰ vào mempool (review I4); hash cũ vẫn được hỏi receipt.
                if let Some(h) = replaced {
                    s.hashes.push(h);
                    (s.gas, s.fees) = (gas, fees);
                    if s.refused.is_none() {
                        s.work = live;
                    }
                    // T21 L81: any version may land: a call-share send reserves its largest
                    if s.reserve > 0 {
                        s.reserve = s.reserve.max(u128::from(gas).saturating_mul(fees.0));
                    }
                }
                s.at = Instant::now();
            }
        }
    }

    /// Receipt của hash mới nhất có receipt (chỉ một tx ở một nonce vào được khối).
    async fn receipt_of(&self, hashes: Vec<B256>) -> Result<Option<(B256, TransactionReceipt)>> {
        for h in hashes.into_iter().rev() {
            if let Some(rc) = self.chain.primary().get_transaction_receipt(h).await? {
                self.chain.saw_block(rc.block_number.unwrap_or_default()); // Fable recheck 2 P2-1
                return Ok(Some((h, rc)));
            }
        }
        Ok(None)
    }

    /// Hash `h` ở nonce `n` đã vào khối. Meta-tx revert ⇒ kiểm nonce chủ thể TRƯỚC (review H3): đã tiêu thụ ⇒
    /// `consumed`, không `reverted` (ExternalPull đặt `failed` và chạy `_fail_dependents`); không đọc được ⇒ giữ, vòng sau.
    async fn settle(&mut self, n: u64, h: B256, rc: TransactionReceipt) {
        let work = self.inflight.get(&n).and_then(|s| s.work.clone());
        let mut sent_gas = self.inflight.get(&n).map(|s| s.gas);
        let orphan = self.inflight.get(&n).and_then(|s| {
            let own = s.refused.as_ref().map_or(1, |r| r.0);
            Some((s.orphan?, s.hashes[..own].contains(&h)))
        });
        let own = self.inflight.get(&n).and_then(|s| s.own);
        let tracked = |s: &Sent| Some((format!("{:#x}", s.hashes.first()?), n));
        let tracked = SentBefore::Yes(
            self.inflight
                .get(&n)
                .and_then(tracked)
                .into_iter()
                .collect(),
        );
        let filler = self.inflight.get(&n).and_then(|s| {
            let (own, why) = s.refused.as_ref()?;
            (!s.hashes[..*own].contains(&h)).then(|| why.clone())
        });
        let seen = orphan.and_then(|(id, _)| self.orphan_works.get(&id).cloned());
        let unlanded = !rc.status() || orphan.is_some_and(|(_, its_own)| !its_own);
        let mut unread = None;
        let consumed = match work.as_ref().or(seen.as_ref()) {
            Some(w) if unlanded => match self.consumed(w).await {
                Ok(c) => c,
                Err(e) if e.is::<NoReading>() => {
                    unread = Some(format!("{e:#}"));
                    None
                }
                Err(e) => {
                    warn!(
                        nonce = n,
                        "reverted receipt, mtxNonce unreadable; retry: {e:#}"
                    );
                    return;
                }
            },
            _ => None,
        };
        // beside a gap-filler `gas` is the gap-filler's; a reverted job's own limit is read for the replay below
        if work.is_some() && !rc.status() && self.inflight[&n].refused.is_some() {
            sent_gas = match self.chain.tx_fees(h).await {
                Ok(t) => t.map(|t| t.0),
                Err(e) => {
                    return warn!(nonce = n, "reverted receipt, its gas unread; retry: {e:#}")
                }
            };
        }
        self.inflight.remove(&n);
        let paid = u128::from(rc.gas_used).saturating_mul(rc.effective_gas_price);
        if let Ok(mut k) = self.breaker.lock() {
            k.spend(now(), paid);
        }
        // T21 L63b / L80: the part's own row: the gap-fill is the lane's 0-value self-transfer, any other receipt at this nonce is the
        // part's (its first hash or a replacement, before or after a restart or an expiry)
        if let Some(uid) = own {
            match (rc.to == Some(self.chain.address()), rc.status()) {
                (true, _) => {
                    self.own_to(
                        uid,
                        State::Dead,
                        Some(
                            "nonce gap-filled: the gap-fill landed, no version of the part".into(),
                        ),
                        None,
                    )
                    .await
                }
                (false, true) => self.own_to(uid, State::Mined, None, None).await,
                (false, false) => self.own_to(uid, State::Reverted, None, None).await,
            }
        }
        let Some(w) = work else {
            if let Some((id, _)) = orphan.filter(|(id, _)| self.tree_orphans.remove(id)) {
                // A-2: a tree commit job tracked after a restart: its next pass reads the set's state (`consumed` when complete)
                let why = format!(
                    "{}: its transaction tracked after a restart settled; the set's state decides",
                    crate::tree_set::TREE_SET_SENDING
                );
                _ = self.report(id, "queued", None, None, Some(why)).await;
                return;
            }
            let wait = orphan.and_then(|(id, _)| self.requeued_orphans.remove(&id));
            let read = orphan.and_then(|(id, _)| self.orphan_works.remove(&id));
            match orphan {
                Some(_) if consumed.is_some() => {
                    if let (Some(w), Some(used)) = (&read, consumed) {
                        self.report_consumed(w, used).await;
                    }
                }
                // cx B-1: the gap-fill took the lane nonce of a debit waiting for its verdict: the subject's nonce is unused, so
                // the job is back in the queue (its next pass checks consumption and the deadline)
                Some((id, false)) if wait.is_some() => {
                    _ = self.report(id, "queued", None, None, wait).await;
                }
                Some((id, true)) if rc.status() => {
                    _ = self.report(id, "mined", Some(h), None, None).await
                }
                Some((id, true)) if read.is_some() => {
                    _ = self.report(id, "reverted", None, None, None).await
                }
                // no payload, no consumption read: another relayer may have landed the same call, so neither `dead` nor sent again
                Some((id, its_own)) if read.is_none() => {
                    let why = match its_own {
                        true => crate::adapter::unread_end(&format!("ours reverted: {h:#x}")),
                        false => tracked.unknown("its payload cannot be read here; its transaction was not seen; its nonce gap-filled"),
                    };
                    _ = self.report(id, "consumed", None, None, Some(why)).await;
                }
                Some((id, _)) => {
                    let why =
                        "not re-signed after a restart (refused by the guard); nonce gap-filled";
                    // each order keeps its own record, and nobody read them
                    let many = read.is_some_and(|w| crate::mark::of_many(&w.data));
                    let unread = unread.or(many.then(|| crate::adapter::NO_NONCE.into()));
                    let (state, why) = match unread {
                        Some(e) => ("consumed", tracked.unknown(&format!("{why}; {e}"))),
                        None => ("dead", why.into()),
                    };
                    _ = self.report(id, state, None, None, Some(why)).await;
                }
                None => {}
            }
            return;
        };
        if let Some(why) = filler {
            // no transaction of the job can land any more: its next pass reads the subject's nonce and the deadline
            return self.requeue(&w, why).await;
        }
        match (rc.status(), consumed, w.job_id) {
            (false, Some(used), _) => self.report_consumed(&w, used).await,
            (true, _, Some(id)) => _ = self.report(id, "mined", Some(h), None, None).await,
            (false, None, Some(id)) => {
                // A-1: a tree set's transaction that reverted (another sender landed that piece first, or the record) is no
                // verdict: the next pass reads the set's state, `consumed` when it is complete
                if tree_entry(&w.data).is_some() {
                    let why = format!(
                        "{}: the receipt reverted; the set's state decides",
                        crate::tree_set::TREE_SET_SENDING
                    );
                    return self.requeue(&w, why).await;
                }
                // NODE-JOB-0029: an ML-DSA registration that reverted for its cache (a part dropped by a reorg) waits for the parts
                // T21 batch G: unread, or passing now (mined before its last part), it may still land: back in the queue too
                if guard::mldsa_register(&w.data).is_some() {
                    let why = match self.chain.simulate(w.to, w.data.clone()).await {
                        Err(SimError::Revert(r)) if r.starts_with("UAKeyNotCached") => Some(r),
                        Err(SimError::Transport(e)) => Some(format!("simulate unread: {e}")),
                        Ok(_) => Some("mined before its cache; the register passes now".into()),
                        Err(SimError::Revert(_)) => None,
                    };
                    if let Some(r) = why {
                        return self
                            .requeue(
                                &w,
                                format!("{}: the receipt reverted; {r}", guard::UA_KEY_NOT_CACHED),
                            )
                            .await;
                    }
                }
                // Review Focus 5 (CTR-UA-0068, N13): a registry-checked job whose check starved at the gas it was sent with
                // (`UAVerifyGas` replayed at that limit): its nonce is unspent and a resend with a fresh estimate may land, so it
                // waits, never `reverted`; unread, it may land too
                let registry_checked = w
                    .meta
                    .as_ref()
                    .is_some_and(|m| crate::metatx::native(&m.from).is_none());
                if let (true, Some(g)) = (registry_checked, sent_gas) {
                    let why = match self.chain.call_with_gas(w.to, w.data.clone(), g).await {
                        Err(SimError::Revert(r)) if r.starts_with("UAVerifyGas") => Some(r),
                        Err(SimError::Transport(e)) => Some(format!("replay unread: {e}")),
                        Ok(_) | Err(SimError::Revert(_)) => None,
                    };
                    if let Some(r) = why {
                        return self
                            .requeue(
                                &w,
                                format!(
                                    "{}: the receipt reverted at gas {g}; {r}",
                                    guard::UA_VERIFY_GAS
                                ),
                            )
                            .await;
                    }
                }
                _ = self.report(id, "reverted", None, None, None).await
            }
            _ => {}
        }
    }

    /// NODE-GW-0011 "A row never leased still ends": the expired rows of the chain's own queue, each ended through a lease after one
    /// read of the latest block. It sends nothing, so it runs whatever the breaker and the room in flight.
    pub async fn end_expired(&mut self) {
        let chain = self.cfg.evm_chain_number.into();
        let rows = match self
            .external_pull
            .expired(chain, &self.node_id, WINDOW)
            .await
        {
            Ok(r) => r,
            Err(e) => return warn!("expired rows: {e:#}"),
        };
        for (id, sent, job) in rows {
            let work = job.and_then(|j| self.guard.work(&j, self.cfg.fee_recipient));
            // past its deadline that is why it ends, whatever else this node refuses it for
            let work = work.or_else(|e| e.downcast::<PolicyRefused>().map(|p| *p.work));
            let mut w = match work {
                Ok(w) => w,
                Err(e) => {
                    let why = format!("bad payload: {e:#}");
                    let (state, why) = unread_work(&sent, &e, why);
                    if self.lease(id).await {
                        self.report(id, state, None, None, Some(why)).await;
                    }
                    continue;
                }
            };
            let _ = guard::fill_digest(&self.chain, &mut w).await;
            // the same digest or bytes in flight on another path may still land: that receipt first
            if flight_keys(&w)
                .is_some_and(|(d, c)| self.digests.contains(&d) || self.digests.contains(&c))
            {
                continue;
            }
            self.failover_mark = self.chain.failover_answers();
            let v =
                guard::revert_verdict(&self.chain, &w, guard::EXPIRED.into(), Some(&sent)).await;
            let behind = self.chain.failover_answers() != self.failover_mark;
            match v {
                // unread: no write, the step and the lease pass it until then
                guard::Verdict::Hold(_, next) => self.external_pull.hold(id, next),
                guard::Verdict::Requeue(_) => {}
                guard::Verdict::Dead(_) if behind => {
                    self.external_pull.hold(id, now() + guard::UNREAD_WAIT)
                }
                _ if !self.lease(id).await => {}
                guard::Verdict::Consumed(None) => self.report_consumed(&w, "unknown".into()).await,
                guard::Verdict::Consumed(why) => {
                    self.report(id, "consumed", None, None, why).await;
                }
                // each order keeps its own record, and nobody read them
                guard::Verdict::Dead(why) if crate::mark::of_many(&w.data) => {
                    let why = sent.unknown(&format!("{why}; {}", crate::adapter::NO_NONCE));
                    self.report(id, "consumed", None, None, Some(why)).await;
                }
                guard::Verdict::Dead(why) => {
                    self.report(id, "dead", None, None, Some(why)).await;
                }
            }
        }
    }

    /// One round of the lane.
    pub async fn round(&mut self) {
        self.sample().await;
        self.end_expired().await;
        // Cầu dao mở: job ExternalPull và dòng `~gateway` nằm yên `queued`.
        if self.accepting() {
            self.drain_retry().await;
            self.poll_outbox().await;
        }
        self.track().await;
        // the hashes of a row that ended before its nonce had a receipt
        let below = self.inflight.keys().next().copied().unwrap_or(self.next);
        if below > self.settled {
            match self.external_pull.settled(&self.node_id, below).await {
                Ok(()) => self.settled = below,
                Err(e) => warn!("kept hashes: {e:#}"),
            }
        }
    }

    /// The claim of one row of the own queue; another lane may have won it.
    async fn lease(&self, id: i64) -> bool {
        match self.external_pull.relay_claim(&[id], &self.node_id).await {
            Ok(ids) => ids.contains(&id),
            Err(e) => {
                warn!(job = id, "relay_claim: {e:#}");
                false
            }
        }
    }

    pub async fn poll_outbox(&mut self) {
        if !self.room() {
            return;
        }
        let jobs = match self
            .external_pull
            .relay_poll(
                self.cfg.evm_chain_number,
                &self.node_id,
                self.digests.held(),
                WINDOW,
            )
            .await
        {
            Ok(j) => j,
            Err(e) => {
                warn!("relay_poll: {e:#}");
                return;
            }
        };
        for job in jobs {
            // NODE-LANE-0024: the lane is full; the rest stays queued, unclaimed
            if !self.room() {
                break;
            }
            // N2: digest đang bay ở đường khác ⇒ bỏ qua TRƯỚC claim (không claim, không báo, `attempt_count` giữ nguyên).
            if self.held(&job).await {
                continue;
            }
            match self
                .external_pull
                .relay_claim(&[job.id], &self.node_id)
                .await
            {
                Ok(ids) if ids.contains(&job.id) => {}
                Ok(_) => continue,
                Err(e) => {
                    warn!("relay_claim: {e:#}");
                    continue;
                }
            }
            self.claimed = Some((job.id, SentBefore::row(&job)));
            match self.guard.work(&job, self.cfg.fee_recipient) {
                Ok(w) => self.submit(w).await,
                Err(e) => {
                    let why = format!("bad payload: {e:#}");
                    let e = match e.downcast::<PolicyRefused>() {
                        Ok(p) => {
                            self.failover_mark = self.chain.failover_answers();
                            // past its deadline that is why it ends, as at the guard
                            match p.work.envelope_until < now() {
                                true => self.refused(&p.work, guard::EXPIRED.into()).await,
                                false => self.fail(&p.work, why).await,
                            }
                            continue;
                        }
                        Err(e) => e,
                    };
                    let (state, why) = unread_work(&SentBefore::row(&job), &e, why);
                    let _ = self.report(job.id, state, None, None, Some(why)).await;
                }
            }
        }
    }
}

pub async fn run(mut s: Submitter, poll: Duration) {
    loop {
        s.round().await;
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use crate::abi::UASig;
    use alloy::consensus::{Transaction as _, TxEnvelope};
    use alloy::eips::eip2718::Decodable2718;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::{SolCall, SolValue};
    use serde_json::{json, Value};

    use super::*;
    use crate::abi::{IToken, MetaTransfer, UAMetaTransfer};
    use crate::adapter::tests::{fake_external_pull, Fake, Shared};

    /// Of a job never sent: whether it was changes only what a contract that answers no reading of its nonce ends in.
    async fn revert_verdict(chain: &Chain, w: &Work, reason: String) -> guard::Verdict {
        guard::revert_verdict(chain, w, reason, Some(&SentBefore::No)).await
    }

    /// Proposed NODE-JOB-0025: a service pull's `UAMetaTransactionExecuted` names the service as relayer (it called the token);
    /// any other meta-transaction is ours only from this lane.
    #[test]
    fn a_service_pull_lands_with_the_service_as_relayer() {
        let (tok, svc, lane, other) = (
            Address::repeat_byte(0x70),
            Address::repeat_byte(0x5e),
            Address::repeat_byte(1),
            Address::repeat_byte(2),
        );
        let m = MetaRef {
            token: tok,
            from: B256::ZERO,
            batch: U256::ZERO,
            nonce: U256::ZERO,
            digest: None,
            ua: true,
            addr_nonce: false,
            gov_target: None,
        };
        assert!(ours(&m, svc, svc, lane), "the service relayed it");
        assert!(ours(&m, svc, lane, lane));
        assert!(!ours(&m, svc, other, lane), "another contract");
        assert!(!ours(&m, tok, svc, lane), "a token job: the lane only");
    }

    const D: &str = "0x7777777777777777777777777777777777777777777777777777777777777777";
    /// The fake chain's `chain_uid`: pinned in the config (the fake serves no block 0) and answered by `chainUid()`.
    const UID: u64 = 0x24;
    const TOKEN: Address = Address::repeat_byte(0xcd);

    /// Chain EVM giả qua JSON-RPC thật (alloy nói chuyện với nó như với node thật).
    #[derive(Default)]
    struct Evm {
        /// Mô phỏng `mtxExecuteTransfer`: `None` ok, `"revert"`, `"transport"`.
        sim: Option<&'static str>,
        /// `mtxNonce(bytes32, batch)`, the token's one view on ids (ua-mtx-merge): `None` ⇒ lỗi RPC. The address view
        /// `mtxNonce(address, batch)` is `SmartKeyAccount`'s: a token answers it with a revert here.
        mtx_nonce: Option<u64>,
        /// The contract has no `mtxNonce`.
        no_nonce: bool,
        /// The pending state's `mtxNonce` is used: a transaction in the pool holds it.
        pool_used: bool,
        /// `mtxNonce` asked at a block, answered or not.
        nonce_reads: usize,
        /// From this read on (the first is 1; 0: never) the nonce is used: another relayer landed the op.
        used_from_read: usize,
        /// The digest and relayer of the `UAMetaTransactionExecuted` that used nonce 0 of any subject.
        executed: Option<(B256, Address)>,
        /// The own timestamp of the head (block 0x10), as an expiry read sees it (NODE-LANE-0009); `None`: [`now`].
        head_time: Option<u64>,
        /// A state read by block hash is refused (EIP-1898 not served).
        no_pinned_reads: bool,
        /// Số tx của lane đã vào khối (`latest` = `pending`).
        count: u64,
        receipts: HashMap<B256, bool>,
        /// This receipt appears only when the lane's nonce is read (mined between the two reads, RC-3).
        mined_at_nonce: Option<(B256, bool)>,
        /// (hash, to, input) mỗi lần `eth_sendRawTransaction`.
        sent: Vec<(B256, Address, Bytes)>,
        /// Every method asked, in order.
        calls: Vec<String>,
        /// The gas limit of each sent tx.
        gas: Vec<u64>,
        /// `chainUid()` answers this instead of `UID` (a contract of another chain).
        uid: Option<u64>,
        /// `eth_getCode` of every address is non-empty (a contract signer).
        contract_signer: bool,
        /// `mtxSettle` settles everything only from this much gas (below: one `ok` false, an empty `MatchFailed`).
        settle_from: u64,
        /// `chainUid()`: `"revert"` (no such function) or `"transport"`.
        uid_err: Option<&'static str>,
        /// `eth_estimateGas` answers this (default 0x30000).
        estimate: Option<u64>,
        /// Only this address has code (`contract_signer` = every address).
        code_only: Option<Address>,
        /// This address's code is an EIP-7702 designator `0xef0100 ‖ 0x55…55` (an EOA, not a contract signer).
        designator: Option<Address>,
        /// Block 0 is the recorded Hedera testnet block, whose derived word is not the pinned `UID` (default: no block 0, the
        /// checkpoint block; plan 2026-12-02-chain-uid-derived T4).
        genesis: bool,
        /// Fable recheck 4 R4-1: a failover endpoint of the chain: `eth_chainId` 31337, no block 0, the checkpoint block.
        failover: bool,
        /// The fake's `eth_chainId` when not 31337 (Hedera's 296); every fake answers it (scaas-rpc T13 point 6).
        failover_id: Option<u64>,
        /// Fable recheck 6 R6-2: `eth_getTransactionByHash` fails (a transport error).
        tx_err: bool,
        /// Fable recheck 4 R4-2: `classReleaseOf` answers a published release, deprecated; or none (implementation 0).
        release_deprecated: bool,
        release_unknown: bool,
        /// `latest`'s `gasLimit` (default 200,000,000, the SCaaS testnet's target).
        block_gas: Option<u64>,
        /// `latest` has no `blockAccessListHash`: a chain before Amsterdam (Osaka, an L2, anvil).
        osaka: bool,
        /// `eth_getBlockByNumber latest` fails (a transport error).
        block_err: bool,
        /// `eth_getTransactionByHash` answers a transaction with this gas limit (`None`: unknown, `null`).
        tx_gas: Option<u64>,
        /// `registry()` answers 0: the token's UA ledger is off.
        ua_off: bool,
        /// `auditorState()` (set-auditor, closing review C2): `(status, pending, proposer)`; `None`: it reverts.
        auditor_state: Option<(u8, B256, B256)>,
        /// The `maxFeePerGas` of each sent tx.
        fees: Vec<u128>,
        /// `GasPriceOracle.getL1Fee` answers this (`None`: it reverts, no oracle).
        l1_fee: Option<u64>,
        /// `eth_getTransactionByHash` also answers this `maxFeePerGas`.
        tx_max_fee: Option<u128>,
        /// Group 3g: `pqzKeyLatest(ua)` of every UA (current is version 0, key `PQZ_KEY0`; `pqzKeyAt` answers `PQZ_KEY1`).
        pqz_latest: u64,
        /// `PQZ_KEY1`'s code is one byte longer than `PQZ_KEY0`'s (a version of another set's length).
        pqz_other_len: bool,
        /// `eth_getLogs` for `UAPqzKeyCurrent` answers one log (a party rotated).
        pqz_rotated: bool,
        /// Group 3f: `pqzVerifyConfig()` answers `(mode, verifier, epoch)`; `None`: it reverts (a token without the view).
        pqz_cfg: Option<(u8, B256, u32)>,
        /// Fable E N-6: the token's `eip712Domain().name` (default: the first job's kind through `outcomes`, else `SCaaS MetaToken`).
        domain: Option<&'static str>,
        /// Group 3f: the input of every `eth_call` to a PQZ view (`pqzVerifyConfig`, `proofSystemId`, `envelopeBinding`, the
        /// statement views), in order.
        views: Vec<Vec<u8>>,
        /// Every address whose code was asked (`eth_getCode`).
        code_asked: Vec<Address>,
        /// Group 3h: `proofStore()` answers this (0 `NONE`, 1 `LOG`); `None`: it reverts (a release before 3h).
        proof_store: Option<u8>,
        /// Round 3t: `pqzVerifyConfig().verifierFee`.
        pqz_vf: u64,
        /// Round 3t: `eth_getLogs` for `VerifierFeeSet` answers one log (the token's fee changed).
        fee_set: bool,
        /// Fable 3r3s3t P3-4: that log is a cancel `VerifierFeeSet(2, 2)` (no move).
        fee_cancel: bool,
        /// `eth_getLogs` answers a transport error.
        logs_down: bool,
        /// The statement views answer 288 bytes whose word 256 (the fee word) is this; `None`: `STATEMENT` (word 256 = 0).
        stmt_fee: Option<u64>,
        /// The statement views revert (the token refuses the op).
        stmt_revert: bool,
        /// NODE-JOB-0028: `pqzVerifyConfig()`'s `pqzOwnKey` and `pqzOpening` (the key class, CTR-PQZ-0037).
        pqz_own_key: bool,
        pqz_opening: bool,
        /// NODE-JOB-0028: `pqzScopedKeyOf` answers no record (the auditor has no key of the token's scope).
        scoped_none: bool,
        /// The scopes `pqzScopedKeyOf` / `pqzScopedKeyLatest` / `pqzScopedKeyAt` were asked for, in order.
        scopes_asked: Vec<Address>,
        /// NODE-JOB-0029: a registry whose ML-DSA verifiers have no precompile, with these cache parts stored (`expandedKeyOf`):
        /// `register` reverts `UAKeyNotCached` until its kind's parts are all stored. `None`: the precompile path (no cache).
        ek: Option<[bool; 3]>,
        /// `cacheExpandedKey` reverts (the chain refuses the part).
        ek_refuse: bool,
        /// CTR-UA-0065: `cacheExpandedKey` reverts `UAKeyCache(kind)` (the holding generation's verifier has a precompile).
        ek_uncacheable: bool,
        /// CTR-UA-0065: `holderOf(ua)` answers `(holder, 0x0131, 0)` (`None`: it reverts).
        holder: Option<Address>,
        /// `eth_feeHistory` fails (a transport error): no fee, nothing signed.
        fees_down: bool,
        /// `eth_getTransactionCount` at `latest` (default `count`: nothing in the mempool).
        latest: Option<u64>,
        /// T21 L80: `eth_sendRawTransaction` fails (a transport error; nothing recorded).
        send_down: bool,
        /// Plan T8 (C37 at the submit level): a `PqChat` tree commit's state, as each sent transaction lands it at once
        /// (`None`: no tree views).
        tree: Option<FakeTree>,
        /// PWR-0014: an `OpenFactory` with one underlying's public wraps (`None`: no such factory).
        pw: Option<FakePw>,
        /// pqz-tax F2: the word a view answers, by selector (`shieldScale()`, `confidentialFee()`).
        words: HashMap<[u8; 4], U256>,
        /// pqz-tax F3: the simulation reverts with this data.
        sim_err: Option<Vec<u8>>,
        /// `mtxNonce(bytes32, batch)` of these contracts, before `mtx_nonce`; `None`: the contract has none (`TARGET`: nor a domain).
        nonce_at: HashMap<Address, Option<u64>>,
        /// What the endpoint says to a call of `TARGET`'s `eip712Domain()`.
        target_domain: Option<&'static str>,
        /// The whole answer of the view with this selector; `None`: it reverts.
        record: Option<([u8; 4], Option<Vec<u8>>)>,
        /// zether-tax Z23: the view of this selector does not answer (`revert`, `empty`, or a transport error).
        view_err: Option<([u8; 4], &'static str)>,
    }

    /// PWR-0014 (public wraps plan A7): `OpenFactory`'s public wraps of one underlying and kind at `factory`, as the lane reads,
    /// simulates and sends them: a call makes one wrap per `reserve` gas of its limit, in the order d = 0, 2, 6.
    struct FakePw {
        factory: Address,
        underlying: [u8; 20],
        kind: scaas_ua::factory::WrapKind,
        reserve: u64,
        /// The places that can exist (2 decimals: d = 6 cannot).
        possible: [bool; 3],
        made: [bool; 3],
        /// `publicWraps` answers another address at the kind's first place.
        wrong: bool,
        /// A read at `latest` (not pinned to a block) answers the state before any creation: a node one block behind.
        behind: bool,
        /// After this many `publicWraps` reads another sender makes every possible place.
        another_after: Option<usize>,
        reads: usize,
        /// Once this many sends were made, the simulation reverts with these bytes.
        refuse: Option<(usize, Vec<u8>)>,
        /// The next send makes nothing (it reverts: the test's receipt says so); `race`: another sender makes every place first.
        dud: bool,
        race: bool,
        sends: usize,
        /// The gas limit of each simulation.
        sims: Vec<u64>,
        /// A successful simulation returns two words, not three addresses (one endpoint's malformed answer).
        malformed: bool,
    }

    impl FakePw {
        fn new(reserve: u64) -> Self {
            Self {
                factory: PW_FACTORY,
                underlying: PW_UNDERLYING,
                kind: scaas_ua::factory::WrapKind::Zether,
                reserve,
                possible: [true; 3],
                made: [false; 3],
                wrong: false,
                behind: false,
                another_after: None,
                reads: 0,
                refuse: None,
                dud: false,
                race: false,
                sends: 0,
                sims: vec![],
                malformed: false,
            }
        }

        /// PWR-0004's address of place `i` (d = 0, 2, 6).
        fn at(&self, i: usize) -> Address {
            let a = scaas_ua::factory::public_wrap_address(
                &self.factory.0 .0,
                &self.underlying,
                self.kind,
                [0, 2, 6][i],
            );
            Address::from(a.unwrap())
        }

        fn places(&self, made: [bool; 3]) -> [Address; 3] {
            [0, 1, 2].map(|i| if made[i] { self.at(i) } else { Address::ZERO })
        }

        fn missing(&self) -> Vec<usize> {
            (0..3)
                .filter(|i| self.possible[*i] && !self.made[*i])
                .collect()
        }

        /// A `createPublicWraps` at `gas` (a send, or what a simulation would make).
        fn make(&self, gas: u64) -> [bool; 3] {
            let mut made = self.made;
            for i in self
                .missing()
                .into_iter()
                .take((gas / self.reserve) as usize)
            {
                made[i] = true;
            }
            made
        }
    }

    /// The fake factory's answer to an `eth_call` (`publicWraps`, or the simulated `createPublicWraps`).
    fn pw_call(f: &mut FakePw, p: &Value) -> Result<Value, Value> {
        use crate::abi::IOpenFactoryPublicWraps as E;
        use alloy::sol_types::{SolCall, SolError};
        let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
        let input = alloy::hex::decode(&input[2..]).unwrap();
        let hex = |b: Vec<u8>| json!(format!("0x{}", alloy::hex::encode(b)));
        let revert = |b: Vec<u8>| {
            Err(err(
                3,
                "execution reverted",
                Some(format!("0x{}", alloy::hex::encode(b))),
            ))
        };
        if input[..4] == crate::abi::IOpenFactory::publicWrapsCall::SELECTOR {
            f.reads += 1;
            let made = if f.behind && !p[1].is_object() {
                [false; 3]
            } else {
                f.made
            };
            let mut words = [Address::ZERO; 6];
            let base = if f.kind == scaas_ua::factory::WrapKind::Zether {
                0
            } else {
                3
            };
            words[base..base + 3].copy_from_slice(&f.places(made));
            if f.wrong {
                words[base] = Address::repeat_byte(0xbd);
            }
            if f.another_after.is_some_and(|n| f.reads >= n) {
                f.made = f.possible;
            }
            return Ok(hex(words.abi_encode()));
        }
        let gas = u64::from_str_radix(p[0]["gas"].as_str().unwrap().trim_start_matches("0x"), 16)
            .unwrap();
        f.sims.push(gas);
        if let Some((_, b)) = f.refuse.clone().filter(|(n, _)| f.sends >= *n) {
            return revert(b);
        }
        if f.missing().is_empty() {
            return revert(E::PublicWrapsComplete {}.abi_encode());
        }
        if gas < f.reserve {
            return revert(
                E::PublicWrapGasLow {
                    reserve: U256::from(f.reserve),
                }
                .abi_encode(),
            );
        }
        if f.malformed {
            return Ok(hex([0u8; 64].to_vec()));
        }
        Ok(hex(f.places(f.make(gas)).abi_encode()))
    }

    /// What of one tree commit is in the fake's state (every block the same: `latest` = final), and every tree transaction
    /// sent as `(entry, ciphertexts and wraps it carries)`.
    #[derive(Default)]
    struct FakeTree {
        /// The whole commit (any ciphertext in it) estimates above 2^24: it does not fit one transaction.
        whole_over: bool,
        record: bool,
        /// the list's pages landed (ARCH-POS-0033)
        pages: usize,
        keys: bool,
        cts: Vec<bool>,
        wraps: Vec<bool>,
        sent: Vec<(String, usize)>,
        /// the stored record's `treeHash` and `ctListHash` (the job's, A-7)
        signed: (B256, B256),
        /// A-1: another sender lands each list page just before the node's own `addPathList` of it is estimated (that
        /// estimate reverts `PqChatPathList`, as the contract answers a page twice)
        race_list: bool,
        /// R2-D-4: another sender lands the record just before the node's record-with-list estimate (that estimate reverts
        /// `PqChatNonceUsed`, as the contract answers the same record again)
        race_record: bool,
    }

    /// A `PqChat` write's entry and named args, as the node's rows read the calldata.
    fn tree_args(input: &[u8]) -> Option<(String, Value)> {
        let op = crate::typed::call_op("pqchat", TOKEN, input, "0").ok()?;
        Some((op["entry"].as_str()?.to_string(), op["args"].clone()))
    }

    /// The fake's answer to a tree view (`None`: not one).
    fn tree_view(t: &FakeTree, input: &[u8]) -> Option<Result<Value, Value>> {
        use crate::abi::IPqChatTree as T;
        use alloy::sol_types::SolCall;
        let sel = input.get(..4)?;
        let hex = |b: Vec<u8>| Ok(json!(format!("0x{}", alloy::hex::encode(b))));
        let idx = |i: usize| {
            input
                .get(36..68)
                .map_or(0, |w| U256::from_be_slice(w).to::<usize>())
                == i
        };
        let at = |v: &[bool]| (0..v.len()).any(|i| idx(i) && v[i]);
        let revert = || Err(err(3, "execution reverted", Some("0x".into())));
        Some(if sel == T::commitOfCall::SELECTOR {
            if !t.record {
                return Some(revert());
            }
            hex(T::commitOfCall::abi_encode_returns(&T::commitOfReturn {
                c: crate::abi::PqChatCommit {
                    sessionId: B256::ZERO,
                    author: B256::ZERO,
                    nonce: 0,
                    epoch: 0,
                    parentEpochId: B256::ZERO,
                    treeId: B256::ZERO,
                    parentTreeHash: B256::ZERO,
                    leaf: 0,
                    keyId: 0,
                    leaves: 0,
                    admins: vec![],
                    removes: vec![],
                    adds: vec![],
                    wrapHashes: vec![],
                    nodeKeyHashes: vec![],
                    ctCount: 0,
                    ctListHash: t.signed.1,
                    treeHash: t.signed.0,
                    sealedInfo: Bytes::new(),
                    pathless: false,
                    confirmTag: B256::ZERO,
                },
                sigHash: B256::ZERO,
            }))
        } else if sel == T::pathListOfCall::SELECTOR {
            // the landed pages, concatenated
            let n = (t.pages * crate::typed::PATH_PAGE).min(t.cts.len());
            hex(T::pathListOfCall::abi_encode_returns(
                &T::pathListOfReturn {
                    ctTargets: vec![0; n],
                    ctHashes: vec![B256::ZERO; n],
                },
            ))
        } else if sel == T::pathKeysCall::SELECTOR {
            hex(T::pathKeysCall::abi_encode_returns(&if t.keys {
                vec![Bytes::from(vec![1u8])]
            } else {
                vec![]
            }))
        } else if sel == T::pathCtAtCall::SELECTOR {
            let mlkem = if at(&t.cts) { vec![1u8] } else { vec![] };
            hex(T::pathCtAtCall::abi_encode_returns(&crate::abi::PathCt {
                mlkemCt: mlkem.into(),
                x25519Eph: B256::ZERO,
                sealedSecret: Bytes::new(),
            }))
        } else if sel == T::wrapAtCall::SELECTOR {
            let mlkem = if at(&t.wraps) { vec![1u8] } else { vec![] };
            hex(T::wrapAtCall::abi_encode_returns(&crate::abi::Wrap {
                member: B256::ZERO,
                keyId: 0,
                mlkemCt: mlkem.into(),
                x25519Eph: B256::ZERO,
                sealedKey: Bytes::new(),
            }))
        } else {
            return None;
        })
    }

    /// A sent tree transaction lands in the fake's state at once.
    fn tree_land(t: &mut FakeTree, input: &[u8]) {
        let Some((entry, a)) = tree_args(input) else {
            return;
        };
        let n = |k: &str| a[k].as_array().map_or(0, Vec::len);
        let first = |k: &str| {
            a[k].as_u64()
                .map(|x| x as usize)
                .or_else(|| a[k].as_str().and_then(|x| x.parse().ok()))
                .unwrap_or(0)
        };
        match entry.as_str() {
            "commit" => {
                t.record = true;
                if n("cts") > 0 || n("wraps") > 0 {
                    (t.pages, t.keys) = (crate::tree_set::pages_of(t.cts.len()), true);
                    t.cts
                        .iter_mut()
                        .chain(t.wraps.iter_mut())
                        .for_each(|x| *x = true);
                }
            }
            "addPathList" => {
                assert_eq!(first("page"), t.pages, "a page in order: {a}");
                t.pages += 1
            }
            "addPathKeys" => t.keys = true,
            "addPath" => {
                (first("firstCt")..first("firstCt") + n("cts")).for_each(|i| t.cts[i] = true)
            }
            "addWraps" => {
                (first("first")..first("first") + n("wraps")).for_each(|i| t.wraps[i] = true)
            }
            _ => {}
        }
        t.sent.push((entry, n("cts") + n("wraps")));
    }
    /// Group 3f: what the fake token's views answer: its `proofSystemId()`, the relayed op's `envelopeBinding`, the statement.
    const PSID: B256 = B256::repeat_byte(0x9d);
    /// PTX-0021: its `proofSystemIdTax()`.
    const PSID_TAX: B256 = B256::repeat_byte(0x9e);
    /// `secondAuditorPsid()`.
    const PSID_SECOND: B256 = B256::repeat_byte(0x9f);
    const BINDING: B256 = B256::repeat_byte(0xb1);
    const STATEMENT: [u8; 40] = [0x5a; 40];
    /// The PQZ views of the fake token: `pqzVerifyConfig`, `proofSystemId`, `envelopeBinding`, the five statement views (the forge
    /// artifact's selectors, pinned in `pqz::tests::views_are_the_contracts`).
    // group 3h T59: the four statement views after `ownTag` (pqz.rs `views_are_the_contracts`)
    // pqz-tax C8: `taxStatement`, `proofSystemIdTax`
    const PQZ_VIEWS: [[u8; 4]; 13] = [
        [0xdc, 0x59, 0xc6, 0x6e],
        [0x1f, 0x3b, 0x28, 0xf2],
        [0x35, 0xad, 0x08, 0xaa],
        [0x42, 0x2d, 0x9e, 0xb6],
        [0xd7, 0x02, 0x29, 0xff],
        [0xda, 0x8c, 0x9e, 0xed],
        [0x8e, 0x4c, 0xcf, 0x2e],
        [0xfe, 0x15, 0x70, 0x8b],
        [0x08, 0xa5, 0x1b, 0x58],
        crate::abi::IPqzToken::proofSystemIdTaxCall::SELECTOR,
        // SAU-0030, SAU-0039: the two statements with a second auditor and their id
        [0x82, 0x71, 0xbd, 0xee],
        [0xbb, 0x62, 0xbb, 0x38],
        crate::abi::ISecondAuditor::secondAuditorPsidCall::SELECTOR,
    ];
    const PQZ_KEY0: Address = Address::repeat_byte(0xe0);
    const PQZ_KEY1: Address = Address::repeat_byte(0xe1);
    type Rpc = Arc<Mutex<Evm>>;

    fn err(code: i64, message: &str, data: Option<String>) -> Value {
        json!({"code": code, "message": message, "data": data})
    }

    async fn fake_evm(e: Evm) -> (String, Rpc) {
        use axum::extract::State;
        use axum::Json;
        async fn h(State(s): State<Rpc>, Json(r): Json<Value>) -> Json<Value> {
            let mut e = s.lock().unwrap();
            let p = &r["params"];
            let word = |v: U256| Value::String(format!("0x{}", alloy::hex::encode(v.abi_encode())));
            e.calls.push(r["method"].as_str().unwrap().to_string());
            let out: Result<Value, Value> = match r["method"].as_str().unwrap() {
                "eth_getTransactionCount" if e.mined_at_nonce.is_some() => {
                    let landed = e.mined_at_nonce.take();
                    e.receipts.extend(landed);
                    Ok(json!("0x1"))
                }
                "eth_getTransactionCount" if p[1] == "latest" => Ok(json!(format!("{:#x}", e.latest.unwrap_or(e.count)))),
                "eth_getTransactionCount" => Ok(json!(format!("{:#x}", e.count))),
                // Nethermind 2.2.0's estimate-stage answer for a call over 2^24 regular gas (at its 100 M RPC gas cap)
                "eth_estimateGas" if e.sim == Some("estimate_oog") => Err(err(-32000, "gas required exceeds allowance (100000000)", None)),
                "eth_estimateGas" if e.sim == Some("estimate_down") => Err(err(-32000, "upstream timeout", None)),
                "eth_estimateGas" if e.tree.as_ref().is_some_and(|t| t.race_list) && {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_args(&alloy::hex::decode(&input[2..]).unwrap()).is_some_and(|(en, a)| {
                        let page = a["page"].as_u64().or_else(|| a["page"].as_str()?.parse().ok());
                        en == "addPathList" && page == Some(e.tree.as_ref().unwrap().pages as u64)
                    })
                } => {
                    use alloy::sol_types::SolError;
                    if let Some(t) = e.tree.as_mut() {
                        t.pages += 1;
                    }
                    let data = crate::abi::IPqChatErrors::PqChatPathList { epochId: B256::ZERO }.abi_encode();
                    Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                }
                "eth_estimateGas" if e.tree.as_ref().is_some_and(|t| t.race_record && !t.record) && {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_args(&alloy::hex::decode(&input[2..]).unwrap()).is_some_and(|(en, a)| {
                        en == "commit"
                            && a["cts"].as_array().is_some_and(Vec::is_empty)
                            && a["ctTargets"].as_array().is_some_and(|c| !c.is_empty())
                    })
                } => {
                    use alloy::sol_types::SolError;
                    if let Some(t) = e.tree.as_mut() {
                        t.record = true;
                    }
                    let data = crate::abi::IPqChatErrors::PqChatNonceUsed { scope: B256::ZERO, nonce: 0 }.abi_encode();
                    Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                }
                // ARCH-POS-0033: `commit` takes its list inline as one page only (the contract's `PqChatPathList`)
                "eth_estimateGas" if e.tree.is_some() && {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_args(&alloy::hex::decode(&input[2..]).unwrap()).is_some_and(|(en, a)| {
                        en == "commit" && a["ctTargets"].as_array().is_some_and(|c| c.len() > crate::typed::PATH_PAGE)
                    })
                } => {
                    use alloy::sol_types::SolError;
                    let data = crate::abi::IPqChatErrors::PqChatPathList { epochId: B256::ZERO }.abi_encode();
                    Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                }
                "eth_estimateGas" if e.tree.as_ref().is_some_and(|t| t.whole_over) && {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_args(&alloy::hex::decode(&input[2..]).unwrap())
                        // a commit carrying any piece (a path-less set carries wraps only) is over; the record alone fits
                        .is_some_and(|(en, a)| {
                            en == "commit"
                                && ["cts", "wraps"].iter().any(|k| a[*k].as_array().is_some_and(|c| !c.is_empty()))
                        })
                } => Ok(json!(format!("{:#x}", 30_000_000u64))),
                "eth_estimateGas" => Ok(json!(format!("{:#x}", e.estimate.unwrap_or(0x30000)))),
                "eth_getTransactionByHash" if e.tx_err => Err(err(-32000, "upstream timeout", None)),
                "eth_getTransactionByHash" => Ok(e.tx_gas.map_or(Value::Null, |g| {
                    let mut t = json!({"gas": format!("{g:#x}")});
                    if let Some(f) = e.tx_max_fee {
                        t["maxFeePerGas"] = json!(format!("{f:#x}"));
                    }
                    t
                })),
                "eth_getBlockByNumber" if p[0] == "latest" && e.block_err => Err(err(-32000, "upstream timeout", None)),
                "eth_feeHistory" if e.fees_down => Err(err(-32000, "upstream timeout", None)),
                "eth_feeHistory" => Ok(json!({"oldestBlock": "0x1", "baseFeePerGas": ["0x3b9aca00", "0x3b9aca00"],
                    "gasUsedRatio": [0.5], "reward": [["0x3b9aca00"]]})),
                "eth_blockNumber" => Ok(json!("0x10")),
                "eth_getLogs" if e.logs_down => Err(err(-32000, "upstream timeout", None)),
                // the rotation filter asks `UAPqzKeyCurrent` and `UAPqzScopedKeyCurrent` (one topic-0 list); a log of the first
                "eth_getLogs" if e.pqz_rotated && p[0]["topics"][0].as_array().is_some_and(|t| t.contains(&json!(format!("{:#x}",
                    <crate::abi::IUARegistry::UAPqzKeyCurrent as alloy::sol_types::SolEvent>::SIGNATURE_HASH)))) => Ok(json!([{
                    // T26 B2-4 (fixture correction): a log the filter names, in the range asked, as a real node answers
                    "address": p[0]["address"].clone(), "topics": [format!("{:#x}",
                        <crate::abi::IUARegistry::UAPqzKeyCurrent as alloy::sol_types::SolEvent>::SIGNATURE_HASH),
                        topic_of(&p[0]["topics"][1], B256::repeat_byte(1)), topic_of(&p[0]["topics"][2], B256::from(U256::from(1)))],
                    "data": "0x", "blockNumber": p[0]["fromBlock"].clone(), "blockHash": format!("{:#x}", B256::repeat_byte(9)),
                    "transactionHash": format!("{:#x}", B256::repeat_byte(8)), "transactionIndex": "0x0", "logIndex": "0x0",
                    "removed": false}])),
                "eth_getLogs" if e.fee_set && p[0]["topics"][0] == json!(format!("{:#x}",
                    <crate::abi::IPqzToken::VerifierFeeSet as alloy::sol_types::SolEvent>::SIGNATURE_HASH)) => Ok(json!([{
                    "address": p[0]["address"].clone(), "topics": [p[0]["topics"][0].clone()],
                    "data": format!("0x{}", alloy::hex::encode((if e.fee_cancel { 2u64 } else { 3u64 }, 2u64).abi_encode())), "blockNumber": "0x9",
                    "blockHash": format!("{:#x}", B256::repeat_byte(9)), "transactionHash": format!("{:#x}", B256::repeat_byte(8)),
                    "transactionIndex": "0x0", "logIndex": "0x0", "removed": false}])),
                "eth_getLogs" if e.executed.is_some() && p[0]["topics"][0].to_string().contains(&format!("{:#x}",
                    <crate::abi::IUALedger::UAMetaTransactionExecuted as alloy::sol_types::SolEvent>::SIGNATURE_HASH)) => {
                    let (digest, relayer) = e.executed.unwrap();
                    Ok(json!([{
                        "address": p[0]["address"].clone(), "topics": [format!("{:#x}",
                            <crate::abi::IUALedger::UAMetaTransactionExecuted as alloy::sol_types::SolEvent>::SIGNATURE_HASH),
                            topic_of(&p[0]["topics"][1], B256::ZERO), format!("{:#x}", relayer.into_word()), topic_of(&p[0]["topics"][3], B256::ZERO)],
                        "data": format!("0x{}", alloy::hex::encode((U256::ZERO, digest, Address::ZERO, U256::ZERO).abi_encode())),
                        "blockNumber": "0x9", "blockHash": format!("{:#x}", B256::repeat_byte(9)), "transactionHash": format!("{:#x}", B256::repeat_byte(8)),
                        "transactionIndex": "0x0", "logIndex": "0x0", "removed": false}]))
                }
                "eth_getLogs" => Ok(json!([])),
                "eth_getBalance" => Ok(json!("0xde0b6b3a7640000")),
                "eth_getBlockByNumber" if p[0] == "latest" => {
                    let mut b = json!({"number": "0x10", "gasLimit": format!("{:#x}", e.block_gas.unwrap_or(200_000_000))});
                    if !e.osaka {
                        b["blockAccessListHash"] = json!(format!("{:#x}", B256::repeat_byte(0xba)));
                    }
                    Ok(b)
                }
                // NODE-LANE-0009 (fixture addition): a pinned read's head by number and by its hash, with its own timestamp
                "eth_getBlockByNumber" | "eth_getBlockByHash" if p[0] == "0x10" || p[0].as_str().is_some_and(|h| h.len() == 66) => {
                    let mut b = serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json")).unwrap()["block"].clone();
                    b["number"] = json!("0x10");
                    b["timestamp"] = json!(format!("{:#x}", e.head_time.unwrap_or_else(now)));
                    Ok(b)
                }
                // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: every fake answers its `eth_chainId`
                "eth_chainId" => Ok(json!(format!("{:#x}", e.failover_id.unwrap_or(31337)))),
                // plan 2026-12-02-chain-uid-derived T4 (vector-pinned): the pinned `UID` is a fixed word, which no block 0
                // derives: no block 0, the checkpoint block the endpoints name (`pinned_chain`)
                "eth_getBlockByNumber" if (e.failover || !e.genesis) && crate::chain::tests::checkpoint_answer(&r).is_some() => {
                    Ok(crate::chain::tests::checkpoint_answer(&r).unwrap())
                }
                "eth_getBlockByNumber" if e.genesis => {
                    Ok(serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json")).unwrap()["block"].clone())
                }
                // plan T8: the tree test's reads at the final block name it, then read its header (one block, `latest` = final);
                // PWR-0014: the public-wraps simulation's pinned read likewise
                "eth_getBlockByNumber" if e.tree.is_some() || e.pw.is_some() => {
                    let mut b = serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json")).unwrap()["block"].clone();
                    b["number"] = json!("0x10");
                    Ok(b)
                }
                "eth_getBlockByNumber" => Ok(Value::Null),
                "eth_getCode" => {
                    let a: Address = p[0].as_str().unwrap().parse().unwrap();
                    e.code_asked.push(a);
                    Ok(json!(if a == PQZ_KEY0 || a == PQZ_KEY1 { format!("0x00{}", "42".repeat(4 + usize::from(e.pqz_other_len && a == PQZ_KEY1))) }
                             else if e.designator == Some(a) { format!("0xef0100{}", "55".repeat(20)) }
                             else if e.contract_signer || e.code_only == Some(a) { "0x6001".into() } else { "0x".into() }))
                }
                "eth_call" if e.pw.as_ref().is_some_and(|f| p[0]["to"].as_str().and_then(|t| t.parse::<Address>().ok()) == Some(f.factory)) => {
                    pw_call(e.pw.as_mut().unwrap(), p)
                }
                "eth_call" if e.tree.as_ref().is_some_and(|t| {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_view(t, &alloy::hex::decode(&input[2..]).unwrap()).is_some()
                }) => {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    tree_view(e.tree.as_ref().unwrap(), &alloy::hex::decode(&input[2..]).unwrap()).unwrap()
                }
                "eth_call" => {
                    let input = p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap();
                    let sel = alloy::hex::decode(&input[2..10]).unwrap();
                    let nonce = sel == crate::abi::IMtxIds::mtxNonceCall::SELECTOR;
                    let pending = nonce && p[1] == "pending";
                    e.nonce_reads += usize::from(nonce && !pending);
                    let to = p[0]["to"].as_str().and_then(|t| t.parse::<Address>().ok());
                    let at = to.and_then(|a| e.nonce_at.get(&a).copied());
                    if pending && e.pool_used {
                        Ok(word(U256::from(1)))
                    } else if e.no_pinned_reads && p[1].is_object() {
                        Err(json!({"code": -32602, "message": "Unknown parameter 'requireCanonical'"}))
                    } else if let Some((_, how)) = e.view_err.filter(|(v, _)| sel == *v) {
                        match how {
                            "revert" => Err(err(3, "execution reverted", Some("0x".into()))),
                            "empty" => Ok(json!("0x")),
                            _ => Err(err(-32000, "upstream timeout", None)),
                        }
                    } else if let Some((_, answer)) = e.record.as_ref().filter(|r| sel == r.0) {
                        match answer {
                            Some(b) => Ok(json!(format!("0x{}", alloy::hex::encode(b)))),
                            None => Err(err(3, "execution reverted", Some("0x".into()))),
                        }
                    } else if let Some(n) = at
                        .filter(|_| sel == crate::abi::IMtxIds::mtxNonceCall::SELECTOR)
                    {
                        n.map(|n| word(U256::from(n))).ok_or_else(|| err(3, "execution reverted", Some("0x".into())))
                    } else if sel == IToken::kindCall::SELECTOR && !e.words.contains_key(&sel[..]) {
                        // a regulated token of the family its domain names
                        Ok(word(U256::from(if e.domain == Some("SCaaS ZetherToken") { 10 } else { 12 })))
                    } else if let Some(v) = e.words.get(&sel[..]) {
                        Ok(word(*v))
                    } else if [crate::abi::IPqzToken::pqzProofCarryCall::SELECTOR, crate::abi::ISecondAuditor::secondAuditorBothMaxPayeesCall::SELECTOR]
                        .contains(&<[u8; 4]>::try_from(&sel[..]).unwrap())
                    {
                        // CTR-PQZ-0082, SAU-0022: a token without the view, unless `words` answers it
                        Err(err(3, "execution reverted", Some("0x".into())))
                    } else if sel == IToken::mtxSelectorsCall::SELECTOR {
                        // the published allowlist: cancelNonce, ABSOLUTE
                        let out = IToken::mtxSelectorsCall::abi_encode_returns(&IToken::mtxSelectorsReturn {
                            selectors: vec![alloy::primitives::FixedBytes::<4>::from([0xcf, 0xdd, 0x7a, 0xea])],
                            feeClass: vec![1],
                            amountArg: vec![0],
                        });
                        Ok(json!(format!("0x{}", alloy::hex::encode(out))))
                    } else if sel == IToken::supportedModesCall::SELECTOR {
                        Ok(word(U256::from(0xF3)))
                    } else if let Some(why) = e.target_domain.filter(|_| to == Some(TARGET) && sel == IToken::eip712DomainCall::SELECTOR) {
                        Err(err(-32000, why, None))
                    } else if sel == IToken::eip712DomainCall::SELECTOR && to == Some(TARGET) && at == Some(None) {
                        Err(err(3, "execution reverted", Some("0x".into())))
                    } else if sel == IToken::eip712DomainCall::SELECTOR {
                        let name = e.domain.unwrap_or("SCaaS MetaToken");
                        Ok(json!(format!("0x{}", alloy::hex::encode(IToken::eip712DomainCall::abi_encode_returns(&IToken::eip712DomainReturn {
                            fields: alloy::primitives::FixedBytes([0x1f]), name: name.into(), version: "1".into(), chainId: U256::from(22779),
                            verifyingContract: TOKEN, salt: B256::ZERO, extensions: vec![] })))))
                    } else if sel == crate::abi::IOpenFactory::classReleaseOfCall::SELECTOR {
                        use crate::abi::IOpenFactory as F;
                        Ok(json!(format!("0x{}", alloy::hex::encode(F::classReleaseOfCall::abi_encode_returns(&F::ClassRelease {
                            implementation: if e.release_unknown { Address::ZERO } else { Address::repeat_byte(0x1e) }, envVersion: 1, envHash: B256::ZERO, usableFrom: 0,
                            deprecated: e.release_deprecated, initSelector: Default::default(), interfaceId: Default::default() })))))
                    } else if sel == crate::abi::IAuditorSetter::auditorStateCall::SELECTOR {
                        use crate::abi::IAuditorSetter as S;
                        match e.auditor_state {
                            Some((status, pending, proposer)) => Ok(json!(format!("0x{}", alloy::hex::encode(S::auditorStateCall::abi_encode_returns(
                                &S::auditorStateReturn { epoch: 0, pending, eta: 1, proposer, status })))))
                            ,
                            None => Err(err(3, "execution reverted", Some("0x".into()))),
                        }
                    } else if sel == IToken::chainUidCall::SELECTOR {
                        match e.uid_err {
                            Some("revert") => Err(err(3, "execution reverted", Some("0x".into()))),
                            Some(_) => Err(err(-32000, "upstream timeout", None)),
                            None => Ok(word(U256::from(e.uid.unwrap_or(UID)))),
                        }
                    } else if sel == guard::SEL_MTX_SETTLE {
                        let gas = p[0]["gas"].as_str().map_or(u64::MAX, |g| u64::from_str_radix(&g[2..], 16).unwrap());
                        let ok = vec![true, gas >= e.settle_from];
                        Ok(json!(format!("0x{}", alloy::hex::encode(<Vec<bool> as SolValue>::abi_encode(&ok)))))
                    } else if sel == crate::abi::IGasPriceOracle::getL1FeeCall::SELECTOR {
                        assert_eq!(p[0]["to"].as_str().map(str::to_lowercase), Some(format!("{:#x}", guard::GAS_PRICE_ORACLE)));
                        e.l1_fee.map(|f| word(U256::from(f))).ok_or_else(|| err(3, "execution reverted", Some("0x".into())))
                    } else if sel == crate::abi::IUARegistry::pqzScopedKeyOfCall::SELECTOR {
                        let c = <crate::abi::IUARegistry::pqzScopedKeyOfCall as alloy::sol_types::SolCall>::abi_decode(
                            &alloy::hex::decode(&input[2..]).unwrap()).unwrap();
                        e.scopes_asked.push(c.scope);
                        let ptr = if e.scoped_none { Address::ZERO } else { PQZ_KEY0 };
                        Ok(json!(format!("0x{}", alloy::hex::encode(crate::abi::IUARegistry::pqzScopedKeyOfCall::abi_encode_returns(
                            &crate::abi::IUARegistry::pqzScopedKeyOfReturn { version: 0, ptr, pqzPopHash: B256::ZERO, proven: true })))))
                    } else if sel == crate::abi::IUARegistry::pqzScopedKeyLatestCall::SELECTOR {
                        let c = <crate::abi::IUARegistry::pqzScopedKeyLatestCall as alloy::sol_types::SolCall>::abi_decode(
                            &alloy::hex::decode(&input[2..]).unwrap()).unwrap();
                        e.scopes_asked.push(c.scope);
                        Ok(word(U256::from(e.pqz_latest)))
                    } else if sel == crate::abi::IUARegistry::pqzScopedKeyAtCall::SELECTOR {
                        Ok(json!(format!("0x{}", alloy::hex::encode(crate::abi::IUARegistry::pqzScopedKeyAtCall::abi_encode_returns(
                            &crate::abi::IUARegistry::pqzScopedKeyAtReturn { ptr: PQZ_KEY1, pqzPopHash: B256::ZERO, proven: false })))))
                    } else if sel == crate::abi::IUARegistry::pqzKeyOfCall::SELECTOR {
                        Ok(json!(format!("0x{}", alloy::hex::encode(crate::abi::IUARegistry::pqzKeyOfCall::abi_encode_returns(
                            &crate::abi::IUARegistry::pqzKeyOfReturn { version: 0, ptr: PQZ_KEY0, pqzPopHash: B256::ZERO, proven: true })))))
                    } else if sel == crate::abi::IUARegistry::pqzKeyLatestCall::SELECTOR {
                        Ok(word(U256::from(e.pqz_latest)))
                    } else if sel == crate::abi::IUARegistry::pqzKeyAtCall::SELECTOR {
                        Ok(json!(format!("0x{}", alloy::hex::encode(crate::abi::IUARegistry::pqzKeyAtCall::abi_encode_returns(
                            &crate::abi::IUARegistry::pqzKeyAtReturn { ptr: PQZ_KEY1, pqzPopHash: B256::ZERO, proven: false })))))
                    } else if PQZ_VIEWS.contains(&<[u8; 4]>::try_from(&sel[..]).unwrap()) {
                        // group 3f: the views a PQZ debit's verdict is rebuilt from
                        let input = alloy::hex::decode(&input[2..]).unwrap();
                        e.views.push(input.clone());
                        let s4: [u8; 4] = sel[..].try_into().unwrap();
                        if s4 == crate::abi::IPqzToken::pqzVerifyConfigCall::SELECTOR {
                            match e.pqz_cfg {
                                None => Err(err(3, "execution reverted", Some("0x".into()))),
                                Some((mode, verifier, epoch)) => Ok(json!(format!("0x{}", alloy::hex::encode(
                                    crate::abi::IPqzToken::pqzVerifyConfigCall::abi_encode_returns(&crate::abi::IPqzToken::PqzVerifyConfig {
                                        pqzVerifyMode: mode, verifier, fixed_: false, pqzVerifierEpoch: epoch, pending: B256::ZERO, eta: 0,
                                        noticePeriod: 0, verifierFee: e.pqz_vf, verifierFeeMax: 0, verifierFeePending: 0, verifierFeeEta: 0,
                                        pqzOwnKey: e.pqz_own_key, pqzOpening: e.pqz_opening }))))),
                            }
                        } else if s4 == crate::abi::IPqzToken::proofSystemIdCall::SELECTOR {
                            Ok(json!(format!("{PSID:#x}")))
                        } else if s4 == crate::abi::IPqzToken::proofSystemIdTaxCall::SELECTOR {
                            Ok(json!(format!("{PSID_TAX:#x}")))
                        } else if s4 == crate::abi::ISecondAuditor::secondAuditorPsidCall::SELECTOR {
                            Ok(json!(format!("{PSID_SECOND:#x}")))
                        } else if s4 == crate::abi::IPqzToken::envelopeBindingCall::SELECTOR {
                            Ok(json!(format!("{BINDING:#x}")))
                        } else if e.stmt_revert {
                            Err(err(3, "execution reverted", Some("0x".into())))
                        } else {
                            let st = match e.stmt_fee {
                                None => STATEMENT.to_vec(),
                                Some(f) => [&STATEMENT[..], &[0u8; 216], &U256::from(f).to_be_bytes::<32>()].concat(),
                            };
                            Ok(json!(format!("0x{}", alloy::hex::encode(Bytes::from(st).abi_encode()))))
                        }
                    } else if sel == crate::abi::IPqzToken::proofStoreCall::SELECTOR {
                        e.proof_store.map(|m| word(U256::from(m))).ok_or_else(|| err(3, "execution reverted", Some("0x".into())))
                    } else if sel == crate::abi::IPqzToken::auditorUACall::SELECTOR {
                        Ok(json!(format!("{:#x}", B256::repeat_byte(0xa7))))
                    } else if sel == crate::abi::IUARegistry::paymentKemFamiliesCall::SELECTOR {
                        Ok(word(U256::from(6))) // families 1 and 2 (`UAKinds.PAYMENT_KEM_FAMILIES`)
                    } else if sel == crate::abi::IUARegistry::uaOfCall::SELECTOR {
                        Ok(json!(format!("{:#x}", B256::repeat_byte(0xaa))))
                    } else if sel == crate::abi::IUARegistry::expandedKeyOfCall::SELECTOR {
                        let ek = e.ek.unwrap_or_default().map(|on| if on { Address::repeat_byte(0xee) } else { Address::ZERO });
                        Ok(json!(format!("0x{}", alloy::hex::encode(ek.abi_encode()))))
                    } else if sel == crate::abi::IUARegistry::cacheExpandedKeyCall::SELECTOR && e.ek_uncacheable {
                        let data = crate::abi::IUARegistry::UAKeyCache { kind: 0x0131 };
                        Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(alloy::sol_types::SolError::abi_encode(&data))))))
                    } else if sel == crate::abi::IUARegistry::holderOfCall::SELECTOR {
                        match e.holder {
                            Some(holder) => Ok(json!(format!("0x{}", alloy::hex::encode(crate::abi::IUARegistry::holderOfCall::abi_encode_returns(
                                &crate::abi::IUARegistry::holderOfReturn { holder, kind: 0x0131, pqzHome: Address::ZERO }))))),
                            None => Err(err(3, "execution reverted", Some("0x".into()))),
                        }
                    } else if sel == crate::abi::IUARegistry::cacheExpandedKeyCall::SELECTOR && e.ek_refuse {
                        Err(err(3, "execution reverted", Some("0xdeadbeef".into())))
                    } else if sel == crate::abi::IUARegistry::registerCall::SELECTOR && e.ek.is_some_and(|ek| {
                        let kind = crate::abi::IUARegistry::registerCall::abi_decode(&alloy::hex::decode(&input[2..]).unwrap()).unwrap().kind;
                        !ek[..guard::mldsa_cache(kind).map_or(0, |(_, n)| n as usize)].iter().all(|x| *x)
                    }) {
                        let data = crate::abi::IUARegistry::UAKeyNotCached { ua: B256::repeat_byte(0xaa) };
                        Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(alloy::sol_types::SolError::abi_encode(&data))))))
                    } else if sel == crate::abi::IUALedger::registryCall::SELECTOR {
                        Ok(word(U256::from(if e.ua_off { 0 } else { 0x5ca0_0001u64 })))
                    } else if e.no_nonce && sel == crate::abi::IMtxIds::mtxNonceCall::SELECTOR {
                        Err(err(3, "execution reverted", Some("0x".into())))
                    } else if sel == crate::abi::IMtxIds::mtxNonceCall::SELECTOR && e.used_from_read != 0
                        && e.nonce_reads >= e.used_from_read
                    {
                        Ok(word(U256::from(1)))
                    } else if sel == crate::abi::IMtxIds::mtxNonceCall::SELECTOR {
                        e.mtx_nonce.map(|n| word(U256::from(n))).ok_or_else(|| err(-32000, "upstream timeout", None))
                    } else if sel == IToken::mtxNonceCall::SELECTOR {
                        Err(err(3, "execution reverted", Some("0x".into()))) // no address view on a token
                    } else if let Some(d) = &e.sim_err {
                        Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(d)))))
                    } else {
                        match e.sim {
                            // NODE-JOB-0029 / Review Focus 5: a registry check through a later generation, an uncached key; a starved check
                            Some("not_cached") => {
                                let data = crate::abi::IUARegistry::UAKeyNotCached { ua: B256::repeat_byte(0xab) };
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(alloy::sol_types::SolError::abi_encode(&data))))))
                            }
                            // review round 3: the registry's payment refusals (each writer's, any order)
                            Some(k @ ("pay_seq" | "pay_version" | "ua_unauthorized")) => {
                                use crate::abi::IUARegistry as R;
                                let ua = B256::repeat_byte(0x11);
                                let data = match k {
                                    "pay_seq" => alloy::sol_types::SolError::abi_encode(&R::UAPaymentRequestSeq { seq: 5 }),
                                    "pay_version" => alloy::sol_types::SolError::abi_encode(&R::UAPaymentRequestVersion { ua, kemVersion: 1 }),
                                    _ => alloy::sol_types::SolError::abi_encode(&crate::abi::IUALedger::UAUnauthorized { ua }),
                                };
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // Task 25d: the registry's `kemPkHash` check, on the calldata: a non-zero word other than
                            // the version's stored hash (here `0x44…`) is `UAPaymentRequestKey`; anything else lands
                            Some("pay_key") => {
                                use crate::abi::IUARegistry as R;
                                let c = R::setPaymentRequestCall::abi_decode(&alloy::hex::decode(&input[2..]).unwrap()).unwrap();
                                if c.kemPkHash.is_zero() || c.kemPkHash == B256::repeat_byte(0x44) {
                                    Ok(word(U256::from(1)))
                                } else {
                                    let data = R::UAPaymentRequestKey { kemPkHash: c.kemPkHash };
                                    Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(alloy::sol_types::SolError::abi_encode(&data))))))
                                }
                            }
                            Some("verify_gas") => {
                                let data = crate::abi::IUALedger::UAVerifyGas {};
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(alloy::sol_types::SolError::abi_encode(&data))))))
                            }
                            Some("revert") => {
                                let data = IToken::MetaTxBadNonce { expected: U256::from(1), got: U256::ZERO };
                                let data = alloy::sol_types::SolError::abi_encode(&data);
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            Some("min_nonce") => {
                                let data = IToken::MinNonceNotIncreasing { current: U256::from(9), requested: U256::from(9) };
                                let data = alloy::sol_types::SolError::abi_encode(&data);
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // a regulated token's refusals (regulated-kinds spec §3.1)
                            Some("frozen") => {
                                let data = crate::abi::IRegulatedToken::Frozen { account: B256::repeat_byte(0xf1) };
                                let data = alloy::sol_types::SolError::abi_encode(&data);
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            Some("registry_unavailable") => {
                                let data = crate::abi::IRegulatedToken::ComplianceRegistryUnavailable { complianceRegistry: Address::repeat_byte(0xc0) };
                                let data = alloy::sol_types::SolError::abi_encode(&data);
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // group 3g: a PQZ token's key-version reverts
                            Some(k @ ("proof_rejected" | "stale" | "reused" | "unknown")) => {
                                let ua = B256::repeat_byte(0xab);
                                let data = match k {
                                    "proof_rejected" => alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::ProofRejected {}),
                                    "stale" => alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::StaleKeyVersion { ua, keyVersion: 0, current: 1 }),
                                    "reused" => alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::KeyReused { ua }),
                                    _ => alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::KeyVersionUnknown { ua, keyVersion: 2 }),
                                };
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // round 3t: `PqzAuth` refused (the fee word the holder signed moved)
                            Some("auth_rejected") => {
                                let data = alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::AuthRejected {});
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // group 3f: the token refuses the verdict the node rebuilt (here: field 3, the statement moved)
                            Some(s @ ("verdict_mismatch" | "verdict_mismatch_30")) => {
                                let field = if s == "verdict_mismatch" { 3 } else { 30 };
                                let data = alloy::sol_types::SolError::abi_encode(&crate::abi::IPqzToken::PqzVerdictMismatch { field });
                                Err(err(3, "execution reverted", Some(format!("0x{}", alloy::hex::encode(data)))))
                            }
                            // Nethermind 2.2.0's answer for a call over 2^24 regular gas (EIP-7825 under EIP-8037)
                            Some("oog") => Err(err(-32000, "out of gas", None)),
                            Some("estimate_oog" | "estimate_down") => Ok(word(U256::from(1))),
                            Some(_) => Err(err(-32000, "upstream timeout", None)),
                            None => Ok(word(U256::from(1))),
                        }
                    }
                }
                "eth_sendRawTransaction" if e.send_down => Err(err(-32000, "upstream timeout", None)),
                "eth_sendRawTransaction" => {
                    let raw = alloy::hex::decode(p[0].as_str().unwrap()).unwrap();
                    let tx = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
                    let h = *tx.tx_hash();
                    e.sent.push((h, tx.to().unwrap(), tx.input().clone()));
                    if let Some(t) = e.tree.as_mut() {
                        tree_land(t, tx.input());
                    }
                    if let Some(f) = e.pw.as_mut().filter(|f| tx.to() == Some(f.factory)) {
                        f.sends += 1;
                        if std::mem::take(&mut f.race) {
                            f.made = f.possible;
                        } else if !std::mem::take(&mut f.dud) {
                            f.made = f.make(tx.gas_limit());
                        }
                    }
                    e.gas.push(tx.gas_limit());
                    e.fees.push(tx.max_fee_per_gas());
                    Ok(json!(format!("{h:#x}")))
                }
                "eth_getTransactionReceipt" => {
                    let h: B256 = p[0].as_str().unwrap().parse().unwrap();
                    // the sent transaction's own `to` (T21 L80: a gap-fill's is the lane), else `TOKEN`
                    let to = e.sent.iter().find(|s| s.0 == h).map_or(TOKEN, |s| s.1);
                    Ok(match e.receipts.get(&h) {
                        None => Value::Null,
                        Some(ok) => json!({"type": "0x2", "status": if *ok { "0x1" } else { "0x0" },
                            "cumulativeGasUsed": "0x5208", "logs": [], "logsBloom": format!("0x{}", "00".repeat(256)),
                            "transactionHash": format!("{h:#x}"), "transactionIndex": "0x0",
                            "blockHash": format!("0x{}", "11".repeat(32)), "blockNumber": "0x1", "gasUsed": "0x5208",
                            "effectiveGasPrice": "0x1", "from": format!("{:#x}", Address::ZERO),
                            "to": format!("{to:#x}"), "contractAddress": null}),
                    })
                }
                m => panic!("unexpected {m}"),
            };
            Json(match out {
                Ok(v) => json!({"jsonrpc": "2.0", "id": r["id"], "result": v}),
                Err(e) => json!({"jsonrpc": "2.0", "id": r["id"], "error": e}),
            })
        }
        let s: Rpc = Arc::new(Mutex::new(e));
        let app = axum::Router::new()
            .route("/", axum::routing::post(h))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, s)
    }

    /// The payer's (a native id: an EOA padded) `UAMetaTransfer` (ua-mtx-merge: an EOA's transfer is the struct on ids).
    fn meta(batch: u64) -> UaMtx {
        UaMtx::Transfer(UAMetaTransfer {
            from: payer().into_word(),
            to: Address::repeat_byte(0x5e).into_word(),
            value: U256::from(1_000u64),
            entryRef: B256::repeat_byte(0x42),
            batch: U256::from(batch),
            nonce: U256::ZERO,
            validUntil: U256::from(now() + 600),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        })
    }

    /// The address `MetaTransfer` an EOA signed before the merged entries: no token entry takes it (refused by name).
    fn addr_meta(batch: u64) -> Mtx {
        let UaMtx::Transfer(t) = meta(batch) else {
            unreachable!()
        };
        Mtx::Transfer(MetaTransfer {
            from: payer(),
            to: Address::from_word(t.to),
            value: t.value,
            entryRef: t.entryRef,
            batch: t.batch,
            nonce: t.nonce,
            validUntil: t.validUntil,
            mode: t.mode,
            relayer: t.relayer,
            fee: t.fee,
            feeRecipient: t.feeRecipient,
        })
    }

    /// The fake client's registered tokens: `TOKEN`.
    fn toks() -> Value {
        json!([{"address": format!("{TOKEN:#x}"), "decimals": 6}])
    }

    /// The payer's transfer job: `ua_metatx`, `auth` its native `UASig` (the `0x11…` sentinel [`resign`] replaces).
    fn job(id: i64) -> Value {
        let (kind, wire) = meta(7).to_wire();
        json!({"id": id, "kind": "ua_metatx", "token": format!("{TOKEN:#x}"), "digest": D, "struct": kind,
               "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}, "m": wire})
    }

    async fn lane(
        rpc: &str,
        external_pull: crate::external_pull::ExternalPull,
        key: u8,
        set: InflightSet,
    ) -> Submitter {
        lane_with(rpc, external_pull, key, set, None).await
    }

    async fn lane_with(
        rpc: &str,
        external_pull: crate::external_pull::ExternalPull,
        key: u8,
        set: InflightSet,
        dex: Option<Address>,
    ) -> Submitter {
        lane_cfg(rpc, external_pull, key, set, |c| c.dex = dex)
            .await
            .unwrap()
    }

    fn test_cfg(rpc: &str) -> ChainCfg {
        ChainCfg {
            family: "evm".into(),
            evm_chain_number: 31337,
            rpc_urls: vec![rpc.into()],
            stuck_after_secs: 0,
            max_gas_per_tx: 3_000_000,
            max_fee_cap_gwei: 500,
            chain_uid: Some(B256::from(U256::from(UID))),
            ..Default::default()
        }
    }

    /// Review E-1 (NET-ALL-0025, NODE-GW-0007): an `evm` lane resolves its word in `Submitter::start_with`, never through an
    /// adapter's `start_check`, so the pair check runs there too. A profile without `chain_uid` on the SCaaS testnet's genesis
    /// under another chain id is `CHAIN_UID_PRIVATE` and the lane does not start; the same genesis under 22779 starts.
    #[tokio::test]
    async fn an_unpinned_evm_lane_is_checked_at_start() {
        let scaas: B256 = "0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d"
            .parse()
            .unwrap();
        for (id, ok) in [(7623, false), (22779, true)] {
            let (url, _) = crate::chain::tests::fake_rpc_on(
                |r| match r["method"].as_str() {
                    Some("eth_getTransactionCount") => json!({"result": "0x0"}),
                    _ => json!({"error": {"code": -32000, "message": "busy"}}),
                },
                id,
                scaas,
            )
            .await;
            let (external_pull, _) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let cfg = ChainCfg {
                evm_chain_number: id,
                chain_uid: None,
                ..test_cfg(&url)
            };
            let r = Submitter::start(
                Chain::with_signer(&cfg, PrivateKeySigner::random()).unwrap(),
                external_pull,
                cfg,
                "t#1".into(),
                InflightSet::default(),
            )
            .await;
            match (ok, r) {
                (true, r) => drop(r.unwrap()),
                (false, Ok(_)) => panic!("chain {id}: the lane started"),
                (false, Err(e)) => assert!(
                    e.to_string().contains(crate::config::CHAIN_UID_PRIVATE),
                    "{e}"
                ),
            }
        }
    }

    async fn lane_cfg(
        rpc: &str,
        external_pull: crate::external_pull::ExternalPull,
        key: u8,
        set: InflightSet,
        tweak: impl FnOnce(&mut ChainCfg),
    ) -> Result<Submitter> {
        let mut cfg = test_cfg(rpc);
        tweak(&mut cfg);
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(key)).unwrap();
        Submitter::start(
            crate::chain::tests::pinned_chain(&cfg, signer).unwrap(),
            external_pull,
            cfg,
            format!("t#{key}"),
            set,
        )
        .await
    }

    /// Một lane đã gửi job 7 (`signed`, `broadcast`).
    async fn sent_one(e: Evm) -> (Submitter, Rpc, Shared, InflightSet) {
        let (url, rpc) = fake_evm(e).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job(7)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let set = InflightSet::default();
        let mut s = lane(&url, external_pull, 1, set.clone()).await;
        s.poll_outbox().await;
        assert_eq!(states(&o), ["signed", "broadcast"]);
        (s, rpc, o, set)
    }

    /// Plan T8 (CTR-CHAT-0027, C37 at the submit level, a fake chain): a tree commit job whose whole set does not fit one
    /// transaction goes as the record alone, then the list, then the node keys, then the other ciphertexts and wraps, then
    /// the held ciphertext alone, each only once the state shows the one before; then `consumed`, nothing `dead`. Control:
    /// the same job that fits goes whole, one transaction.
    #[tokio::test]
    async fn a_tree_commit_job_lands_in_c37_order_on_a_fake_chain() {
        let set = crate::tree_set::tests::sets()
            .into_iter()
            .find(|a| {
                let n = |k: &str| a[k].as_array().map_or(0, Vec::len);
                n("cts") > 2 && n("nodeKeys") > 0 && n("wraps") > 0
            })
            .map(|mut a| {
                a.as_object_mut().unwrap().remove("epochId"); // the vectors' id, no field of `commit`
                a
            })
            .expect("a scenario commit with ciphertexts, node keys and wraps");
        let (cts, adds) = (
            set["cts"].as_array().unwrap().len(),
            set["wraps"].as_array().unwrap().len(),
        );
        for over in [true, false] {
            let (url, rpc) = fake_evm(Evm {
                tree: Some(FakeTree {
                    whole_over: over,
                    cts: vec![false; cts],
                    wraps: vec![false; adds],
                    signed: (
                        set["c"]["treeHash"].as_str().unwrap().parse().unwrap(),
                        set["c"]["ctListHash"].as_str().unwrap().parse().unwrap(),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let op = json!({"entry": "commit", "contract": "pqchat", "token": format!("{TOKEN:#x}"),
                "validUntil": (now() + 300).to_string(), "args": set});
            let (w, _) = work_of_op(Some(9), &op, None).unwrap();
            for _ in 0..12 {
                if states(&o).iter().any(|x| x == "consumed") {
                    break;
                }
                s.tree(w.clone(), None, "commit").await;
                let hashes: Vec<B256> = rpc.lock().unwrap().sent.iter().map(|x| x.0).collect();
                hashes.into_iter().for_each(|h| {
                    rpc.lock().unwrap().receipts.insert(h, true);
                });
                s.track().await;
            }
            let st = states(&o);
            assert!(
                st.iter().any(|x| x == "consumed") && !st.iter().any(|x| x == "dead"),
                "over {over}: {st:?}"
            );
            let sent = rpc.lock().unwrap().tree.as_ref().unwrap().sent.clone();
            let names: Vec<&str> = sent.iter().map(|x| x.0.as_str()).collect();
            if !over {
                assert_eq!(
                    sent,
                    [("commit".to_string(), cts + adds)],
                    "the whole set in one transaction"
                );
                continue;
            }
            assert_eq!(
                &names[..3],
                ["commit", "addPathList", "addPathKeys"],
                "{sent:?}"
            );
            assert_eq!(sent[0].1, 0, "the record alone first: {sent:?}");
            assert_eq!(
                sent.last(),
                Some(&("addPath".to_string(), 1)),
                "the held ciphertext last and alone: {sent:?}"
            );
            let carried: usize = sent.iter().map(|x| x.1).sum();
            assert_eq!(
                carried,
                cts + adds,
                "every ciphertext and wrap once: {sent:?}"
            );
            let t = rpc.lock().unwrap();
            let t = t.tree.as_ref().unwrap();
            assert!(
                t.record
                    && t.pages == crate::tree_set::pages_of(cts)
                    && t.keys
                    && t.cts.iter().chain(&t.wraps).all(|x| *x)
            );
        }
    }

    /// ARCH-POS-0033 at the submit level (a fake chain that refuses an inline list over one page, as the contract): a set of
    /// three list pages goes as the record alone (whether or not the whole would fit: never the whole commit), then pages 0,
    /// 1, 2 in order, each alone once the one before is in state (the fake asserts each lands in order), then the node keys,
    /// the ciphertexts and wraps, the held ciphertext last; `consumed`. With another sender landing each page first (A-1): no
    /// verdict, `consumed`, the node sends no page.
    #[tokio::test]
    async fn a_paged_list_lands_page_by_page_on_a_fake_chain() {
        let mut set = crate::tree_set::tests::paged(300);
        set.as_object_mut().unwrap().remove("epochId");
        let (cts, adds) = (300, set["wraps"].as_array().unwrap().len());
        for (over, race) in [(true, false), (true, true), (false, false)] {
            let (url, rpc) = fake_evm(Evm {
                tree: Some(FakeTree {
                    whole_over: over,
                    race_list: race,
                    cts: vec![false; cts],
                    wraps: vec![false; adds],
                    signed: (
                        set["c"]["treeHash"].as_str().unwrap().parse().unwrap(),
                        set["c"]["ctListHash"].as_str().unwrap().parse().unwrap(),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let op = json!({"entry": "commit", "contract": "pqchat", "token": format!("{TOKEN:#x}"),
                "validUntil": (now() + 300).to_string(), "args": set});
            let (w, _) = work_of_op(Some(9), &op, None).unwrap();
            for _ in 0..20 {
                if states(&o).iter().any(|x| x == "consumed") {
                    break;
                }
                s.tree(w.clone(), None, "commit").await;
                let hashes: Vec<B256> = rpc.lock().unwrap().sent.iter().map(|x| x.0).collect();
                hashes.into_iter().for_each(|h| {
                    rpc.lock().unwrap().receipts.insert(h, true);
                });
                s.track().await;
            }
            let st = states(&o);
            assert!(
                st.iter().any(|x| x == "consumed") && !st.iter().any(|x| x == "dead"),
                "race {race}: {st:?}"
            );
            let sent = rpc.lock().unwrap().tree.as_ref().unwrap().sent.clone();
            let names: Vec<&str> = sent.iter().map(|x| x.0.as_str()).collect();
            let want: &[&str] = if race {
                &["commit", "addPathKeys"]
            } else {
                &[
                    "commit",
                    "addPathList",
                    "addPathList",
                    "addPathList",
                    "addPathKeys",
                ]
            };
            assert_eq!(
                &names[..want.len()],
                want,
                "over {over} race {race}: {names:?}"
            );
            assert_eq!(sent[0].1, 0, "the record alone first: {sent:?}");
            assert_eq!(
                names.iter().filter(|e| **e == "addPathList").count(),
                if race { 0 } else { 3 },
                "{names:?}"
            );
            assert_eq!(rpc.lock().unwrap().tree.as_ref().unwrap().pages, 3);
            assert_eq!(sent.last(), Some(&("addPath".to_string(), 1)), "{sent:?}");
        }
    }

    /// The path-less delta (fable-B-1 = E-1 of the path-less review): a path-less set (no list, no node key, no ciphertext)
    /// through the same tree lane on a fake chain: over one transaction it goes as the record with wraps, then wrap runs, the
    /// last wrap held back and sent alone; then `consumed`, nothing `dead`. Control: the same set that fits goes whole.
    #[tokio::test]
    async fn a_pathless_set_lands_on_a_fake_chain() {
        let set = crate::tree_set::tests::sets()
            .into_iter()
            .find(|a| {
                let n = |k: &str| a[k].as_array().map_or(0, Vec::len);
                a["c"]["pathless"] == json!(true) && n("wraps") > 1
            })
            .map(|mut a| {
                a.as_object_mut().unwrap().remove("epochId");
                a
            })
            .expect("a path-less scenario commit with two wraps or more");
        assert!(
            set["cts"].as_array().unwrap().is_empty()
                && set["nodeKeys"].as_array().unwrap().is_empty()
        );
        let adds = set["wraps"].as_array().unwrap().len();
        for over in [true, false] {
            let (url, rpc) = fake_evm(Evm {
                tree: Some(FakeTree {
                    whole_over: over,
                    cts: vec![],
                    wraps: vec![false; adds],
                    signed: (
                        set["c"]["treeHash"].as_str().unwrap().parse().unwrap(),
                        set["c"]["ctListHash"].as_str().unwrap().parse().unwrap(),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let op = json!({"entry": "commit", "contract": "pqchat", "token": format!("{TOKEN:#x}"),
                "validUntil": (now() + 300).to_string(), "args": set});
            let (w, _) = work_of_op(Some(9), &op, None).unwrap();
            for _ in 0..12 {
                if states(&o).iter().any(|x| x == "consumed") {
                    break;
                }
                s.tree(w.clone(), None, "commit").await;
                let hashes: Vec<B256> = rpc.lock().unwrap().sent.iter().map(|x| x.0).collect();
                hashes.into_iter().for_each(|h| {
                    rpc.lock().unwrap().receipts.insert(h, true);
                });
                s.track().await;
            }
            let st = states(&o);
            assert!(
                st.iter().any(|x| x == "consumed") && !st.iter().any(|x| x == "dead"),
                "over {over}: {st:?}"
            );
            let sent = rpc.lock().unwrap().tree.as_ref().unwrap().sent.clone();
            if !over {
                assert_eq!(
                    sent,
                    [("commit".to_string(), adds)],
                    "the whole set in one transaction"
                );
                continue;
            }
            assert_eq!(sent[0].0, "commit", "the record first: {sent:?}");
            assert!(
                sent.iter()
                    .all(|x| matches!(x.0.as_str(), "commit" | "addWraps")),
                "no path piece: {sent:?}"
            );
            assert_eq!(
                sent.last(),
                Some(&("addWraps".to_string(), 1)),
                "the held wrap last and alone: {sent:?}"
            );
            assert_eq!(
                sent.iter().map(|x| x.1).sum::<usize>(),
                adds,
                "every wrap once: {sent:?}"
            );
        }
    }

    /// R2-D-4 of the T4-T9 re-check: another sender lands the record between the whole commit's simulation and the record
    /// with its list's (that one reverts `PqChatNonceUsed`): no verdict either, the set completes and is `consumed`.
    #[tokio::test]
    async fn a_record_another_sender_landed_between_the_simulations_is_no_verdict() {
        part_landed_first(false).await;
    }

    /// A-1 of the TreeKEM T4-T9 review: another sender lands the list first, so the node's own `addPathList` simulation
    /// reverts `PqChatPathList`: no verdict (the job waits under `TREE_SET_SENDING`), the next pass reads the list in state and
    /// goes on; the set completes and is `consumed`, never `dead`.
    #[tokio::test]
    async fn a_part_another_sender_landed_first_is_no_verdict() {
        part_landed_first(true).await;
    }

    async fn part_landed_first(list: bool) {
        let set = crate::tree_set::tests::sets()
            .into_iter()
            .find(|a| {
                let n = |k: &str| a[k].as_array().map_or(0, Vec::len);
                n("cts") > 2 && n("nodeKeys") > 0 && n("wraps") > 0
            })
            .map(|mut a| {
                a.as_object_mut().unwrap().remove("epochId");
                a
            })
            .unwrap();
        let (cts, adds) = (
            set["cts"].as_array().unwrap().len(),
            set["wraps"].as_array().unwrap().len(),
        );
        let (url, rpc) = fake_evm(Evm {
            tree: Some(FakeTree {
                whole_over: true,
                race_list: list,
                race_record: !list,
                cts: vec![false; cts],
                wraps: vec![false; adds],
                signed: (
                    set["c"]["treeHash"].as_str().unwrap().parse().unwrap(),
                    set["c"]["ctListHash"].as_str().unwrap().parse().unwrap(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
        let op = json!({"entry": "commit", "contract": "pqchat", "token": format!("{TOKEN:#x}"),
            "validUntil": (now() + 300).to_string(), "args": set});
        let (w, _) = work_of_op(Some(9), &op, None).unwrap();
        for _ in 0..12 {
            if states(&o).iter().any(|x| x == "consumed") {
                break;
            }
            s.tree(w.clone(), None, "commit").await;
            let hashes: Vec<B256> = rpc.lock().unwrap().sent.iter().map(|x| x.0).collect();
            hashes.into_iter().for_each(|h| {
                rpc.lock().unwrap().receipts.insert(h, true);
            });
            s.track().await;
        }
        let st = states(&o);
        assert!(
            st.iter().any(|x| x == "consumed") && !st.iter().any(|x| x == "dead"),
            "{st:?}"
        );
        let sent = rpc.lock().unwrap().tree.as_ref().unwrap().sent.clone();
        let (part, entry) = if list {
            ("list", "addPathList")
        } else {
            ("record", "commit")
        };
        assert!(
            !sent.iter().any(|x| x.0 == entry),
            "the node never sent the {part}: {sent:?}"
        );
    }

    fn states(o: &Shared) -> Vec<String> {
        o.lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| r["chain_state"].as_str().unwrap().to_string())
            .collect()
    }

    /// NODE-LANE-0024 (chains-arweave T3): a lane keeps at most `max_inflight` transactions in flight; a job beyond it stays
    /// queued, unclaimed; a receipt frees the slot. Control: the default (16) takes both jobs of one poll.
    #[tokio::test]
    async fn a_lane_keeps_at_most_max_inflight_in_flight() {
        let second = |id: i64| {
            let mut j = job(id);
            let (kind, wire) = meta(8).to_wire();
            j["struct"] = json!(kind);
            j["m"] = wire;
            j
        };
        for (cap, want) in [(1, 1), (crate::config::ChainCfg::default().max_inflight, 2)] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job(7), second(8)],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.max_inflight = cap
            })
            .await
            .unwrap();
            s.poll_outbox().await;
            assert_eq!(
                (s.inflight_count(), rpc.lock().unwrap().sent.len()),
                (want, want),
                "max_inflight {cap}: {:?}",
                states(&o)
            );
            assert!(
                !states(&o).contains(&"dead".to_string()),
                "{:?}",
                states(&o)
            );
            if cap == 1 {
                // the second job stayed queued, never claimed; the slot frees on the receipt
                assert_eq!(states(&o), ["signed", "broadcast"]);
                let h = rpc.lock().unwrap().sent[0].0;
                rpc.lock().unwrap().receipts.insert(h, true);
                s.track().await;
                assert!(s.room() && s.inflight_count() == 0, "{:?}", states(&o));
            }
        }
        assert_eq!(crate::config::ChainCfg::default().max_inflight, 16);
    }

    /// R80: kẹt mà nonce chủ thể đã bị dùng ⇒ `consumed`, nonce vỏ lấp bằng gap-filler, meta-tx KHÔNG bao giờ gửi lại.
    #[tokio::test]
    async fn consumed_before_bump_gap_fills_and_never_resends_the_metatx() {
        let (mut s, rpc, o, set) = sent_one(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        rpc.lock().unwrap().mtx_nonce = Some(1);
        let before = BUMP_SKIPPED_CONSUMED.load(Ordering::Relaxed);
        s.track().await;
        s.track().await;
        assert!(BUMP_SKIPPED_CONSUMED.load(Ordering::Relaxed) > before);
        let me = s.address();
        let sent = rpc.lock().unwrap().sent.clone();
        assert_eq!(sent.len(), 3, "meta-tx, then two gap-filler bumps");
        assert!(
            sent[1..]
                .iter()
                .all(|(_, to, input)| *to == me && input.is_empty()),
            "only gap-fillers after consumption"
        );
        assert_eq!(states(&o), ["signed", "broadcast", "consumed"]);
        rpc.lock().unwrap().receipts.insert(sent[2].0, true);
        s.track().await;
        assert_eq!(s.inflight_count(), 0);
        assert_eq!(
            states(&o),
            ["signed", "broadcast", "consumed"],
            "the gap-filler's receipt reports nothing"
        );
        assert!(!set.contains(&D.parse().unwrap()));
    }

    /// R80 fail closed: `mtxNonce` không đọc được ⇒ không bump vòng này.
    #[tokio::test]
    async fn unreadable_mtx_nonce_means_no_bump() {
        let (mut s, rpc, o, _) = sent_one(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        rpc.lock().unwrap().mtx_nonce = None;
        s.track().await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 1);
        assert_eq!(states(&o), ["signed", "broadcast"]);
    }

    /// `Sent.hashes`: bản đã bị thay thế mà vào khối vẫn được nhận ra (trước đây bị thử lại mãi).
    #[tokio::test]
    async fn an_earlier_replaced_hash_that_mines_settles_the_nonce() {
        let (mut s, rpc, o, _) = sent_one(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        s.track().await;
        let sent = rpc.lock().unwrap().sent.clone();
        assert_eq!(
            (sent.len(), &sent[1].2),
            (2, &sent[0].2),
            "live and unconsumed ⇒ the meta-tx is bumped"
        );
        rpc.lock().unwrap().receipts.insert(sent[0].0, true);
        s.track().await;
        assert_eq!(s.inflight_count(), 0);
        let last = o.lock().unwrap().reports.last().cloned().unwrap();
        assert_eq!(
            (last["chain_state"].as_str(), last["tx_hash"].as_str()),
            (Some("mined"), Some(format!("{:#x}", sent[0].0).as_str()))
        );
    }

    /// Review H3: tx của ta revert vì người khác đã dùng nonce ⇒ `consumed`, không `reverted`. Đọc nonce hỏng ⇒ giữ, thử lại.
    #[tokio::test]
    async fn a_reverted_receipt_of_a_consumed_metatx_reports_consumed() {
        let (mut s, rpc, o, _) = sent_one(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let h = rpc.lock().unwrap().sent[0].0;
        rpc.lock().unwrap().receipts.insert(h, false);
        rpc.lock().unwrap().mtx_nonce = None;
        s.track().await;
        assert_eq!(
            (s.inflight_count(), states(&o).len()),
            (1, 2),
            "unreadable ⇒ kept, nothing reported"
        );
        rpc.lock().unwrap().mtx_nonce = Some(1);
        s.track().await;
        assert_eq!(states(&o), ["signed", "broadcast", "consumed"]);
        let (mut s, rpc, o, _) = sent_one(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let h = rpc.lock().unwrap().sent[0].0;
        rpc.lock().unwrap().receipts.insert(h, false);
        s.track().await;
        assert_eq!(
            states(&o),
            ["signed", "broadcast", "reverted"],
            "not consumed ⇒ still reverted"
        );
    }

    /// R80: mô phỏng revert ⇒ `consumed` nếu nonce chủ thể đã qua, `dead` nếu không, `queued` nếu không đọc được.
    #[tokio::test]
    async fn simulation_revert_is_classified_by_the_subject_nonce() {
        for (nonce, want) in [(Some(1), "consumed"), (Some(0), "dead"), (None, "queued")] {
            let (url, _) = fake_evm(Evm {
                sim: Some("revert"),
                mtx_nonce: nonce,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job(7)],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            lane(&url, external_pull, 1, InflightSet::default())
                .await
                .poll_outbox()
                .await;
            assert_eq!(states(&o), [want], "mtxNonce {nonce:?}");
        }
    }

    /// Regulated-kinds spec §7: a simulation revert `Frozen` is a named refusal, never `dead` while the payload may still land
    /// (an unfreeze, another relayer): the job goes back `queued` with the error named, nothing sent. A spent subject nonce is
    /// still `consumed` first, an unreadable one still `queued`.
    #[tokio::test]
    async fn frozen_revert_is_refusal_not_dead() {
        for (nonce, want) in [(Some(0), "queued"), (Some(1), "consumed"), (None, "queued")] {
            let (url, rpc) = fake_evm(Evm {
                sim: Some("frozen"),
                mtx_nonce: nonce,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job(7)],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            lane(&url, external_pull, 1, InflightSet::default())
                .await
                .poll_outbox()
                .await;
            assert_eq!(states(&o), [want], "mtxNonce {nonce:?}");
            assert!(rpc.lock().unwrap().sent.is_empty());
            if nonce == Some(0) {
                let err = o.lock().unwrap().reports[0]["error"]
                    .as_str()
                    .unwrap()
                    .to_string();
                assert!(err.starts_with("REGULATED_REFUSED: Frozen("), "{err}");
            }
        }
    }

    /// Fable E N-8: the one sink of every runner's job report strips endpoint URLs from the error.
    #[tokio::test]
    async fn a_job_error_carries_no_endpoint_url() {
        let (external_pull, o) = fake_external_pull(Fake::default()).await;
        let r = Report { job_id: 7, chain_state: "queued".into(), tx_hash: None, outer_nonce: None, signer_address: None,
            error: Some("rpc: error sending request for url (https://rpc.example/v3/KEY) after http://10.0.0.7:8545/ x".into()) };
        external_pull.relay_report(&r).await.unwrap();
        assert_eq!(
            o.lock().unwrap().reports[0]["error"],
            "rpc: error sending request for url (<url>) after <url> x"
        );
        assert_eq!(
            crate::chain::redact_urls("no url; wss://h:1/p,ws://q"),
            "no url; <url>"
        );
        assert_eq!(
            crate::chain::redact_urls("x http://h/p?a=1;key=SECRET,b=2 y"),
            "x <url> y",
            "recheck R-7: a key after ; or ,"
        );
    }

    /// Fable E N-1 (NODE-LANE-0009, one rule on every chain): the generic lane runner of a Hedera chain classifies a refused
    /// simulation with the `Submitter`'s one classifier: `Frozen` is `REGULATED_REFUSED`, back in the queue, never `dead`; a spent
    /// subject nonce `consumed`; a revert of no class stays `dead`; nothing is sent.
    #[tokio::test]
    async fn lane_runner_requeues_a_liftable_refusal_on_hedera() {
        for (sim, nonce, state, prefix) in [
            ("frozen", 0, "queued", "REGULATED_REFUSED: Frozen("),
            ("frozen", 1, "consumed", "unknown"),
            ("revert", 0, "dead", "MetaTxBadNonce("),
        ] {
            // scaas-rpc T13 point 6 (fixture correction): the fake is chain 296, as the table
            let (url, rpc) = fake_evm(Evm {
                sim: Some(sim),
                mtx_nonce: Some(nonce),
                failover_id: Some(296),
                ..Default::default()
            })
            .await;
            let mut cfg = test_cfg(&url);
            (cfg.family, cfg.evm_chain_number) = ("hedera".into(), 296);
            let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
            let a = crate::adapters::hedera::HederaAdapter::new(
                &cfg,
                vec![crate::chain::tests::pinned_chain(&cfg, signer).unwrap()],
            )
            .unwrap();
            let nc: crate::external_pull::NodeConfig = serde_json::from_value(json!({"finality_mode": "instant", "finality_depth": 0,
                "finality_quorum": 1, "indexed_block": 0, "tokens": toks(), "journal_max_nonce": null})).unwrap();
            crate::adapter::ChainAdapter::refresh_tokens(&a, &nc);
            // the payer signs over Hedera's chain id
            let mut j = job(7);
            let w =
                work_from_job(&serde_json::from_value::<Job>(j.clone()).unwrap(), None).unwrap();
            let d = w
                .typed
                .as_ref()
                .unwrap()
                .digest_on(296, B256::from(U256::from(UID)))
                .unwrap();
            j["auth"]["signature"] = json!(format!(
                "0x{}",
                alloy::hex::encode(payer_key().sign_hash_sync(&d).unwrap().as_bytes())
            ));
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![j],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            crate::adapter::step_once(&a, &external_pull, 0, "n#0", None, &InflightSet::default())
                .await
                .unwrap();
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], state, "{sim} {nonce}: {last}");
            assert!(
                last["error"].as_str().unwrap().starts_with(prefix),
                "{sim} {nonce}: {last}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// Fable recheck 5 R5-1: the generic lane runner (Hedera's, `EvmAdapter`) keeps the rule: a guard refusal on a failover
    /// endpoint's answer (`chainUid()` of another chain) and a simulation revert whose nonce read a failover endpoint answered are
    /// back in the queue (`FAILOVER_ANSWER`), never `dead`; nothing is sent. Controls: the same answers from the first endpoint
    /// are `dead`.
    #[tokio::test]
    async fn the_generic_runner_requeues_a_refusal_on_a_failover_answer() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let run = |first: Evm, second: Option<Evm>| async move {
            let (url, rpc) = fake_evm(first).await;
            let mut cfg = test_cfg(&url);
            if let Some(e) = second {
                cfg.rpc_urls.push(
                    fake_evm(Evm {
                        failover: true,
                        ..e
                    })
                    .await
                    .0,
                );
            }
            let a = crate::adapters::evm::EvmAdapter::new(
                &cfg,
                vec![crate::chain::tests::pinned_chain(&cfg, PrivateKeySigner::random()).unwrap()],
                Default::default(),
            )
            .unwrap();
            let nc: crate::external_pull::NodeConfig = serde_json::from_value(json!({"finality_mode": "depth", "finality_depth": 0,
                "finality_quorum": 1, "indexed_block": 0, "tokens": toks(), "journal_max_nonce": null})).unwrap();
            crate::adapter::ChainAdapter::refresh_tokens(&a, &nc);
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job(7)],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            crate::adapter::step_once(&a, &external_pull, 0, "n#0", None, &InflightSet::default())
                .await
                .unwrap();
            assert!(rpc.lock().unwrap().sent.is_empty());
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            (
                last["chain_state"].as_str().unwrap().to_string(),
                last["error"].as_str().unwrap_or_default().to_string(),
            )
        };
        let (st, e) = run(
            Evm {
                uid_err: Some("transport"),
                ..ok()
            },
            Some(Evm {
                uid: Some(0x25),
                ..ok()
            }),
        )
        .await;
        assert!(
            st == "queued" && e.contains("FAILOVER_ANSWER") && e.contains("CHAIN_UID_MISMATCH"),
            "{st}: {e}"
        );
        let (st, e) = run(
            Evm {
                uid: Some(0x25),
                ..ok()
            },
            None,
        )
        .await;
        assert!(
            // this adapter reads no nonce on the generic runner
            st == "consumed" && e.starts_with("unknown: CHAIN_UID_MISMATCH"),
            "control: {st}: {e}"
        );
        let (st, e) = run(
            Evm {
                sim: Some("revert"),
                mtx_nonce: None,
                ..Default::default()
            },
            Some(Evm {
                sim: Some("revert"),
                ..ok()
            }),
        )
        .await;
        // the nonce read behind the verdict answered by the failover endpoint: unread since recheck 7 R7-1 (before it: `Dead` read
        // there, requeued by the classifier's mark)
        assert!(st == "queued" && e.contains("FAILOVER_ANSWER"), "{st}: {e}");
        let (st, e) = run(
            Evm {
                sim: Some("revert"),
                ..ok()
            },
            None,
        )
        .await;
        assert!(
            st == "consumed" && e.starts_with("unknown: MetaTxBadNonce("),
            "control: {st}: {e}"
        );
    }

    /// Round 3zb + 3zc (spec 2026-11-13-burner-wrap-caps.md §4's verdict table), through the one classifier on vector jobs whose
    /// subject nonce is unspent: a wrap or a mint above a cap, a cap setter before its `eta` or under a floor at its apply are
    /// `SUPPLY_CAP_REFUSED`, back in the queue; a burner's or a minter's spent window `GRANT_WINDOW_REFUSED`; the shape refusals,
    /// bit 31 off and the burn refusals of the job's own subject `dead` by name. Controls: `GrantNotReady` of another bit, a
    /// window refusal on an op that is no burn and no mint.
    #[tokio::test]
    async fn supply_cap_and_grant_window_verdicts() {
        use crate::abi::{decode_revert, IGovernance as G, ISupplyCaps as C};
        use crate::guard::Verdict;
        use crate::typed::testkit::{op_of, vectors};
        use alloy::sol_types::SolError;
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let chain =
            crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random()).unwrap();
        let v = vectors();
        let (u, b) = (U256::from(5), B256::repeat_byte(0xb1));
        for (name, kind, err, want) in [
            (
                "Wrap",
                "token",
                C::MaxWrapSupplyExceeded {
                    totalWrapped: u,
                    maxWrapSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxWrapSupplyExceeded(",
            ),
            (
                "Wrap",
                "token",
                C::MaxSupplyExceeded {
                    supply: u,
                    maxSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxSupplyExceeded(",
            ),
            (
                "UAMint",
                "gov_router",
                C::MaxSupplyExceeded {
                    supply: u,
                    maxSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxSupplyExceeded(",
            ),
            (
                "UASetMaxSupply",
                "gov_router",
                G::GrantNotReady {
                    bit: 31,
                    account: B256::ZERO,
                    eta: 9,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: GrantNotReady(",
            ),
            (
                "UASetMaxSupply",
                "gov_router",
                C::MaxSupplyBelowSupply {
                    maxSupply: u,
                    totalSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxSupplyBelowSupply(",
            ),
            (
                "UASetMaxSupply",
                "gov_router",
                C::MaxSupplyBelowWrapCap {
                    maxSupply: u,
                    maxWrapSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxSupplyBelowWrapCap(",
            ),
            (
                "UASetMaxWrapSupply",
                "gov_router",
                C::MaxWrapSupplyBelowWrapped {
                    maxWrapSupply: u,
                    totalWrapped: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxWrapSupplyBelowWrapped(",
            ),
            (
                "UASetMaxWrapSupply",
                "gov_router",
                C::MaxWrapSupplyAboveMaxSupply {
                    maxWrapSupply: u,
                    maxSupply: u,
                }
                .abi_encode(),
                "SUPPLY_CAP_REFUSED: MaxWrapSupplyAboveMaxSupply(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 3 }.abi_encode(),
                "GRANT_WINDOW_REFUSED: GrantExhausted(",
            ),
            (
                "UAMint",
                "gov_router",
                G::GrantExhausted { field: 3 }.abi_encode(),
                "GRANT_WINDOW_REFUSED: GrantExhausted(",
            ),
            (
                "UAMintToUA",
                "gov_router",
                G::GrantExhausted { field: 3 }.abi_encode(),
                "GRANT_WINDOW_REFUSED: GrantExhausted(",
            ),
        ] {
            let w = work_of_op(Some(1), &op_of(name, kind, &v).unwrap(), None)
                .unwrap()
                .0;
            let r = revert_verdict(&chain, &w, decode_revert(&err)).await;
            assert!(
                matches!(&r, Verdict::Requeue(e) if e.starts_with(want)),
                "{name}: {r:?}"
            );
        }
        for (name, kind, err, want) in [
            (
                "UASetMaxSupply",
                "gov_router",
                G::FeatureNotSet { bit: 31 }.abi_encode(),
                "FeatureNotSet(",
            ),
            (
                "UASetMaxSupply",
                "gov_router",
                C::MaxSupplyInvalid {}.abi_encode(),
                "MaxSupplyInvalid",
            ),
            (
                "UASetMaxWrapSupply",
                "gov_router",
                C::MaxWrapSupplyInvalid {}.abi_encode(),
                "MaxWrapSupplyInvalid",
            ),
            (
                "UASetMaxSupply",
                "gov_router",
                G::GrantNotReady {
                    bit: 3,
                    account: b,
                    eta: 9,
                }
                .abi_encode(),
                "GrantNotReady(",
            ),
            (
                "UABurn",
                "token",
                G::MissingRole {
                    bit: 30,
                    account: b,
                }
                .abi_encode(),
                "MissingRole(",
            ),
            (
                "UABurn",
                "token",
                G::FeatureNotSet { bit: 2 }.abi_encode(),
                "FeatureNotSet(",
            ),
            (
                "UABurn",
                "token",
                G::FeatureNotSet { bit: 30 }.abi_encode(),
                "FeatureNotSet(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExpired { bit: 30, holder: b }.abi_encode(),
                "GrantExpired(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 0 }.abi_encode(),
                "GrantExhausted(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 1 }.abi_encode(),
                "GrantExhausted(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 2 }.abi_encode(),
                "GrantExhausted(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 5 }.abi_encode(),
                "GrantExhausted(",
            ),
            (
                "UABurn",
                "token",
                G::GrantExhausted { field: 7 }.abi_encode(),
                "GrantExhausted(",
            ),
            (
                "UASetGrant",
                "gov_router",
                G::GrantExhausted { field: 3 }.abi_encode(),
                "GrantExhausted(",
            ),
        ] {
            let w = work_of_op(Some(1), &op_of(name, kind, &v).unwrap(), None)
                .unwrap()
                .0;
            let r = revert_verdict(&chain, &w, decode_revert(&err)).await;
            assert!(
                matches!(&r, Verdict::Dead(e) if e.starts_with(want)),
                "{name}: {r:?}"
            );
        }
    }

    /// The registry's KEM refusals by name keep the class of an unnamed one: `dead` on an ordinary write (`setKemKey`), back in
    /// the queue on the payment write (NODE-LANE-0023).
    #[tokio::test]
    async fn kem_refusals_keep_their_class() {
        use crate::abi::{decode_revert, IUARegistry as R};
        use crate::guard::{Verdict, PAYMENT_WRITE_REFUSED};
        use crate::typed::testkit::{op_of, vectors};
        use alloy::sol_types::{SolCall, SolError};
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let chain =
            crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random()).unwrap();
        let mut w = work_of_op(
            Some(1),
            &op_of("UABurn", "token", &vectors()).unwrap(),
            None,
        )
        .unwrap()
        .0;
        let ua = B256::repeat_byte(0x22);
        for (err, name) in [
            (vec![1, 2, 3, 4], "revert 0x01020304"), // the control: no declared error
            (R::UAKemHolder { ua }.abi_encode(), "UAKemHolder("),
            (
                R::UAKemVersion { ua, version: 7 }.abi_encode(),
                "UAKemVersion(",
            ),
            (R::UAKemKeyHash { ua }.abi_encode(), "UAKemKeyHash("),
            (R::UAKemScheme { scheme: 2 }.abi_encode(), "UAKemScheme("),
            (
                R::UAKemKeyLength { length: U256::ZERO }.abi_encode(),
                "UAKemKeyLength(",
            ),
            (R::UAKemCheck {}.abi_encode(), "UAKemCheck"),
        ] {
            let reason = decode_revert(&err);
            w.data = R::setKemKeyCall::SELECTOR.to_vec().into();
            let r = revert_verdict(&chain, &w, reason.clone()).await;
            assert!(
                matches!(&r, Verdict::Dead(e) if e.starts_with(name)),
                "{name}: {r:?}"
            );
            w.data = R::setPaymentKemKeyCall::SELECTOR.to_vec().into();
            let tagged = format!("{PAYMENT_WRITE_REFUSED}: {reason}");
            let r = revert_verdict(&chain, &w, tagged.clone()).await;
            assert!(
                matches!(&r, Verdict::Requeue(e) if *e == tagged),
                "{name}: {r:?}"
            );
        }
    }

    /// CTR-UA-0065: the registry that refuses a key's cache says that this call never lands, not that no other did: a job with a nonce is
    /// `dead` under `UA_KEY_NOT_CACHEABLE` only where it reads unused.
    #[tokio::test]
    async fn an_uncacheable_key_ends_by_the_nonce() {
        use crate::guard::Verdict;
        for (nonce, dead) in [(0, true), (1, false)] {
            let (url, _) = fake_evm(Evm {
                mtx_nonce: Some(nonce),
                ..Default::default()
            })
            .await;
            let key = PrivateKeySigner::random();
            let chain = crate::chain::tests::pinned_chain(&test_cfg(&url), key).unwrap();
            let w = work_from_job(&serde_json::from_value(job(7)).unwrap(), None).unwrap();
            let v = revert_verdict(&chain, &w, "UAKeyCache(305)".into()).await;
            let named =
                matches!(&v, Verdict::Dead(e) if e.starts_with(guard::UA_KEY_NOT_CACHEABLE));
            assert_eq!(named, dead, "{v:?}");
            assert_eq!(matches!(v, Verdict::Consumed(_)), !dead, "{v:?}");
        }
    }

    /// Set-auditor (spec §8, CTR-GOV-0031): a bit-32 confirm sent before its proposal's `eta` (`AuditorNotReady(eta)`) is
    /// `AUDITOR_NOT_READY`, back in the queue (the clock lifts it); every other auditor refusal of the job's own op is `dead` by
    /// name (the struct, the consent or the state is wrong, no wait changes it). Both router rows, vector jobs.
    #[tokio::test]
    async fn auditor_verdicts() {
        use crate::abi::{decode_revert, IAuditorSetter as A};
        use crate::guard::Verdict;
        use crate::typed::testkit::{op_of, vectors};
        use alloy::sol_types::SolError;
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let chain =
            crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random()).unwrap();
        let v = vectors();
        for name in ["UASetAuditorKey", "UASetAuditorUA"] {
            let w = work_of_op(Some(1), &op_of(name, "gov_router", &v).unwrap(), None)
                .unwrap()
                .0;
            let r = revert_verdict(
                &chain,
                &w,
                decode_revert(&A::AuditorNotReady { eta: 9 }.abi_encode()),
            )
            .await;
            assert!(
                matches!(&r, Verdict::Requeue(e) if e.starts_with("AUDITOR_NOT_READY: AuditorNotReady(")),
                "{name}: {r:?}"
            );
            for (err, want) in [
                (A::AuditorPending {}.abi_encode(), "AuditorPending"),
                (A::AuditorSame {}.abi_encode(), "AuditorSame"),
                (
                    A::AuditorEpochMismatch {
                        expected: 1,
                        got: 2,
                    }
                    .abi_encode(),
                    "AuditorEpochMismatch(",
                ),
                (A::AuditorKeyInvalid {}.abi_encode(), "AuditorKeyInvalid"),
                (
                    A::AuditorConsentInvalid {}.abi_encode(),
                    "AuditorConsentInvalid",
                ),
            ] {
                let r = revert_verdict(&chain, &w, decode_revert(&err)).await;
                assert!(
                    matches!(&r, Verdict::Dead(e) if e.starts_with(want)),
                    "{name}: {want}: {r:?}"
                );
            }
        }
        // closing review C3: `AuditorNotReady` from any other job is `dead` by name, never requeued
        let w = work_of_op(Some(1), &op_of("UAMint", "gov_router", &v).unwrap(), None)
            .unwrap()
            .0;
        let r = revert_verdict(
            &chain,
            &w,
            decode_revert(&A::AuditorNotReady { eta: 9 }.abi_encode()),
        )
        .await;
        assert!(
            matches!(&r, Verdict::Dead(e) if e.starts_with("AuditorNotReady(")),
            "UAMint: {r:?}"
        );
    }

    /// ABS-0007, ABS-0012: on a signed payment of `kind` only `AuditorKeyMoved` with the signed version below the current one is
    /// final (a key version only grows); a signed version above it, `AuditorNotListed` and `AuditorNotAssigned` go back in the
    /// queue by name (the same bytes may land once the state flips back) until the job's `validUntil`. A spent nonce is `consumed`
    /// first, an unread one waits. The holder's own setter keeps `dead` by name.
    async fn auditor_payment_verdicts(kind: &'static str) {
        use crate::abi::{decode_revert, IAuditorSetter as A};
        use crate::guard::Verdict;
        use crate::typed::testkit::{op_of, vectors};
        use alloy::sol_types::SolError;
        let ua = B256::repeat_byte(0xa7);
        let not_listed = A::AuditorNotListed { auditorUA: ua }.abi_encode();
        let not_assigned = A::AuditorNotAssigned {
            auditorUA: ua,
            resolved: B256::repeat_byte(0xb8),
        }
        .abi_encode();
        let moved = |signed: u64, current: u64| {
            A::AuditorKeyMoved {
                auditorUA: ua,
                signedVersion: signed,
                currentVersion: current,
            }
            .abi_encode()
        };
        let v = vectors();
        let work = |name: &str, contract: &'static str| {
            work_of_op(Some(1), &op_of(name, contract, &v).unwrap(), None)
                .unwrap()
                .0
        };
        let chain_at = |mtx_nonce: Option<u64>| async move {
            let (url, _) = fake_evm(Evm {
                mtx_nonce,
                ..Default::default()
            })
            .await;
            crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random()).unwrap()
        };
        let chain = chain_at(Some(0)).await;
        let named: Vec<&str> = crate::typed::rows()
            .iter()
            .filter(|r| {
                !r.entry.is_empty()
                    && r.contracts.contains(&kind)
                    && crate::typed::auditor_path(r).is_some()
            })
            .map(|r| r.name)
            .collect();
        assert!(named.len() >= 6, "{named:?}");
        for name in &named {
            let w = work(name, kind);
            for (err, want) in [
                (&not_listed, "AUDITOR_REFUSED: AuditorNotListed("),
                (&not_assigned, "AUDITOR_REFUSED: AuditorNotAssigned("),
                (&moved(3, 2), "AUDITOR_KEY_MOVED: AuditorKeyMoved("),
            ] {
                let r = revert_verdict(&chain, &w, decode_revert(err)).await;
                assert!(
                    matches!(&r, Verdict::Requeue(e) if e.starts_with(want)),
                    "{name}: {want}: {r:?}"
                );
            }
            let r = revert_verdict(&chain, &w, decode_revert(&moved(2, 13))).await;
            assert!(
                matches!(&r, Verdict::Dead(e) if e.starts_with("AUDITOR_KEY_MOVED: AuditorKeyMoved(")),
                "{name}: {r:?}"
            );
            // the job's own shape: never lifted
            let r = revert_verdict(
                &chain,
                &w,
                decode_revert(&A::BadAuditorCheck { auditorCheck: 3 }.abi_encode()),
            )
            .await;
            assert!(
                matches!(&r, Verdict::Dead(e) if e.starts_with("BadAuditorCheck(")),
                "{name}: {r:?}"
            );
        }
        let w = work(named[0], kind);
        for err in [&not_listed, &moved(2, 13)] {
            let r = revert_verdict(&chain_at(Some(u64::MAX)).await, &w, decode_revert(err)).await;
            assert_eq!(r, Verdict::Consumed(None), "the nonce spent");
            let r = revert_verdict(&chain_at(None).await, &w, decode_revert(err)).await;
            assert!(
                matches!(&r, Verdict::Requeue(e) if e.starts_with("mtxNonce: ")),
                "an unread nonce: {r:?}"
            );
        }
        let w = work("UADisableAuditor", "gov_router");
        for (err, want) in [
            (&not_listed, "AuditorNotListed("),
            (
                &A::AuditorAlreadyListed { auditorUA: ua }.abi_encode(),
                "AuditorAlreadyListed(",
            ),
            (&A::AuditorGroupZero {}.abi_encode(), "AuditorGroupZero"),
            (
                &A::AuditorConsentRequired { auditorUA: ua }.abi_encode(),
                "AuditorConsentRequired(",
            ),
        ] {
            let r = revert_verdict(&chain, &w, decode_revert(err)).await;
            assert!(
                matches!(&r, Verdict::Dead(e) if e.starts_with(want)),
                "the setter: {r:?}"
            );
        }
    }

    #[tokio::test]
    async fn auditor_payment_verdicts_pqz() {
        auditor_payment_verdicts("pqz").await;
    }

    #[tokio::test]
    async fn auditor_payment_verdicts_zether() {
        auditor_payment_verdicts("zether").await;
    }

    /// CTR-GOV-0038 (plan RH4): the router's `UASetRoleHolderLevel` and `UAGrantRole` at fee 0. A level out of range
    /// (`RoleHolderLevelInvalid`, the setter) and a holder the level excludes (`RoleNotContract`, a grant; review M-6) are the job's
    /// own terms: `dead` by the decoded name, zero sends. A spent nonce is `consumed`; a nonce that cannot be read waits `queued`.
    #[tokio::test]
    async fn role_holder_level_verdicts() {
        let v = crate::typed::testkit::vectors();
        let job = |kind: &str| {
            let mut op = crate::typed::testkit::op_of(kind, "gov_router", &v).unwrap();
            // signed by the lane's own test holder (`resign`)
            op["envelope"]["from"] = json!(format!("{:#x}", payer().into_word()));
            op["auth"]["signature"] = json!(format!("0x{}", "11".repeat(65)));
            assert_eq!(op["envelope"]["fee"], "0", "relayed at fee 0");
            json!({"id": 7, "kind": "ua_metatx", "op": op})
        };
        let account = B256::repeat_byte(0xe0);
        let run = |kind: &'static str, mtx_nonce: Option<u64>, err: Option<Vec<u8>>| {
            let job = job(kind);
            let router: Address = job["op"]["token"].as_str().unwrap().parse().unwrap();
            async move {
                let e = Evm {
                    mtx_nonce,
                    sim_err: err,
                    ..Default::default()
                };
                let (r, rpc) =
                    outcomes(e, vec![job], |c| c.governance_routers = vec![router]).await;
                let sent = rpc.lock().unwrap().sent.len();
                (r, sent)
            }
        };
        // the contract's bytes from its own signatures (`IGovernance.sol`), not from the node's declaration of them
        let revert = |sig: &str, words: Vec<u8>| {
            [&alloy::primitives::keccak256(sig)[..4], &words[..]].concat()
        };
        for (kind, err, want) in [
            (
                "UAGrantRole",
                revert(
                    "RoleNotContract(uint8,bytes32)",
                    (U256::from(1u8), account).abi_encode(),
                ),
                "RoleNotContract(",
            ),
            (
                "UASetRoleHolderLevel",
                revert(
                    "RoleHolderLevelInvalid(uint8)",
                    U256::from(3u8).abi_encode(),
                ),
                "RoleHolderLevelInvalid(",
            ),
        ] {
            let (r, sent) = run(kind, Some(0), Some(err.clone())).await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.contains(want),
                "{want}: {r:?}"
            );
            assert_eq!(sent, 0);
            let (r, sent) = run(kind, Some(u64::MAX), Some(err.clone())).await;
            assert_eq!(states_of(&r), ["consumed"], "{want}: {r:?}");
            assert_eq!(sent, 0);
            let (r, sent) = run(kind, None, Some(err)).await;
            assert_eq!(states_of(&r), ["queued"], "{want}: {r:?}");
            assert_eq!(sent, 0);
            let (r, sent) = run(kind, Some(0), None).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{kind}: {r:?}");
            assert_eq!(sent, 1, "{kind}: the control");
        }
    }

    /// The registry's two payment writes (the round 3 class rule's rows), each signed by a UA's key (the bytes are the
    /// contract's to check).
    pub(crate) fn payment_writes() -> [(&'static str, Vec<u8>); 2] {
        use crate::abi::IUARegistry as R;
        let ua = B256::repeat_byte(0x11);
        let sig = || crate::abi::UASig {
            keyData: Default::default(),
            signature: vec![7u8; 65].into(),
            members: vec![],
        };
        [
            (
                "setPaymentKemKey",
                R::setPaymentKemKeyCall {
                    ua,
                    family: 2,
                    version: 1,
                    kem: R::KemKey {
                        scheme: 1,
                        mlkemEk: vec![3u8; 1568].into(),
                        x25519: B256::repeat_byte(4),
                    },
                    sig: sig(),
                }
                .abi_encode(),
            ),
            (
                "setPaymentRequest",
                R::setPaymentRequestCall {
                    ua,
                    family: 2,
                    chainUid: B256::repeat_byte(0x22),
                    token: Address::repeat_byte(0x70),
                    seq: 5,
                    kemVersion: 1,
                    kemPkHash: B256::ZERO,
                    k: 7,
                    aK: vec![1u8; 64].into(),
                    sig: sig(),
                }
                .abi_encode(),
            ),
        ]
    }

    /// A `call` job of a payment write on the registry `reg` (the plain row's named fields), deadline `until`.
    pub(crate) fn payment_job(reg: Address, data: Vec<u8>, until: u64) -> Value {
        let op = crate::typed::call_op("registry", reg, &data, &until.to_string()).unwrap();
        json!({"id": 9, "kind": "call", "op": op})
    }

    /// Review round 3 class rule (controller 2026-12-06; closes E-11 and E-12, replaces B-7 / E-6): on the registry's
    /// `setPaymentKemKey` and `setPaymentRequest` a simulation refusal is never the node's verdict. For each writer a
    /// revert (`UAPaymentRequestSeq`, `UAPaymentRequestVersion`, `UAUnauthorized`) waits `queued` under its decoded
    /// name with zero sends (`PAYMENT_WRITE_REFUSED: <error>`, the tag `gas_capped` puts on the registry's own answer,
    /// review R3-2). Review E-7, the control: a router job whose target reverts the same errors keeps the plain path
    /// (here its subject nonce spent: `consumed`).
    #[tokio::test]
    async fn payment_rows_refusals_wait_queued() {
        use crate::abi::IUARegistry as R;
        use crate::guard::Verdict;
        use alloy::sol_types::SolError;
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        for (name, data) in payment_writes() {
            for (sim, err) in [
                ("pay_seq", "UAPaymentRequestSeq("),
                ("pay_version", "UAPaymentRequestVersion("),
                ("ua_unauthorized", "UAUnauthorized("),
            ] {
                let e = Evm {
                    mtx_nonce: Some(0),
                    sim: Some(sim),
                    ..Default::default()
                };
                let (r, rpc) = outcomes(e, vec![call_job(9, reg, data.clone())], cfg).await;
                assert!(
                    r.len() == 1
                        && r[0].0 == "queued"
                        && r[0].1.starts_with(&format!("PAYMENT_WRITE_REFUSED: {err}")),
                    "{name} {sim}: {r:?}"
                );
                assert!(
                    rpc.lock().unwrap().sent.is_empty(),
                    "{name} {sim}: zero sends"
                );
            }
        }
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(u64::MAX),
            ..Default::default()
        })
        .await;
        let chain =
            crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random()).unwrap();
        let v = crate::typed::testkit::vectors();
        let w = work_of_op(
            Some(1),
            &crate::typed::testkit::op_of("UAMint", "gov_router", &v).unwrap(),
            None,
        )
        .unwrap()
        .0;
        let ua = B256::repeat_byte(0x11);
        for err in [
            R::UAPaymentRequestVersion { ua, kemVersion: 1 }.abi_encode(),
            R::UAPaymentRequestSeq { seq: 5 }.abi_encode(),
            crate::abi::IUALedger::UAUnauthorized { ua }.abi_encode(),
        ] {
            // as decoded, and as `gas_capped` would tag it (the tag alone never makes a job a payment write)
            let e = crate::abi::decode_revert(&err);
            for reason in [
                e.clone(),
                format!("{}: {e}", crate::guard::PAYMENT_WRITE_REFUSED),
            ] {
                let r = revert_verdict(&chain, &w, reason.clone()).await;
                assert!(
                    matches!(&r, Verdict::Consumed(None)),
                    "router job, {reason}: {r:?}"
                );
            }
        }
    }

    /// Review round 3 fix check R3-2: only the registry's own answer is the class rule's; a refusal the node writes itself
    /// keeps its verdict. Each payment write whose estimate is above `max_gas_per_tx`, or whose simulation runs out of gas,
    /// is `dead` by the node's text, nothing sent; the control, the same write under the cap, is sent.
    #[tokio::test]
    async fn payment_rows_over_the_lane_cap_are_dead() {
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 1_000_000;
        };
        for (name, data) in payment_writes() {
            for (estimate, want) in [(1_000_001, "dead"), (900_000, "broadcast")] {
                let e = Evm {
                    mtx_nonce: Some(0),
                    estimate: Some(estimate),
                    ..Default::default()
                };
                let (r, rpc) = outcomes(e, vec![call_job(9, reg, data.clone())], cfg).await;
                let last = r.last().unwrap();
                assert_eq!(last.0, want, "{name} {estimate}: {r:?}");
                if want == "dead" {
                    assert!(
                        last.1.contains("above max_gas_per_tx 1000000"),
                        "{name}: {r:?}"
                    );
                    assert!(rpc.lock().unwrap().sent.is_empty(), "{name}: zero sends");
                }
            }
            // the RPC's out-of-gas text (`scaas-rpc`: a call over 2^24 or the RPC's gas cap) is the node's, not the
            // registry's answer: `dead`, never `PAYMENT_WRITE_REFUSED`
            let e = Evm {
                mtx_nonce: Some(0),
                sim: Some("oog"),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![call_job(9, reg, data.clone())], cfg).await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.contains("over the 2^24 regular gas"),
                "{name} oog: {r:?}"
            );
            assert!(
                rpc.lock().unwrap().sent.is_empty(),
                "{name} oog: zero sends"
            );
        }
    }

    /// Review R3b-1 (NODE-JOB-0029, one rule): a payment write whose registry check reverts `UAKeyNotCached` (an ML-DSA key's
    /// expanded-key cache still incomplete) waits under `UA_KEY_NOT_CACHED`, as every job does, not the class rule's tag;
    /// zero sends.
    #[tokio::test]
    async fn payment_rows_key_not_cached_waits_by_its_name() {
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        for (name, data) in payment_writes() {
            let e = Evm {
                mtx_nonce: Some(0),
                sim: Some("not_cached"),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![call_job(9, reg, data)], cfg).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0].1.starts_with("UA_KEY_NOT_CACHED: UAKeyNotCached("),
                "{name}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{name}: zero sends");
        }
    }

    /// Review round 3 class rule: the wait ends at the job's deadline (NODE-JOB-0020). Past its `validUntil` each payment
    /// write is `dead` `SEND_WINDOW_CLOSED` (its bytes sign no deadline), nothing sent, though the chain would still refuse it (`UAPaymentRequestSeq`).
    #[tokio::test]
    async fn payment_rows_dead_past_their_deadline() {
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        for (name, data) in payment_writes() {
            let mut job = call_job(9, reg, data);
            job["op"]["validUntil"] = json!((now() - 1).to_string());
            let e = Evm {
                mtx_nonce: Some(0),
                sim: Some("pay_seq"),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![job], cfg).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0]
                        .1
                        .starts_with("SEND_WINDOW_CLOSED: past the job's own validUntil"),
                "{name}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{name}: zero sends");
        }
    }

    /// Review round 3 class rule: `dead` before the deadline comes only from the node's own intake refusals. A payment
    /// write whose `ua` is not 32 bytes is refused at intake, `dead`, nothing simulated or sent.
    #[tokio::test]
    async fn payment_rows_intake_refusal_is_dead() {
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        for (name, data) in payment_writes() {
            let mut job = call_job(9, reg, data);
            job["op"]["args"]["ua"] = json!("0x11");
            let e = Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![job], cfg).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0].1.contains("BAD_PAYLOAD: args.ua: not bytes32"),
                "{name}: {r:?}"
            );
            let rpc = rpc.lock().unwrap();
            assert!(
                rpc.sent.is_empty() && !rpc.calls.iter().any(|m| m == "eth_estimateGas"),
                "{name}: zero sends, no simulation"
            );
        }
    }

    /// Task 25d (ZAP-0054 `kemPkHash`): the request's job names `kemPkHash` always; absent, it is refused at intake
    /// `BAD_PAYLOAD: args.kemPkHash: missing`, `dead`, nothing simulated or sent, beside the same job with the zero word
    /// written out, sent (the control). Review L-4: a non-zero word another version's is refused by the registry's
    /// simulation, `UAPaymentRequestKey` by name (the class rule's wait), zero sends; the version's hash is sent (the control).
    #[tokio::test]
    async fn payment_request_kem_pk_hash() {
        use crate::abi::IUARegistry as R;
        let reg = Address::repeat_byte(0x5e);
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        let data = payment_writes()[1].1.clone();
        assert_eq!(data[..4], R::setPaymentRequestCall::SELECTOR);
        for absent in [true, false] {
            let mut job = call_job(9, reg, data.clone());
            let args = job["op"]["args"].as_object_mut().unwrap();
            assert_eq!(
                args["kemPkHash"],
                json!(format!("{:#x}", B256::ZERO)),
                "the zero word written out"
            );
            if absent {
                args.remove("kemPkHash");
            }
            let e = Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![job], cfg).await;
            let rpc = rpc.lock().unwrap();
            if absent {
                assert!(
                    r.len() == 1
                        && r[0].0 == "dead"
                        && r[0].1.contains("BAD_PAYLOAD: args.kemPkHash: missing"),
                    "absent: {r:?}"
                );
                assert!(
                    rpc.sent.is_empty() && !rpc.calls.iter().any(|m| m == "eth_estimateGas"),
                    "absent: zero sends, no simulation"
                );
            } else {
                assert_eq!(r.last().unwrap().0, "broadcast", "zero: {r:?}");
                assert_eq!(rpc.sent.len(), 1, "zero: sent");
            }
        }
        for (h, sent) in [
            (B256::repeat_byte(0x55), false),
            (B256::repeat_byte(0x44), true),
        ] {
            let mut c = R::setPaymentRequestCall::abi_decode(&data).unwrap();
            c.kemPkHash = h;
            let e = Evm {
                mtx_nonce: Some(0),
                sim: Some("pay_key"),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![call_job(9, reg, c.abi_encode())], cfg).await;
            let rpc = rpc.lock().unwrap();
            if sent {
                assert_eq!(
                    r.last().unwrap().0,
                    "broadcast",
                    "the version's hash: {r:?}"
                );
                assert_eq!(rpc.sent.len(), 1, "the version's hash: sent");
            } else {
                assert!(
                    r.len() == 1
                        && r[0].0 == "queued"
                        && r[0]
                            .1
                            .starts_with("PAYMENT_WRITE_REFUSED: UAPaymentRequestKey("),
                    "another version's: {r:?}"
                );
                assert!(rpc.sent.is_empty(), "another version's: zero sends");
            }
        }
    }

    /// Closing review C2 / C2b (set-auditor spec §13): a held bit-32 confirm (requeued on `AUDITOR_NOT_READY`, held in the node
    /// store's `auditor_hold`) is sent again only at `auditorState()` status 2 with the held `pending` and `proposer`; status 1
    /// stays `queued`; status 0, 3, 4 or another proposal is `dead` `AUDITOR_PROPOSAL_GONE` with zero sends (sent, it would
    /// propose afresh); spent, `consumed`. The hold is the node's: a fresh process on the same store file gives the same verdict,
    /// the startup requeue of a job leased before a crash keeps it, a client row's `error` changes nothing, and only a final
    /// verdict drops it. Without a store the refusal is `dead` `AUDITOR_HOLD_UNSTORED`, never queued.
    #[tokio::test]
    async fn a_held_confirm_is_sent_only_while_confirmable() {
        use crate::abi::{decode_revert, IAuditorRouter as R, IAuditorSetter as A};
        use crate::store::ConfigSet;
        use alloy::sol_types::SolError;
        let v = crate::typed::testkit::vectors();
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
        let label = format!("{:#x}", signer.address());
        // a store file of its own, the lane known to it
        let new_store = |url: String| async move {
            let dir = std::env::temp_dir().join(format!(
                "scaas-hold-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let db = format!("sqlite://{}", dir.join("node.db").display());
            let st = crate::store::create(&db, "test").await.unwrap();
            let cfg = test_cfg(&url);
            let lanes = vec![crate::store::LaneRow {
                chain_key: cfg.chain_key(),
                label: format!(
                    "{:#x}",
                    PrivateKeySigner::from_bytes(&B256::repeat_byte(1))
                        .unwrap()
                        .address()
                ),
                account_index: 0,
                journal_max: None,
            }];
            crate::store::bootstrap(
                st.as_ref(),
                &ConfigSet {
                    chains: vec![cfg.chain_row()],
                    lanes,
                    ..Default::default()
                },
                1,
            )
            .await
            .unwrap();
            (st, db)
        };
        for name in ["UASetAuditorKey", "UASetAuditorUA"] {
            let mut op = crate::typed::testkit::op_of(name, "gov_router", &v).unwrap();
            // the payer signs on the fake chain ([`resign`])
            op["envelope"]["from"] = json!(format!(
                "{:#x}",
                B256::left_padding_from(payer().as_slice())
            ));
            op["args"]["chainUid"] = json!(format!("{:#x}", B256::from(U256::from(UID))));
            op["auth"] = json!({"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []});
            let op = resign(json!({"id": 9, "kind": "ua_metatx", "op": op}))["op"].clone();
            let router: Address = op["token"].as_str().unwrap().parse().unwrap();
            let w = work_of_op(Some(9), &op, None).unwrap().0;
            let (pending, proposer) = match R::mtxSetAuditorKeyCall::abi_decode(&w.data) {
                Ok(c) => (alloy::primitives::keccak256(&c.newKey), c.e.from),
                Err(_) => R::mtxSetAuditorUACall::abi_decode(&w.data)
                    .map(|c| (c.newAuditor, c.e.from))
                    .unwrap(),
            };
            let held = guard::auditor_proposal(&w.data).unwrap();
            let job = json!({"id": 9, "kind": "ua_metatx", "op": op.clone()});
            // one node process on `st`: the job pulled once (`row_error`: the client row carries an `error`; `leased`: it was
            // leased when the last process stopped, so this one requeues it at start)
            let run = |st: Option<crate::store::Store>,
                       state: Option<(u8, B256, B256)>,
                       nonce: u64,
                       row_error: bool,
                       leased: bool| {
                let (mut job, label, signer) = (job.clone(), label.clone(), signer.clone());
                if row_error {
                    job["error"] = json!("AUDITOR_NOT_READY: AuditorNotReady(9)");
                }
                async move {
                    let e = Evm {
                        mtx_nonce: Some(nonce),
                        auditor_state: state,
                        domain: crate::typed::domain_name("gov_router"),
                        ..Default::default()
                    };
                    let (url, rpc) = fake_evm(e).await;
                    let inflight = if leased {
                        json!([{"job_id": 9, "nonce": null, "state": "nonce_leased", "payload": job}])
                    } else {
                        json!([])
                    };
                    let (external_pull, o) = fake_external_pull(Fake {
                        jobs: vec![job],
                        tokens: toks(),
                        inflight,
                        ..Default::default()
                    })
                    .await;
                    let mut cfg = test_cfg(&url);
                    cfg.governance_routers = vec![router];
                    let mut s = Submitter::start_with(
                        crate::chain::tests::pinned_chain(&cfg, signer).unwrap(),
                        external_pull,
                        cfg,
                        "t#1".into(),
                        InflightSet::default(),
                        st.map(|st| (st, label)),
                    )
                    .await
                    .unwrap();
                    s.poll_outbox().await;
                    let r: Vec<(String, String)> = o
                        .lock()
                        .unwrap()
                        .reports
                        .iter()
                        .map(|r| {
                            (
                                r["chain_state"].as_str().unwrap().to_string(),
                                r["error"].as_str().unwrap_or_default().to_string(),
                            )
                        })
                        .collect();
                    let sent = rpc.lock().unwrap().sent.len();
                    (r, sent)
                }
            };
            let last = |r: &[(String, String)]| r.last().cloned().unwrap_or_default();
            let (url0, _) = fake_evm(Evm::default()).await;
            let key = test_cfg(&url0).chain_key();
            // the control: not held, the same call is sent (a first proposal), on a lane with a store and on one without;
            // a client row's `error` alone holds nothing
            let (st, _) = new_store(url0.clone()).await;
            for (store, row_error) in [
                (Some(st.clone()), false),
                (None, false),
                (Some(st.clone()), true),
            ] {
                let (r, sent) = run(store, None, 0, row_error, false).await;
                assert!(
                    sent == 1,
                    "{name}: not held (row error {row_error}): sent: {r:?}"
                );
            }
            let other = B256::repeat_byte(0x99);
            for (state, what) in [
                ((0, pending, proposer), "none"),
                ((3, pending, proposer), "expired"),
                ((4, pending, proposer), "void"),
                ((2, other, proposer), "another value"),
                ((2, pending, other), "another proposer"),
            ] {
                let (st, _) = new_store(url0.clone()).await;
                st.hold_auditor(&key, 9, &held, 1).await.unwrap();
                let (r, sent) = run(Some(st.clone()), Some(state), 0, false, false).await;
                assert!(
                    last(&r).0 == "dead" && last(&r).1.starts_with("AUDITOR_PROPOSAL_GONE"),
                    "{name}: {what}: {r:?}"
                );
                assert_eq!(sent, 0, "{name}: {what}: zero sends");
                assert_eq!(
                    st.auditor_hold(&key, 9).await.unwrap(),
                    None,
                    "{name}: {what}: the final verdict drops the hold"
                );
            }
            let (st, _) = new_store(url0.clone()).await;
            st.hold_auditor(&key, 9, &held, 1).await.unwrap();
            let (r, sent) = run(
                Some(st.clone()),
                Some((1, pending, proposer)),
                0,
                false,
                false,
            )
            .await;
            assert!(
                last(&r).0 == "queued" && last(&r).1.starts_with("AUDITOR_NOT_READY") && sent == 0,
                "{name}: waiting: {r:?}"
            );
            // `auditorState()` unread: queued, the hold kept
            let (r, sent) = run(Some(st.clone()), None, 0, false, false).await;
            assert!(last(&r).0 == "queued" && sent == 0, "{name}: unread: {r:?}");
            assert_eq!(
                st.auditor_hold(&key, 9).await.unwrap(),
                Some(held.clone()),
                "{name}: requeues keep the hold"
            );
            // gone, but its nonce spent (another relayer, a lost report): `consumed`, never `dead`
            let (r, sent) = run(
                Some(st.clone()),
                Some((0, B256::ZERO, B256::ZERO)),
                1,
                false,
                false,
            )
            .await;
            assert!(
                last(&r).0 == "consumed" && sent == 0,
                "{name}: landed: {r:?}"
            );
            let (st, _) = new_store(url0.clone()).await;
            st.hold_auditor(&key, 9, &held, 1).await.unwrap();
            let (r, sent) = run(Some(st), Some((2, pending, proposer)), 0, false, false).await;
            assert_eq!(sent, 1, "{name}: confirmable: sent: {r:?}");

            // the hold is the node's own: a refusal writes it; a fresh process on the same store file (the first one gone),
            // started after a crash with the job leased (the startup requeue), gives the same verdict
            let (st, db) = new_store(url0.clone()).await;
            let (url, _) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut cfg = test_cfg(&url);
            cfg.governance_routers = vec![router];
            let s = Submitter::start_with(
                crate::chain::tests::pinned_chain(&cfg, signer.clone()).unwrap(),
                external_pull,
                cfg,
                "t#1".into(),
                InflightSet::default(),
                Some((st.clone(), label.clone())),
            )
            .await
            .unwrap();
            s.refused(
                &w,
                decode_revert(&A::AuditorNotReady { eta: 9 }.abi_encode()),
            )
            .await;
            assert!(
                o.lock()
                    .unwrap()
                    .reports
                    .iter()
                    .any(|r| r["chain_state"] == "queued"),
                "{name}: requeued"
            );
            assert_eq!(
                st.auditor_hold(&key, 9).await.unwrap(),
                Some(held.clone()),
                "{name}: held in the store"
            );
            drop((s, st));
            let st = crate::store::open(&db, "test").await.unwrap();
            for state in [
                (0, pending, proposer),
                (3, pending, proposer),
                (4, pending, proposer),
            ] {
                let (r, sent) = run(Some(st.clone()), Some(state), 0, false, true).await;
                assert!(
                    r.iter().any(|x| x.1 == "requeued at node start"),
                    "{name}: the startup requeue ran: {r:?}"
                );
                assert!(
                    last(&r).0 == "dead"
                        && last(&r).1.starts_with("AUDITOR_PROPOSAL_GONE")
                        && sent == 0,
                    "{name}: fresh process, status {}: {r:?}",
                    state.0
                );
                st.hold_auditor(&key, 9, &held, 1).await.unwrap(); // the next status, the same hold
            }
            // without a store the refusal never queues the confirm
            let (url, _) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.governance_routers = vec![router]
            })
            .await
            .unwrap();
            s.claimed = Some((9, SentBefore::No));
            s.refused(
                &w,
                decode_revert(&A::AuditorNotReady { eta: 9 }.abi_encode()),
            )
            .await;
            let r = o.lock().unwrap().reports.clone();
            assert!(
                r.len() == 1
                    && r[0]["chain_state"] == "dead"
                    && r[0]["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("AUDITOR_HOLD_UNSTORED"),
                "{name}: no store: {r:?}"
            );
        }
    }

    /// As `Frozen`: `ComplianceRegistryUnavailable` (the token's bounded registry call failed) is a refusal, named, never `dead`.
    #[tokio::test]
    async fn registry_unavailable_is_refusal() {
        let (url, rpc) = fake_evm(Evm {
            sim: Some("registry_unavailable"),
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job(7)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        lane(&url, external_pull, 1, InflightSet::default())
            .await
            .poll_outbox()
            .await;
        assert_eq!(states(&o), ["queued"]);
        let err = o.lock().unwrap().reports[0]["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            err.starts_with("REGULATED_REFUSED: ComplianceRegistryUnavailable("),
            "{err}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    /// PAY-FIX2 / NODE-GW-0007 / MT-8, wired into the submitter: refusals come before any simulation or signature.
    #[tokio::test]
    async fn the_guard_runs_before_simulation_and_signing() {
        let run = |e: Evm, jobs: Vec<Value>, dex: Option<Address>| async move {
            let (url, rpc) = fake_evm(e).await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs,
                tokens: json!([{"address": format!("{TOKEN:#x}"), "decimals": 6}]),
                ..Default::default()
            })
            .await;
            lane_with(&url, external_pull, 1, InflightSet::default(), dex)
                .await
                .poll_outbox()
                .await;
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            let sent = rpc.lock().unwrap().sent.len();
            (
                last["chain_state"].as_str().unwrap().to_string(),
                last["error"].as_str().unwrap_or_default().to_string(),
                sent,
                rpc,
            )
        };
        let call = |target: Address, data: Vec<u8>| call_job(9, target, data);
        // a lane's own token balance never leaves: `transfer` is no entry, there is no hex path to it
        let steal = IToken::transferCall {
            to: Address::repeat_byte(0x7e),
            value: U256::from(1),
        }
        .abi_encode();
        let (st, err, sent, _) = run(
            Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            },
            vec![call(TOKEN, steal)],
            None,
        )
        .await;
        assert_eq!((st.as_str(), sent), ("consumed", 0));
        assert!(err.contains("UNKNOWN_ENTRY"), "{err}");
        // a row on a target it does not name: `mtxSettle` on a registered token
        let settle = settle_calldata();
        let (st, err, ..) = run(
            Evm::default(),
            vec![call(TOKEN, settle.clone())],
            Some(TOKEN),
        )
        .await;
        assert_eq!(st, "consumed");
        assert!(err.starts_with("unknown: CALL_TARGET_REFUSED"), "{err}");
        // a meta-transaction on a contract of another chain
        let (st, err, sent, _) = run(
            Evm {
                uid: Some(0x25),
                mtx_nonce: Some(0),
                ..Default::default()
            },
            vec![job(7)],
            None,
        )
        .await;
        assert_eq!((st.as_str(), sent), ("dead", 0));
        assert!(err.starts_with("CHAIN_UID_MISMATCH"), "{err}");
        // an order entry on a contract of another chain
        let inv_on = |token: Address| inv_job(8, token);
        let (st, err, sent, _) = run(
            Evm {
                uid: Some(0x25),
                ..Default::default()
            },
            vec![inv_on(TOKEN)],
            None,
        )
        .await;
        assert_eq!((st.as_str(), sent), ("dead", 0));
        assert!(err.starts_with("CHAIN_UID_MISMATCH"), "{err}");
        // an invalidation already in force is done, never dead
        let (st, err, sent, _) = run(
            Evm {
                sim: Some("min_nonce"),
                ..Default::default()
            },
            vec![inv_on(TOKEN)],
            None,
        )
        .await;
        assert_eq!(
            (st.as_str(), err.as_str(), sent),
            ("consumed", "already_invalidated", 0)
        );
        // mtxSettle on the chain's DEX: gas raised until every settlement settles (an empty MatchFailed is gas)
        let dex = Address::repeat_byte(0xd0);
        let (st, _, sent, rpc) = run(
            Evm {
                settle_from: 300_000,
                ..Default::default()
            },
            vec![call(dex, settle)],
            Some(dex),
        )
        .await;
        assert_eq!((st.as_str(), sent), ("broadcast", 1));
        let g = rpc.lock().unwrap().gas[0];
        assert!(
            g >= 300_000 && g == 0x30000 * 6 / 5 * 3 / 2,
            "estimate +20 %, then ×1.5 once: {g}"
        );
        // a contract signer's meta-tx gets the ERC-1271 floor
        let (st, _, _, rpc) = run(
            Evm {
                mtx_nonce: Some(0),
                contract_signer: true,
                ..Default::default()
            },
            vec![job(7)],
            None,
        )
        .await;
        assert_eq!(st, "broadcast");
        let len = rpc.lock().unwrap().sent[0].2.len();
        assert_eq!(rpc.lock().unwrap().gas[0], guard::erc1271_floor(len));
    }

    /// The token's invalidation on ids (R12, R38): a merged entry, a `ua_metatx` job.
    fn inv_job(id: i64, token: Address) -> Value {
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxInvalidateNonces", "contract": "token", "token": format!("{token:#x}"),
            "args": {"from": format!("{:#x}", payer().into_word()), "batch": "1", "minNonce": "9"},
            "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}, "validUntil": (now() + 300).to_string()}})
    }

    /// The jobs the SDK posts at `POST /v1/op` for an `OFFCHAIN` token's pool and its taxed payment, each written by the SDK's own test
    /// from an operation it made, its verdict with it (`clients/scaas-sdk/tests/common/pqz_made.rs`, `posted`): read as the gateway
    /// reads them, each builds the SDK's own calldata. An enveloped entry's verdict is not in its bytes yet: it is read by its fields.
    #[test]
    fn the_sdks_ops_are_read() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clients/scaas-sdk/tests/data/gateway_ops"
        );
        let (mut met, mut enveloped) = (0, 0);
        for f in std::fs::read_dir(dir).unwrap() {
            let name = f.unwrap().file_name().into_string().unwrap();
            let row = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
            let row: Value = serde_json::from_str(&row).unwrap();
            let op = &row["op"];
            let (w, ua) = work_of_op(None, op, None).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(format!("{:#x}", w.data), row["calldata"], "{name}");
            assert_eq!(json!(format!("{:#x}", w.to)), op["token"], "{name}");
            // what the chain takes the bytes until: the envelope's or the verdict's own time, no field of the job's beside them
            let until = match ua {
                true => &op["envelope"]["validUntil"],
                false => &op["args"]["pqzVerdict"]["pqzVerdict"]["validUntil"],
            };
            assert_eq!(json!(w.valid_until.to_string()), *until, "{name}");
            let t = w.typed.unwrap();
            assert_eq!(ua, op["envelope"].is_object(), "{name}");
            if ua {
                let (v, of) = (t.pqz_verdict.unwrap(), &op["args"]["pqz_verdict"]);
                assert_eq!(json!(v.epoch), of["pqzVerifierEpoch"], "{name}");
                assert_eq!(json!(v.valid_until.to_string()), of["validUntil"], "{name}");
                let sig = format!("{:#x}", v.auth.signature);
                assert_eq!(json!(sig), of["auth"]["signature"], "{name}");
                let fee = t.pqz_fee.unwrap().to_string();
                assert_eq!(json!(fee), op["args"]["pqz_fee"], "{name}");
                enveloped += 1;
            }
            met += 1;
        }
        // every pool entry of the SDK but the merged withdraw, and the taxed payment from a balance; that and step 1 have an envelope
        assert_eq!((met, enveloped), (9, 2));
    }

    /// The token's order entries on ids (R12, R38: `UATradeOrder`, `UASig`) as `ua_metatx` jobs (job-api.md): the cancel and the
    /// invalidation of every signer row of `uatrade_kat.json` (clientkeys, cross-checked by forge's `UATradeVectors.t.sol`) give its
    /// digests; their bytes are `typed_ops_kat_every_entry`'s (`CancelUAOrder`) and `invalidate_digests_match_the_vectors`'.
    #[test]
    fn entry_jobs_encode_as_the_token_reads_them() {
        let k: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/ua/uatrade_kat.json"
        ))
        .unwrap();
        let (chain, uid) = (
            k["chainId"].as_u64().unwrap(),
            k["chainUid"].as_str().unwrap().parse::<B256>().unwrap(),
        );
        let job = |op: Value| -> Job {
            serde_json::from_value(json!({"id": 1, "kind": "ua_metatx", "op": op})).unwrap()
        };
        let auth = |s: &Value| json!({"keyData": "0x", "signature": s, "members": []});
        let native = k["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "native")
            .unwrap();
        let token = native["order"]["domain"]["verifyingContract"].clone();
        let op = json!({"entry": "mtxCancelOrder", "struct": "CancelUAOrder", "contract": "token", "token": token,
            "args": {"order": native["order"]["message"]}, "auth": auth(&native["cancelAuth"]), "validUntil": "1800000300"});
        let w = work_from_job(&job(op.clone()), None).unwrap();
        assert_eq!(
            (w.valid_until, w.meta, w.entry),
            (1_800_000_300, None, true)
        );
        assert_eq!(
            format!(
                "{:#x}",
                w.typed.as_ref().unwrap().digest_on(chain, uid).unwrap()
            ),
            native["cancelDigest"].as_str().unwrap()
        );
        let inv = json!({"entry": "mtxInvalidateNonces", "contract": "token", "token": token, "validUntil": "1800000300",
            "args": native["invalidate"]["message"], "auth": auth(&native["invalidateAuth"])});
        let w = work_from_job(&job(inv), None).unwrap();
        assert_eq!(
            format!(
                "{:#x}",
                w.typed.as_ref().unwrap().digest_on(chain, uid).unwrap()
            ),
            native["invalidateDigest"].as_str().unwrap()
        );
        // mtxTrade is never a job; an order that is not one; the address form of the cancel is gone (legacy/ua-mtx-merge)
        for (bad, why) in [
            (
                json!({"entry": "mtxTrade", "contract": "token", "token": token}),
                "UNKNOWN_ENTRY",
            ),
            (
                json!({"entry": "mtxCancelOrder", "struct": "CancelOrder", "contract": "token", "token": token, "signature": "0x00"}),
                "UNKNOWN_ENTRY",
            ),
            (
                json!({"entry": "mtxCancelOrder", "struct": "CancelUAOrder", "contract": "token", "token": token, "auth": auth(&json!("0x"))}),
                "args.order: missing",
            ),
            (
                json!({"entry": "mtxCancelOrder", "struct": "CancelUAOrder", "contract": "token", "token": token, "args": {"order": {}}, "auth": auth(&json!("0x"))}),
                "args.order.from: missing",
            ),
        ] {
            assert!(
                work_from_job(&job(bad), None)
                    .unwrap_err()
                    .to_string()
                    .contains(why),
                "{why}"
            );
        }
    }

    /// Review H6/N2: cùng digest từ gateway (lane A) và outbox (lane B) ⇒ một chữ ký; job outbox bỏ qua trước claim.
    /// Lỗi tạm thời nhả digest ngay (không ai bị chặn tới hết hạn).
    #[tokio::test]
    async fn one_digest_is_signed_once_across_lanes_and_released_on_transient_errors() {
        // Fable recheck 7 R7-3: each job built once: `job()` stamps `validUntil` from the clock, so two calls a second apart are
        // two ops (other digests), and the test would pass or fail by the second
        let j7 = job(7);
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![j7.clone()],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let set = InflightSet::default();
        let mut a = lane(&url, external_pull.clone(), 1, set.clone()).await;
        let mut b = lane(&url, external_pull, 2, set.clone()).await;
        let mut w = work_from_job(&serde_json::from_value(resign(j7)).unwrap(), None).unwrap();
        w.job_id = None; // the gateway's path
        a.submit(w.clone()).await;
        b.poll_outbox().await;
        a.submit(w).await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 1);
        let claims = o.lock().unwrap().claims;
        assert_eq!(
            (claims, states(&o).len()),
            (0, 0),
            "skipped before relay_claim"
        );

        let j8 = job(8);
        let (url, _) = fake_evm(Evm {
            sim: Some("transport"),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![j8.clone()],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let set = InflightSet::default();
        let want = {
            let j: Job = serde_json::from_value(resign(j8)).unwrap();
            work_from_job(&j, None)
                .unwrap()
                .typed
                .unwrap()
                .digest_on(31337, B256::from(U256::from(UID)))
                .unwrap()
        };
        lane(&url, external_pull, 1, set.clone())
            .await
            .poll_outbox()
            .await;
        assert_eq!(states(&o), ["queued"]);
        assert!(!set.contains(&want), "released on a transient error");
    }

    /// NODE-LANE-0010 for every origin (review T2 I1): an outbox job's unbound `feeRecipient`/`relayer` never reach the
    /// chain as the job carries them; payee fee is refused, not dropped (m5); the in-flight key is the token's
    /// digest, never the job's `digest` (m6).
    #[tokio::test]
    async fn outbox_jobs_are_normalized_and_keyed_by_the_token_digest() {
        let (thief, ours) = (Address::repeat_byte(0x7e), Address::repeat_byte(0x99));
        let UaMtx::Transfer(mut t) = meta(7) else {
            unreachable!()
        };
        (t.mode, t.fee, t.feeRecipient, t.relayer) = (0x20, U256::from(1_000u64), thief, thief); // FIXED fee, nothing bound
        let raw = |t: &UAMetaTransfer| {
            let mut j = job(1);
            j["digest"] = json!(format!("0x{}", "99".repeat(32)));
            j["m"] = UaMtx::Transfer(t.clone()).to_wire().1;
            j
        };
        let unbound = |m: &UaMtx| match m {
            UaMtx::Transfer(t) => (t.feeRecipient, t.relayer),
            UaMtx::Call(c) => (c.feeRecipient, c.relayer),
        };
        let sent = |v: Value, fr: Option<Address>| {
            let w = work_from_job(&serde_json::from_value(v).unwrap(), fr).unwrap();
            assert_eq!(w.meta.unwrap().digest, None, "never the job's digest");
            UaMtx::from_calldata(&w.data).unwrap().0
        };
        let m = sent(raw(&t), Some(ours));
        assert_eq!(unbound(&m), (ours, Address::ZERO));
        let m = sent(raw(&t), None);
        assert_eq!(
            unbound(&m),
            (Address::ZERO, Address::ZERO),
            "unset: the contract pays msg.sender"
        );
        let bound = UAMetaTransfer {
            mode: 0x23,
            ..t.clone()
        };
        assert_eq!(
            sent(raw(&bound), Some(ours)),
            UaMtx::Transfer(bound.clone()),
            "bound fields are the signer's"
        );
        let mut rf = raw(&t);
        rf["payee_fee"] = json!({"fee": "1", "feeRecipient": format!("{thief:#x}"), "validUntil": "1", "signature": "0x"});
        let e = work_from_job(&serde_json::from_value(rf.clone()).unwrap(), None)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("PAYEE_FEE_REFUSED"),
            "payee fee is not built: {e}"
        );
        // owner 2026-11-12 (CTR-MTX-0086): the old field name is refused by name, whichever field the job also carries
        for keep in [true, false] {
            let mut old = if keep { rf.clone() } else { raw(&t) };
            old["receiver_fee"] = rf["payee_fee"].clone();
            let e = work_from_job(&serde_json::from_value(old).unwrap(), None)
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("RECEIVER_FEE_REFUSED") && e.contains("payee_fee"),
                "{e}"
            );
        }
        assert!(
            work_from_job(&serde_json::from_value(raw(&t)).unwrap(), None).is_ok(),
            "control: the plain job is built"
        );
        // through the lane: normalized on chain, keyed by the typed digest computed here
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![raw(&t)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let set = InflightSet::default();
        let mut s = lane(&url, external_pull, 1, set.clone()).await;
        s.poll_outbox().await;
        assert_eq!(states(&o), ["signed", "broadcast"]);
        let held = work_from_job(&serde_json::from_value(resign(raw(&t))).unwrap(), None)
            .unwrap()
            .typed
            .unwrap();
        assert!(
            set.contains(&held.digest_on(31337, B256::from(U256::from(UID))).unwrap()),
            "held while in flight"
        );
        assert!(
            !set.contains(&B256::repeat_byte(0x99)),
            "the job's own digest is no key"
        );
        let m = UaMtx::from_calldata(&rpc.lock().unwrap().sent[0].2)
            .unwrap()
            .0;
        assert_eq!(unbound(&m), (Address::ZERO, Address::ZERO));
    }

    /// Every report of one poll on a lane built with `tweak`, and the fake chain.
    async fn outcomes(
        mut e: Evm,
        jobs: Vec<Value>,
        tweak: impl FnOnce(&mut ChainCfg),
    ) -> (Vec<(String, String)>, Rpc) {
        // Fable E N-6: the token answers the domain of the kind its first job names, unless the test sets one
        e.domain = e.domain.or_else(|| {
            jobs.first()
                .and_then(|j| j["op"]["contract"].as_str())
                .and_then(crate::typed::domain_name)
        });
        let (url, rpc) = fake_evm(e).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs,
            tokens: toks(),
            ..Default::default()
        })
        .await;
        lane_cfg(&url, external_pull, 1, InflightSet::default(), tweak)
            .await
            .unwrap()
            .poll_outbox()
            .await;
        let r = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| {
                (
                    r["chain_state"].as_str().unwrap().to_string(),
                    r["error"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        (r, rpc)
    }

    /// A named op job for calldata as the old `call` job carried it: a plain row's fields, a relay fee with a named inner call,
    /// an entry with no row as itself.
    pub(crate) fn call_job(id: i64, target: Address, data: Vec<u8>) -> Value {
        let until = (now() + 300).to_string();
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        if sel == crate::abi::IRelayFeeRouter::relayCall::SELECTOR {
            // one `relay` on ids (R28): a native payer's own key (the `0x11…` sentinel [`resign`] replaces), a derived one's 96 bytes
            let c = crate::abi::IRelayFeeRouter::relayCall::abi_decode(&data).unwrap();
            let args = json!({"from": format!("{:#x}", c.from), "payee": format!("{:#x}", c.payee), "value": c.value.to_string(),
                "batch": c.batch.to_string(), "nonce": c.nonce.to_string(), "validUntil": c.validUntil.to_string(),
                "relayer": format!("{target:#x}")});
            let sig = if crate::metatx::native(&c.from).is_some() {
                "11".repeat(65)
            } else {
                "22".repeat(96)
            };
            return json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxRelayFee", "contract": "token", "token": format!("{:#x}", c.token),
                "args": args, "call": inner_op(), "auth": {"keyData": "0x", "signature": format!("0x{sig}"), "members": []}}});
        }
        let row = crate::typed::rows()
            .iter()
            .find(|r| !r.typed && r.selector == sel);
        let op = match row {
            Some(r) => crate::typed::call_op(r.contracts[0], target, &data, &until).unwrap(),
            None => {
                json!({"entry": "transfer", "token": format!("{target:#x}"), "args": {}, "validUntil": until})
            }
        };
        json!({"id": id, "kind": "call", "op": op})
    }

    /// A relay fee's job of [`ua_relay_data`].
    pub(crate) fn relay_job() -> Value {
        call_job(7, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000))
    }

    /// The relayed call of the relay-fee jobs: a named entry on `TARGET`, fee 0, the executor's to run.
    fn inner_op() -> Value {
        json!({"entry": "mtxCancelNonce", "contract": "token", "token": format!("{TARGET:#x}"), "args": {"lane": "9"},
            "envelope": {"from": format!("{:#x}", payer().into_word()), "batch": "1", "nonce": "0", "validUntil": (now() + 600).to_string(), "mode": 0,
                "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)},
            "auth": {"keyData": "0x", "signature": format!("0x{}", "22".repeat(65)), "members": []}})
    }

    fn settle_calldata() -> Vec<u8> {
        crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] }.abi_encode()
    }

    fn deploy_job(id: i64, target: Address) -> Value {
        let z = format!("{:#x}", B256::ZERO);
        json!({"id": id, "kind": "call", "op": {"entry": "deploy", "token": format!("{target:#x}"), "validUntil": (now() + 300).to_string(),
            "args": {"firstKey": {"kind": 0, "x": z, "y": z, "rpIdHash": z, "originHash": z}, "guardian": format!("{:#x}", Address::ZERO)}}})
    }

    fn owner_job(id: i64, target: Address) -> Value {
        json!({"id": id, "kind": "call", "op": {"entry": "mtxExecuteAsOwner", "contract": "account", "token": format!("{target:#x}"),
            "validUntil": (now() + 300).to_string(),
            "args": {"data": "0x", "nonce": "0", "validUntil": (now() + 300).to_string(), "sig": format!("0x{}", "11".repeat(65))}}})
    }

    /// Every job kind refuses hex by name; a job one change away passes (the positive controls are the jobs below).
    #[test]
    fn hex_data_refused() {
        let v = crate::typed::testkit::vectors();
        let op = crate::typed::testkit::op_of("UAUnwrap", "token", &v).unwrap();
        let ok = |j: Value| work_from_job(&serde_json::from_value::<Job>(j).unwrap(), None);
        ok(json!({"id": 1, "kind": "ua_metatx", "op": op})).unwrap();
        ok(job(7)).unwrap();
        let refused = |j: Value, what: &str| {
            let e = ok(j).unwrap_err().to_string();
            assert!(e.starts_with("HEX_DATA_REFUSED"), "{what}: {e}");
        };
        let mut hexop = op.clone();
        hexop["calldata"] = json!("0x1234");
        refused(
            json!({"id": 1, "kind": "metatx", "op": hexop}),
            "op.calldata",
        );
        let mut hexarg = op.clone();
        hexarg["args"]["data"] = json!("0x1234");
        refused(
            json!({"id": 1, "kind": "metatx", "op": hexarg}),
            "op.args.data",
        );
        refused(
            json!({"id": 1, "kind": "call", "call": {"target": format!("{TOKEN:#x}"), "calldata": "0x1234", "validUntil": "1"}}),
            "call",
        );
        refused(
            json!({"id": 1, "kind": "call", "calldata": "0x1234"}),
            "top-level calldata",
        );
        refused(
            json!({"id": 1, "kind": "metatx", "data": "0x1234"}),
            "top-level data",
        );
        refused(
            json!({"id": 1, "kind": "metatx", "op": "0x1234"}),
            "op as hex",
        );
        let mut hexcall = op.clone();
        hexcall["call"] = json!("0x1234");
        refused(
            json!({"id": 1, "kind": "metatx", "op": hexcall}),
            "op.call as hex",
        );
        let mut m = job(7);
        m["metatx"] = m["m"].take();
        m["metatx"]["data"] = json!("0x1234");
        refused(m, "metatx.data");
        let mut m = job(7);
        m["struct"] = json!("call");
        refused(m, "struct = call");
        let u = ua_job(7, &ua_meta(7));
        ok(u.clone()).unwrap();
        let mut m = u.clone();
        m["struct"] = json!("call");
        refused(m, "ua_metatx struct = call");
        let mut m = u;
        m["m"]["data"] = json!("0x1234");
        refused(m, "ua_metatx m.data");
        // a merged entry is a `ua_metatx` job only (R43)
        let e = ok(json!({"id": 1, "kind": "metatx", "op": op}))
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("OP_KIND_MISMATCH"), "{e}");
    }

    /// A job, by its kind's JSON, through serde and `work_from_job`, read back from the bytes: every row of the vector file.
    /// Fields come back as sent, so nothing was dropped, defaulted or reordered on the way; a second parse gives the same digest.
    #[test]
    fn job_api_explicit_json_roundtrip() {
        use crate::typed::testkit::{op_from_calldata, op_of, row_of, vectors};
        let v = vectors();
        let mut n = 0;
        for (name, o) in v["ops"].as_object().unwrap() {
            for kind in o["domains"].as_object().unwrap().keys() {
                let Some(mut op) = op_of(name, kind, &v) else {
                    continue;
                };
                let row = row_of(name, kind);
                if matches!(row.name, "UAPayUnderMandate" | "UADelegateRevoke") {
                    op["envelope"]["nonce"] = json!("0");
                    op["envelope"]["batch"] = json!(match row.name {
                        "UAPayUnderMandate" => crate::typed::mandate_pay_lane(
                            &crate::typed::testkit::hex(&op["args"]["entryRef"])
                        ),
                        _ => crate::typed::mandate_revoke_lane(
                            op["args"]["token"].as_str().unwrap().parse().unwrap(),
                            op["args"]["epoch"].as_str().unwrap().parse().unwrap()
                        ),
                    }
                    .to_string());
                }
                let job: Job = serde_json::from_str(&json!({"id": 3, "kind": if row.ua() { "ua_metatx" } else { "metatx" }, "op": op}).to_string()).unwrap();
                let w =
                    work_from_job(&job, None).unwrap_or_else(|e| panic!("{name} on {kind}: {e:#}"));
                let (env, mut args, sig) = op_from_calldata(row, &w.data);
                let off: &[&str] = match row.name {
                    "ZetherRollOver" | "ZetherSetRollOverMode" => &["accSeq", "modeNonce"],
                    "PqzRollOver" => &["rollSeq", "rolled", "entriesHash", "chainUid"], // CTR-PQZ-0041: the token reads them
                    "ZetherPoolDepositPublic" => &["chainUid", "deliveryHash"], // ZAP-0084: the token reads / hashes them
                    "ZetherPoolDepositHidden" => &crate::typed::testkit::DEPOSIT_HIDDEN_OFF, // ZAP-0084: the token reads / derives / hashes them
                    "ZetherPoolRagequit" => &crate::typed::testkit::RAGEQUIT_OFF, // ZAP-0084: the token reads / hashes them
                    "ZetherPoolAspRoot" => &["chainUid"], // ZAP-0084: the token reads it
                    _ => &[],
                };
                crate::typed::testkit::with_off(&mut args, &op, off);
                assert_eq!(env.as_ref(), op.get("envelope"), "{name}");
                assert_eq!(
                    args.to_string().to_lowercase(),
                    op["args"].to_string().to_lowercase(),
                    "{name}"
                );
                assert_eq!(
                    sig.as_ref(),
                    op.get("signature").or(op.get("auth")),
                    "{name}"
                );
                let mut again = op.clone();
                again["args"] = args;
                if let Some(e) = env {
                    again["envelope"] = e;
                }
                let p = Op::parse(&again, None).unwrap();
                assert_eq!(
                    (p.data, Some(p.typed.struct_hash)),
                    (w.data.clone(), w.typed.as_ref().map(|t| t.struct_hash)),
                    "{name}"
                );
                assert_eq!(
                    w.to,
                    op["token"].as_str().unwrap().parse::<Address>().unwrap(),
                    "{name}"
                );
                n += 1;
            }
        }
        // plan T34 added the router's eight regulated control rows to typed_ops.json (97 -> 105); pay-meta-tax T41: -> 110
        // (UAPayWithTax's three domains, the router's two tax ops); group 3f T46 / T47: -> 113, the router's three verifier ops
        // group 3h T61: -> 114, the router's `UASetProofStore`; group 3l: -> 116, the router's two wrap-limit ops
        // round 3r (CTR-GOV-0023): -> 127, the router's eleven admin rows; round 3s: -> 130, the router's three list / enable rows
        // round 3t: -> 131, the router's `UASetVerifierFee`; owner 2026-11-12: -> 132, the router's `UACreateInstance`
        // the three-key model (CTR-PQZ-0041): -> 133, `PqzRollOver`; round 3zc (CTR-GOV-0030): -> 135, the router's
        // `UASetMaxSupply`, `UASetMaxWrapSupply`; set-auditor (CTR-GOV-0031): -> 137, the router's `UASetAuditorKey`, `UASetAuditorUA`
        // CTR-GOV-0033 Change: -> 138, the router's `UACancelNonceFor`; CTR-GOV-0034: -> 140, the router's two pool exclusions
        // zether-pool T17 (ZAP-0084): -> 141, `ZetherPoolDepositPublic`; zether-pool T18 (ZAP-0084): -> 142, `ZetherPoolDepositHidden`
        // zether-pool T20 (ZAP-0084): -> 143, `ZetherPoolRagequit`; T23: -> 144, `ZetherPoolAspRoot`
        // pqz-pool L2 T10 (PQP-0020): -> 145, `UAPqzPoolDepositHidden`
        // pqz-tax C7: -> 151, the router's six ops of the confidential tax configuration; C10: -> 152, `UAPqzPayWithTax`
        assert_eq!(
            // zether-tax Z13: -> 153, `UAZetherPayWithTax`; CTR-GOV-0038: -> 154, `UASetRoleHolderLevel`
            // ABS-0003 to ABS-0006: -> 161, the router's seven ops of the auditor list
            // SAU-0072: -> 165, the four payments with a second auditor
            n,
            165,
            "every row with an entry, but the relay fees (relay_fee_call_object)"
        );
    }

    /// `EvmAdapter::call_key`, which the Hedera adapter delegates to (`the_hedera_lane_skips_bytes_already_in_flight` is the
    /// production path): a job whose call flies under another claimed `contract` is skipped before the claim; the same job with the
    /// set free is claimed (the control); a plain entry has no key of its own.
    #[tokio::test]
    async fn evm_call_key_follows_the_bytes() {
        use crate::adapter::ChainAdapter;
        let ua = |contract: &str| -> Value {
            json!({"id": 9, "kind": "ua_metatx", "op": {"entry": "mtxBurn", "contract": contract, "token": format!("{TOKEN:#x}"), "args": {"amount": "5"},
                "envelope": {"from": format!("{UA:#x}"), "batch": "9", "nonce": "0", "validUntil": "4000000000", "mode": 0,
                    "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)},
                "auth": {"keyData": "0x", "signature": format!("0x{}", "22".repeat(96)), "members": []}}})
        };
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let cfg = test_cfg(&url);
        let chain = crate::chain::tests::pinned_chain(
            &cfg,
            PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap(),
        )
        .unwrap();
        let a = crate::adapters::evm::EvmAdapter::new(
            &cfg,
            vec![chain],
            Arc::new(std::sync::RwLock::new(vec![TOKEN])),
        )
        .unwrap();
        let of = |j: Value| serde_json::from_value::<Job>(j).unwrap();
        let w = work_from_job(&of(ua("token")), None).unwrap();
        assert_eq!(
            a.call_key(&of(ua("pqz"))),
            Some(w.call_key()),
            "the claim moves the digest, not the bytes"
        );
        assert_eq!(
            a.call_key(&of(deploy_job(9, TOKEN))),
            None,
            "no typed digest, no key"
        );
        let held = InflightSet::default();
        let _flying = held
            .try_acquire_op(B256::repeat_byte(0x71), w.call_key())
            .unwrap();
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![ua("pqz")],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        // bounded both ways: if `call_key` regresses the job is claimed and follows a transaction until its `validUntil`
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            crate::adapter::step_once(&a, &external_pull, 0, "n#0", None, &held),
        )
        .await;
        assert_eq!(o.lock().unwrap().claims, 0, "skipped before the claim");
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![ua("pqz")],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        // the claimed job goes on to wait for a receipt the fake never gives: only the claim is this test's
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            crate::adapter::step_once(&a, &external_pull, 0, "n#0", None, &InflightSet::default()),
        )
        .await;
        assert_eq!(o.lock().unwrap().claims, 1, "the control");
    }

    /// A fixed op (its `validUntil` does not follow the clock, so two calls are one digest).
    fn op_job(id: i64) -> Value {
        let env = json!({"from": format!("{:#x}", payer().into_word()), "batch": "7", "nonce": "0", "validUntil": "4000000000", "mode": 0,
            "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)});
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxBurn", "contract": "token", "token": format!("{TOKEN:#x}"),
            "envelope": env, "args": {"amount": "5"}, "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}}})
    }

    /// G2 by the digest computed here: no contract is read for it, two lanes sign one op once, both keys are held, and it
    /// is the digest of `digest_on`. Under another claimed `contract` the digest differs but the bytes do not: still one send.
    #[tokio::test]
    async fn dedup_by_typed_digest() {
        let set = InflightSet::default();
        let e = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let (url, rpc) = fake_evm(e()).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![op_job(7)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut a = lane(&url, external_pull.clone(), 1, set.clone()).await;
        a.poll_outbox().await;
        assert_eq!(
            rpc.lock().unwrap().sent.len(),
            1,
            "{:?}",
            o.lock().unwrap().reports
        );
        let job0: Job = serde_json::from_value(resign(op_job(7))).unwrap();
        let mut w = work_from_job(&job0, None).unwrap();
        let chain = crate::chain::tests::pinned_chain(
            &test_cfg(&url),
            PrivateKeySigner::from_bytes(&B256::repeat_byte(2)).unwrap(),
        )
        .unwrap();
        let views = || {
            rpc.lock()
                .unwrap()
                .calls
                .iter()
                .filter(|m| *m == "eth_call")
                .count()
        };
        let calls = views();
        guard::fill_digest(&chain, &mut w).await.unwrap();
        let d = w.digest().unwrap();
        assert_eq!(
            views(),
            calls,
            "no contract is asked for the digest: only the cached chain_uid"
        );
        let want = w
            .typed
            .as_ref()
            .unwrap()
            .digest_on(31337, B256::from(U256::from(UID)))
            .unwrap();
        assert_eq!((d, w.meta.unwrap().digest), (want, Some(want)));
        assert!(set.contains(&d), "the key held is the typed digest");
        assert!(set.contains(&w.call_key()), "and the bytes");
        // the same op, the same digest: another lane does not sign it
        let (external_pull2, o2) = fake_external_pull(Fake {
            jobs: vec![op_job(8)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut b = lane(&url, external_pull2, 2, set.clone()).await;
        b.poll_outbox().await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 1, "one op, one send");
        assert_eq!(o2.lock().unwrap().claims, 0, "skipped before the claim");
        // the same bytes under another `contract`: the digest moved, the bytes did not: not signed twice (a UA signer, so no
        // local signature check catches the claim first)
        let ua = |contract: &str| {
            let mut j = call_job(9, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000));
            j["op"] = json!({"entry": "mtxBurn", "contract": contract, "token": format!("{TOKEN:#x}"), "args": {"amount": "5"},
                "envelope": {"from": format!("{UA:#x}"), "batch": "9", "nonce": "0", "validUntil": "4000000000", "mode": 0,
                    "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)},
                "auth": {"keyData": "0x", "signature": format!("0x{}", "22".repeat(96)), "members": []}});
            j
        };
        let set = InflightSet::default();
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            jobs: vec![ua("token")],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut first = lane(&url, external_pull, 1, set.clone()).await;
        first.poll_outbox().await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 1, "the control sends");
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![ua("pqz")],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        lane(&url, external_pull, 2, set).await.poll_outbox().await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 1, "one call, one send");
        assert_eq!(o.lock().unwrap().claims, 0, "skipped before the claim");
    }

    /// A signature the fake chain's payer really made: the sentinel `0x11…` of a job the payer signs becomes the real one over
    /// the typed digest of the job as it stands, so a test that changes a field keeps a valid job.
    pub(crate) fn resign(mut j: Value) -> Value {
        let uid = B256::from(U256::from(UID));
        let Ok(job) = serde_json::from_value::<Job>(j.clone()) else {
            return j;
        };
        let Ok(w) = work_from_job(&job, None) else {
            return j;
        };
        let Some(t) = &w.typed else { return j };
        let Some((who, sig)) = &t.signer else {
            return j;
        };
        if *who != payer() || sig[..] != [0x11; 65] {
            return j;
        }
        let d = t.digest_on(31337, uid).unwrap();
        let s = format!(
            "0x{}",
            alloy::hex::encode(payer_key().sign_hash_sync(&d).unwrap().as_bytes())
        );
        let at = if j.get("op").is_some() {
            &mut j["op"]
        } else {
            &mut j
        };
        if at.get("auth").is_some() {
            at["auth"]["signature"] = json!(s);
        } else {
            at["signature"] = json!(s);
        }
        j
    }

    fn payer_key() -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap()
    }

    fn payer() -> Address {
        payer_key().address()
    }

    fn states_of(r: &[(String, String)]) -> Vec<&str> {
        r.iter().map(|x| x.0.as_str()).collect()
    }

    /// Review T4 I1 (the reviewer's PoC `poc_unregistered_targets_are_relayed`, inverted): a transfer meta-tx or an
    /// order entry on a contract outside the registered tokens is never relayed, however it answers `chainUid()`.
    #[tokio::test]
    async fn unregistered_targets_are_refused() {
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job(7)],
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        lane(&url, external_pull, 1, InflightSet::default())
            .await
            .poll_outbox()
            .await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 0);
        assert_eq!(states(&o), ["dead"]);
        let other = Address::repeat_byte(0x99);
        let (r, rpc) = outcomes(Evm::default(), vec![inv_job(8, other)], |_| {}).await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 0);
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("TOKEN_NOT_SERVED"),
            "{r:?}"
        );
    }

    /// Fable recheck 4 R4-1: a refusal read while a failover endpoint answered is no verdict: the first endpoint answers
    /// `chainUid()` with a transport error, the failover one (of this chain, at the head) with another chain's uid: the job is
    /// back in the queue (`FAILOVER_ANSWER`), nothing sent. Control: the same answer from the first endpoint is `dead`; where
    /// the token answers no reading of the nonce, `consumed` as unknown.
    #[tokio::test]
    async fn a_refusal_on_a_failover_answer_is_requeued() {
        let uid = |uid_err, uid| Evm {
            uid_err,
            uid,
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let ways = [uid(Some("transport"), None), uid(None, Some(0x25))];
        let control = uid(None, Some(0x25));
        refused_on_a_failover_answer(ways, control, "CHAIN_UID_MISMATCH", "dead", "CHAIN").await;
        // `chainUid()` alone is the failover endpoint's; the first one's simulation refuses, and no contract answers the nonce
        let sim = |uid_err| Evm {
            uid_err,
            sim: Some("revert"),
            no_nonce: true,
            ..Default::default()
        };
        let ways = [sim(Some("transport")), sim(None)];
        let control = sim(None);
        refused_on_a_failover_answer(ways, control, "MetaTxBadNonce", "consumed", "unknown: ")
            .await;
    }

    /// The first endpoint and the failover one, the refusal `what` of the second; then the first refuses itself.
    async fn refused_on_a_failover_answer(
        [first, second]: [Evm; 2],
        control: Evm,
        what: &str,
        end: &str,
        why: &str,
    ) {
        let (first, first_rpc) = fake_evm(first).await;
        let (other, rpc) = fake_evm(Evm {
            failover: true,
            ..second
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job(7)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&first, external_pull, 1, InflightSet::default(), |c| {
            c.rpc_urls.push(other.clone())
        })
        .await
        .unwrap();
        s.poll_outbox().await;
        let reports = || -> Vec<(String, String)> {
            o.lock()
                .unwrap()
                .reports
                .iter()
                .map(|r| {
                    (
                        r["chain_state"].as_str().unwrap().to_string(),
                        r["error"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        };
        let r = reports();
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0].1.starts_with("FAILOVER_ANSWER")
                && r[0].1.contains(what),
            "{r:?}"
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 0);
        // the next job, refused on the first endpoint's own answer, ends: the count is per job (marked at its submit)
        {
            let mut e = first_rpc.lock().unwrap();
            (e.uid_err, e.uid, e.sim) = (control.uid_err, control.uid, control.sim);
        }
        o.lock().unwrap().jobs = vec![resign(job(8))];
        s.poll_outbox().await;
        let r = reports();
        assert!(
            r.last().is_some_and(|x| x.0 == end && x.1.starts_with(why)),
            "{r:?}"
        );
        let (r, _) = outcomes(control, vec![job(7)], |_| {}).await;
        assert!(r[0].0 == end && r[0].1.starts_with(why), "control: {r:?}");
    }

    /// Review T4 I3: the guard's chain facts — binding (mismatch never cached, a revert or no `chainUid()` unbound, a
    /// transport error transient), the factories and the DEX list by address, the gas bounds and the 1271 floor's
    /// signer — each pinned on the lane.
    #[tokio::test]
    async fn the_guard_derives_its_facts_from_the_chain_and_the_config() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        // two jobs to a contract of another chain: both refused (a mismatch is never cached as bound)
        let mut j8 = job(8);
        j8["m"]["batch"] = json!("8");
        let (r, rpc) = outcomes(
            Evm {
                uid: Some(0x25),
                ..ok()
            },
            vec![job(7), j8],
            |_| {},
        )
        .await;
        assert_eq!(
            (states_of(&r), rpc.lock().unwrap().sent.len()),
            (vec!["dead", "dead"], 0),
            "{r:?}"
        );
        // no `chainUid()` (it reverts): not bound
        let (r, _) = outcomes(
            Evm {
                uid_err: Some("revert"),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("CHAIN_UID_MISMATCH"),
            "{r:?}"
        );
        // an unreadable chain is transient: queued, never dead
        let (r, _) = outcomes(
            Evm {
                uid_err: Some("transport"),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        assert_eq!(states_of(&r), ["queued"], "{r:?}");
        // the factories and the DEX are known by address, never assumed
        let (x, af, tf, dex) = (
            Address::repeat_byte(0x31),
            Address::repeat_byte(0x32),
            Address::repeat_byte(0x33),
            Address::repeat_byte(0x34),
        );
        let cfg = move |c: &mut ChainCfg| {
            (c.account_factory, c.token_factory, c.dex) = (Some(af), Some(tf), Some(dex));
        };
        let settle = settle_calldata();
        for (j, want) in [
            (deploy_job(9, x), "dead"),
            (deploy_job(9, af), "broadcast"),
            (call_job(9, x, settle.clone()), "consumed"),
            (call_job(9, dex, settle.clone()), "broadcast"),
            (owner_job(9, tf), "dead"),
            (owner_job(9, x), "broadcast"),
        ] {
            let e = Evm {
                record: record_of(&j, 0),
                ..ok()
            };
            let (r, _) = outcomes(e, vec![j.clone()], cfg).await;
            assert_eq!(r.last().unwrap().0, want, "{j}: {r:?}");
        }
        // gas: an estimate above max_gas_per_tx is refused
        let (r, _) = outcomes(
            Evm {
                estimate: Some(3_000_001),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("above max_gas_per_tx"),
            "{r:?}"
        );
        // the first settle try never passes max
        let (r, rpc) = outcomes(ok(), vec![call_job(9, dex, settle.clone())], move |c| {
            cfg(c);
            c.max_gas_per_tx = 200_000;
        })
        .await;
        assert_eq!(
            (
                states_of(&r).last().copied(),
                rpc.lock().unwrap().gas.clone()
            ),
            (Some("broadcast"), vec![200_000])
        );
        // Amsterdam: a settlement may take more than 2^24 (state gas on top of the regular 2^24) up to max_gas_per_tx ...
        let (r, rpc) = outcomes(
            Evm {
                settle_from: guard::MAX_TX_GAS + 1,
                ..ok()
            },
            vec![call_job(9, dex, settle.clone())],
            move |c| {
                cfg(c);
                c.max_gas_per_tx = 1 << 25;
            },
        )
        .await;
        assert_eq!(states_of(&r).last().copied(), Some("broadcast"), "{r:?}");
        assert!(rpc.lock().unwrap().gas[0] > guard::MAX_TX_GAS);
        // ... but never past the chain's block gas limit, read from the chain
        let (r, rpc) = outcomes(
            Evm {
                settle_from: guard::MAX_TX_GAS + 1,
                block_gas: Some(guard::MAX_TX_GAS),
                ..ok()
            },
            vec![call_job(9, dex, settle.clone())],
            move |c| {
                cfg(c);
                c.max_gas_per_tx = 1 << 25;
            },
        )
        .await;
        assert_eq!(
            (r[0].0.as_str(), rpc.lock().unwrap().sent.len()),
            ("consumed", 0), // many orders in one job: no reading (`mark::MANY`)
            "{r:?}"
        );
        // ARCH-POS-0033 (owner 2026-11-30): a settlement job draws at most `DEX_SETTLE_STATE_GAS` of state gas beyond the
        // 2^24 regular, whatever max_gas_per_tx and the block allow: a settlement that settles only above it is refused,
        // nothing sent (a hostile token's reservoir draw, TokenCall); one that settles at it is sent within it
        let allowed = guard::MAX_TX_GAS + guard::DEX_SETTLE_STATE_GAS;
        for (from, want) in [(allowed + 1, "consumed"), (allowed, "broadcast")] {
            let (r, rpc) = outcomes(
                Evm {
                    settle_from: from,
                    block_gas: Some(200_000_000),
                    ..ok()
                },
                vec![call_job(9, dex, settle.clone())],
                move |c| {
                    cfg(c);
                    c.max_gas_per_tx = 200_000_000;
                },
            )
            .await;
            assert_eq!(r.last().unwrap().0, want, "{from}: {r:?}");
            assert!(
                rpc.lock().unwrap().gas.iter().all(|g| *g <= allowed),
                "{from}: {:?}",
                rpc.lock().unwrap().gas
            );
        }
        // the 1271 floor follows the signer, not the target
        let (_, rpc) = outcomes(
            Evm {
                code_only: Some(TOKEN),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        assert_eq!(
            rpc.lock().unwrap().gas,
            vec![0x30000 * 6 / 5],
            "an EOA signer on a contract token"
        );
        let (_, rpc) = outcomes(
            Evm {
                code_only: Some(payer()),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        let len = rpc.lock().unwrap().sent[0].2.len();
        assert_eq!(rpc.lock().unwrap().gas, vec![guard::erc1271_floor(len)]);
        // an EIP-7702 designator signer is an EOA (ECDSA only, owner ruling 2026-10-30): no 1271 floor
        let (_, rpc) = outcomes(
            Evm {
                designator: Some(payer()),
                ..ok()
            },
            vec![job(7)],
            |_| {},
        )
        .await;
        assert_eq!(
            rpc.lock().unwrap().gas,
            vec![0x30000 * 6 / 5],
            "a designator signer gets no 1271 floor"
        );
    }

    /// The Amsterdam gas model (EIP-7825 + EIP-8037): regular gas ≤ 2^24, the gas limit (regular + state) bounded by
    /// `max_gas_per_tx` and the chain's block gas limit, never by 2^24.
    #[tokio::test]
    async fn gas_follows_the_two_dimensional_model() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let cap = |c: &mut ChainCfg| c.max_gas_per_tx = 64_000_000;
        // regular ≤ 2^24, total > 2^24: the largest Zether edge cell measured under Amsterdam needs 31.2 M in total
        // (F185, ZetherGasLimit test_edge_*); accepted, its limit is the estimate + 20 %, past 2^24
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(31_200_000),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert_eq!(rpc.lock().unwrap().gas, vec![37_440_000]);
        // the block gas limit binds before max_gas_per_tx (a smaller chain, or the ramp after a reset)
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(31_200_000),
                block_gas: Some(30_000_000),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert!(r[0].0 == "dead" && r[0].1.starts_with("TX_EXCEEDS_CHAIN_LIMIT: gas 31200000 above the chain's block gas limit 30000000"), "{r:?}");
        assert!(rpc.lock().unwrap().sent.is_empty());
        // the padded limit stops at the block gas limit, never below the estimate
        let (_, rpc) = outcomes(
            Evm {
                estimate: Some(31_200_000),
                block_gas: Some(32_000_000),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(rpc.lock().unwrap().gas, vec![32_000_000]);
        // regular over 2^24 (1): the chain's simulation fails "out of gas" at its gas cap: refused, never requeued
        let (r, rpc) = outcomes(
            Evm {
                sim: Some("oog"),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("2^24 regular gas"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // regular over 2^24 (2): a calldata floor over 2^24 (261,910 B: 15,000 + 64 · 261,910 > 2^24) is refused before
        // any simulation; 261,909 B still goes
        let af = Address::repeat_byte(0x32);
        // (named fields pad to 32 B: the nearest lengths around the 261,910 B limit, 261,924 and 261,892 B)
        let deploy = |n: usize| {
            crate::abi::IUARegistry::storePqzPopCall {
                ua: B256::repeat_byte(1),
                version: 0,
                pqzPop: vec![0u8; n - 132].into(),
            }
            .abi_encode()
        };
        assert_eq!(
            (deploy(261_924).len(), deploy(261_892).len()),
            (261_924, 261_892)
        );
        let fac = move |c: &mut ChainCfg| {
            c.max_gas_per_tx = 64_000_000;
            c.ua_registries = vec![af];
        };
        let (r, rpc) = outcomes(ok(), vec![call_job(9, af, deploy(261_924))], fac).await;
        assert!(
            r[0].0 == "dead"
                && r[0].1.starts_with(
                    "TX_EXCEEDS_CHAIN_LIMIT: calldata floor 16778136 above the 2^24 regular gas"
                ),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, _) = outcomes(ok(), vec![call_job(9, af, deploy(261_892))], fac).await;
        assert_eq!(states_of(&r).last().copied(), Some("broadcast"), "{r:?}");
    }

    /// Review amsterdam-node M1, M2, L5: the fork is read per chain from its `latest` header; before Amsterdam (no
    /// `blockAccessListHash`: Osaka, an L2, anvil) the whole gas limit stays under 2^24 and there is no 64 gas/byte
    /// floor; the estimate-stage "gas required exceeds allowance" is a refusal; an unreadable block, or any other
    /// simulation error, is transient.
    #[tokio::test]
    async fn gas_follows_each_chains_fork_and_tells_refusals_from_transport() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let cap = |c: &mut ChainCfg| c.max_gas_per_tx = 64_000_000;
        // Osaka: an estimate over 2^24 is refused, a large one under it is padded to 2^24 at most
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(31_200_000),
                osaka: true,
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert!(
            r[0].0 == "dead"
                && r[0].1.starts_with("TX_EXCEEDS_CHAIN_LIMIT: gas ")
                && r[0].1.contains("above the 2^24 gas limit of a transaction"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(15_000_000),
                osaka: true,
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert_eq!(
            rpc.lock().unwrap().gas,
            vec![guard::MAX_TX_GAS],
            "clamped to 2^24 before Amsterdam"
        );
        // Amsterdam: the same estimate goes past 2^24
        let (_, rpc) = outcomes(
            Evm {
                estimate: Some(15_000_000),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(rpc.lock().unwrap().gas, vec![18_000_000]);
        // Osaka: no Amsterdam calldata floor (261,910 B is not refused by the node; the chain's own rules apply)
        let af = Address::repeat_byte(0x32);
        let big = crate::abi::IUARegistry::storePqzPopCall {
            ua: B256::repeat_byte(1),
            version: 0,
            pqzPop: vec![0u8; 261_792].into(),
        }
        .abi_encode();
        let fac = move |c: &mut ChainCfg| {
            c.max_gas_per_tx = 64_000_000;
            c.ua_registries = vec![af];
        };
        let (r, _) = outcomes(
            Evm {
                osaka: true,
                ..ok()
            },
            vec![call_job(9, af, big)],
            fac,
        )
        .await;
        assert_eq!(states_of(&r).last().copied(), Some("broadcast"), "{r:?}");
        // the estimate stage refuses (regular gas over 2^24 at the RPC's gas cap): dead, nothing sent
        let (r, rpc) = outcomes(
            Evm {
                sim: Some("estimate_oog"),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("gas required exceeds allowance"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // any other estimate error stays transient (classify_sim leaves it a transport error): queued, never dead
        let (r, _) = outcomes(
            Evm {
                sim: Some("estimate_down"),
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(states_of(&r), ["queued"], "{r:?}");
        // an unreadable block gas limit is transient too
        let (r, rpc) = outcomes(
            Evm {
                block_err: true,
                ..ok()
            },
            vec![job(7)],
            cap,
        )
        .await;
        assert_eq!(states_of(&r), ["queued"], "{r:?}");
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    /// NODE-GW-0007: a lane whose RPC block 0 does not derive the pinned chain_uid never starts (review T4 I3).
    #[tokio::test]
    async fn a_lane_never_starts_on_a_chain_whose_block_zero_is_not_the_pin() {
        let (url, _) = fake_evm(Evm {
            genesis: true,
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            ..Default::default()
        })
        .await;
        assert!(
            lane_cfg(&url, external_pull, 1, InflightSet::default(), |_| {})
                .await
                .is_err()
        );
    }

    /// The adapter path (Hedera and the generic runner) runs the same guard before simulating (review T4 I3).
    #[tokio::test]
    async fn the_adapter_path_runs_the_guard() {
        use crate::adapter::ChainAdapter;
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let cfg = test_cfg(&url);
        let chain = crate::chain::tests::pinned_chain(
            &cfg,
            PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap(),
        )
        .unwrap();
        let a = crate::adapters::evm::EvmAdapter::new(
            &cfg,
            vec![chain],
            Arc::new(std::sync::RwLock::new(vec![TOKEN])),
        )
        .unwrap();
        let steal = IToken::transferCall {
            to: Address::repeat_byte(0x7e),
            value: U256::from(1),
        }
        .abi_encode();
        let j: Job = serde_json::from_value(call_job(9, TOKEN, steal)).unwrap();
        assert!(
            matches!(a.build(&j, 0).await, Err(SimError::Revert(r)) if r.contains("UNKNOWN_ENTRY"))
        );
        let j: Job = serde_json::from_value(deploy_job(9, TOKEN)).unwrap();
        assert!(
            matches!(a.build(&j, 0).await, Err(SimError::Revert(r)) if r.starts_with("CALL_TARGET_REFUSED"))
        );
        let j: Job = serde_json::from_value(resign(job(7))).unwrap();
        assert!(
            a.build(&j, 0).await.is_ok(),
            "a registered token's transfer builds"
        );
    }

    /// Review T4 m1/m2: the registered tokens follow the client; a job rebuilt after a restart passes the guard (a
    /// refused one is only gap-filled) and is tracked with its original transaction's gas limit (review M3); only when
    /// the RPC does not know it, with `max_gas_per_tx` clamped by the block gas limit (Amsterdam: no longer 2^24); an
    /// unreadable block then fails the start (review L5).
    #[tokio::test]
    async fn tokens_refresh_and_rebuilt_jobs_pass_the_guard() {
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
        o.lock().unwrap().tokens = toks();
        s.sample().await;
        o.lock().unwrap().jobs = vec![resign(job(7))];
        s.poll_outbox().await;
        assert_eq!(
            (states(&o), rpc.lock().unwrap().sent.len()),
            (vec!["signed".to_string(), "broadcast".into()], 1)
        );
        let tracked = |payload: Value| {
            json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
            "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": payload}])
        };
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            ..Default::default()
        })
        .await;
        for (toks, kept) in [(toks(), true), (json!([]), false)] {
            let (external_pull, _) = fake_external_pull(Fake {
                tokens: toks,
                inflight: tracked(job(7)),
                ..Default::default()
            })
            .await;
            let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.max_gas_per_tx = 1 << 30
            })
            .await
            .unwrap();
            let sent = s.inflight.get(&0).expect("tracked");
            assert_eq!(
                (sent.work.is_some(), sent.gas),
                (kept, 200_000_000),
                "the block gas limit binds"
            );
        }
        // the original transaction's gas limit when the RPC knows it
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            tx_gas: Some(0x5_5555),
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked(job(7)),
            ..Default::default()
        })
        .await;
        let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            c.max_gas_per_tx = 1 << 30
        })
        .await
        .unwrap();
        assert_eq!(s.inflight.get(&0).expect("tracked").gas, 0x5_5555);
        // before Amsterdam the fallback stays under 2^24
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            osaka: true,
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked(job(7)),
            ..Default::default()
        })
        .await;
        let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            c.max_gas_per_tx = 1 << 30
        })
        .await
        .unwrap();
        assert_eq!(s.inflight.get(&0).expect("tracked").gas, guard::MAX_TX_GAS);
        // Fable recheck 6 R6-2: the tracked transaction unread (a transport error, not "unknown"): the lane does not start
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            tx_err: true,
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked(job(7)),
            ..Default::default()
        })
        .await;
        let e = lane_cfg(&url, external_pull, 1, InflightSet::default(), |_| {})
            .await
            .err()
            .expect("no start");
        assert!(e.to_string().contains("eth_getTransactionByHash"), "{e:#}");
        // no original gas and no block: the lane does not start (retried like any start-up RPC failure)
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            block_err: true,
            ..Default::default()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked(job(7)),
            ..Default::default()
        })
        .await;
        assert!(
            lane_cfg(&url, external_pull, 1, InflightSet::default(), |_| {})
                .await
                .is_err()
        );
    }

    /// Review P5 m7: a job tracked after a restart and refused by the guard is still reported: `mined` when its own
    /// transaction lands, `dead` when the gap-fill takes its nonce.
    #[tokio::test]
    async fn a_refused_rebuilt_job_is_reported_from_its_hash_or_the_gap_fill() {
        let tracked = json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
            "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": job(7)}]);
        for original in [true, false] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                count: 1,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: json!([]),
                inflight: tracked.clone(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            assert!(
                s.inflight.get(&0).expect("tracked").work.is_none(),
                "refused: only gap-filled"
            );
            if original {
                rpc.lock()
                    .unwrap()
                    .receipts
                    .insert(B256::repeat_byte(0x77), true);
            } else {
                rpc.lock().unwrap().count = 0; // still pending: the stuck nonce is replaced by a gap-fill
                s.track().await;
                let fill = rpc.lock().unwrap().sent.last().cloned().expect("gap-fill");
                assert_eq!((fill.1, fill.2.len()), (s.address(), 0));
                rpc.lock().unwrap().receipts.insert(fill.0, true);
            }
            s.track().await;
            assert_eq!(s.inflight_count(), 0);
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            match original {
                true => assert_eq!(
                    (last["chain_state"].as_str(), last["tx_hash"].as_str()),
                    (
                        Some("mined"),
                        Some(&*format!("{:#x}", B256::repeat_byte(0x77)))
                    )
                ),
                false => assert!(
                    last["chain_state"] == "dead"
                        && last["error"].as_str().unwrap().contains("gap-filled"),
                    "{last}"
                ),
            }
        }
    }

    /// Fable recheck 7 R7-1: the lane's `consumed` and Hedera's `op_consumed` read "not spent" on a failover endpoint (the first
    /// down) as no verdict (`Err`: every caller asks again); the controls: the first endpoint's "not spent" is `false`.
    #[tokio::test]
    async fn not_consumed_on_a_failover_answer_is_unread() {
        let w = work_from_job(&serde_json::from_value::<Job>(job(7)).unwrap(), None).unwrap();
        let (first, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (other, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            failover: true,
            ..Default::default()
        })
        .await;
        let (other_h, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            failover: true,
            failover_id: Some(296),
            ..Default::default()
        })
        .await;
        let one = test_cfg(&first);
        let two = ChainCfg {
            rpc_urls: vec!["http://127.0.0.1:9".into(), other],
            ..test_cfg(&first)
        };
        let chain = |c: &ChainCfg| {
            crate::chain::tests::pinned_chain(c, PrivateKeySigner::random()).unwrap()
        };
        assert!(
            guard::consumed(&chain(&one), &w).await.unwrap().is_none(),
            "control"
        );
        assert!(guard::consumed(&chain(&two), &w)
            .await
            .unwrap_err()
            .to_string()
            .starts_with("FAILOVER_ANSWER"));
        let job: Job = serde_json::from_value(job(7)).unwrap();
        let hedera = |urls: Vec<String>| {
            let c = ChainCfg {
                family: "hedera".into(),
                evm_chain_number: 296,
                rpc_urls: urls,
                ..test_cfg(&first)
            };
            crate::adapters::hedera::HederaAdapter::new(&c, vec![chain(&c)]).unwrap()
        };
        use crate::adapter::ChainAdapter;
        // scaas-rpc T13 point 6 (fixture correction): Hedera's first endpoint is chain 296, as the table
        let (first_h, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            failover_id: Some(296),
            ..Default::default()
        })
        .await;
        assert_eq!(
            hedera(vec![first_h]).op_consumed(&job).await.unwrap(),
            Some(false),
            "control: Hedera"
        );
        let e = hedera(vec!["http://127.0.0.1:9".into(), other_h])
            .op_consumed(&job)
            .await
            .unwrap_err();
        assert!(e.to_string().starts_with("FAILOVER_ANSWER"), "{e:#}");
    }

    /// Fable recheck 5 R5-2: at a restart, a tracked job refused on a failover endpoint's answer (the first endpoint answers
    /// `chainUid()` with a transport error, the failover one with another chain's) is no verdict: the lane does not start (it is
    /// retried), never a gap-fill and `dead`. Control: the same refusal from the first endpoint: only gap-filled.
    #[tokio::test]
    async fn a_tracked_job_refused_on_a_failover_answer_fails_the_start() {
        let tracked = json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
            "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": job(7)}]);
        let ok = || Evm {
            mtx_nonce: Some(0),
            count: 1,
            ..Default::default()
        };
        let (first, _) = fake_evm(Evm {
            uid_err: Some("transport"),
            ..ok()
        })
        .await;
        let (other, _) = fake_evm(Evm {
            uid: Some(0x25),
            failover: true,
            ..ok()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked.clone(),
            ..Default::default()
        })
        .await;
        let e = lane_cfg(&first, external_pull, 1, InflightSet::default(), |c| {
            c.rpc_urls.push(other.clone())
        })
        .await
        .err()
        .expect("no start");
        assert!(
            e.to_string().starts_with("FAILOVER_ANSWER")
                && e.to_string().contains("CHAIN_UID_MISMATCH")
                && e.to_string().contains("the node exits"),
            "{e:#}"
        );
        let (url, _) = fake_evm(Evm {
            uid: Some(0x25),
            ..ok()
        })
        .await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            inflight: tracked,
            ..Default::default()
        })
        .await;
        let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |_| {})
            .await
            .unwrap();
        assert!(
            s.inflight.get(&0).expect("tracked").work.is_none(),
            "control: refused on the first endpoint, only gap-filled"
        );
    }

    // ------------------------------------------------------------------ CTR-MTX-0026 / -0027 on EVM (T17)

    /// A pay job (pay-meta-tax spec §7.1): `{op: {entry: "mtxPay", token, args: {t, meta}, auth}}`, `meta` named per schema; the
    /// payment's `entryRef` the commitment of that `meta` (`tweak` edits the payment, `meta` the meta).
    fn pay_job(id: i64, pm: Value, tweak: impl FnOnce(&mut UAMetaTransfer)) -> Value {
        let UaMtx::Transfer(mut t) = meta(7) else {
            unreachable!()
        };
        t.entryRef = op_meta_id(&pm);
        tweak(&mut t);
        let (_, wire) = UaMtx::Transfer(t).to_wire();
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxPay", "contract": "token", "token": format!("{TOKEN:#x}"),
            "args": {"t": wire, "meta": pm}, "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}}})
    }

    /// `metaPayId` of a job's named `meta`, as the node builds it.
    fn op_meta_id(meta: &Value) -> B256 {
        let v = crate::typed::parse("PayMeta", meta, "meta").unwrap();
        crate::metatx::meta_pay_id(&crate::typed::pay_meta_of(&v).unwrap())
    }

    fn structured() -> Value {
        json!({"salt": format!("{:#x}", B256::repeat_byte(0x51)), "payNo": "0x00000000000000000000000000000000019a6e3c5f007a3b8c4d5e6f708192a3", "save": true, "schema": 2,
            "body": {"creditorRef": "RF18539007547034", "dueDate": "1830297600"}})
    }

    /// pay-meta-tax T42 (`pay_job_named_meta_builds_body`, `pay_job_free_lane_accepted`): the named meta's schema 2 body is
    /// `abi.encode(string creditorRef, uint64 dueDate)` and its commitment the paymeta.json row's; the pay is relayed as
    /// `mtxPay(t, auth, meta)` on any lane (O3: lane 7, nonce 3 too, no `payLane` check).
    #[tokio::test]
    async fn pay_job_named_meta_builds_body() {
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/metatx/paymeta.json"
        ))
        .unwrap();
        let row = v
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "structured_reference")
            .unwrap();
        let named = json!({"salt": row["salt"], "payNo": row["payNo"], "save": row["save"], "schema": 2,
            "body": {"creditorRef": "RF18539007547034", "dueDate": "1830297600"}});
        assert_eq!(
            format!("{:#x}", op_meta_id(&named)),
            row["payId"].as_str().unwrap(),
            "the forge row's commitment"
        );
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let (r, rpc) = outcomes(ok(), vec![pay_job(7, named.clone(), |_| {})], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let sent = rpc.lock().unwrap().sent[0].2.clone();
        let c = crate::abi::IMtxIds::mtxPayCall::abi_decode(&sent).unwrap();
        assert_eq!(
            format!("0x{}", alloy::hex::encode(&c.meta.body)),
            row["body"].as_str().unwrap()
        );
        assert_eq!(
            (
                format!("{:#x}", c.meta.payNo).as_str(),
                c.meta.save,
                c.meta.schema
            ),
            (
                "0x00000000000000000000000000000000019a6e3c5f007a3b8c4d5e6f708192a3",
                true,
                2
            )
        );
        assert_eq!(c.t.entryRef, op_meta_id(&named));
        let (r, _) = outcomes(
            Evm {
                mtx_nonce: Some(3),
                ..Default::default()
            },
            vec![pay_job(7, named, |t| t.nonce = U256::from(3))],
            |_| {},
        )
        .await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "a free lane: nonce 3, no payLane check: {r:?}"
        );
    }

    /// `pay_job_hex_meta_refused`, plan T83 (a text `payNo`, a short one, a non-bool `save`, `save` without a `payNo`),
    /// `PAY_META_MISMATCH`, `ENTRY_RETIRED`: refused by name before any RPC; the old `salt` + hex `meta` struct job too.
    #[tokio::test]
    async fn pay_job_refusals_by_name() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let refused = |r: &[(String, String)], what: &str| {
            assert!(r[0].0 == "dead" && r[0].1.contains(what), "{what}: {r:?}")
        };
        let mut hexed = structured();
        hexed["body"] = json!("0x1234");
        let mut bad = pay_job(7, structured(), |_| {});
        bad["op"]["args"]["meta"] = hexed;
        let (r, rpc) = outcomes(ok(), vec![bad], |_| {}).await;
        refused(&r, "HEX_ARGS_REFUSED");
        assert!(rpc.lock().unwrap().sent.is_empty());
        for (k, v, what) in [
            ("payNo", json!("INV-2026-0042"), "meta.payNo: not 0x-hex"),
            (
                "payNo",
                json!(format!("0x{}", "01".repeat(31))),
                "meta.payNo: not bytes32",
            ),
            ("save", json!("true"), "meta.save: not a bool"),
            (
                "payNo",
                json!(format!("{:#x}", B256::ZERO)),
                "PAY_META_SHAPE",
            ),
        ] {
            let mut m = structured();
            m[k] = v;
            let mut bad = pay_job(7, structured(), |_| {});
            bad["op"]["args"]["meta"] = m;
            let (r, rpc) = outcomes(ok(), vec![bad], |_| {}).await;
            refused(&r, what);
            assert!(rpc.lock().unwrap().sent.is_empty(), "{what}");
        }
        refused(
            &outcomes(
                ok(),
                vec![pay_job(7, structured(), |t| {
                    t.entryRef = B256::repeat_byte(0x42)
                })],
                |_| {},
            )
            .await
            .0,
            "PAY_META_MISMATCH",
        );
        let mut retired = pay_job(7, structured(), |_| {});
        retired["op"]["entry"] = json!("mtxPayMeta");
        refused(
            &outcomes(ok(), vec![retired], |_| {}).await.0,
            "ENTRY_RETIRED",
        );
        let mut old = job(7);
        (old["salt"], old["meta"]) = (
            json!(format!("{:#x}", B256::repeat_byte(3))),
            json!("0x0001"),
        );
        refused(
            &outcomes(ok(), vec![old], |_| {}).await.0,
            "HEX_ARGS_REFUSED",
        );
        let mut other = job(7);
        other["kind"] = json!("signed_op");
        assert!(
            outcomes(ok(), vec![other], |_| {}).await.0[0]
                .1
                .contains("unknown job kind"),
            "one job-kind rule"
        );
    }

    /// The UA-8 registry writes for `ua_registry` (typed-signing R1's explicit ABI, R1b's typed single-key entries), with these sizes (a `register`
    /// with or without its proof).
    fn ua_portable_writes(pqz_pop: usize) -> Vec<Vec<u8>> {
        use crate::abi::IUARegistry::*;
        let ua = B256::repeat_byte(0x11);
        let b = |n: usize, v: u8| Bytes::from(vec![v; n]);
        // scheme 1 key: 0x01 ‖ ek (1,568 B) ‖ x25519 (CTR-UA-0032, TS-D11)
        let kem = |v: u8| KemKey {
            scheme: 1,
            mlkemEk: b(1568, v),
            x25519: B256::repeat_byte(v),
        };
        let sig = |n: usize, v: u8| UASig {
            keyData: Bytes::new(),
            signature: b(n, v),
            members: vec![],
        };
        let attrs = || UAAttrs {
            pqzKey: b(18_432, 2),
            pqzPopHash: B256::repeat_byte(3),
            kem: kem(4),
            kemPkHash: B256::ZERO,
            paymentKems: vec![],
        };
        let members = |n: u16| {
            (0..n)
                .map(|i| MsigMember {
                    kind: 0x0131,
                    id: B256::repeat_byte(0x20 + i as u8),
                    weight: 1,
                })
                .collect()
        };
        let pops = |n: u16| {
            (0..n)
                .map(|i| crate::abi::MemberSig {
                    index: i,
                    members: vec![],
                    sig: b(3309, 13),
                })
                .collect()
        };
        let none = || UAAttrs {
            pqzKey: Bytes::new(),
            pqzPopHash: B256::ZERO,
            kem: KemKey {
                scheme: 0,
                mlkemEk: Bytes::new(),
                x25519: B256::ZERO,
            },
            kemPkHash: B256::ZERO,
            paymentKems: vec![],
        };
        vec![
            registerCall {
                kind: 0x0131,
                keyData: b(1952, 1),
                attrs: attrs(),
                pop: b(3309, 5),
                pqzPop: b(pqz_pop, 12),
            }
            .abi_encode(),
            setKemKeyCall {
                ua,
                version: 2,
                kem: kem(6),
                sig: sig(3309, 7),
            }
            .abi_encode(),
            storePqzPopCall {
                ua,
                version: 0,
                pqzPop: b(30_381, 8),
            }
            .abi_encode(),
            setPqzKeyCall {
                ua,
                version: 0,
                pqzKey: b(18_432, 9),
                pqzPopHash: B256::repeat_byte(10),
                sig: sig(3309, 11),
            }
            .abi_encode(),
            storePqzPopCall {
                ua,
                version: 1,
                pqzPop: b(30_381, 8),
            }
            .abi_encode(),
            setPqzKeyCall {
                ua,
                version: 1,
                pqzKey: b(18_432, 9),
                pqzPopHash: B256::repeat_byte(10),
                sig: sig(3309, 11),
            }
            .abi_encode(),
            // CTR-UA-0037: an `msig` member accepts its place; anyone submits, so the member needs no gas
            acceptMembershipCall {
                ua,
                memberSig: crate::abi::MemberSig {
                    index: 3,
                    members: vec![],
                    sig: b(3309, 36),
                },
            }
            .abi_encode(),
            registerMsigCall {
                structure: MsigStructure {
                    threshold: 2,
                    members: members(2),
                },
                attrs: attrs(),
                pop: pops(2),
                pqzPop: b(pqz_pop, 12),
            }
            .abi_encode(),
            // CTR-UA-0044: a structure update, anyone submits (fee 0)
            updateMsigCall {
                ua,
                version: 1,
                structure: MsigStructure {
                    threshold: 2,
                    members: members(3),
                },
                enabled: U256::from(7u8),
                validUntilBlock: 1_000,
                sigs: pops(2),
                chainUid_: B256::repeat_byte(0x7c),
            }
            .abi_encode(),
            // typed-signing R1b (TS-D13): the typed single-key entries (no PQZ / KEM holders: empty attributes)
            registerWebAuthnCall {
                key: WebAuthnKey {
                    x: B256::repeat_byte(14),
                    y: B256::repeat_byte(15),
                    rpIdHash: B256::repeat_byte(16),
                },
                attrs: none(),
                pop: b(640, 17),
                pqzPop: Bytes::new(),
            }
            .abi_encode(),
            registerMuSig2Call {
                kind: 0x0110,
                key: MuSig2Key {
                    aggKey: b(33, 18),
                    memberKeys: vec![b(33, 19), b(33, 20)],
                },
                attrs: none(),
                pop: b(64, 21),
                pqzPop: Bytes::new(),
            }
            .abi_encode(),
            registerFrostCall {
                kind: 0x0111,
                key: FrostKey {
                    groupKey: b(33, 22),
                    threshold: 2,
                    members: (0..3)
                        .map(|i| FrostMember {
                            commitments: vec![b(33, 23 + i), b(33, 26 + i)],
                            r: b(33, 29 + i),
                            z: B256::repeat_byte(32 + i),
                        })
                        .collect(),
                },
                attrs: none(),
                pop: b(64, 35),
                pqzPop: Bytes::new(),
            }
            .abi_encode(),
        ]
    }

    /// UA8-D16 / ruling R-node: the UA-8 registry writes (`register` with `UAAttrs`, `setKemKey`, `storePqzPop`,
    /// `setPqzKey`) are `call` jobs on the configured `ua_registry`: the guard's call table takes each there (bound to
    /// this chain) and the lane sends it byte for byte (no meta-tx, no fee); on another target, without `ua_registry`, or
    /// on a registry of another chain each is refused `CALL_TARGET_REFUSED` and nothing is sent. The selectors are
    /// pinned as literals here and in forge `test_ua_portable_writeSelectorsPinned`, so an ABI change fails on both sides.
    #[tokio::test]
    async fn ua_portable_registry_writes_are_call_jobs() {
        use crate::abi::IUARegistry::*;
        assert_eq!(
            registerCall::SIGNATURE,
            "register(uint16,bytes,(bytes,bytes32,(uint8,bytes,bytes32),bytes32,(uint8,uint64,(uint8,bytes,bytes32),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))[]),bytes,bytes)"
        );
        // ZAP-0054 (`UAAttrs.paymentKems` appended): 0x4e229efb -> 0xb0f5a5a1, 0x61947129 -> 0x0d379d6f, 0xee03a1fe -> 0x4fabfcbe,
        // 0xe1eddcdf -> 0x0839f58c, 0x7bd63410 -> 0x58c49db0
        assert_eq!(registerCall::SELECTOR, [0xb0, 0xf5, 0xa5, 0xa1]);
        assert_eq!(registerMsigCall::SELECTOR, [0x0d, 0x37, 0x9d, 0x6f]);
        assert_eq!(registerWebAuthnCall::SELECTOR, [0x4f, 0xab, 0xfc, 0xbe]);
        assert_eq!(registerMuSig2Call::SELECTOR, [0x08, 0x39, 0xf5, 0x8c]);
        assert_eq!(registerFrostCall::SELECTOR, [0x58, 0xc4, 0x9d, 0xb0]);
        assert_eq!(setKemKeyCall::SELECTOR, [0x6a, 0x33, 0x18, 0xf9]);
        // review D-5: the sixth registration and the two payment writes, the contract's pins (`registerBlsMulti` in
        // test_ua_portable_writeSelectorsPinned, `setPaymentKemKey` / `setPaymentRequest` in PaymentKem / PaymentRequest)
        assert_eq!(registerBlsMultiCall::SELECTOR, [0x8a, 0xf5, 0xd8, 0x00]);
        assert_eq!(setPaymentKemKeyCall::SELECTOR, [0x3c, 0xbc, 0x8a, 0x46]);
        // Task 25d (`kemPkHash`): 0x55904983 -> 0xd25ec809
        assert_eq!(setPaymentRequestCall::SELECTOR, [0xd2, 0x5e, 0xc8, 0x09]);
        // group 3g (KV-1): the versioned entries, the contract's pins (test_ua_portable_writeSelectorsPinned): 0x7fac161a -> 0x9f7be2a3,
        // 0x0052c1b5 -> 0xbd97b6a1
        assert_eq!(storePqzPopCall::SELECTOR, [0x9f, 0x7b, 0xe2, 0xa3]);
        assert_eq!(setPqzKeyCall::SELECTOR, [0xbd, 0x97, 0xb6, 0xa1]);
        assert_eq!(
            acceptMembershipCall::SIGNATURE,
            "acceptMembership(bytes32,(uint16,(uint16,bytes)[],bytes))"
        );
        assert_eq!(acceptMembershipCall::SELECTOR, [0x2c, 0x1a, 0xc9, 0x86]);
        // CTR-UA-0044: forge `test_msigUpdateTypehashesPinned` pins the same selector
        assert_eq!(updateMsigCall::SIGNATURE,
            "updateMsig(bytes32,uint64,(uint16,(uint16,bytes32,uint16)[]),uint256,uint64,(uint16,(uint16,bytes)[],bytes)[],bytes32)");
        assert_eq!(updateMsigCall::SELECTOR, [0x53, 0x3f, 0x2d, 0x73]);
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let (reg, other) = (Address::repeat_byte(0x5e), Address::repeat_byte(0x5f));
        let cfg = move |c: &mut ChainCfg| c.ua_registries = vec![reg];
        let refused = |r: &[(String, String)]| {
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("CALL_TARGET_REFUSED")
        };
        for (i, data) in ua_portable_writes(30_381).into_iter().enumerate() {
            let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, data.clone())], cfg).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "write {i}: {r:?}");
            let sent = rpc.lock().unwrap().sent.clone();
            assert_eq!(
                (sent.len(), sent[0].1, sent[0].2.to_vec()),
                (1, reg, data.clone()),
                "write {i}: the calldata as given"
            );
            for (e, to, with_reg) in [
                (ok(), other, true),
                (ok(), reg, false),
                (
                    Evm {
                        uid: Some(0x25),
                        ..ok()
                    },
                    reg,
                    true,
                ),
            ] {
                let (r, rpc) = outcomes(e, vec![call_job(9, to, data.clone())], move |c| {
                    if with_reg {
                        cfg(c)
                    }
                })
                .await;
                assert!(
                    refused(&r),
                    "write {i} on {to:#x}, ua_registry {with_reg}: {r:?}"
                );
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// Ruling R-node: a relayed PQ registration (`register` with its `R_REG` proof) whose estimate is over the transaction
    /// cap — `max_gas_per_tx` (the SCaaS testnet's 64 M) or the chain's block gas limit — or that the chain's estimate
    /// refuses for gas is refused `UA_REGISTER_SPLIT`, nothing sent: the client sends `register` without the proof, then
    /// `storePqzPop`. Those halves, and a full registration under the cap, follow the ordinary gas rules.
    #[tokio::test]
    async fn ua_portable_relayed_pq_register_over_the_cap_is_split() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let reg = Address::repeat_byte(0x5e);
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        let (full, bare) = (
            ua_portable_writes(30_381).remove(0),
            ua_portable_writes(0).remove(0),
        );
        let split = |r: &[(String, String)], why: &str| {
            r.len() == 1
                && r[0].0 == "dead"
                && r[0].1.starts_with("UA_REGISTER_SPLIT: ")
                && r[0].1.contains(why)
                && r[0].1.ends_with("then storePqzPop")
        };
        // 84.8 M (the smallest full PQ registration measured) on the 200 M testnet, over the 64 M relayer cap
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(84_800_000),
                ..ok()
            },
            vec![call_job(9, reg, full.clone())],
            tn,
        )
        .await;
        assert!(
            split(&r, "transaction cap 64000000 (max_gas_per_tx 64000000"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // a 60 M block binds below a larger relayer cap
        let (r, _) = outcomes(
            Evm {
                estimate: Some(60_000_001),
                block_gas: Some(60_000_000),
                ..ok()
            },
            vec![call_job(9, reg, full.clone())],
            move |c| {
                tn(c);
                c.max_gas_per_tx = 200_000_000;
            },
        )
        .await;
        assert!(split(&r, "block gas limit 60000000"), "{r:?}");
        // the chain's estimate refuses it for gas
        let (r, _) = outcomes(
            Evm {
                sim: Some("estimate_oog"),
                ..ok()
            },
            vec![call_job(9, reg, full.clone())],
            tn,
        )
        .await;
        assert!(split(&r, "gas required exceeds allowance"), "{r:?}");
        // under the cap a full registration goes in one transaction
        let (r, _) = outcomes(
            Evm {
                estimate: Some(50_000_000),
                ..ok()
            },
            vec![call_job(9, reg, full)],
            tn,
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        // register without the proof (and every other write) keeps the ordinary refusal, never the split code
        let (r, _) = outcomes(
            Evm {
                estimate: Some(40_000_000),
                ..ok()
            },
            vec![call_job(9, reg, bare.clone())],
            tn,
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let (r, _) = outcomes(
            Evm {
                estimate: Some(64_000_001),
                ..ok()
            },
            vec![call_job(9, reg, bare)],
            tn,
        )
        .await;
        assert!(
            r[0].0 == "dead"
                && r[0].1.contains("above max_gas_per_tx 64000000")
                && !r[0].1.contains("UA_REGISTER_SPLIT"),
            "{r:?}"
        );
        let store = ua_portable_writes(0).remove(2);
        let (r, _) = outcomes(
            Evm {
                estimate: Some(64_000_001),
                ..ok()
            },
            vec![call_job(9, reg, store)],
            tn,
        )
        .await;
        assert!(
            r[0].0 == "dead" && !r[0].1.contains("UA_REGISTER_SPLIT"),
            "{r:?}"
        );
    }

    /// NODE-JOB-0029: an ML-DSA-65 `register` (portable.json's `mldsa65#1`: 1,952-byte key, a valid `pop`) on a registry without the precompile, its
    /// cache empty: the lane sends both parts first, as the named `cacheExpandedKey` op's calldata, each at its estimate × 1.05
    /// (NET-EVM-0011), and the `register` waits `queued` under `UA_KEY_NOT_CACHED`; the parts in flight are not sent again; once
    /// both landed the `register` goes.
    #[tokio::test]
    async fn mldsa_register_sends_its_cache_parts_first() {
        use crate::abi::IUARegistry::cacheExpandedKeyCall;
        let reg = Address::repeat_byte(0x5e);
        let bare = mldsa65_register(); // owner O7: a valid pop (the parts are sent only for one)
        let pk = crate::abi::IUARegistry::registerCall::abi_decode(&bare)
            .unwrap()
            .keyData;
        let part = |p: u64| {
            cacheExpandedKeyCall {
                kind: 0x0131,
                pk: pk.clone(),
                part: U256::from(p),
            }
            .abi_encode()
        };
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![call_job(9, reg, bare.clone())],
            tokens: toks(),
            repeat: true,
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        })
        .await
        .unwrap();
        s.poll_outbox().await;
        let last = |o: &Shared| {
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            (
                r["chain_state"].as_str().unwrap().to_string(),
                r["error"].as_str().unwrap_or_default().to_string(),
            )
        };
        let (st, why) = last(&o);
        assert!(
            st == "queued"
                && why.starts_with("UA_KEY_NOT_CACHED: UAKeyNotCached")
                && why.contains("parts sent now [0, 1] of 2"),
            "{st} {why}"
        );
        let sent: Vec<(Address, Vec<u8>)> = rpc
            .lock()
            .unwrap()
            .sent
            .iter()
            .map(|(_, to, d)| (*to, d.to_vec()))
            .collect();
        assert_eq!(
            sent,
            [(reg, part(0)), (reg, part(1))],
            "both parts, from the named fields, before the register"
        );
        assert_eq!(
            rpc.lock().unwrap().gas,
            [42_000_000, 42_000_000],
            "estimate 40 M x 1.05"
        );
        // the parts are in flight: not sent again, the register still waits
        s.poll_outbox().await;
        assert_eq!(last(&o).0, "queued");
        assert_eq!(
            rpc.lock().unwrap().sent.len(),
            2,
            "no part twice while in flight"
        );
        // both landed: the register goes
        rpc.lock().unwrap().ek = Some([true, true, false]);
        s.poll_outbox().await;
        let sent = rpc.lock().unwrap().sent.clone();
        assert_eq!(
            (sent.len(), sent[2].2.to_vec()),
            (3, bare),
            "then the register"
        );
        assert_eq!(states(&o)[2..], ["signed", "broadcast"]);
    }

    /// NODE-JOB-0029, one change at a time against the positive above: a part already stored is skipped; a `UAKeyNotCached` of a call
    /// the node cannot cache (a key of the wrong length) waits by name and sends nothing; a part the chain refuses makes the
    /// registration `dead` by name; on a precompile registry (no `UAKeyNotCached`) the register goes at once with no part; a cache
    /// part over the block is refused `TX_EXCEEDS_CHAIN_LIMIT`.
    #[tokio::test]
    async fn mldsa_register_cache_refusals_by_name() {
        use crate::abi::IUARegistry::{cacheExpandedKeyCall, registerCall};
        let reg = Address::repeat_byte(0x5e);
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        let bare = mldsa65_register(); // owner O7: a valid pop (the parts are sent only for one)
        let pk = registerCall::abi_decode(&bare).unwrap().keyData;
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ..Default::default()
        };
        // part 0 stored: only part 1 goes
        let (r, rpc) = outcomes(
            Evm {
                ek: Some([true, false, false]),
                ..ok()
            },
            vec![call_job(9, reg, bare.clone())],
            tn,
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("parts sent now [1] of 2"),
            "{r:?}"
        );
        let sent = rpc.lock().unwrap().sent.clone();
        assert_eq!(
            (sent.len(), sent[0].2.to_vec()),
            (
                1,
                cacheExpandedKeyCall {
                    kind: 0x0131,
                    pk: pk.clone(),
                    part: U256::from(1)
                }
                .abi_encode()
            )
        );
        // a key of the wrong length: no part, the job waits by name
        let mut c = registerCall::abi_decode(&bare).unwrap();
        c.keyData = Bytes::from(vec![1u8; 1951]);
        let (r, rpc) = outcomes(
            Evm {
                ek: Some([false; 3]),
                ..ok()
            },
            vec![call_job(9, reg, c.abi_encode())],
            tn,
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0].1.starts_with("UA_KEY_NOT_CACHED: UAKeyNotCached"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // the chain refuses the part: dead by name, nothing sent
        let (r, rpc) = outcomes(
            Evm {
                ek: Some([false; 3]),
                ek_refuse: true,
                ..ok()
            },
            vec![call_job(9, reg, bare.clone())],
            tn,
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "dead"
                && r[0].1.starts_with("UA_KEY_NOT_CACHED: part 0 refused"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // the precompile path: the register at once, no part
        let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, bare.clone())], tn).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert_eq!(rpc.lock().unwrap().sent[0].2.to_vec(), bare);
        // a part over the block: 58 M x 1.05 > 60 M
        let (r, rpc) = outcomes(
            Evm {
                ek: Some([false; 3]),
                estimate: Some(58_000_000),
                block_gas: Some(60_000_000),
                ..ok()
            },
            vec![call_job(9, reg, bare.clone())],
            tn,
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "dead"
                && r[0]
                    .1
                    .contains("TX_EXCEEDS_CHAIN_LIMIT: cache part gas 60900000"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // a consumer's own `cacheExpandedKey` job: the same row and the same explicit gas
        let p0 = cacheExpandedKeyCall {
            kind: 0x0131,
            pk,
            part: U256::ZERO,
        }
        .abi_encode();
        let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, p0.clone())], tn).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let e = rpc.lock().unwrap();
        assert_eq!((e.sent[0].2.to_vec(), e.gas[0]), (p0, 42_000_000));
    }

    /// portable.json's `mldsa65#1` registration (the JS reference's key and valid `pop`) as `register` calldata.
    fn mldsa65_register() -> Vec<u8> {
        use crate::abi::IUARegistry::{registerCall, KemKey, UAAttrs};
        let p: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../smartcontracts/vectors/ua/portable.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let a = &p["registrations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "mldsa65#1")
            .unwrap()["args"];
        let hx = |v: &Value| Bytes::from(alloy::hex::decode(v.as_str().unwrap()).unwrap());
        let b32 = |v: &Value| v.as_str().unwrap().parse::<B256>().unwrap();
        let (t, k) = (&a["attrs"], &a["attrs"]["kem"]);
        registerCall {
            kind: a["kind"].as_u64().unwrap() as u16,
            keyData: hx(&a["keyData"]),
            attrs: UAAttrs {
                pqzKey: hx(&t["pqzKey"]),
                pqzPopHash: b32(&t["pqzPopHash"]),
                kem: KemKey {
                    scheme: k["scheme"].as_u64().unwrap() as u8,
                    mlkemEk: hx(&k["mlkemEk"]),
                    x25519: b32(&k["x25519"]),
                },
                kemPkHash: b32(&t["kemPkHash"]),
                paymentKems: {
                    assert_eq!(t["paymentKems"], json!([]), "the row's paymentKems");
                    vec![]
                },
            },
            pop: hx(&a["pop"]),
            pqzPop: hx(&a["pqzPop"]),
        }
        .abi_encode()
    }

    /// NODE-JOB-0029 (owner O7, 2026-11-16): before the first part the lane checks the register's `pop` off chain (`ua_portable::check_registration`,
    /// the registry's own check once the key is cached); a `pop` that does not verify is `dead` by name and no part is sent. The positive:
    /// the same register with its valid `pop` gets its parts.
    #[tokio::test]
    async fn mldsa_register_with_a_bad_pop_sends_no_part() {
        use crate::abi::IUARegistry::registerCall;
        let reg = Address::repeat_byte(0x5e);
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        };
        let good = mldsa65_register();
        let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, good.clone())], tn).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("parts sent now [0, 1] of 2"),
            "{r:?}"
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 2);
        // one bit of the pop flipped
        let mut c = registerCall::abi_decode(&good).unwrap();
        let mut pop = c.pop.to_vec();
        pop[100] ^= 1;
        c.pop = pop.into();
        let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, c.abi_encode())], tn).await;
        assert!(
            r.len() == 1
                && r[0].0 == "dead"
                && r[0].1.starts_with("UA_REGISTER_POP_REFUSED: ")
                && r[0].1.contains("UAPoP"),
            "{r:?}"
        );
        assert!(
            rpc.lock().unwrap().sent.is_empty(),
            "no part for a pop that cannot pass"
        );
        // `ua_portable_writes`' register: a pop of filler bytes
        let (r, rpc) = outcomes(
            ok(),
            vec![call_job(9, reg, ua_portable_writes(0).remove(0))],
            tn,
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("UA_REGISTER_POP_REFUSED: "),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    /// payment_request.json's `mldsaRegistration` (clientkeys': an ML-DSA-65 key, its valid `pop`, family 2's entry signed by
    /// the key over its `UAPaymentKemRecord`) as `register` calldata.
    fn mldsa65_register_with_entry() -> Vec<u8> {
        use crate::abi::IUARegistry::{registerCall, KemKey, UAAttrs, UAPaymentKemAttr};
        use crate::abi::UASig;
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../smartcontracts/vectors/ua/payment_request.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let g = &v["mldsaRegistration"];
        let hx = |v: &Value| Bytes::from(alloy::hex::decode(v.as_str().unwrap()).unwrap());
        let b32 = |v: &Value| v.as_str().unwrap().parse::<B256>().unwrap();
        let kem = |k: &Value| KemKey {
            scheme: k["scheme"].as_u64().unwrap() as u8,
            mlkemEk: hx(&k["mlkemEk"]),
            x25519: b32(&k["x25519"]),
        };
        let (t, e) = (&g["attrs"], &g["attrs"]["paymentKems"][0]);
        registerCall {
            kind: g["kind"].as_u64().unwrap() as u16,
            keyData: hx(&g["keyData"]),
            attrs: UAAttrs {
                pqzKey: hx(&t["pqzKey"]),
                pqzPopHash: b32(&t["pqzPopHash"]),
                kem: kem(&t["kem"]),
                kemPkHash: b32(&t["kemPkHash"]),
                paymentKems: vec![UAPaymentKemAttr {
                    family: e["family"].as_u64().unwrap() as u8,
                    version: e["version"].as_str().unwrap().parse().unwrap(),
                    kem: kem(&e["kem"]),
                    sig: UASig {
                        keyData: Bytes::new(),
                        signature: hx(&e["sig"]["signature"]),
                        members: vec![],
                    },
                }],
            },
            pop: hx(&g["pop"]),
            pqzPop: hx(&g["pqzPop"]),
        }
        .abi_encode()
    }

    /// NODE-JOB-0029 + ZAP-0054 (review Codex F-1): the entries are outside the `pop`, so the lane checks each before any part. A valid
    /// `pop` with a valid entry gets its parts; the same register with only the entry's signature changed, or the entry's family
    /// one the target does not list, is `dead` by name with zero cache sends.
    #[tokio::test]
    async fn mldsa_register_with_a_bad_entry_sends_no_part() {
        use crate::abi::IUARegistry::registerCall;
        let reg = Address::repeat_byte(0x5e);
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        };
        let good = mldsa65_register_with_entry();
        let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, good.clone())], tn).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("parts sent now [0, 1] of 2"),
            "{r:?}"
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 2);
        let bad = |f: &dyn Fn(&mut registerCall)| {
            let mut c = registerCall::abi_decode(&good).unwrap();
            f(&mut c);
            c.abi_encode()
        };
        for (data, why) in [
            (
                bad(&|c| {
                    let mut s = c.attrs.paymentKems[0].sig.signature.to_vec();
                    s[100] ^= 1;
                    c.attrs.paymentKems[0].sig.signature = s.into();
                }),
                "UAUnauthorized",
            ),
            (
                bad(&|c| c.attrs.paymentKems[0].family = 3),
                "PaymentKemFamily(3)",
            ),
        ] {
            let (r, rpc) = outcomes(ok(), vec![call_job(9, reg, data)], tn).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0].1.starts_with("UA_REGISTER_POP_REFUSED: ")
                    && r[0].1.contains(why),
                "{r:?}"
            );
            assert!(
                rpc.lock().unwrap().sent.is_empty(),
                "no part for an entry that cannot pass"
            );
        }
    }

    /// NODE-JOB-0029 (T21 batch G): the register's status names only the parts the lane sent: a part whose send gave up (here the fee
    /// read) is not listed, and one skipped while it is in flight is listed as such.
    #[tokio::test]
    async fn mldsa_cache_part_status_names_only_parts_sent() {
        let reg = Address::repeat_byte(0x5e);
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        };
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        let (r, rpc) = outcomes(
            Evm {
                fees_down: true,
                ..ok()
            },
            vec![call_job(9, reg, mldsa65_register())],
            tn,
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0].1.contains("parts sent now [] of 2, in flight []"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // sent, then in flight on the next poll
        let (url, rpc) = fake_evm(ok()).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![call_job(9, reg, mldsa65_register())],
            tokens: toks(),
            repeat: true,
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), tn)
            .await
            .unwrap();
        for want in [
            "parts sent now [0, 1] of 2, in flight []",
            "parts sent now [] of 2, in flight [0, 1]",
        ] {
            s.poll_outbox().await;
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert!(r["error"].as_str().unwrap().contains(want), "{want}: {r}");
        }
        assert_eq!(rpc.lock().unwrap().sent.len(), 2);
    }

    /// T21 L63b (owner O8, 2026-11-16): each cache part the lane sends has a journal row of its own in the node store (`~node`, a
    /// `call`, `signed` then `broadcast` at its nonce). After a restart the lane tracks the parts' nonces (receipt, bump, settle)
    /// instead of leaving them untracked under `pending` (the contrast: a lane without the journal tracks none); a part whose nonce
    /// the chain no longer holds is gap-filled and its row `dead`. A journal that cannot be written: nothing sent.
    #[tokio::test]
    async fn mldsa_cache_parts_are_journaled_across_a_restart() {
        use crate::store::{ConfigSet, LaneRow};
        let reg = Address::repeat_byte(0x5e);
        let dir = std::env::temp_dir().join(format!(
            "scaas-own-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let st = crate::store::create(
            &format!("sqlite://{}", dir.join("node.db").display()),
            "test",
        )
        .await
        .unwrap();
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
        let label = format!("{:#x}", signer.address());
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        })
        .await;
        let mut cfg = test_cfg(&url);
        (cfg.ua_registries, cfg.max_gas_per_tx) = (vec![reg], 64_000_000);
        let key = cfg.chain_key();
        let lanes = vec![LaneRow {
            chain_key: key.clone(),
            label: label.clone(),
            account_index: 0,
            journal_max: None,
        }];
        crate::store::bootstrap(
            st.as_ref(),
            &ConfigSet {
                chains: vec![cfg.chain_row()],
                lanes,
                ..Default::default()
            },
            1,
        )
        .await
        .unwrap();
        let start = |journal: Option<(Store, String)>, jobs: Vec<Value>| {
            let (cfg, signer) = (cfg.clone(), signer.clone());
            async move {
                let (external_pull, _) = fake_external_pull(Fake {
                    jobs,
                    tokens: toks(),
                    ..Default::default()
                })
                .await;
                Submitter::start_with(
                    crate::chain::tests::pinned_chain(&cfg, signer).unwrap(),
                    external_pull,
                    cfg,
                    "t#1".into(),
                    InflightSet::default(),
                    journal,
                )
                .await
                .unwrap()
            }
        };
        let journal = || Some((st.clone(), label.clone()));
        // a journal that cannot be written (a lane the store does not know): no part sent
        let mut s = start(
            Some((
                st.clone(),
                "0x00000000000000000000000000000000000000ee".into(),
            )),
            vec![call_job(9, reg, mldsa65_register())],
        )
        .await;
        s.poll_outbox().await;
        assert!(rpc.lock().unwrap().sent.is_empty());
        drop(s);
        let mut s = start(journal(), vec![call_job(9, reg, mldsa65_register())]).await;
        s.poll_outbox().await;
        let sent = rpc.lock().unwrap().sent.clone();
        let rows = |st: &Store| {
            let (st, key, label) = (st.clone(), key.clone(), label.clone());
            async move { st.lane_journal(&key, &label).await.unwrap() }
        };
        let r = rows(&st).await;
        assert_eq!(
            r.iter()
                .map(|r| (
                    r.namespace.as_str(),
                    r.kind.as_str(),
                    r.outer_nonce,
                    r.state,
                    r.tx_hash.clone()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    OWN_NAMESPACE,
                    "call",
                    Some(0),
                    State::Broadcast,
                    Some(format!("{:#x}", sent[0].0))
                ),
                (
                    OWN_NAMESPACE,
                    "call",
                    Some(1),
                    State::Broadcast,
                    Some(format!("{:#x}", sent[1].0))
                )
            ]
        );
        drop(s);
        // restart, both parts in the mempool (pending 2, latest 0), the legacy journal knows neither
        (
            rpc.lock().unwrap().count,
            rpc.lock().unwrap().latest,
            rpc.lock().unwrap().tx_gas,
        ) = (2, Some(0), Some(42_000_000));
        assert_eq!(
            start(None, vec![]).await.inflight_count(),
            0,
            "without its journal a part's nonce is untracked"
        );
        let mut s = start(journal(), vec![]).await;
        assert_eq!(s.inflight_count(), 2, "both parts tracked");
        // T21 L81: the parts' call-share reservations come back with their rows (gas limit read back x this round's max fee)
        let (gas, fees) = {
            let r = rpc.lock().unwrap();
            (r.gas.clone(), r.fees.clone())
        };
        assert_eq!(
            s.reserved(),
            2 * u128::from(gas[0]) * fees[0],
            "both parts reserved again"
        );
        s.track().await;
        let e = rpc.lock().unwrap().sent.clone();
        assert_eq!(
            e[2..]
                .iter()
                .map(|(_, to, d)| (*to, d.clone()))
                .collect::<Vec<_>>(),
            [
                (sent[0].1, sent[0].2.clone()),
                (sent[1].1, sent[1].2.clone())
            ],
            "each part bumped at its nonce, as itself"
        );
        assert_eq!(
            rows(&st).await[0].tx_hash,
            Some(format!("{:#x}", e[2].0)),
            "the replacement's hash journaled"
        );
        // part 0 mined: its row settles
        rpc.lock().unwrap().receipts.insert(e[2].0, true);
        s.track().await;
        let fees = rpc.lock().unwrap().fees.clone();
        assert_eq!(
            s.reserved(),
            u128::from(gas[0]) * fees.last().unwrap(),
            "part 1 alone, at its last replacement's max fee"
        );
        let r = rows(&st).await;
        assert_eq!((r.len(), r[0].outer_nonce), (1, Some(1)));
        let (uid0, uid1) = (r[0].uid - 1, r[0].uid);
        assert_eq!(st.job(uid0).await.unwrap().unwrap().state, State::Mined);
        drop(s);
        // restart, part 1 gone from this endpoint (pending = latest = 1): its nonce is gap-filled; T21 L80: its row stays live beside
        // the gap-fill (the original may still land), no longer `dead` at start (old assertion: State::Dead here)
        let part1 = rows(&st).await[0].tx_hash.clone();
        (rpc.lock().unwrap().count, rpc.lock().unwrap().latest) = (1, None);
        let mut s = start(journal(), vec![]).await;
        assert_eq!(
            s.inflight_count(),
            1,
            "the gap-fill, the part's row beside it"
        );
        let last = rpc.lock().unwrap().sent.last().cloned().unwrap();
        assert!(
            last.2.is_empty() && last.1 == signer.address(),
            "a 0-value self-transfer at nonce 1"
        );
        let r1 = st.job(uid1).await.unwrap().unwrap();
        assert_eq!(
            (r1.state, r1.tx_hash.clone()),
            (State::Broadcast, part1.clone()),
            "live, its part's hash kept"
        );
        // the original lands after the gap-fill attempt: the row settles `mined`
        rpc.lock()
            .unwrap()
            .receipts
            .insert(part1.unwrap().parse().unwrap(), true);
        s.track().await;
        assert_eq!(
            (
                s.inflight_count(),
                st.job(uid1).await.unwrap().unwrap().state
            ),
            (0, State::Mined)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T21 L80 (Codex part 5 finding 1): a part's `~node` row is never `dead` while a version of it may still land. A part stuck past its
    /// register's deadline is gap-filled and its row stays live; a replacement of the part (not its first hash) landing settles it `mined`.
    /// After a restart whose gap-fill send fails, the row is still tracked; the bumped gap-fill landing settles it `dead` by name.
    #[tokio::test]
    async fn own_rows_live_until_a_receipt() {
        use crate::store::{ConfigSet, LaneRow};
        let reg = Address::repeat_byte(0x5e);
        let dir = std::env::temp_dir().join(format!(
            "scaas-own-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let st = crate::store::create(
            &format!("sqlite://{}", dir.join("node.db").display()),
            "test",
        )
        .await
        .unwrap();
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
        let label = format!("{:#x}", signer.address());
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        })
        .await;
        let mut cfg = test_cfg(&url);
        (cfg.ua_registries, cfg.max_gas_per_tx) = (vec![reg], 64_000_000);
        let key = cfg.chain_key();
        let lanes = vec![LaneRow {
            chain_key: key.clone(),
            label: label.clone(),
            account_index: 0,
            journal_max: None,
        }];
        crate::store::bootstrap(
            st.as_ref(),
            &ConfigSet {
                chains: vec![cfg.chain_row()],
                lanes,
                ..Default::default()
            },
            1,
        )
        .await
        .unwrap();
        let start = |jobs: Vec<Value>| {
            let (cfg, signer, journal) = (
                cfg.clone(),
                signer.clone(),
                Some((st.clone(), label.clone())),
            );
            async move {
                let (external_pull, _) = fake_external_pull(Fake {
                    jobs,
                    tokens: toks(),
                    ..Default::default()
                })
                .await;
                Submitter::start_with(
                    crate::chain::tests::pinned_chain(&cfg, signer).unwrap(),
                    external_pull,
                    cfg,
                    "t#1".into(),
                    InflightSet::default(),
                    journal,
                )
                .await
                .unwrap()
            }
        };
        let row = |uid: i64| {
            let st = st.clone();
            async move { st.job(uid).await.unwrap().unwrap() }
        };
        let mut s = start(vec![call_job(9, reg, mldsa65_register())]).await;
        s.poll_outbox().await;
        s.track().await; // both parts bumped once
        let r = st.lane_journal(&key, &label).await.unwrap();
        let (uid0, uid1) = (r[0].uid, r[1].uid);
        let e = rpc.lock().unwrap().sent.clone();
        assert_eq!(e.len(), 4);
        // the register expired: nonce 0 is gap-filled, its row live with the part's last hash
        s.inflight
            .get_mut(&0)
            .unwrap()
            .work
            .as_mut()
            .unwrap()
            .valid_until = 0;
        s.track().await;
        let g = rpc.lock().unwrap().sent[4].clone();
        assert!(
            g.2.is_empty() && g.1 == signer.address(),
            "a gap-fill at nonce 0"
        );
        let r0 = row(uid0).await;
        assert_eq!(
            (r0.state, r0.tx_hash),
            (State::Broadcast, Some(format!("{:#x}", e[2].0))),
            "live after the expiry"
        );
        // the part's replacement lands (not its first hash): `mined`
        rpc.lock().unwrap().receipts.insert(e[2].0, true);
        s.track().await;
        assert_eq!(row(uid0).await.state, State::Mined);
        drop(s);
        // restart, nonce 1 gone from this endpoint, the gap-fill's send fails: the row is still tracked
        (rpc.lock().unwrap().count, rpc.lock().unwrap().send_down) = (1, true);
        let mut s = start(vec![]).await;
        assert_eq!(
            (s.inflight_count(), row(uid1).await.state),
            (1, State::Broadcast),
            "tracked after a failed gap-fill send"
        );
        rpc.lock().unwrap().send_down = false;
        s.track().await;
        let g = rpc.lock().unwrap().sent.last().cloned().unwrap();
        assert!(
            g.2.is_empty() && g.1 == signer.address(),
            "the gap-fill bumped and sent"
        );
        assert_eq!(row(uid1).await.state, State::Broadcast);
        rpc.lock().unwrap().receipts.insert(g.0, true);
        s.track().await;
        let r1 = row(uid1).await;
        assert_eq!(
            (r1.state, r1.last_error.as_deref()),
            (
                State::Dead,
                Some("nonce gap-filled: the gap-fill landed, no version of the part")
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NODE-JOB-0029 (owner O8, 2026-11-16): a part over this lane's `max_gas_per_tx` or its RPC's gas cap may still land from another
    /// sender (the row is PERMISSIONLESS): the register waits `queued` by name, nothing sent, never `dead`. Only the part's own revert
    /// and the chain's limit are `dead` (`mldsa_register_cache_refusals_by_name`).
    #[tokio::test]
    async fn mldsa_cache_part_over_the_lane_cap_waits() {
        let reg = Address::repeat_byte(0x5e);
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        };
        // the default cap (3 M) under a 40 M part; then the RPC's gas cap (Nethermind's "gas required exceeds allowance")
        for (e, why) in [
            (ok(), "gas 40000000 above max_gas_per_tx 3000000"),
            (
                Evm {
                    sim: Some("estimate_oog"),
                    ..ok()
                },
                "the RPC gas cap",
            ),
        ] {
            let (r, rpc) = outcomes(e, vec![call_job(9, reg, mldsa65_register())], |c| {
                c.ua_registries = vec![reg]
            })
            .await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0]
                        .1
                        .starts_with("UA_KEY_NOT_CACHED: part 0 over this lane's cap")
                    && r[0].1.contains(why),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        // the chain's own limit stays `dead`: a 70 M estimate over a 60 M block under a 200 M lane cap
        let (r, rpc) = outcomes(
            Evm {
                estimate: Some(70_000_000),
                block_gas: Some(60_000_000),
                ..ok()
            },
            vec![call_job(9, reg, mldsa65_register())],
            |c| {
                c.ua_registries = vec![reg];
                c.max_gas_per_tx = 200_000_000;
            },
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "dead"
                && r[0]
                    .1
                    .contains("part 0 refused: TX_EXCEEDS_CHAIN_LIMIT: gas 70000000"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    /// NODE-JOB-0029 (O8; coordinator 2026-11-16): Nethermind answers EIP-7825's 2^24 cap with the same "gas required exceeds
    /// allowance" as an RPC gas cap, so that answer requeues only [`PART_CAP_WAITS`] times in a row; then the registration is `dead`
    /// as the chain's limit (`TX_EXCEEDS_CHAIN_LIMIT`), nothing sent. A `max_gas_per_tx` refusal (the lane's own, unambiguous) keeps
    /// waiting to the job's deadline.
    #[tokio::test]
    async fn mldsa_cache_part_rpc_cap_waits_are_bounded() {
        let reg = Address::repeat_byte(0x5e);
        let tn = move |c: &mut ChainCfg| {
            c.ua_registries = vec![reg];
            c.max_gas_per_tx = 64_000_000;
        };
        for (e, dies) in [(Some("estimate_oog"), true), (None, false)] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                estimate: Some(40_000_000),
                ek: Some([false; 3]),
                sim: e,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, reg, mldsa65_register())],
                tokens: toks(),
                repeat: true,
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), move |c| {
                tn(c);
                if !dies {
                    c.max_gas_per_tx = 3_000_000;
                }
            })
            .await
            .unwrap();
            for i in 1..=PART_CAP_WAITS + 1 {
                s.poll_outbox().await;
                let r = o.lock().unwrap().reports.last().cloned().unwrap();
                let (st, why) = (
                    r["chain_state"].as_str().unwrap(),
                    r["error"].as_str().unwrap(),
                );
                if dies && i >= PART_CAP_WAITS {
                    assert!(
                        st == "dead"
                            && why.starts_with(
                                "UA_KEY_NOT_CACHED: part 0 refused: TX_EXCEEDS_CHAIN_LIMIT: "
                            ),
                        "{i}: {r}"
                    );
                    break;
                }
                assert!(
                    st == "queued" && why.contains("over this lane's cap"),
                    "{e:?} {i}: {r}"
                );
            }
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// NODE-JOB-0029 (owner O7): the lane's cache parts are the `call` share of the EVM spend breaker: past `call_budget_pct` of the
    /// hour's `gas_budget_per_hour` no part is sent and the register waits by name; under it a part goes. Payments run to the whole budget.
    /// T21 L81: the first part in flight counts (its 42 M x max fee is past the 100 wei budget's share), so the second waits (old
    /// assertion: both parts at spent 49).
    #[tokio::test]
    async fn mldsa_cache_parts_stop_at_the_call_share() {
        let reg = Address::repeat_byte(0x5e);
        for (spent, parts) in [(49u128, 1usize), (50, 0)] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                estimate: Some(40_000_000),
                ek: Some([false; 3]),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, reg, mldsa65_register())],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.ua_registries = vec![reg];
                c.max_gas_per_tx = 64_000_000;
                c.breaker.gas_budget_per_hour = Some(100);
                c.breaker.call_budget_pct = 50;
            })
            .await
            .unwrap();
            s.breaker().lock().unwrap().spend(now(), spent);
            assert!(s.accepting(), "the budget itself is not spent");
            s.poll_outbox().await;
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(r["chain_state"], "queued", "{r}");
            assert_eq!(rpc.lock().unwrap().sent.len(), parts, "spent {spent}: {r}");
            assert_eq!(
                parts == 0,
                r["error"]
                    .as_str()
                    .unwrap()
                    .contains("call share of this hour's gas budget"),
                "{r}"
            );
        }
    }

    /// T21 L81 (Codex part 5 finding 2): the parts in flight count in the `call` share at their gas limit x max fee, before any
    /// receipt: with the share at one part's exposure `e`, the first part goes and the second waits; the register's next poll
    /// waits by name; the first part's receipt settles its reservation (its fee paid, 21,000 wei here) and the second goes. The
    /// positive: a share of two parts sends both at once.
    #[tokio::test]
    async fn mldsa_cache_parts_in_flight_count_in_the_call_share() {
        let reg = Address::repeat_byte(0x5e);
        let ok = || Evm {
            mtx_nonce: Some(0),
            estimate: Some(40_000_000),
            ek: Some([false; 3]),
            ..Default::default()
        };
        let run = |budget: Option<u128>| async move {
            let (url, rpc) = fake_evm(ok()).await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, reg, mldsa65_register())],
                tokens: toks(),
                repeat: true,
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                (c.ua_registries, c.max_gas_per_tx) = (vec![reg], 64_000_000);
                (c.breaker.gas_budget_per_hour, c.breaker.call_budget_pct) = (budget, 50);
            })
            .await
            .unwrap();
            s.poll_outbox().await;
            (s, rpc, o)
        };
        let (_, rpc, _) = run(None).await;
        let e = {
            let r = rpc.lock().unwrap();
            u128::from(r.gas[0]) * r.fees[0]
        };
        let (s, rpc, _) = run(Some(4 * e)).await;
        assert_eq!(
            (rpc.lock().unwrap().sent.len(), s.reserved()),
            (2, 2 * e),
            "a share of two parts"
        );
        let (mut s, rpc, o) = run(Some(2 * e)).await;
        let why = |o: &Shared| {
            o.lock().unwrap().reports.last().unwrap()["error"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            (rpc.lock().unwrap().sent.len(), s.reserved()),
            (1, e),
            "{}",
            why(&o)
        );
        assert!(why(&o).contains("parts sent now [0] of 2"), "{}", why(&o));
        s.poll_outbox().await;
        assert!(
            why(&o).contains("call share of this hour's gas budget is spent")
                && why(&o).contains("no part sent"),
            "{}",
            why(&o)
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 1);
        // part 0 lands: its reservation goes, its fee is spent, part 1 goes
        let h = rpc.lock().unwrap().sent[0].0;
        rpc.lock().unwrap().receipts.insert(h, true);
        rpc.lock().unwrap().ek = Some([true, false, false]);
        s.track().await;
        assert_eq!(
            (s.reserved(), s.breaker().lock().unwrap().spent()),
            (0, 21_000)
        );
        s.poll_outbox().await;
        assert_eq!(rpc.lock().unwrap().sent.len(), 2, "{}", why(&o));
        assert!(why(&o).contains("parts sent now [1] of 2"), "{}", why(&o));
    }

    /// T21 L81: a producer's named `cacheExpandedKey` job is in the `call` share too: admitted at `dispatch`, so past the share it
    /// waits `queued` by name and nothing is sent; under it, it goes.
    #[tokio::test]
    async fn named_cache_part_job_stops_at_the_call_share() {
        use crate::abi::IUARegistry::{cacheExpandedKeyCall, registerCall};
        let reg = Address::repeat_byte(0x5e);
        let pk = registerCall::abi_decode(&mldsa65_register())
            .unwrap()
            .keyData;
        let p0 = cacheExpandedKeyCall {
            kind: 0x0131,
            pk,
            part: U256::ZERO,
        }
        .abi_encode();
        for (spent, sent) in [(49u128, 1usize), (50, 0)] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                estimate: Some(40_000_000),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, reg, p0.clone())],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                (c.ua_registries, c.max_gas_per_tx) = (vec![reg], 64_000_000);
                (c.breaker.gas_budget_per_hour, c.breaker.call_budget_pct) = (Some(100), 50);
            })
            .await
            .unwrap();
            s.breaker().lock().unwrap().spend(now(), spent);
            s.poll_outbox().await;
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(rpc.lock().unwrap().sent.len(), sent, "spent {spent}: {r}");
            if sent == 0 {
                assert!(
                    r["chain_state"] == "queued"
                        && r["error"]
                            .as_str()
                            .unwrap()
                            .contains("call share of this hour's gas budget is spent"),
                    "{r}"
                );
            } else {
                assert_eq!(states(&o), ["signed", "broadcast"]);
            }
        }
        // tracked after a restart (the legacy journal): its reservation comes back at its gas limit x its signed max fee; a payment's is 0
        let tracked = |payload: Value| {
            json!([{"job_id": 9, "nonce": 0, "state": "broadcast",
            "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": payload}])
        };
        let (url, _) = fake_evm(Evm {
            mtx_nonce: Some(0),
            count: 1,
            tx_gas: Some(42_000_000),
            tx_max_fee: Some(1 << 50),
            ..Default::default()
        })
        .await;
        for (payload, reserved) in [
            (call_job(9, reg, p0.clone()), 42_000_000u128 << 50),
            (job(9), 0),
        ] {
            let (external_pull, _) = fake_external_pull(Fake {
                tokens: toks(),
                inflight: tracked(payload),
                ..Default::default()
            })
            .await;
            let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.ua_registries = vec![reg];
                c.max_gas_per_tx = 64_000_000;
            })
            .await
            .unwrap();
            assert_eq!((s.inflight_count(), s.reserved()), (1, reserved));
        }
    }

    /// NODE-JOB-0029: a registration whose receipt reverted while its cache is incomplete (a part dropped by a reorg) waits `queued`
    /// under `UA_KEY_NOT_CACHED`, never `reverted`; so does one whose re-simulation cannot be read, or now passes (it was mined before
    /// its last part: the same bytes land now; T21 batch G). Only another revert of the re-simulation leaves it `reverted`.
    #[tokio::test]
    async fn mldsa_register_reverted_for_its_cache_waits() {
        let reg = Address::repeat_byte(0x5e);
        let bare = ua_portable_writes(0).remove(0);
        let done = [true, true, false];
        for (ek, sim, want, why) in [
            ([false, true, false], None, "queued", "; UAKeyNotCached"),
            (done, Some("transport"), "queued", "simulate unread"),
            (done, None, "queued", "the register passes now"),
            (done, Some("revert"), "reverted", ""),
        ] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ek: Some([true, true, false]),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, reg, bare.clone())],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.ua_registries = vec![reg];
                c.max_gas_per_tx = 64_000_000;
            })
            .await
            .unwrap();
            s.poll_outbox().await;
            assert_eq!(states(&o), ["signed", "broadcast"]);
            let h = rpc.lock().unwrap().sent[0].0;
            rpc.lock().unwrap().receipts.insert(h, false);
            rpc.lock().unwrap().ek = Some(ek);
            rpc.lock().unwrap().sim = sim;
            s.track().await;
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(r["chain_state"].as_str(), Some(want), "{sim:?}: {r}");
            assert_eq!(
                want == "queued",
                r["error"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("UA_KEY_NOT_CACHED: the receipt reverted")
                        && e.contains(why)),
                "{sim:?}: {r}"
            );
        }
    }

    /// A PQZ op 1 job (group 3g): [`pqz_job_of`] `UAPqzTransferSingle`.
    fn pqz_job(id: i64) -> Value {
        pqz_job_of("UAPqzTransferSingle", id)
    }

    /// A PQZ debit job from typed_ops.json's row `name`, its subject a derived UA (no local signature check), on `TOKEN`.
    fn pqz_job_of(name: &str, id: i64) -> Value {
        let mut j = conf_job_of(name, "pqz", id);
        // round 3t: the proved fee word, the fake statement's word 256 (it is 40 bytes: 0)
        j["op"]["args"]["pqz_fee"] = json!("0");
        j
    }

    /// The vector's `name` of a confidential kind as a job on `TOKEN`.
    fn conf_job_of(name: &str, contract: &str, id: i64) -> Value {
        let v = crate::typed::testkit::vectors();
        let row = crate::typed::testkit::row_of(name, contract);
        let (env, args, sig) = crate::typed::testkit::split(row, name, contract, &v);
        let mut env = env.unwrap();
        env["from"] = json!(format!("{:#x}", B256::repeat_byte(0xab)));
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": row.entry, "contract": contract, "token": format!("{TOKEN:#x}"),
            "envelope": env, "args": args, "auth": sig.unwrap()}})
    }

    /// Group 3h (pqz-proof-path spec §3.2, §10): a PQZ debit job names `ownTag` in its `args` (a non-zero tag here); the calldata
    /// the node builds carries that word after `salt`, in the order of the struct.
    #[tokio::test]
    async fn pqz_own_tag_named() {
        let tag = B256::repeat_byte(0x7a);
        let mut j = pqz_job(7);
        j["op"]["args"]["args"]["ownTag"] = json!(format!("{tag:#x}"));
        let (w, _) = work_of_op(Some(7), &j["op"], None).unwrap();
        let row = crate::typed::testkit::row_of("UAPqzTransferSingle", "pqz");
        let vals = crate::typed::call_values(row, &w.data).unwrap();
        let args =
            crate::typed::parse("PqzTransferArgs", &j["op"]["args"]["args"], "args").unwrap();
        assert!(
            vals.contains(&args),
            "the args struct is in the calldata as named"
        );
        let enc = args.abi_encode();
        assert!(
            enc.windows(32).any(|x| x == tag.as_slice()),
            "ownTag is a word of the struct"
        );
        let e = Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        assert_eq!(
            states_of(&outcomes(e, vec![j], |_| {}).await.0),
            ["signed", "broadcast"]
        );
    }

    /// Group 3h (spec §10): a PQZ debit job of the shape before 3h (`args` without `ownTag`) is refused by name at intake, before
    /// any RPC: `BAD_PAYLOAD` names the missing field (the named-field rule of every job, HEX_ARGS_REFUSED unchanged); the 3h
    /// struct needs the tag, so the old shape never lands.
    #[tokio::test]
    async fn pqz_old_shape_refused_by_name() {
        let mut j = pqz_job(7);
        j["op"]["args"]["args"]
            .as_object_mut()
            .unwrap()
            .remove("ownTag");
        let (r, rpc) = outcomes(
            Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            },
            vec![j],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "dead"
                && r[0].1.contains("BAD_PAYLOAD: args.args.ownTag: missing"),
            "{r:?}"
        );
        assert!(
            rpc.lock().unwrap().sent.is_empty()
                && !rpc
                    .lock()
                    .unwrap()
                    .calls
                    .iter()
                    .any(|m| m == "eth_estimateGas")
        );
    }

    /// NODE-JOB-0024 (group 3h, spec §10): a PQZ debit whose estimate under the token's `proofStore()` is above the lane's cap is
    /// refused `PROOF_STORE_OVER_LANE_CAP` before sending, back in the queue under `LOG` (a holder of bit 24 may switch to `NONE`);
    /// under `NONE`, or on a release without the view, it is the plain cap refusal.
    #[tokio::test]
    async fn proof_store_over_lane_cap_refused() {
        let over = |m: Option<u8>| Evm {
            mtx_nonce: Some(0),
            estimate: Some(70_000_000),
            proof_store: m,
            ..Default::default()
        };
        let cap = |c: &mut ChainCfg| c.max_gas_per_tx = 64_000_000;
        let (r, rpc) = outcomes(over(Some(1)), vec![pqz_job(7)], cap).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PROOF_STORE_OVER_LANE_CAP: "),
            "{r:?}"
        );
        assert!(r[0].1.contains("above max_gas_per_tx 64000000"), "{r:?}");
        assert!(rpc.lock().unwrap().sent.is_empty(), "nothing sent");
        // only 1 logs the proof: any other answer is `NONE`'s branch
        for m in [Some(0), Some(2), None] {
            let (r, _) = outcomes(over(m), vec![pqz_job(7)], cap).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0].1.contains("above max_gas_per_tx")
                    && !r[0].1.contains("PROOF_STORE"),
                "{m:?}: {r:?}"
            );
        }
    }

    /// NODE-JOB-0024: never `dead` while the job may land: refused under `LOG`, the same job lands once the token is back on `NONE`
    /// and its estimate fits.
    #[tokio::test]
    async fn proof_store_over_cap_not_dead() {
        let cap = |c: &mut ChainCfg| c.max_gas_per_tx = 64_000_000;
        let e = Evm {
            mtx_nonce: Some(0),
            estimate: Some(64_000_001),
            proof_store: Some(1),
            ..Default::default()
        };
        let (r, _) = outcomes(e, vec![pqz_job(7)], cap).await;
        assert_eq!(states_of(&r), ["queued"], "{r:?}");
        let e = Evm {
            mtx_nonce: Some(0),
            estimate: Some(63_000_000),
            proof_store: Some(0),
            ..Default::default()
        };
        assert_eq!(
            states_of(&outcomes(e, vec![pqz_job(7)], cap).await.0),
            ["signed", "broadcast"]
        );
    }

    /// Group 3g (KV-7, spec §7.3): a receiver (or the auditor) whose latest stored version is above its current one, with the
    /// current key's length, is pending: the debit is refused `PQZ_KEY_ROTATION_PENDING` at intake, nothing simulated or sent.
    /// The controls: no newer version, a newer version of another set's length.
    #[tokio::test]
    async fn rotation_pending_refused_at_intake() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let (r, rpc) = outcomes(
            Evm {
                pqz_latest: 1,
                ..ok()
            },
            vec![pqz_job(7)],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("PQZ_KEY_ROTATION_PENDING: "),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        assert!(
            !rpc.lock()
                .unwrap()
                .calls
                .iter()
                .any(|m| m == "eth_estimateGas"),
            "refused before any simulation"
        );
        for e in [
            ok(),
            Evm {
                pqz_latest: 1,
                pqz_other_len: true,
                ..ok()
            },
        ] {
            let (r, _) = outcomes(e, vec![pqz_job(7)], |_| {}).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        }
    }

    /// The public rollover job (`UAPqzRollOver`, `mtxRollOver`) from typed_ops.json, its subject a derived UA, on `TOKEN`.
    fn pqz_rollover_job(id: i64) -> Value {
        let v = crate::typed::testkit::vectors();
        let row = crate::typed::testkit::row_of("UAPqzRollOver", "pqz");
        let (env, args, sig) = crate::typed::testkit::split(row, "UAPqzRollOver", "pqz", &v);
        let mut env = env.unwrap();
        env["from"] = json!(format!("{:#x}", B256::repeat_byte(0xab)));
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": row.entry, "contract": "pqz", "token": format!("{TOKEN:#x}"),
            "envelope": env, "args": args, "auth": sig.unwrap()}})
    }

    /// NODE-JOB-0028 (spec 2026-11-13-pqz-three-keys §14 item 22): the public rollover on a token with the opening on is refused
    /// `ROLLOVER_SIGNED_ONLY`, `dead`, zero sends, nothing simulated; the same job on a token without the opening, `OFFCHAIN` or
    /// `PRECOMPILE`, goes.
    #[tokio::test]
    async fn public_rollover_on_an_opening_token_is_signed_only() {
        let (r, rpc) = outcomes(
            Evm {
                pqz_opening: true,
                ..offchain()
            },
            vec![pqz_rollover_job(7)],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("ROLLOVER_SIGNED_ONLY: "),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        assert!(
            !rpc.lock()
                .unwrap()
                .calls
                .iter()
                .any(|m| m == "eth_estimateGas"),
            "refused before any simulation"
        );
        for e in [
            offchain(),
            Evm {
                mtx_nonce: Some(0),
                pqz_cfg: Some((0, B256::ZERO, 0)),
                ..Default::default()
            },
        ] {
            let (r, _) = outcomes(e, vec![pqz_rollover_job(7)], |_| {}).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        }
    }

    /// NODE-JOB-0028: an `OFFCHAIN` debit with auditor copies whose auditor has no key of the token's scope (class 3: the token,
    /// class 2: 0) is `AUDITOR_KEY_MISSING`, back in the queue (the auditor may register), zero sends; with the key it goes on to the
    /// verdict. The key reads of the token (the parties' too, `no_pending_party`) all ask the token's scope (CTR-UA-0043).
    #[tokio::test]
    async fn auditor_without_a_scoped_key_is_named() {
        let mut j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        j["op"]["args"]["args"]["vAuditor"] = json!(format!("0x{}", "a1".repeat(32)));
        for (own, scope) in [(true, TOKEN), (false, Address::ZERO)] {
            let (r, rpc) = outcomes(
                Evm {
                    pqz_own_key: own,
                    scoped_none: true,
                    ..offchain()
                },
                vec![j.clone()],
                |_| {},
            )
            .await;
            assert!(
                r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("AUDITOR_KEY_MISSING: "),
                "{r:?}"
            );
            // review M-9: waiting is not all a sender may have to do, the payment names its auditor
            assert!(
                r[0].1.contains("one the token does not list never lands"),
                "{r:?}"
            );
            let e = rpc.lock().unwrap();
            assert!(e.sent.is_empty());
            assert!(
                !e.scopes_asked.is_empty() && e.scopes_asked.iter().all(|s| *s == scope),
                "class {}: {:?}",
                3 - u8::from(!own),
                e.scopes_asked
            );
        }
        let (r, rpc) = outcomes(
            Evm {
                pqz_own_key: true,
                ..offchain()
            },
            vec![j],
            |_| {},
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert!(rpc.lock().unwrap().scopes_asked.iter().all(|s| *s == TOKEN));
    }

    /// ABS-0012: the scoped-key check asks for the auditor the payment names, never for the token's shared `auditorUA()` (here
    /// `0xa7…`): the refusal carries the named one.
    #[tokio::test]
    async fn auditor_checks_ask_for_the_named_auditor() {
        let named = format!("{:#x}", B256::repeat_byte(0xc4));
        let mut j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        j["op"]["args"]["args"]["vAuditor"] = json!(format!("0x{}", "a1".repeat(32)));
        j["op"]["args"]["auditorUA"] = json!(named);
        let e = Evm {
            scoped_none: true,
            ..offchain()
        };
        let (r, _) = outcomes(e, vec![j], |_| {}).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains(&format!("the auditor {named}")),
            "{r:?}"
        );
    }

    /// NODE-JOB-0028 (CTR-UA-0043): on a class-3 token the pending-version check reads the scoped records of the token, never the
    /// registry key: a receiver with a scoped version stored above current is `PQZ_KEY_ROTATION_PENDING`.
    #[tokio::test]
    async fn rotation_pending_reads_the_tokens_scope() {
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        let (r, rpc) = outcomes(
            Evm {
                pqz_own_key: true,
                pqz_latest: 1,
                ..offchain()
            },
            vec![j],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("PQZ_KEY_ROTATION_PENDING: "),
            "{r:?}"
        );
        let e = rpc.lock().unwrap();
        assert!(
            e.sent.is_empty()
                && !e.scopes_asked.is_empty()
                && e.scopes_asked.iter().all(|s| *s == TOKEN),
            "{:?}",
            e.scopes_asked
        );
    }

    /// A topic a log filter position names (its first, a list or one word), else `or`.
    fn topic_of(t: &serde_json::Value, or: B256) -> String {
        t.as_array()
            .and_then(|a| a.first())
            .or(Some(t).filter(|t| t.is_string()))
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| format!("{or:#x}"), str::to_string)
    }

    /// Group 3g (spec §7.3): `ProofRejected` after an indexed `UAPqzKeyCurrent` of a party is `PQZ_KEY_ROTATED`, the simulation
    /// error carried, back in the queue, never `dead`; without the event it is the plain revert.
    #[tokio::test]
    async fn rotated_after_event_not_dead() {
        let e = Evm {
            mtx_nonce: Some(0),
            sim: Some("proof_rejected"),
            pqz_rotated: true,
            ..Default::default()
        };
        let (r, rpc) = outcomes(e, vec![pqz_job(7)], |_| {}).await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0].1.starts_with("PQZ_KEY_ROTATED: ProofRejected"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    #[tokio::test]
    async fn rotated_needs_event() {
        let e = Evm {
            mtx_nonce: Some(0),
            sim: Some("proof_rejected"),
            ..Default::default()
        };
        let (r, _) = outcomes(e, vec![pqz_job(7)], |_| {}).await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("ProofRejected"),
            "{r:?}"
        );
    }

    /// Group 3g (spec §7.3): the token's key-version reverts by name: a stale debit and two equal keys `dead`, a version above
    /// current back in the queue (it may become current).
    #[tokio::test]
    async fn stale_refused_by_name() {
        for (sim, state, code) in [
            ("stale", "dead", "PQZ_KEY_STALE: StaleKeyVersion"),
            ("reused", "dead", "PQZ_KEY_REUSED: KeyReused"),
            (
                "unknown",
                "queued",
                "PQZ_KEY_VERSION_UNKNOWN: KeyVersionUnknown",
            ),
        ] {
            let (r, rpc) = outcomes(
                Evm {
                    mtx_nonce: Some(0),
                    sim: Some(sim),
                    ..Default::default()
                },
                vec![pqz_job(7)],
                |_| {},
            )
            .await;
            assert!(
                r.len() == 1 && r[0].0 == state && r[0].1.starts_with(code),
                "{sim}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// `max_pay_meta_bytes` (default 2,048, spec §7.1) caps the `body` of a pay job (plan T83: `payNo` a fixed word, not
    /// counted); the config raises it.
    #[tokio::test]
    async fn pay_meta_cap_refused() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let note = |n: usize| {
            json!({"salt": format!("{:#x}", B256::repeat_byte(3)), "payNo": format!("{:#x}", B256::repeat_byte(9)),
            "save": true, "schema": 1, "body": {"note": "x".repeat(n)}})
        };
        let (r, _) = outcomes(ok(), vec![pay_job(7, note(2048), |_| {})], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let (r, rpc) = outcomes(ok(), vec![pay_job(7, note(2049), |_| {})], |_| {}).await;
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("PAY_META_TOO_LONG"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, _) = outcomes(ok(), vec![pay_job(7, note(2049), |_| {})], |c| {
            c.params.insert("max_pay_meta_bytes".into(), 4096.into());
        })
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
    }

    const ROUTER: Address = Address::repeat_byte(0x7f);
    const TARGET: Address = Address::repeat_byte(0x7a);

    fn relay_params(c: &mut ChainCfg, more: &[(String, toml::Value)]) {
        let mut t = toml::Table::new();
        t.insert("router".into(), format!("{ROUTER:#x}").into());
        for (k, v) in more {
            t.insert(k.clone(), v.clone());
        }
        c.params.insert("relay_fee".into(), toml::Value::Table(t));
    }

    /// `TOKEN`'s fee table (NODE-JOB-0037) converting at `rate` wei per base unit.
    fn rate_table(rate: &str) -> (String, toml::Value) {
        let t: toml::Table =
            toml::from_str(&format!("charge = true\nconvert = true\nrate = \"{rate}\"")).unwrap();
        (format!("{TOKEN:#x}"), toml::Value::Table(t))
    }

    /// A relay of `TARGET`'s call paying `value` to `to`, as the router's calldata.
    fn relay_data(to: Address, value: u64) -> Vec<u8> {
        let call: Bytes = IToken::mtxNonceCall {
            from: Address::ZERO,
            batch: U256::ZERO,
        }
        .abi_encode()
        .into();
        crate::abi::IRelayFeeRouter::relayCall {
            target: TARGET,
            callData: call,
            token: TOKEN,
            from: payer().into_word(),
            payee: to.into_word(),
            value: U256::from(value),
            batch: U256::from(7),
            nonce: U256::ZERO,
            validUntil: U256::from(now() + 600),
            auth: UASig {
                keyData: Bytes::new(),
                signature: Bytes::from(vec![0x11; 65]),
                members: vec![],
            },
        }
        .abi_encode()
    }

    fn lane1() -> Address {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(1))
            .unwrap()
            .address()
    }

    /// CTR-MTX-0027 call-table row: only `relay` on the configured router, for a registered token's payment bound to
    /// exactly this call (the router's shape, checked before any gas is spent); never a plain pay to the router or its
    /// executor; a router that is not an address is a startup error.
    #[tokio::test]
    async fn relay_fee_row_requires_router_and_registered_token() {
        let sig = |s: &str| -> [u8; 4] { alloy::primitives::keccak256(s)[..4].try_into().unwrap() };
        assert_eq!(crate::abi::IMtxIds::mtxPayCall::SELECTOR, sig("mtxPay((bytes32,bytes32,uint256,bytes32,uint256,uint256,uint256,uint32,\
address,uint256,address),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]),(bytes32,bytes32,bool,uint16,bytes))"));
        let mut cfg = test_cfg("http://127.0.0.1:9");
        relay_params(&mut cfg, &[]);
        let rf = guard::RelayFee::from_cfg(&cfg).unwrap().unwrap();
        assert_eq!(
            rf.executor,
            ROUTER.create(1),
            "the router's constructor CREATE"
        );
        let lane = lane1();
        let reg = |a: Address| a == TOKEN;
        let check = |to: Address, data: &[u8]| guard::relay_call_ok(&rf, lane, to, data, reg);
        assert_eq!(check(ROUTER, &relay_data(ROUTER, 100)), Ok(TARGET));
        assert!(
            check(TARGET, &relay_data(ROUTER, 100))
                .unwrap_err()
                .starts_with("CALL_TARGET_REFUSED"),
            "only the router"
        );
        assert!(check(ROUTER, &[1, 2, 3, 4])
            .unwrap_err()
            .starts_with("BAD_PAYLOAD"));
        let c =
            crate::abi::IRelayFeeRouter::relayCall::abi_decode(&relay_data(ROUTER, 100)).unwrap();
        let other = crate::abi::IRelayFeeRouter::relayCall {
            token: Address::repeat_byte(0x99),
            ..c
        }
        .abi_encode();
        assert!(
            check(ROUTER, &other)
                .unwrap_err()
                .starts_with("TOKEN_NOT_SERVED"),
            "a registered token only"
        );
        assert!(
            check(ROUTER, &relay_data(ROUTER.create(1), 100))
                .unwrap_err()
                .starts_with("RELAY_FEE_SHAPE"),
            "never the executor"
        );
        // config: a router that is not an address fails at startup, in every module that reads it
        for bad in [toml::Value::from("0x12"), toml::Value::from(7)] {
            let mut c = test_cfg("http://127.0.0.1:9");
            relay_params(&mut c, &[]);
            c.params["relay_fee"]
                .as_table_mut()
                .unwrap()
                .insert("router".into(), bad);
            assert!(guard::Guard::new(&c, Default::default()).is_err());
        }
        // on the lane: a plain pay (or pay-meta) to the router or its executor is refused; no router ⇒ no relay row
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        for to in [ROUTER, ROUTER.create(1)] {
            let UaMtx::Transfer(mut t) = meta(7) else {
                unreachable!()
            };
            t.to = to.into_word();
            let mut j = job(7);
            j["m"] = UaMtx::Transfer(t).to_wire().1;
            let (r, rpc) = outcomes(ok(), vec![j], |c| relay_params(c, &[])).await;
            assert!(
                r[0].0 == "dead" && r[0].1.starts_with("PAYEE_REFUSED"),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        let (r, _) = outcomes(
            ok(),
            vec![call_job(9, ROUTER, relay_data(ROUTER, 100))],
            |_| {},
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("no params.relay_fee.router"),
            "{r:?}"
        );
    }

    /// Fable recheck 4 R4-2: a creation refused `RELEASE_DEPRECATED` or `RELEASE_UNKNOWN` reads the subject nonce first: spent (it
    /// landed before, delivered again) is `consumed`; unspent `dead`; unreadable `queued`. Nothing is sent.
    #[tokio::test]
    async fn a_release_refusal_reads_the_nonce_first() {
        let v = crate::typed::testkit::vectors();
        let mut op = crate::typed::testkit::op_of("UACreateInstance", "gov_router", &v).unwrap();
        op["envelope"]["nonce"] = json!("0");
        let router: Address = op["token"].as_str().unwrap().parse().unwrap();
        for (unknown, name) in [(false, "RELEASE_DEPRECATED"), (true, "RELEASE_UNKNOWN")] {
            for (nonce, want) in [(Some(1), "consumed"), (Some(0), "dead"), (None, "queued")] {
                let e = Evm {
                    mtx_nonce: nonce,
                    release_deprecated: !unknown,
                    release_unknown: unknown,
                    ..Default::default()
                };
                let job = json!({"id": 9, "kind": "ua_metatx", "op": op.clone()});
                let (r, rpc) =
                    outcomes(e, vec![job], |c| c.governance_routers = vec![router]).await;
                assert_eq!(r[0].0, want, "{name}, mtxNonce {nonce:?}: {r:?}");
                assert!(want != "dead" || r[0].1.starts_with(name), "{r:?}");
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// Fable recheck 2 P3-1: a transfer struct job (its `contract` defaults to `token`) and a relay fee (signed in the fee token's
    /// domain) on a token of another kind are `CONTRACT_KIND_MISMATCH`, nothing sent; the control: the token's own kind.
    #[tokio::test]
    async fn a_transfer_and_a_relay_fee_name_the_token_kind() {
        let ok = |d: Option<&'static str>| Evm {
            mtx_nonce: Some(0),
            domain: d,
            ..Default::default()
        };
        for (what, j) in [
            ("transfer", job(7)),
            ("relay fee", call_job(9, ROUTER, relay_data(ROUTER, 100))),
        ] {
            let (r, rpc) = outcomes(ok(Some("SCaaS PqzToken")), vec![j.clone()], |c| {
                relay_params(c, &[])
            })
            .await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("CONTRACT_KIND_MISMATCH"),
                "{what}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{what}: nothing sent");
            let (r, _) = outcomes(ok(None), vec![j], |c| relay_params(c, &[])).await;
            assert!(
                r.iter().all(|x| !x.1.contains("CONTRACT_KIND_MISMATCH")),
                "{what} control: {r:?}"
            );
        }
        // Fable recheck 2 P3-2: the same mismatch after the op's nonce was spent is `consumed`, never `dead`
        let (r, _) = outcomes(
            Evm {
                mtx_nonce: Some(1),
                domain: Some("SCaaS PqzToken"),
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert_eq!(states_of(&r), ["consumed"], "{r:?}");
        let (r, _) = outcomes(
            Evm {
                mtx_nonce: None,
                domain: Some("SCaaS PqzToken"),
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert_eq!(
            states_of(&r),
            ["queued"],
            "an unreadable nonce decides nothing: {r:?}"
        );
    }

    /// CTR-MTX-0027 on the lane: the whole `relay` is simulated and sent only when the fee reaches this lane (open mode,
    /// or bound to it; no token price feed, no gas price or block limit assumed); a fee bound elsewhere only with
    /// `relay_bound_payee` (sponsored); the inner target must be bound to this chain. No fee table: no floor
    /// (`min_amount` enforcement is PLANNED, NODE-JOB-0037).
    #[tokio::test]
    async fn relay_fee_submits_only_when_fee_covers_gas() {
        let go = |data: Vec<u8>, more: Vec<(String, toml::Value)>, e: Evm| async move {
            outcomes(e, vec![call_job(9, ROUTER, data)], move |c| {
                relay_params(c, &more)
            })
            .await
        };
        let (r, rpc) = go(relay_data(ROUTER, 100), vec![], unused()).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "open mode: {r:?}");
        let sent = rpc.lock().unwrap().sent[0].clone();
        assert_eq!(
            (sent.1, &sent.2[..4]),
            (
                ROUTER,
                &crate::abi::IRelayFeeRouter::relayCall::SELECTOR[..]
            )
        );
        assert_eq!(
            rpc.lock().unwrap().gas[0],
            0x30000 * 6 / 5,
            "the simulated relay +20 %"
        );
        let (r, _) = go(relay_data(ROUTER, 0), vec![], unused()).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "no fee table: any fee, 0 too: {r:?}"
        );
        let (r, _) = go(relay_data(lane1(), 100), vec![], unused()).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "bound to this lane: {r:?}"
        );
        let elsewhere = Address::repeat_byte(0x5e);
        let (r, _) = go(relay_data(elsewhere, 1_000), vec![], unused()).await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("relay_bound_payee"),
            "a fee bound elsewhere: {r:?}"
        );
        let (r, _) = go(
            relay_data(elsewhere, 1),
            vec![("relay_bound_payee".into(), true.into())],
            unused(),
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "sponsored: {r:?}");
        let (r, _) = go(
            relay_data(ROUTER, 100),
            vec![],
            Evm {
                uid: Some(UID + 1),
                ..unused()
            },
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("CHAIN_UID_MISMATCH"),
            "the inner target is of another chain: {r:?}"
        );
    }

    // ------------------------------------------------------------------ ua_metatx (job-api.md, CTR-UA-0026)

    const UA: B256 = B256::repeat_byte(0xaa);

    /// R43 (CTR-MTX-0030, plan T14): a merged entry is a `ua_metatx` job and an address entry a `metatx` one; a job naming an entry its kind's
    /// call table does not list is refused by name, never built. The address `MetaTransfer` struct job names the token's address
    /// `mtxExecuteTransfer(MetaTransfer, bytes)`, which no token has left: refused by name too.
    #[test]
    fn a_metatx_job_naming_a_merged_entry_is_refused_by_name() {
        let v = crate::typed::testkit::vectors();
        let of = |kind: &str, op: &Value| -> Job {
            serde_json::from_value(json!({"id": 1, "kind": kind, "op": op})).unwrap()
        };
        let mut unwrap = crate::typed::testkit::op_of("UAUnwrap", "token", &v).unwrap();
        unwrap["entry"] = json!("mtxUnwrap");
        let e = work_from_job(&of("metatx", &unwrap), None)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("OP_KIND_MISMATCH") && e.contains("mtxUnwrap"),
            "{e}"
        );
        work_from_job(&of("ua_metatx", &unwrap), None).unwrap();
        let wrap = crate::typed::testkit::op_of("Wrap", "token", &v).unwrap();
        assert!(
            work_from_job(&of("ua_metatx", &wrap), None)
                .unwrap_err()
                .to_string()
                .starts_with("OP_KIND_MISMATCH"),
            "the reverse"
        );
        work_from_job(&of("metatx", &wrap), None).unwrap();
        let (kind, wire) = addr_meta(7).to_wire();
        let addr: Job = serde_json::from_value(
            json!({"id": 1, "kind": "metatx", "token": format!("{TOKEN:#x}"), "struct": kind,
            "signature": format!("0x{}", "11".repeat(65)), "metatx": wire}),
        )
        .unwrap();
        let e = work_from_job(&addr, None).unwrap_err().to_string();
        assert!(
            e.starts_with("OP_KIND_MISMATCH") && e.contains("mtxExecuteTransfer"),
            "{e}"
        );
    }

    fn ua_meta(batch: u64) -> crate::metatx::UaMtx {
        crate::metatx::UaMtx::Transfer(crate::abi::UAMetaTransfer {
            from: UA,
            to: Address::repeat_byte(0x5e).into_word(),
            value: U256::from(1_000u64),
            entryRef: B256::repeat_byte(0x42),
            batch: U256::from(batch),
            nonce: U256::ZERO,
            validUntil: U256::from(now() + 600),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        })
    }

    fn ua_job(id: i64, m: &crate::metatx::UaMtx) -> Value {
        let (kind, wire) = m.to_wire();
        json!({"id": id, "kind": "ua_metatx", "token": format!("{TOKEN:#x}"), "digest": D, "struct": kind,
               "auth": {"keyData": "0x", "signature": format!("0x{}", "22".repeat(96)), "members": []}, "m": wire})
    }

    fn work(j: Value) -> Result<Work> {
        work_from_job(
            &serde_json::from_value(j).unwrap(),
            Some(Address::repeat_byte(0xfe)),
        )
    }

    /// `ua_metatx` (job-api.md): `{token, struct, m, auth}` with `from: bytes32` relays `uaExecute` /
    /// `uaExecuteTransfer` (or `uaPayMeta` with `salt` / `meta`, CTR-MTX-0026) of the normalized struct; the work's
    /// subject is the id on the UA nonce map. Any other payload shape is refused.
    #[test]
    fn ua_metatx_jobs_build_the_ua_entry_points() {
        use crate::abi::IMtxIds;
        let auth = UASig {
            keyData: Bytes::new(),
            signature: Bytes::from(vec![0x22; 96]),
            members: vec![],
        };
        let w = work(ua_job(7, &ua_meta(7))).unwrap();
        let mut m = ua_meta(7);
        m.normalize(Some(Address::repeat_byte(0xfe)));
        assert_eq!(
            (w.to, w.data.clone(), w.entry),
            (TOKEN, m.calldata(auth.clone()), false)
        );
        assert_eq!(
            w.meta,
            Some(MetaRef {
                token: TOKEN,
                from: UA,
                batch: U256::from(7),
                nonce: U256::ZERO,
                digest: None,
                ua: true,
                addr_nonce: false,
                gov_target: None
            })
        );
        assert_eq!(w.valid_until, m.valid_until().saturating_to::<u64>());
        assert_eq!(w.data[..4], IMtxIds::mtxExecuteTransferCall::SELECTOR);
        assert_eq!(
            UaMtx::from_calldata(&w.data).map(|x| x.1),
            Some(auth.clone()),
            "auth is the UASig, field by field"
        );
        // pay-meta-tax T42: the old `salt` + hex `meta` struct job is refused by name (a pay is the named entry mtxPay)
        let mut j = ua_job(9, &ua_meta(0));
        (j["salt"], j["meta"]) = (
            json!(format!("{:#x}", B256::repeat_byte(3))),
            json!("0x0909"),
        );
        assert!(work(j)
            .unwrap_err()
            .to_string()
            .starts_with("HEX_ARGS_REFUSED"));
        // refused shapes: the address body or fields in a UA job, a UA body in a metatx job, an address `from`
        let mut addr = ua_job(10, &ua_meta(7));
        addr["signature"] = json!("0x22");
        assert!(
            work(addr).is_err(),
            "a ua_metatx job carries auth, never signature"
        );
        let mut x = ua_job(10, &ua_meta(7));
        x["metatx"] = x["m"].take();
        assert!(work(x).is_err(), "m, never metatx");
        let mut x = ua_job(10, &ua_meta(7));
        x["kind"] = json!("metatx");
        assert!(work(x).is_err(), "a UA body is no metatx job");
        let mut x = ua_job(10, &ua_meta(7));
        x["m"]["from"] = json!(format!("{:#x}", payer()));
        assert!(work(x).is_err(), "from is a bytes32 id");
        let mut x = ua_job(10, &ua_meta(7));
        x["kind"] = json!("ua_call");
        let e = format!("{:#}", work(x).unwrap_err());
        assert!(
            e.contains("unknown job kind") && e.contains("ua_metatx"),
            "{e}"
        );
    }

    /// The lane relays a `ua_metatx` job like a `metatx` one: the guard first (a registered token whose UA ledger is
    /// on), the typed digest computed here as the in-flight key, the simulated `uaExecuteTransfer`; a refused
    /// simulation whose UA nonce is spent (`uaNonce(id, batch) > nonce`) is `consumed`, never `dead`.
    #[tokio::test]
    async fn ua_metatx_job_relays_and_a_spent_ua_nonce_is_consumed() {
        let ok = || Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        };
        let (r, rpc) = outcomes(ok(), vec![ua_job(7, &ua_meta(7))], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let sent = rpc.lock().unwrap().sent[0].clone();
        assert_eq!(
            (sent.1, &sent.2[..4]),
            (
                TOKEN,
                &crate::abi::IMtxIds::mtxExecuteTransferCall::SELECTOR[..]
            )
        );
        let (r, rpc) = outcomes(
            Evm {
                sim: Some("revert"),
                mtx_nonce: Some(1),
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert_eq!(states_of(&r), ["consumed"], "{r:?}");
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, _) = outcomes(
            Evm {
                sim: Some("revert"),
                mtx_nonce: Some(0),
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert_eq!(states_of(&r), ["dead"], "{r:?}");
        let (r, _) = outcomes(
            Evm {
                sim: Some("revert"),
                mtx_nonce: None,
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert_eq!(
            states_of(&r),
            ["queued"],
            "an unreadable UA nonce decides nothing: {r:?}"
        );
        // the guard: the UA ledger off, an unregistered token, a UA pay to the router, a UA meta above the cap
        let (r, rpc) = outcomes(
            Evm {
                ua_off: true,
                ..ok()
            },
            vec![ua_job(7, &ua_meta(7))],
            |_| {},
        )
        .await;
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("FEATURE_UNSUPPORTED"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let mut other = ua_job(7, &ua_meta(7));
        other["token"] = json!(format!("{:#x}", Address::repeat_byte(0x99)));
        let (r, _) = outcomes(ok(), vec![other], |_| {}).await;
        assert!(
            r[0].0 == "dead" && r[0].1.starts_with("TOKEN_NOT_SERVED"),
            "{r:?}"
        );
        for to in [ROUTER, ROUTER.create(1)] {
            let crate::metatx::UaMtx::Transfer(mut t) = ua_meta(7) else {
                unreachable!()
            };
            t.to = to.into_word();
            let (r, _) = outcomes(
                ok(),
                vec![ua_job(7, &crate::metatx::UaMtx::Transfer(t))],
                |c| relay_params(c, &[]),
            )
            .await;
            assert!(
                r[0].0 == "dead" && r[0].1.starts_with("PAYEE_REFUSED"),
                "{r:?}"
            );
        }
    }

    /// `relay` for a derived payer `UA`: its `UARelayFee` of `value` to `to` for `TARGET`'s call.
    fn ua_relay_data(to: B256, value: u64) -> Vec<u8> {
        let call: Bytes = IToken::mtxNonceCall {
            from: Address::ZERO,
            batch: U256::ZERO,
        }
        .abi_encode()
        .into();
        crate::abi::IRelayFeeRouter::relayCall {
            target: TARGET,
            callData: call,
            token: TOKEN,
            from: UA,
            payee: to,
            value: U256::from(value),
            batch: U256::from(7),
            nonce: U256::ZERO,
            validUntil: U256::from(now() + 600),
            auth: UASig {
                keyData: Bytes::new(),
                signature: Bytes::from(vec![0x22; 96]),
                members: vec![],
            },
        }
        .abi_encode()
    }

    /// CTR-MTX-0027 for a derived payer: the call-table row `RelayFeeRouter.relay` takes the router's shape on ids (payee never
    /// the executor's id); the lane's cost is known only after the simulation (a UA verify costs what its kind costs,
    /// millions of gas for a PQ kind), so on a token whose fee-file table sets `convert = true` (NODE-JOB-0037) the fee must be
    /// worth, at its `rate`, at least the quote = the gas limit × the max fee per gas the lane signs with. A token that
    /// does not convert: a native payer is relayed, a derived payer refused (NODE-JOB-0037 (8)).
    #[tokio::test]
    async fn ua_relay_fee_converts_through_the_fee_table() {
        let sig = |s: &str| -> [u8; 4] { alloy::primitives::keccak256(s)[..4].try_into().unwrap() };
        assert_eq!(crate::abi::IRelayFeeRouter::relayCall::SELECTOR,
            sig("relay(address,bytes,address,bytes32,bytes32,uint256,uint256,uint256,uint256,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"));
        let mut cfg = test_cfg("http://127.0.0.1:9");
        relay_params(&mut cfg, &[]);
        let rf = guard::RelayFee::from_cfg(&cfg).unwrap().unwrap();
        let check = |data: &[u8]| guard::relay_call_ok(&rf, lane1(), ROUTER, data, |a| a == TOKEN);
        let open = ROUTER.into_word();
        assert_eq!(check(&ua_relay_data(open, 100)), Ok(TARGET));
        assert!(
            check(&ua_relay_data(ROUTER.create(1).into_word(), 100))
                .unwrap_err()
                .starts_with("RELAY_FEE_SHAPE"),
            "never the executor"
        );
        assert_eq!(
            check(&ua_relay_data(lane1().into_word(), 100)),
            Ok(TARGET),
            "bound to this lane"
        );
        assert!(check(&ua_relay_data(B256::repeat_byte(0x5e), 100))
            .unwrap_err()
            .contains("relay_bound_payee"));
        let c =
            crate::abi::IRelayFeeRouter::relayCall::abi_decode(&ua_relay_data(open, 100)).unwrap();
        let other = crate::abi::IRelayFeeRouter::relayCall {
            token: Address::repeat_byte(0x99),
            ..c
        }
        .abi_encode();
        assert!(check(&other).unwrap_err().starts_with("TOKEN_NOT_SERVED"));
        // on the lane: a derived payer whose token does not convert (no fee file, a `default` without a rate, a rate with
        // convert = false) is refused before any signature (owner 2026-12-04, NODE-JOB-0037 (8)); then exactly the quote
        // passes, one wei less does not
        let price = |p: u128| vec![rate_table(&p.to_string())];
        let go = |data: Vec<u8>, more: Vec<(String, toml::Value)>| async move {
            let e = Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            };
            outcomes(e, vec![call_job(9, ROUTER, data)], move |c| {
                relay_params(c, &more)
            })
            .await
        };
        let table = |t: &str| toml::Value::Table(toml::from_str(t).unwrap());
        // review N-2 / V-2 (owner 2026-12-04): a rate with convert = false is refused as well
        let unconverted = (
            format!("{TOKEN:#x}"),
            table("charge = true\nrate = \"1000000\""),
        );
        for (more, why) in [
            (vec![], "no rate"),
            (
                vec![(
                    "default".to_string(),
                    table("charge = true\nmin_amount = 1"),
                )],
                "no rate",
            ),
            (vec![unconverted.clone()], "convert = false"),
            (
                vec![("default".to_string(), unconverted.1.clone())],
                "convert = false",
            ),
        ] {
            let (r, rpc) = go(ua_relay_data(open, 1_000), more).await;
            assert!(
                r[0].0 == "dead" && r[0].1.starts_with("RELAY_FEE_REFUSED") && r[0].1.contains(why),
                "a derived payer, {why}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        // review V-3: Hedera runs this guard, converts, and keeps the derived-payer rule
        let hedera = |more: &[(String, toml::Value)]| {
            let mut c = test_cfg("http://127.0.0.1:9");
            c.family = "hedera".into();
            relay_params(&mut c, more);
            guard::RelayFee::from_cfg(&c).map(Option::unwrap)
        };
        let rf = hedera(&[rate_table("7")]).expect("hedera converts");
        let price_of =
            |rf: &guard::RelayFee| guard::relay_price(rf, lane1(), &ua_relay_data(open, 1_000));
        assert_eq!(
            price_of(&rf).ok().flatten().map(|(_, r)| r),
            Some(crate::config::Rate { units: 7, per: 1 })
        );
        let rf = hedera(&[unconverted]).unwrap();
        assert!(
            matches!(price_of(&rf), Err(guard::Refusal::Policy(m)) if m.contains("convert = false"))
        );
        let (r, rpc) = go(ua_relay_data(open, 1_000), price(u128::MAX / 1_000)).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let (gas, fee, sel) = {
            let e = rpc.lock().unwrap();
            (e.gas[0], e.fees[0], e.sent[0].2[..4].to_vec())
        };
        assert_eq!(sel, crate::abi::IRelayFeeRouter::relayCall::SELECTOR);
        // fix 1 (I1): the quote is taken at the job's fee ceiling, FEE_HEADROOM x the first max fee
        let quote = u128::from(gas) * guard::FEE_HEADROOM * fee;
        assert_eq!(guard::relay_quote(gas, guard::fee_ceiling(fee), 0), quote);
        let (r, _) = go(ua_relay_data(open, 1_000), price(quote.div_ceil(1_000))).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "fee x price = the quote: {r:?}"
        );
        let (r, rpc) = go(ua_relay_data(open, 1_000), price((quote - 1) / 1_000)).await;
        // fix 1 (minor 3): the quote follows the current fees, so below it is a retry, never a kill
        assert!(
            r[0].0 == "queued"
                && r[0].1.starts_with("RELAY_FEE_REFUSED")
                && r[0].1.contains("quote"),
            "{r:?}"
        );
        assert!(
            rpc.lock().unwrap().sent.is_empty(),
            "nothing sent below the quote"
        );
        // a native payer: no rate ⇒ no conversion, relayed; a rate ⇒ the same quote
        let (r, _) = go(relay_data(ROUTER, 1_000), vec![]).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let (r, _) = go(relay_data(ROUTER, 1_000), price((quote - 1) / 1_000)).await;
        assert!(
            r[0].0 == "queued" && r[0].1.starts_with("RELAY_FEE_REFUSED"),
            "{r:?}"
        );
    }

    /// NODE-JOB-0037 on EVM: a token's `rate` is an integer or decimal string (wei per base unit) or `"<wei>/<10^k>"`; the
    /// conversion is exact; tables without a router, one token under two spellings or a key that is no address are startup
    /// errors.
    #[test]
    fn rate_is_parsed_from_the_fee_table_or_refused() {
        let with = |v: &str| {
            let mut c = test_cfg("http://127.0.0.1:9");
            relay_params(&mut c, &[rate_table(v)]);
            guard::RelayFee::from_cfg(&c)
        };
        let p = |units: u128, per: u128| crate::config::Rate { units, per };
        let conv = |rf: guard::RelayFee| {
            crate::config::conversion(&rf.fees, rf.params.default.as_ref(), &TOKEN)
        };
        assert_eq!(conv(with("7").unwrap().unwrap()), Some(p(7, 1)));
        assert_eq!(
            conv(with(&(1u128 << 127).to_string()).unwrap().unwrap()),
            Some(p(1 << 127, 1))
        );
        // fix 1 (minor 1): wei per 10^k base units, so an 18-decimal token below 1 wei per unit is priced exactly
        assert_eq!(
            conv(with("3/1000000000000000000").unwrap().unwrap()),
            Some(p(3, 1_000_000_000_000_000_000))
        );
        for bad in ["-1", "1e3", "1.5", "3/7", "3/0", "/10", "3/10/10"] {
            assert!(with(bad).is_err(), "{bad}");
        }
        assert!(
            p(3, 1_000).covers(1_000, 3),
            "1,000 units x 3 wei / 1,000 = 3 wei"
        );
        assert!(
            !p(3, 1_000).covers(999, 3),
            "floor(999 x 3 / 1,000) = 2 wei"
        );
        assert!(
            p(u128::MAX, 1).covers(u128::MAX, u128::MAX),
            "exact, no overflow"
        );
        // fix 1 (minor 2): set-but-unusable is a startup error: no router, or one token twice (case only)
        let mut c = test_cfg("http://127.0.0.1:9");
        let (k, v) = rate_table("1");
        c.params.insert(
            "relay_fee".into(),
            toml::Value::Table([(k.clone(), v.clone())].into_iter().collect()),
        );
        let e = format!("{:#}", guard::RelayFee::from_cfg(&c).unwrap_err());
        assert!(
            e.starts_with("RELAY_FEE_CONFIG"),
            "fee tables without a router: {e}"
        );
        let mut c = test_cfg("http://127.0.0.1:9");
        relay_params(
            &mut c,
            &[(k.clone(), v.clone()), (k.replace("cd", "CD"), v.clone())],
        );
        assert!(
            guard::RelayFee::from_cfg(&c).is_err(),
            "one token under two spellings"
        );
        let mut c = test_cfg("http://127.0.0.1:9");
        relay_params(&mut c, &[("not-an-address".into(), v)]);
        assert!(guard::RelayFee::from_cfg(&c).is_err());
    }

    // ------------------------------------------------------------------ fix 1 (review C1 / I1 / I2 / I3)

    /// No nonce is used: a refused relay fee is `dead` only when both of its marks are read so.
    fn unused() -> Evm {
        Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        }
    }

    fn priced(price: u128) -> impl FnOnce(&mut ChainCfg) {
        move |c| relay_params(c, &[rate_table(&price.to_string())])
    }

    /// I1: a priced relay-fee job is quoted at its fee ceiling (`FEE_HEADROOM` x the first max fee) and every
    /// replacement of a stuck send stays at or under it: the lane waits at the ceiling (the job then expires and its
    /// nonce is gap-filled), it never bumps past what the payer's fee covers. An unpriced job still bumps to the cap.
    #[tokio::test]
    async fn priced_relay_fee_replacements_stay_under_the_job_ceiling() {
        let (url, rpc) = fake_evm(unused()).await;
        let (external_pull, _o) = fake_external_pull(Fake {
            jobs: vec![call_job(
                9,
                ROUTER,
                ua_relay_data(ROUTER.into_word(), 1_000),
            )],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(
            &url,
            external_pull,
            1,
            InflightSet::default(),
            priced(u128::MAX / 1_000),
        )
        .await
        .unwrap();
        s.poll_outbox().await;
        for _ in 0..8 {
            s.track().await;
        }
        let (fees, first) = {
            let e = rpc.lock().unwrap();
            (e.fees.clone(), e.fees[0])
        };
        let ceiling = guard::fee_ceiling(first);
        assert!(fees.len() >= 3, "replaced while stuck: {fees:?}");
        assert!(
            fees.iter().all(|f| *f <= ceiling),
            "every send under the ceiling {ceiling}: {fees:?}"
        );
        // fix 2: the clamped last step (5.86 -> 6 gwei, +2.4 %) is no replacement a mempool takes, so the lane waits
        // below the ceiling; every send is +10 % over the one it replaces
        let last = *fees.last().unwrap();
        assert!(
            last < ceiling && last * 11 > ceiling * 10,
            "waits one step under the ceiling: {fees:?}"
        );
        assert!(
            fees.windows(2).all(|w| w[1] * 10 >= w[0] * 11),
            "each replacement is +10 %: {fees:?}"
        );
        assert_eq!(s.inflight.get(&0).unwrap().ceiling, Some(ceiling));
        // a metatx job (no quote) keeps the operator's cap
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, _o) = fake_external_pull(Fake {
            jobs: vec![job(7)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
        s.poll_outbox().await;
        for _ in 0..8 {
            s.track().await;
        }
        let fees = rpc.lock().unwrap().fees.clone();
        assert!(
            *fees.last().unwrap() > guard::fee_ceiling(fees[0]),
            "unpriced: bumped past 2x: {fees:?}"
        );
        assert_eq!(s.inflight.get(&0).unwrap().ceiling, None);
    }

    /// Where the pending state holds the pool, a stuck transaction of the lane uses its own mark there. That is no landing: the job keeps its
    /// bytes, and each replacement's hash is reported.
    #[tokio::test]
    async fn a_stuck_transaction_is_not_taken_for_a_landing() {
        let relay = call_job(9, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000));
        for j in [job(7), relay] {
            let (url, rpc) = fake_evm(Evm {
                pool_used: true,
                ..unused()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![j],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let price = priced(u128::MAX / 1_000);
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), price)
                .await
                .unwrap();
            s.poll_outbox().await;
            for _ in 0..3 {
                s.track().await;
            }
            assert!(s.inflight[&0].work.is_some());
            let sent = rpc.lock().unwrap().sent.len();
            let reports = o.lock().unwrap().reports.clone();
            assert!(reports
                .iter()
                .all(|r| r["chain_state"] == "signed" || r["chain_state"] == "broadcast"));
            let hashes: std::collections::HashSet<_> = reports
                .iter()
                .filter_map(|r| r["tx_hash"].as_str().map(str::to_string))
                .collect();
            assert!(sent >= 3, "replaced while stuck: {sent}");
            assert_eq!(hashes.len(), sent, "{reports:?}");
        }
    }

    /// A simulation reads the pending state too, so a transaction in the pool that uses the job's mark refuses it. It may land or be dropped:
    /// the job is held until its deadline, whoever refuses it, never `dead`. Control: no such transaction.
    #[tokio::test]
    async fn a_refused_job_whose_mark_is_used_in_the_pool_is_held() {
        for (uid, sim, why) in [
            (UID, Some("revert"), "MetaTxBadNonce("),
            (UID + 1, None, "CHAIN_UID_MISMATCH"),
        ] {
            for (pool_used, until) in [(true, 600), (false, 600), (true, -10)] {
                let e = Evm {
                    uid: Some(uid),
                    sim,
                    pool_used,
                    ..unused()
                };
                let (r, rpc) = outcomes(
                    e,
                    vec![transfer(1, now().saturating_add_signed(until))],
                    |_| {},
                )
                .await;
                let (state, starts, why) = match (pool_used, until > 0) {
                    (true, true) => ("queued", guard::SEND_PENDING, why),
                    (false, _) => ("dead", why, why),
                    (true, false) => ("dead", guard::EXPIRED, guard::EXPIRED),
                };
                assert_eq!(states_of(&r), [state], "{r:?}");
                assert!(r[0].1.starts_with(starts) && r[0].1.contains(why), "{r:?}");
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// I1 after a restart: a tracked priced relay-fee job is re-checked before it is ever re-signed: its ceiling is
    /// the tracked transaction's max fee, and a fee that does not cover gas x that fee (or an unknown fee) leaves the
    /// nonce to the gap-fill only, whose receipt puts the job back in the queue: the price alone never ends a job (RC-6).
    #[tokio::test]
    async fn a_tracked_priced_relay_job_is_rechecked_after_a_restart() {
        let tracked = json!([{"job_id": 9, "nonce": 0, "state": "broadcast", "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)),
            "payload": call_job(9, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000))}]);
        let (gas, max_fee) = (300_000u64, 3_000_000_000u128);
        let quote = u128::from(gas) * max_fee;
        for (tx_max_fee, price, kept) in [
            (Some(max_fee), quote.div_ceil(1_000), true),
            (Some(max_fee), (quote - 1) / 1_000, false),
            (None, u128::MAX / 1_000, false),
        ] {
            let (url, rpc) = fake_evm(Evm {
                count: 1,
                mtx_nonce: Some(0),
                tx_gas: Some(gas),
                tx_max_fee,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                inflight: tracked.clone(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(
                &url,
                external_pull,
                1,
                InflightSet::default(),
                priced(price),
            )
            .await
            .unwrap();
            let sent = s.inflight.get(&0).expect("tracked");
            assert_eq!(
                (sent.work.is_some(), sent.ceiling),
                (kept, kept.then_some(max_fee)),
                "{tx_max_fee:?} {price}"
            );
            if kept {
                continue;
            }
            rpc.lock().unwrap().count = 0;
            s.track().await;
            let fill = rpc.lock().unwrap().sent.last().cloned().expect("gap-fill");
            assert!(fill.2.is_empty() && states(&o).is_empty());
            rpc.lock().unwrap().receipts.insert(fill.0, true);
            s.track().await;
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], "queued", "{last}");
        }
    }

    /// I2: while a relay-fee job of subject S (its payer) is in flight, no other job that can lower S's balance on that
    /// token is signed (requeued `SUBJECT_HELD`), nor a relay-fee job of S while another job of S is in flight; other
    /// subjects run, and the hold ends with the job. One key for both payer forms (`relay`'s address is its padded id).
    #[tokio::test]
    async fn a_relay_fee_job_holds_its_payer() {
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(
            &url,
            external_pull,
            1,
            InflightSet::default(),
            priced(u128::MAX / 1_000),
        )
        .await
        .unwrap();
        let last = |o: &Shared, id: i64| {
            o.lock()
                .unwrap()
                .reports
                .iter()
                .rev()
                .find(|r| r["job_id"] == id)
                .cloned()
                .unwrap()
        };
        o.lock().unwrap().jobs = vec![call_job(
            9,
            ROUTER,
            ua_relay_data(ROUTER.into_word(), 1_000),
        )];
        s.poll_outbox().await;
        assert_eq!(last(&o, 9)["chain_state"], "broadcast");
        let other = {
            let crate::metatx::UaMtx::Transfer(mut t) = ua_meta(8) else {
                unreachable!()
            };
            t.from = B256::repeat_byte(0xbb);
            crate::metatx::UaMtx::Transfer(t)
        };
        o.lock().unwrap().jobs = vec![ua_job(10, &ua_meta(7)), ua_job(11, &other)];
        s.poll_outbox().await;
        let held = last(&o, 10);
        assert!(
            held["chain_state"] == "queued"
                && held["error"].as_str().unwrap().starts_with("SUBJECT_HELD"),
            "{held}"
        );
        assert_eq!(
            last(&o, 11)["chain_state"],
            "broadcast",
            "another subject runs"
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 2);
        // the hold ends with the relay job; then S's job runs and, in flight, holds S against a new relay-fee job
        {
            // both jobs land (the fake answers one UA digest for every job, so job 11 would also keep job 10 out)
            let mut e = rpc.lock().unwrap();
            let (a, b) = (e.sent[0].0, e.sent[1].0);
            e.receipts.insert(a, true);
            e.receipts.insert(b, true);
        }
        s.track().await;
        o.lock().unwrap().jobs = vec![ua_job(10, &ua_meta(7))];
        s.poll_outbox().await;
        assert_eq!(last(&o, 10)["chain_state"], "broadcast");
        o.lock().unwrap().jobs = vec![call_job(
            12,
            ROUTER,
            ua_relay_data(ROUTER.into_word(), 1_000),
        )];
        s.poll_outbox().await;
        let held = last(&o, 12);
        assert!(
            held["chain_state"] == "queued"
                && held["error"].as_str().unwrap().starts_with("SUBJECT_HELD"),
            "{held}"
        );
        // the key: the payer id on the fee token, the same for relay (address payer) and that address's own jobs
        let mut cfg = test_cfg("http://127.0.0.1:9");
        relay_params(&mut cfg, &[]);
        let g = guard::Guard::new(&cfg, Default::default()).unwrap();
        let w = |j: Value| work(j).unwrap();
        let payer = payer().into_word();
        let addr_relay = g
            .subject(&w(call_job(9, ROUTER, relay_data(ROUTER, 100))))
            .unwrap();
        assert_eq!(addr_relay, (guard::subject_key(TOKEN, payer), true));
        assert_eq!(
            g.subject(&w(job(7))),
            Some((guard::subject_key(TOKEN, payer), false)),
            "the payer's own metatx"
        );
        assert_eq!(
            g.subject(&w(ua_job(7, &ua_meta(7)))),
            Some((guard::subject_key(TOKEN, UA), false))
        );
        assert_ne!(
            guard::subject_key(TOKEN, UA),
            guard::subject_key(Address::repeat_byte(0x99), UA),
            "per token"
        );
        assert_eq!(
            g.subject(&w(deploy_job(9, TARGET))),
            None,
            "a plain entry has no subject"
        );
    }

    /// I3: on an OP-stack chain (`params.l1_fee = "op-stack"`) a priced relay-fee job's quote adds the L1 data fee of
    /// the signed transaction (`GasPriceOracle.getL1Fee` at 0x420…0F, x FEE_HEADROOM); an oracle that does not answer
    /// refuses the job; any other value of `l1_fee` is a startup error.
    #[tokio::test]
    async fn op_stack_l1_fee_is_in_the_quote() {
        let op = |price: u128| {
            move |c: &mut ChainCfg| {
                priced(price)(c);
                c.params.insert("l1_fee".into(), "op-stack".into());
            }
        };
        let data = || ua_relay_data(ROUTER.into_word(), 1_000);
        let (r, rpc) = outcomes(
            Evm {
                l1_fee: Some(5_000_000_000_000),
                ..unused()
            },
            vec![call_job(9, ROUTER, data())],
            op(u128::MAX / 1_000),
        )
        .await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let (gas, fee) = {
            let e = rpc.lock().unwrap();
            (e.gas[0], e.fees[0])
        };
        let quote = guard::relay_quote(gas, guard::fee_ceiling(fee), 5_000_000_000_000);
        assert_eq!(quote, u128::from(gas) * 2 * fee + 2 * 5_000_000_000_000);
        let go = |price: u128, l1_fee: Option<u64>| async move {
            outcomes(
                Evm { l1_fee, ..unused() },
                vec![call_job(9, ROUTER, data())],
                op(price),
            )
            .await
        };
        assert_eq!(
            states_of(&go(quote.div_ceil(1_000), Some(5_000_000_000_000)).await.0),
            ["signed", "broadcast"]
        );
        let (r, rpc) = go((quote - 1) / 1_000, Some(5_000_000_000_000)).await;
        assert!(r[0].0 == "queued" && r[0].1.contains("quote"), "{r:?}");
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, rpc) = go(u128::MAX / 1_000, None).await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("getL1Fee"),
            "no oracle: refused: {r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // not an OP-stack chain: the oracle is never asked (the fake asserts its address when asked)
        assert_eq!(
            states_of(
                &outcomes(
                    unused(),
                    vec![call_job(9, ROUTER, data())],
                    priced(u128::MAX / 1_000)
                )
                .await
                .0
            ),
            ["signed", "broadcast"]
        );
        let mut c = test_cfg("http://127.0.0.1:9");
        c.params.insert("l1_fee".into(), "arbitrum".into());
        assert!(guard::Guard::new(&c, Default::default()).is_err());
    }

    // ---- group 3f, PQZ verifier mode (spec 2026-11-06-attested-verify §11.1): the node rebuilds the verdict, holds no key

    /// The fake token's verifier UA (a native id) and an `OFFCHAIN` token at epoch 2.
    const VERIFIER: B256 = B256::repeat_byte(0x0e);
    fn offchain() -> Evm {
        Evm {
            mtx_nonce: Some(0),
            pqz_cfg: Some((1, VERIFIER, 2)),
            domain: Some("SCaaS PqzToken"),
            ..Default::default()
        }
    }

    /// A verifier's `UASig` (a native id's 65 bytes), `tag` its first byte.
    fn verdict_auth(tag: u8) -> Value {
        json!({"keyData": "0x", "signature": format!("0x{}", format!("{tag:02x}").repeat(65)), "members": []})
    }

    /// A job's `pqz_verdict` sub-object, or a verifier's answer of that shape.
    fn verdict_json(epoch: u32, valid_until: u64, tag: u8) -> Value {
        json!({"pqzVerifierEpoch": epoch, "validUntil": valid_until.to_string(), "auth": verdict_auth(tag)})
    }

    /// The reference PQZ verifier's answer (scaas-pqz-verifier `Signed`): its verdict (the node reads the epoch and `validUntil`
    /// only) and its signature.
    fn answer_json(epoch: u32, valid_until: u64, tag: u8) -> Value {
        let z = format!("{:#x}", B256::ZERO);
        json!({"pqzVerdict": {"token": format!("{TOKEN:#x}"), "chainId": "0x7a69", "proofSystemId": z, "statementHash": z, "proofHash": z,
            "pqzVerifierEpoch": epoch, "validUntil": valid_until}, "pqzVerdictSig": verdict_auth(tag)})
    }

    fn with_verdict(mut j: Value, v: Value) -> Value {
        j["op"]["args"]["pqz_verdict"] = v;
        j
    }

    /// A fake PQZ verifier (off-chain): `POST /v1/pqz-verdict` answers `answer` with `status`, every request body kept.
    #[derive(Default)]
    struct Ver {
        answer: Value,
        status: u16,
        reqs: Vec<Value>,
    }
    type VerRef = Arc<Mutex<Ver>>;

    async fn fake_verifier(answer: Value) -> (String, VerRef) {
        use axum::extract::State;
        async fn h(
            State(s): State<VerRef>,
            body: axum::body::Bytes,
        ) -> (axum::http::StatusCode, String) {
            let mut v = s.lock().unwrap();
            v.reqs
                .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
            (
                axum::http::StatusCode::from_u16(if v.status == 0 { 200 } else { v.status })
                    .unwrap(),
                v.answer.to_string(),
            )
        }
        let s: VerRef = Arc::new(Mutex::new(Ver {
            answer,
            ..Default::default()
        }));
        let app = axum::Router::new()
            .route("/v1/pqz-verdict", axum::routing::post(h))
            .route("/v1/pqz-verdict/probe", axum::routing::post(h))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, s)
    }

    /// An endpoint nothing listens on (connection refused at once).
    const DEAD: &str = "http://127.0.0.1:9";

    fn endpoints(list: Vec<String>) -> impl FnOnce(&mut ChainCfg) {
        move |c: &mut ChainCfg| {
            c.pqz_verifier.endpoints = list;
            c.pqz_verifier.timeout_ms = 2_000;
        }
    }

    /// The trailing `PqzSignedVerdict` of a sent PQZ debit (`name`'s row).
    fn sent_verdict(name: &str, data: &[u8]) -> crate::abi::IPqzToken::PqzSignedVerdict {
        let row = crate::typed::testkit::row_of(name, "pqz");
        let vals = crate::typed::call_values(row, data).unwrap();
        let v = vals.last().unwrap().abi_encode();
        <crate::abi::IPqzToken::PqzSignedVerdict as SolValue>::abi_decode(&v).unwrap()
    }

    fn ua_sig(v: &Value) -> UASig {
        UASig::abi_decode(
            &crate::typed::parse("UASig", v, "auth")
                .unwrap()
                .abi_encode(),
        )
        .unwrap()
    }

    /// The job's proof bytes (`args.proof`).
    fn proof_of(j: &Value) -> Vec<u8> {
        crate::typed::testkit::hex(&j["op"]["args"]["proof"])
    }

    /// Spec §11.1: the job's `pqz_verdict` carries the verifier's epoch, `validUntil` and signature only; the node rebuilds the
    /// `PqzVerdict` they sign from the token (the target), the chain id, `proofSystemId()`, the statement the token's own view
    /// builds for the job's named `args` and the relayed envelope's binding, and the job's proof, and sends that struct with
    /// the job's signature last. The views it asked: the config, the binding of the envelope, the statement of the job's args.
    #[tokio::test]
    async fn pqz_verdict_subobject_builds_struct() {
        let until = now() + 600;
        let j = with_verdict(pqz_job(7), verdict_json(2, until, 0x7e));
        let (r, rpc) = outcomes(offchain(), vec![j.clone()], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let e = rpc.lock().unwrap();
        let v = sent_verdict("UAPqzTransferSingle", &e.sent[0].2);
        assert_eq!(
            v.pqzVerdict,
            crate::abi::IPqzToken::PqzVerdict {
                token: TOKEN,
                chainId: U256::from(31337),
                proofSystemId: PSID,
                statementHash: alloy::primitives::keccak256(STATEMENT),
                proofHash: alloy::primitives::keccak256(proof_of(&j)),
                pqzVerifierEpoch: 2,
                validUntil: until
            }
        );
        assert_eq!(
            v.sig,
            ua_sig(&verdict_auth(0x7e)),
            "the job's signature, as it named it"
        );
        // the statement view: the job's own `args` and the binding the token gave for its envelope
        let st = e
            .views
            .iter()
            .find(|i| i[..4] == [0x42, 0x2d, 0x9e, 0xb6])
            .expect("transferSingleStatement asked");
        let ty = alloy::dyn_abi::DynSolType::parse(&format!(
            "({},bytes32,uint64,uint8,bytes32)",
            crate::typed::abi_of("PqzTransferArgs")
        ))
        .unwrap();
        let got = ty.abi_decode_params(&st[4..]).unwrap();
        let want =
            crate::typed::parse("PqzTransferArgs", &j["op"]["args"]["args"], "args").unwrap();
        assert_eq!(got.as_tuple().unwrap()[0], want, "the job's named args");
        for (i, (ty, n)) in [
            ("bytes32", "auditorUA"),
            ("uint64", "auditorKeyVersion"),
            ("uint8", "auditorCheck"),
        ]
        .into_iter()
        .enumerate()
        {
            let want = crate::typed::parse(ty, &j["op"]["args"][n], n).unwrap();
            assert_eq!(got.as_tuple().unwrap()[i + 1], want, "the job's {n}");
        }
        assert_eq!(
            got.as_tuple().unwrap()[4],
            alloy::dyn_abi::DynSolValue::FixedBytes(BINDING, 32),
            "the envelope's binding"
        );
        let b = e
            .views
            .iter()
            .find(|i| i[..4] == crate::abi::IPqzToken::envelopeBindingCall::SELECTOR)
            .expect("envelopeBinding asked");
        let m = crate::abi::IPqzToken::envelopeBindingCall::abi_decode(b)
            .unwrap()
            .m;
        assert_eq!(
            (m.from, m.data.len()),
            (B256::repeat_byte(0xab), 0),
            "the job's envelope, no data"
        );
    }

    /// Review C-1 (PQP-0020, PQP-0061): every debit row of the table is filled on an `OFFCHAIN` token, the pool's hidden deposit
    /// included: the statement is asked of the row's own view, and the job's verdict is rebuilt and sent last. A row with no
    /// view ended the whole node (a panic on the lane).
    #[tokio::test]
    async fn every_debit_row_is_filled_on_an_offchain_token() {
        let until = now() + 600;
        for name in crate::typed::testkit::pqz_debits() {
            let j = with_verdict(pqz_job_of(name, 7), verdict_json(2, until, 0x7e));
            let (r, rpc) = outcomes(offchain(), vec![j], |_| {}).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{name}: {r:?}");
            let e = rpc.lock().unwrap();
            let view = crate::pqz::statement_view(name).expect(name);
            let sel = alloy::primitives::keccak256(view.as_bytes());
            assert!(
                e.views.iter().any(|i| i[..4] == sel[..4]),
                "{name}: its view asked"
            );
            let v = sent_verdict(name, &e.sent[0].2);
            assert_eq!(v.pqzVerdict.pqzVerifierEpoch, 2, "{name}");
            // PTX-0021: a taxed payment's verdict under the tax id, both payments with a second auditor under theirs (SAU-0073),
            // every other debit's under the token's own
            let id = match name {
                "UAPqzPayWithTax" => PSID_TAX,
                n if n.ends_with("SecondAuditor") => PSID_SECOND,
                _ => PSID,
            };
            assert_eq!(v.pqzVerdict.proofSystemId, id, "{name}");
            assert_eq!(v.sig, ua_sig(&verdict_auth(0x7e)), "{name}");
        }
    }

    // ------------------------------------------------------------------ pqz-tax F1 (PTX-0021, PTX-0031, PTX-0040): the taxed row's job

    /// A taxed payment job (`UAPqzPayWithTax`) on `TOKEN`, from typed_ops.json: one with a fee leg.
    fn tax_job(id: i64) -> Value {
        pqz_job_of("UAPqzPayWithTax", id)
    }

    /// PTX-0040 "Row": the job's named fields are the calldata's (the args struct, the named auditor, the proof), the row is no
    /// new job kind, and the verifier service is asked with the built request and no other field: `op` is the entry, its
    /// args, its auditor fields and its binding.
    #[tokio::test]
    async fn tax_relay() {
        let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
        let (r, rpc) = outcomes(offchain(), vec![tax_job(7)], endpoints(vec![url])).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let row = crate::typed::testkit::row_of("UAPqzPayWithTax", "pqz");
        let sent = rpc.lock().unwrap().sent[0].2.clone();
        assert_eq!(sent[..4], row.selector);
        let vals = crate::typed::call_values(row, &sent).unwrap();
        let job = &tax_job(7)["op"]["args"];
        for (ty, n) in [
            ("PqzPayWithTaxArgs", "args"),
            ("bytes32", "auditorUA"),
            ("uint64", "auditorKeyVersion"),
            ("uint8", "auditorCheck"),
            ("bytes", "proof"),
            ("bytes", "accHint"),
        ] {
            assert_eq!(
                crate::typed::arg_of(row, &vals, n).map(|x| x.1),
                Some(crate::typed::parse(ty, &job[n], n).unwrap()),
                "{n}: the calldata holds what the job names"
            );
        }
        let req = ver.lock().unwrap().reqs[0].clone();
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(
            (keys(&req), keys(&req["op"])),
            (
                [
                    "chainId",
                    "op",
                    "pqzVerifierEpoch",
                    "proof",
                    "statement",
                    "token"
                ]
                .map(String::from)
                .to_vec(),
                [
                    "args",
                    "auditorCheck",
                    "auditorKeyVersion",
                    "auditorUA",
                    "binding",
                    "entry"
                ]
                .map(String::from)
                .to_vec()
            ),
            "the built request, no other field: {req}"
        );
        assert_eq!(req["op"]["entry"], "mtxConfidentialPayWithTax");
        assert_eq!(
            req["op"]["args"],
            crate::typed::to_serde_json(
                "PqzPayWithTaxArgs",
                &crate::typed::parse("PqzPayWithTaxArgs", &job["args"], "args").unwrap()
            )
        );
    }

    /// PTX-0021: the verdict the node attaches carries `proofSystemIdTax()`, the job's own and a renewed one alike.
    #[tokio::test]
    async fn tax_verdict_tax_id() {
        let own = with_verdict(tax_job(7), verdict_json(2, now() + 600, 0x7e));
        let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
        // past its life: asked again
        let old = with_verdict(tax_job(7), verdict_json(2, now() - 1, 0x7e));
        for (j, tag, asked) in [(own, 0x7e, 0), (old, 0x7f, 1)] {
            let (r, rpc) = outcomes(offchain(), vec![j], endpoints(vec![url.clone()])).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
            let v = sent_verdict("UAPqzPayWithTax", &rpc.lock().unwrap().sent[0].2);
            assert_eq!(
                (v.pqzVerdict.proofSystemId, v.sig),
                (PSID_TAX, ua_sig(&verdict_auth(tag)))
            );
            assert_eq!(ver.lock().unwrap().reqs.len(), asked);
        }
    }

    /// PTX-0040, PTX-0015: a field the row does not name, at any level (`tax_request`, `tax_request_sig`: an earlier shape of
    /// the spec; anything of the seller's invoice), is refused by name, zero sends; the job without it is relayed.
    #[tokio::test]
    async fn tax_job_fields() {
        let good = with_verdict(tax_job(7), verdict_json(2, now() + 600, 0x7e));
        let (r, _) = outcomes(offchain(), vec![good.clone()], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "the control: {r:?}");
        for at in [
            "/op",
            "/op/args",
            "/op/args/args",
            "/op/args/args/openingFeePayee",
        ] {
            for k in ["tax_request", "tax_request_sig"] {
                let mut j = good.clone();
                j.pointer_mut(at).unwrap()[k] = json!("0x01");
                let (r, rpc) = outcomes(offchain(), vec![j], |_| {}).await;
                assert!(
                    r.len() == 1
                        && r[0].0 == "dead"
                        && r[0].1.contains("BAD_PAYLOAD")
                        && r[0].1.contains(&format!("{k}: unknown field")),
                    "{at}/{k}: {r:?}"
                );
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
        // every named field is required: none is filled in
        for k in good["op"]["args"]["args"].as_object().unwrap().keys() {
            let mut op = good["op"].clone();
            op["args"]["args"].as_object_mut().unwrap().remove(k);
            let e = work_of_op(Some(7), &op, None).err().unwrap().to_string();
            assert!(
                e.starts_with(&format!("BAD_PAYLOAD: args.args.{k}: missing")),
                "{k}: {e}"
            );
        }
    }

    /// PTX-0040: a record given as one hex string (the args, an opening, a signature, the verdict, the fee word) is
    /// `HEX_ARGS_REFUSED`; a member list past its bound or a member inside a member's member is refused before any read.
    #[tokio::test]
    async fn tax_hex_args_refused() {
        let good = with_verdict(tax_job(7), verdict_json(2, now() + 600, 0x7e));
        let refused = |at: &str, v: Value| {
            let mut op = good["op"].clone();
            *op.pointer_mut(at).unwrap() = v;
            work_of_op(Some(7), &op, None).err().unwrap().to_string()
        };
        work_of_op(Some(7), &good["op"], None).unwrap();
        for at in [
            "/args/args",
            "/args/args/openingPayee",
            "/args/args/openingFeeAuditor",
            "/args/pqzAuth",
            "/args/pqz_verdict",
            "/args/pqz_fee",
            "/auth",
        ] {
            let e = refused(at, json!("0x1234"));
            assert!(e.starts_with("HEX_ARGS_REFUSED: "), "{at}: {e}");
        }
        let slot = json!({"index": 0, "members": [], "sig": "0x01"});
        // at any level of a signature too: the verdict's own, its members and a member's members
        assert!(
            refused("/args/pqz_verdict/auth", json!("0x1234")).starts_with("HEX_ARGS_REFUSED: ")
        );
        for at in ["/args/pqz_verdict/auth", "/args/pqzAuth", "/auth"] {
            let mut inner = slot.clone();
            inner["members"] = json!("0x1234");
            for v in [json!("0x1234"), json!(["0x1234"]), json!([inner])] {
                let e = refused(&format!("{at}/members"), v.clone());
                assert!(e.starts_with("HEX_ARGS_REFUSED: "), "{at} {v}: {e}");
            }
            // `keyData` and `signature` are bytes: their hex is no record's
            let mut op = good["op"].clone();
            op.pointer_mut(at).unwrap()["signature"] = json!("0x1234");
            work_of_op(Some(7), &op, None).unwrap();
        }
        for at in ["/args/pqzAuth/members", "/auth/members"] {
            assert!(refused(at, json!(vec![slot.clone(); 17])).contains("more than 16 slots"));
            let mut deep = slot.clone();
            deep["members"] = json!([{"index": 0, "sig": "0x01", "members": []}]);
            let e = refused(at, json!([deep]));
            assert!(e.ends_with("members: unknown field"), "{at}: {e}");
        }
        let mut j = good.clone();
        j["op"]["args"]["args"] = json!("0x1234");
        let (r, rpc) = outcomes(offchain(), vec![j], |_| {}).await;
        assert!(
            r[0].0 == "dead" && r[0].1.contains("HEX_ARGS_REFUSED"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    // ------------------------------------------------------------------ pqz-tax F2 (PTX-0040): what a taxed job pays its operator

    /// The operator's hidden-fee UA of these tests: the Zether UA of [`hidden_key`] (`ZetherTypes.toUA`), which a PQZ job names
    /// as it is.
    const HIDDEN: B256 = alloy::primitives::b256!(
        "b46ed3f4b3e9de2e0abc44db754a59ffb1157cbfeed181ec2f9f33ab7b2e7bca"
    );

    fn hidden_key() -> Value {
        let w = |b: u8| format!("{:#x}", B256::repeat_byte(b));
        json!({"x0": w(0x51), "x1": w(0x52), "y0": w(0x53), "y1": w(0x54)})
    }

    /// `j`, a taxed payment of either family, with a public floor of `floor` shielded units and no public fee.
    fn with_floor(mut j: Value, floor: u64) -> Value {
        let a = &mut j["op"]["args"]["args"];
        a["beneficiaryUA"] = json!(format!("{:#x}", B256::ZERO));
        a["feeRateLo"] = json!(0);
        a["feeFloor"] = json!(floor.to_string());
        j
    }

    /// A taxed PQZ job whose fee leg pays `HIDDEN` that floor.
    fn tax_fee_job(floor: u64) -> Value {
        let mut j = with_verdict(tax_job(7), verdict_json(2, now() + 600, 0x7e));
        j["op"]["args"]["args"]["feePayee"] = json!(format!("{HIDDEN:#x}"));
        with_floor(j, floor)
    }

    /// Its Zether twin: the fee payee is the hash of its leg's key, no field of the job (ZTX-0021).
    fn ztax_fee_job(floor: u64) -> Value {
        let mut j = conf_job_of("UAZetherPayWithTax", "zether", 7);
        j["op"]["args"]["args"]["relayFee"]["yTo"] = hidden_key();
        with_floor(j, floor)
    }

    /// A taxed job of one family with its public floor.
    type TaxJob = fn(u64) -> Value;

    /// `j` with an envelope fee of `fee` token base units, `fee_mode` (0 none, 2 fixed), to `to` (bound when it names one).
    fn with_env_fee(mut j: Value, fee: u64, fee_mode: u32, to: Option<Address>) -> Value {
        let bound = to.map_or(0, |_| crate::metatx::MODE_RESTRICT_FEE_RECIPIENT);
        let e = &mut j["op"]["envelope"];
        e["mode"] = json!(fee_mode << 4 | bound);
        e["fee"] = json!(fee.to_string());
        e["feeRecipient"] = json!(format!("{:#x}", to.unwrap_or_default()));
        j
    }

    /// `TOKEN`'s fee table: `body`, naming `ua` as the operator's hidden-fee UA.
    fn tax_table(body: &str, ua: Option<B256>) -> (String, toml::Value) {
        let ua = ua.map_or(String::new(), |u| format!("\nhidden_fee_ua = \"{u:#x}\""));
        let t: toml::Table = toml::from_str(&format!("{body}{ua}")).unwrap();
        (format!("{TOKEN:#x}"), toml::Value::Table(t))
    }

    fn converting(rate: &str) -> (String, toml::Value) {
        tax_table(
            &format!("charge = true\nconvert = true\nrate = \"{rate}\""),
            Some(HIDDEN),
        )
    }

    /// A regulated token of the job's family (an `OFFCHAIN` one of PQZ) with `shieldScale()` and `confidentialFee()`.
    /// [`tax_fee_job`] and [`ztax_fee_job`] with a second auditor (SAU-0030).
    fn second_tax_fee_job(floor: u64) -> Value {
        let j = pqz_job_of("UAPqzPayWithTaxSecondAuditor", 7);
        let mut j = with_verdict(j, verdict_json(2, now() + 600, 0x7e));
        j["op"]["args"]["args"]["feePayee"] = json!(format!("{HIDDEN:#x}"));
        with_floor(j, floor)
    }
    fn second_ztax_fee_job(floor: u64) -> Value {
        let mut j = conf_job_of("UAZetherPayWithTaxSecondAuditor", "zether", 7);
        j["op"]["args"]["args"]["relayFee"]["yTo"] = hidden_key();
        with_floor(j, floor)
    }

    fn tax_evm(scale: U256, tx_fee: u64) -> Evm {
        use crate::abi::IPqzToken as P;
        Evm {
            words: HashMap::from([
                (P::shieldScaleCall::SELECTOR, scale),
                (P::confidentialFeeCall::SELECTOR, U256::from(tx_fee)),
            ]),
            domain: None, // the job's
            ..offchain()
        }
    }

    /// The node's decision on each of `jobs`, one after the other on one guard, at a quote of exactly `quote` wei.
    async fn tax_decisions(
        e: Evm,
        jobs: &[Value],
        table: (String, toml::Value),
        quote: u128,
    ) -> Vec<Result<(), Refusal>> {
        let (url, _) = fake_evm(e).await;
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            relay_params(c, &[table]);
            c.fee_recipient = Some(TARGET);
        })
        .await
        .unwrap();
        let mut out = vec![];
        for j in jobs {
            let (w, _) = work_of_op(Some(7), &j["op"], Some(TARGET)).unwrap();
            let p = s.guard.priced(&s.chain, &w).await;
            out.push(p.and_then(|p| p.map_or(Ok(()), |p| p.covers(1, quote, 0))));
        }
        out
    }

    /// Whether the node takes `j` (`false`: `RELAY_FEE_REFUSED`, back in the queue).
    async fn tax_taken(e: Evm, j: Value, table: (String, toml::Value), quote: u128) -> bool {
        match tax_decisions(e, &[j], table, quote).await.remove(0) {
            Ok(()) => true,
            Err(Refusal::Transport(m)) if m.starts_with("RELAY_FEE_REFUSED") => false,
            e => panic!("{e:?}"),
        }
    }

    /// PTX-0040: on the lane, a taxed job whose public floor is worth one wei less than the quote (the gas limit at its fee
    /// ceiling) is `RELAY_FEE_REFUSED`, back in the queue, nothing sent; at the quote it is relayed.
    async fn fee_floor_below_quote_refused(job: TaxJob) {
        let go = |floor: u64| async move {
            outcomes(tax_evm(U256::from(1), 0), vec![job(floor)], |c| {
                relay_params(c, &[converting("1")])
            })
            .await
        };
        let (r, rpc) = go(u64::MAX).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let quote = {
            let e = rpc.lock().unwrap();
            guard::relay_quote(e.gas[0], guard::fee_ceiling(e.fees[0]), 0)
        };
        let quote = u64::try_from(quote).unwrap();
        let (r, _) = go(quote).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "at the quote: {r:?}"
        );
        let (r, rpc) = go(quote - 1).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("RELAY_FEE_REFUSED"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    #[tokio::test]
    async fn tax_fee_floor_below_quote_refused() {
        fee_floor_below_quote_refused(tax_fee_job).await;
        fee_floor_below_quote_refused(second_tax_fee_job).await; // SAU-0072: priced as its twin
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_fee_floor_below_quote_refused() {
        fee_floor_below_quote_refused(ztax_fee_job).await;
        fee_floor_below_quote_refused(second_ztax_fee_job).await; // SAU-0072: priced as its twin
    }

    /// PTX-0040 "The units", "One rounding, on the sum": the floor is scaled once by `shieldScale`, its rate part taken at
    /// `minAmt`, the whole sum converted once; the spec's worked examples.
    async fn fee_floor_scale(job: TaxJob) {
        let evm = |s: u64| tax_evm(U256::from(s), 0);
        for (scale, rate, quote, j, taken) in [
            (1_000_000, "1", 5_000_000, job(5), true),
            (1_000_000, "1", 5_000_000, job(4), false),
            (100, "5/10", 75, job(1), false),
            (100, "5/10", 75, job(2), true),
            (100, "5/10", 75, with_env_fee(job(1), 100, 2, None), true),
            (100, "5/10", 75, with_env_fee(job(0), 100, 2, None), false),
            (100, "5/1000", 1, with_env_fee(job(1), 100, 2, None), true),
            (100, "0", 1, job(u64::MAX), false),
            (100, "0", 0, job(1), true),
        ] {
            assert_eq!(
                tax_taken(evm(scale), j.clone(), converting(rate), quote).await,
                taken,
                "scale {scale} rate {rate} quote {quote}: {}",
                j["op"]
            );
        }
        // the rate part: floor 1 + 50 % of `minAmt`
        for (min, taken) in [(2, true), (1, false)] {
            let mut j = job(1);
            j["op"]["args"]["args"]["feeRateLo"] = json!(500_000);
            j["op"]["args"]["args"]["minAmt"] = json!(min.to_string());
            assert_eq!(
                tax_taken(evm(100), j, converting("5/10"), 75).await,
                taken,
                "minAmt {min}"
            );
        }
        // 10^39 token base units, above 2^128: the sum is never cut
        let big = tax_evm(U256::from(10).pow(U256::from(39)), 0);
        let rate = format!("1/1{}", "0".repeat(38));
        assert!(tax_taken(big, job(1), converting(&rate), 4).await);
    }

    #[tokio::test]
    async fn tax_fee_floor_scale() {
        fee_floor_scale(tax_fee_job).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_fee_floor_scale() {
        fee_floor_scale(ztax_fee_job).await;
    }

    /// PTX-0040 "Only what reaches the operator is counted": the worked example (a floor worth 50 against 75) with a second part
    /// of 100 token base units that reaches the operator, or does not.
    async fn fee_pub_reaches_operator(job: TaxJob) {
        let scale = U256::from(100);
        let to = |ua: B256| {
            let mut j = job(1);
            j["op"]["args"]["args"]["beneficiaryUA"] = json!(format!("{ua:#x}"));
            j
        };
        let env = |mode, to| with_env_fee(job(1), 100, mode, to);
        let other = Address::repeat_byte(0x99);
        for (tx_fee, j, taken, why) in [
            (1, to(HIDDEN), true, "txFee to the operator's UA"),
            (1, to(B256::repeat_byte(0x61)), false, "txFee to another UA"),
            (1, to(B256::ZERO), false, "no beneficiary: no txFee"),
            (0, env(2, None), true, "an unbound envelope fee"),
            (
                0,
                env(2, Some(lane1())),
                true,
                "an envelope fee to the lane",
            ),
            (0, env(2, Some(TARGET)), true, "to the fee recipient"),
            (
                0,
                env(2, Some(other)),
                false,
                "an envelope fee bound elsewhere",
            ),
            (0, env(0, None), false, "fee mode NONE pays nothing"),
        ] {
            assert_eq!(
                tax_taken(tax_evm(scale, tx_fee), j, converting("5/10"), 75).await,
                taken,
                "{why}"
            );
        }
        // the verifier's fee is in the statement's fee word, never the operator's
        let vf = Evm {
            pqz_vf: 1,
            stmt_fee: Some(1),
            ..tax_evm(scale, 0)
        };
        assert!(!tax_taken(vf, job(1), converting("5/10"), 75).await);
        // a converting rule that names no UA counts neither hidden part; the envelope's fee still counts
        let none = || tax_table("charge = true\nconvert = true\nrate = \"5/10\"", None);
        let mut j = to(HIDDEN);
        j["op"]["args"]["args"]["feeFloor"] = json!("1000000");
        assert!(!tax_taken(tax_evm(scale, 1_000_000), j, none(), 75).await);
        let j = with_env_fee(job(0), 150, 2, None);
        assert!(tax_taken(tax_evm(scale, 0), j, none(), 75).await);
    }

    #[tokio::test]
    async fn tax_fee_pub_reaches_operator() {
        fee_pub_reaches_operator(tax_fee_job).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_fee_pub_reaches_operator() {
        fee_pub_reaches_operator(ztax_fee_job).await;
    }

    /// PTX-0040: `minAmt` is each job's own at its send, never the one before it.
    async fn fee_floor_reads_current_min_amt(job: TaxJob) {
        let at = |min: u64| {
            let mut j = job(0);
            j["op"]["args"]["args"]["feeRateLo"] = json!(10_000);
            j["op"]["args"]["args"]["minAmt"] = json!(min.to_string());
            j
        };
        let r = tax_decisions(
            tax_evm(U256::from(1), 0),
            &[at(10_000), at(9_900), at(10_000)],
            converting("1"),
            100,
        )
        .await;
        assert!(
            r[0].is_ok() && matches!(&r[1], Err(Refusal::Transport(_))) && r[2].is_ok(),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn tax_fee_floor_reads_current_min_amt() {
        fee_floor_reads_current_min_amt(tax_fee_job).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_fee_floor_reads_current_min_amt() {
        fee_floor_reads_current_min_amt(ztax_fee_job).await;
    }

    /// PTX-0040: under a rule that names the operator's hidden-fee UA a job whose fee leg pays another is `RELAY_FEE_REFUSED`,
    /// `dead`, zero sends, converting or not; the function's entry decides over its token's value. A rule that names none, and
    /// a node without a policy, take it.
    async fn fee_payee_not_operator_refused(job: TaxJob) {
        let other = B256::repeat_byte(0x61);
        let f = work_of_op(Some(7), &job(1)["op"], None).unwrap().0;
        let f = crate::guard::row(f.data[..4].try_into().unwrap(), f.typed.unwrap().contract);
        let f = f.unwrap().signature();
        let over = |token: B256, function: B256| {
            let (k, mut v) = tax_table("", Some(token));
            let own = toml::Table::from_iter([(f.clone(), tax_table("", Some(function)).1)]);
            v.as_table_mut()
                .unwrap()
                .insert("functions".into(), own.into());
            (k, v)
        };
        for (table, relayed) in [
            (Some(converting("1")), true),
            (Some(tax_table("", Some(HIDDEN))), true),
            (Some(tax_table("", None)), true),
            (None, true),
            (
                Some(tax_table(
                    "charge = true\nconvert = true\nrate = \"1\"",
                    Some(other),
                )),
                false,
            ),
            (Some(tax_table("", Some(other))), false),
            (Some(over(other, HIDDEN)), true),
            (Some(over(HIDDEN, other)), false),
        ] {
            let why = format!("{table:?}");
            let (r, rpc) = outcomes(tax_evm(U256::from(1), 0), vec![job(u64::MAX)], |c| {
                if let Some(t) = table {
                    relay_params(c, &[t]);
                }
            })
            .await;
            if relayed {
                assert_eq!(states_of(&r), ["signed", "broadcast"], "{why}: {r:?}");
                continue;
            }
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("RELAY_FEE_REFUSED"),
                "{why}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    #[tokio::test]
    async fn tax_fee_payee_not_operator_refused() {
        fee_payee_not_operator_refused(tax_fee_job).await;
        fee_payee_not_operator_refused(second_tax_fee_job).await; // SAU-0072: priced as its twin
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_fee_payee_not_operator_refused() {
        fee_payee_not_operator_refused(ztax_fee_job).await;
        fee_payee_not_operator_refused(second_ztax_fee_job).await; // SAU-0072: priced as its twin
    }

    /// PTX-0040: a taxed job without a fee leg takes no decision, as the built rows: a fee of 0 is relayed under a converting
    /// rule; the same job with a fee leg worth less than the quote is not.
    async fn no_fee_leg_relayed_under_converting_rule(job: TaxJob) {
        let mut bare = job(0);
        let zero = json!(format!("{:#x}", B256::ZERO));
        let a = &mut bare["op"]["args"]["args"];
        match a.get_mut("relayFee").and_then(Value::as_object_mut) {
            // no leg: every point of it `O`
            Some(leg) => leg
                .values_mut()
                .for_each(|p| *p = json!({"x0": zero, "x1": zero, "y0": zero, "y1": zero})),
            None => a["feePayee"] = zero,
        }
        for (j, states) in [
            (bare, vec!["signed", "broadcast"]),
            (job(1), vec!["queued"]),
        ] {
            let (r, _) = outcomes(tax_evm(U256::from(1), 0), vec![j], |c| {
                relay_params(c, &[converting("1")])
            })
            .await;
            assert_eq!(states_of(&r), states, "{r:?}");
        }
    }

    #[tokio::test]
    async fn tax_no_fee_leg_relayed_under_converting_rule() {
        no_fee_leg_relayed_under_converting_rule(tax_fee_job).await;
        no_fee_leg_relayed_under_converting_rule(second_tax_fee_job).await; // SAU-0072: priced as its twin
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_no_fee_leg_relayed_under_converting_rule() {
        no_fee_leg_relayed_under_converting_rule(ztax_fee_job).await;
        no_fee_leg_relayed_under_converting_rule(second_ztax_fee_job).await; // SAU-0072: priced as its twin
    }

    // ------------------------------------------------------------------ pqz-tax F3 (PTX-0040, PTX-0041, PTX-0009)

    /// PTX-0041: the fit is the connected chain's own block gas limit, read, never a literal: the same job is refused under one
    /// limit and relayed under another, at two sizes.
    async fn exceeds_chain_limit_two_limits(job: TaxJob) {
        for (est, limit, fits) in [
            (31_200_000, 30_000_000, false),
            (31_200_000, 40_000_000, true),
            (50_000_000, 40_000_000, false),
            (50_000_000, 60_000_000, true),
        ] {
            let (r, rpc) = outcomes(
                Evm {
                    estimate: Some(est),
                    block_gas: Some(limit),
                    domain: None,
                    ..offchain()
                },
                vec![job(1)],
                |c| c.max_gas_per_tx = 100_000_000,
            )
            .await;
            if fits {
                assert_eq!(
                    states_of(&r),
                    ["signed", "broadcast"],
                    "{est}/{limit}: {r:?}"
                );
                assert!(rpc.lock().unwrap().gas[0] <= limit);
                continue;
            }
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0].1.starts_with("TX_EXCEEDS_CHAIN_LIMIT: gas ")
                    && r[0].1.contains(&limit.to_string()),
                "{est}/{limit}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    #[tokio::test]
    async fn tax_exceeds_chain_limit_two_limits() {
        exceeds_chain_limit_two_limits(tax_fee_job).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_exceeds_chain_limit_two_limits() {
        exceeds_chain_limit_two_limits(ztax_fee_job).await;
    }

    /// PTX-0009, PTX-0040 "Simulation": the refusals of the terms are named and terminal, zero sends; the consumption check goes
    /// first (a spent nonce is `consumed`, an unreadable one `queued`); a job already sent is never `dead` for one.
    async fn terms_mismatch_terminal(job: TaxJob) {
        use crate::abi::IConfidentialTax as T;
        use alloy::sol_types::SolError;
        let w = B256::repeat_byte(0x33);
        let refusals: Vec<(&str, Vec<u8>)> = vec![
            (
                "ConfTaxClassUnknown",
                T::ConfTaxClassUnknown { taxClass: 9 }.abi_encode(),
            ),
            (
                "ConfTaxClassRetired",
                T::ConfTaxClassRetired { taxClass: 9 }.abi_encode(),
            ),
            (
                "TaxAccountMismatch",
                T::TaxAccountMismatch {
                    expected: w,
                    got: w,
                }
                .abi_encode(),
            ),
            ("TaxTermsMismatch", T::TaxTermsMismatch {}.abi_encode()),
            ("FeeFloorMismatch", T::FeeFloorMismatch {}.abi_encode()),
        ];
        for (name, data) in refusals {
            for (nonce, state, code) in [
                (Some(0), "dead", name),
                (Some(1), "consumed", ""),
                (None, "queued", "mtxNonce"),
            ] {
                let (r, rpc) = outcomes(
                    Evm {
                        mtx_nonce: nonce,
                        sim_err: Some(data.clone()),
                        domain: None,
                        ..offchain()
                    },
                    vec![job(1)],
                    |_| {},
                )
                .await;
                assert!(
                    r.len() == 1 && r[0].0 == state && r[0].1.starts_with(code),
                    "{name} at nonce {nonce:?}: {r:?}"
                );
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
        // sent, then the terms move: the sent transaction may still land
        let sent = job(1);
        let (url, rpc) = fake_evm(Evm {
            domain: crate::typed::domain_name(sent["op"]["contract"].as_str().unwrap()),
            ..offchain()
        })
        .await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![sent],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |_| {})
            .await
            .unwrap();
        s.poll_outbox().await;
        rpc.lock().unwrap().sim_err = Some(T::TaxTermsMismatch {}.abi_encode());
        s.poll_outbox().await;
        s.track().await;
        let states: Vec<String> = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| r["chain_state"].as_str().unwrap().to_string())
            .collect();
        assert!(
            states.contains(&"broadcast".to_string()) && !states.contains(&"dead".to_string()),
            "{states:?}"
        );
    }

    #[tokio::test]
    async fn tax_terms_mismatch_terminal() {
        terms_mismatch_terminal(tax_fee_job).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment.
    #[tokio::test]
    async fn ztax_terms_mismatch_terminal() {
        terms_mismatch_terminal(ztax_fee_job).await;
    }

    /// PTX-0040 "Never an oracle" (ARCH-POS-0013), through the lane: two jobs equal in every public word, each with its own
    /// ciphertexts, sealed openings, memo, proof and signature, get one decision, at the quote (relayed) and one unit below it
    /// (`RELAY_FEE_REFUSED`), and each relayed call carries its own job's bytes unchanged. The node checks neither proof nor opening
    /// (the token and the verifier do), so the parts are test bytes, not a prover's: the test shows that nothing here depends on
    /// them, not that the jobs would land.
    async fn relay_ignores_opening(
        taxed: TaxJob,
        secret: &[&str],
        (name, contract, of): (&str, &str, &str),
    ) {
        /// Every byte of each hex string in `v` xored with `k`.
        fn other(v: &mut Value, k: u8) {
            match v {
                Value::Object(o) => o.values_mut().for_each(|v| other(v, k)),
                v => {
                    let b = alloy::hex::decode(v.as_str().unwrap()).unwrap();
                    let b: Vec<u8> = b.iter().map(|x| x ^ k).collect();
                    *v = json!(format!("0x{}", alloy::hex::encode(b)));
                }
            }
        }
        let job = |floor: u64, k: u8| {
            let mut j = taxed(floor);
            let args = &mut j["op"]["args"];
            secret
                .iter()
                .for_each(|f| other(args["args"].pointer_mut(f).unwrap(), k));
            other(&mut args["proof"], k);
            other(&mut j["op"]["auth"]["signature"], k);
            j
        };
        let go = |j: Value| async move {
            let (r, rpc) = outcomes(tax_evm(U256::from(1), 0), vec![j], |c| {
                relay_params(c, &[converting("1")])
            })
            .await;
            let e = rpc.lock().unwrap();
            let quote = e
                .gas
                .first()
                .map(|g| guard::relay_quote(*g, guard::fee_ceiling(e.fees[0]), 0));
            (
                r,
                e.sent.iter().map(|x| x.2.clone()).collect::<Vec<_>>(),
                quote,
            )
        };
        let quote = go(job(u64::MAX, 0)).await.2.expect("relayed");
        let quote = u64::try_from(quote).unwrap();
        let row = crate::typed::testkit::row_of(name, contract);
        for (floor, states) in [
            (quote, &["signed", "broadcast"][..]),
            (quote - 1, &["queued"][..]),
        ] {
            let (a, b) = (job(floor, 0x5a), job(floor, 0xa5));
            let (ra, sent_a, _) = go(a.clone()).await;
            let (rb, sent_b, _) = go(b.clone()).await;
            assert_eq!(
                (states_of(&ra), &ra),
                (states.to_vec(), &rb),
                "floor {floor}"
            );
            assert_eq!(sent_a.len(), states.len() - 1, "floor {floor}");
            for (j, sent) in [(&a, &sent_a), (&b, &sent_b)] {
                for data in sent {
                    let vals = crate::typed::call_values(row, data).unwrap();
                    for (ty, n) in [(of, "args"), ("bytes", "proof")] {
                        assert_eq!(
                            crate::typed::arg_of(row, &vals, n).map(|x| x.1),
                            Some(crate::typed::parse(ty, &j["op"]["args"][n], n).unwrap()),
                            "{n}: the job's own"
                        );
                    }
                }
            }
            assert!(sent_a.is_empty() || sent_a != sent_b);
        }
    }

    #[tokio::test]
    async fn tax_relay_ignores_opening() {
        let secret = [
            "/uPay",
            "/vNet",
            "/vTax",
            "/vNetAuditor",
            "/vTaxAuditor",
            "/uFee",
            "/vFee",
            "/vFeeAuditor",
            "/sealedMemo",
            "/ownTag",
            "/openingPayee",
            "/openingTax",
            "/openingAuditor",
            "/openingFeePayee",
            "/openingFeeAuditor",
        ];
        let row = ("UAPqzPayWithTax", "pqz", "PqzPayWithTaxArgs");
        relay_ignores_opening(tax_fee_job, &secret, row).await;
    }

    /// ZTX-0031: the same on a taxed Zether payment: the hidden fee's ciphertexts (`relayFee`, its key aside) change nothing.
    #[tokio::test]
    async fn ztax_relay_ignores_fee_leg() {
        let secret = [
            "/dOut",
            "/cDeb",
            "/sealedMemo",
            "/net/cOut",
            "/net/cAud",
            "/net/dAud",
            "/tax/cOut",
            "/tax/cAud",
            "/tax/dAud",
            "/relayFee/cOut",
            "/relayFee/cAud",
            "/relayFee/dAud",
        ];
        let row = ("UAZetherPayWithTax", "zether", "ZetherTaxPay");
        relay_ignores_opening(ztax_fee_job, &secret, row).await;
    }

    /// PTX-0013, ZTX-0031: the public floor of every row of the shared vectors is what the node prices, in both families: taken
    /// at a quote of that floor, refused one above it.
    #[tokio::test]
    async fn tax_fee_floor_rule_rows() {
        let v: Value =
            serde_json::from_str(include_str!("../../smartcontracts/vectors/tax/rule.json"))
                .unwrap();
        let rows = v["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 51);
        for job in [tax_fee_job as TaxJob, ztax_fee_job] {
            for r in rows {
                let mut j = job(0);
                for k in ["minAmt", "feeRateLo", "feeFloor"] {
                    j["op"]["args"]["args"][k] = r["words"][k].clone();
                }
                let floor: u128 = r["publicFeeFloor"].as_str().unwrap().parse().unwrap();
                for (quote, taken) in [(floor, true), (floor + 1, false)] {
                    let e = tax_evm(U256::from(1), 0);
                    assert_eq!(
                        tax_taken(e, j.clone(), converting("1"), quote).await,
                        taken,
                        "{} {} at a quote of {quote}",
                        j["op"]["contract"],
                        r["id"]
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------ zether-tax Z23 (ZTX-0021, ZTX-0031): the taxed Zether rows

    /// ZTX-0031 "Row": the named fields are the calldata's, which is the wallet's byte for byte (the vector clientkeys wrote); a
    /// field the row does not name, at any level, and a missing one are `BAD_PAYLOAD`, zero sends.
    #[tokio::test]
    async fn ztax_job_reproduces_calldata() {
        let v = crate::typed::testkit::vectors();
        let op = crate::typed::testkit::op_of("UAZetherPayWithTax", "zether", &v).unwrap();
        let (w, _) = work_of_op(Some(7), &op, None).unwrap();
        let want = &v["ops"]["UAZetherPayWithTax"]["domains"]["zether"]["calldata"];
        assert_eq!(json!(format!("0x{}", alloy::hex::encode(&w.data))), *want);
        let good = conf_job_of("UAZetherPayWithTax", "zether", 7);
        let (r, rpc) = outcomes(tax_evm(U256::from(1), 0), vec![good.clone()], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let row = crate::typed::testkit::row_of("UAZetherPayWithTax", "zether");
        let vals = crate::typed::call_values(row, &rpc.lock().unwrap().sent[0].2).unwrap();
        for (ty, n) in [
            ("ZetherTaxPay", "args"),
            ("bytes32", "auditorUA"),
            ("uint8", "auditorCheck"),
            ("bytes", "proof"),
        ] {
            assert_eq!(
                crate::typed::arg_of(row, &vals, n).map(|x| x.1),
                Some(crate::typed::parse(ty, &good["op"]["args"][n], n).unwrap()),
                "{n}"
            );
        }
        for at in ["/op", "/op/args", "/op/args/args", "/op/args/args/relayFee"] {
            let mut j = good.clone();
            j.pointer_mut(at).unwrap()["tax_request"] = json!("0x01");
            let (r, rpc) = outcomes(tax_evm(U256::from(1), 0), vec![j], |_| {}).await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.contains("tax_request: unknown field"),
                "{at}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        for k in good["op"]["args"]["args"].as_object().unwrap().keys() {
            let mut op = good["op"].clone();
            op["args"]["args"].as_object_mut().unwrap().remove(k);
            let e = work_of_op(Some(7), &op, None).err().unwrap().to_string();
            assert!(
                e.starts_with(&format!("BAD_PAYLOAD: args.args.{k}: missing")),
                "{k}: {e}"
            );
        }
    }

    /// ZTX-0021, ZPX-0015: on every taxed entry a record given as one hex string, at any level, is `HEX_ARGS_REFUSED`; the crypto
    /// objects, each `bytes`, stay hex.
    #[test]
    fn ztax_hex_args_refused() {
        let token = Address::repeat_byte(0x5c);
        let pool = |c: &str| crate::typed::testkit::factory_kind_op(c, "mtxPoolPayWithTax", token);
        for (op, at) in [
            (
                ztax_fee_job(1)["op"].clone(),
                &[
                    "/args",
                    "/args/args",
                    "/args/args/yFrom",
                    "/args/args/relayFee",
                    "/args/args/net/cOut",
                    "/auth",
                ][..],
            ),
            (
                pool("zether"),
                &[
                    "/args",
                    "/args/p",
                    "/args/credit",
                    "/args/sigma",
                    "/args/link",
                ],
            ),
            (
                pool("pqz"),
                &["/args", "/args/b", "/args/out", "/args/b/nullifier"],
            ),
        ] {
            work_of_op(Some(7), &op, None).unwrap();
            for at in at {
                let mut o = op.clone();
                *o.pointer_mut(at).unwrap() = json!("0x1234");
                let e = work_of_op(Some(7), &o, None).err().unwrap().to_string();
                assert!(
                    e.starts_with("HEX_ARGS_REFUSED: "),
                    "{} {at}: {e}",
                    op["contract"]
                );
            }
        }
    }

    /// ZTX-0020, ZTX-0031, PTX-0030: a taxed entry is the regulated kinds' of its family alone (10 and 11, 12 and 13): on a token of
    /// another kind `CONTRACT_KIND_MISMATCH`, `dead`, zero sends; a `kind()` that does not answer leaves the job queued.
    #[tokio::test]
    async fn ztax_kind2_token_refused() {
        let pool = |c: &str| {
            let op = crate::typed::testkit::factory_kind_op(c, "mtxPoolPayWithTax", TOKEN);
            json!({"id": 7, "kind": "call", "op": op})
        };
        for (j, own) in [
            (ztax_fee_job(1), [10, 11]),
            (tax_fee_job(1), [12, 13]),
            (pool("zether"), [10, 11]),
            (pool("pqz"), [12, 13]),
            // SAU-0072: with a second auditor the same
            (second_ztax_fee_job(1), [10, 11]),
            (second_tax_fee_job(1), [12, 13]),
            (
                pool_job("zether", "mtxPoolPayWithTaxSecondAuditor"),
                [10, 11],
            ),
            (pool_job("pqz", "mtxPoolPayWithTaxSecondAuditor"), [12, 13]),
        ] {
            let why = format!("{} {}", j["op"]["contract"], j["op"]["entry"]);
            for kind in 0..14u64 {
                let mut e = tax_evm(U256::from(1), 0);
                e.words.insert(IToken::kindCall::SELECTOR, U256::from(kind));
                // a pool's mark, unused
                e.record = record_of(&j, 0);
                let (r, rpc) = outcomes(e, vec![j.clone()], |_| {}).await;
                let sent = rpc.lock().unwrap().sent.len();
                if own.contains(&kind) {
                    assert!(
                        !r.iter().any(|x| x.1.contains("CONTRACT_KIND_MISMATCH")),
                        "{why} on {kind}: {r:?}"
                    );
                    continue;
                }
                assert!(
                    r.len() == 1
                        && r[0].0 == "dead"
                        && r[0].1.starts_with("CONTRACT_KIND_MISMATCH")
                        && sent == 0,
                    "{why} on {kind}: {r:?}"
                );
            }
            for how in ["revert", "empty", "transport"] {
                let e = Evm {
                    view_err: Some((IToken::kindCall::SELECTOR, how)),
                    ..tax_evm(U256::from(1), 0)
                };
                let (r, rpc) = outcomes(e, vec![j.clone()], |_| {}).await;
                assert!(
                    r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("kind()"),
                    "{why}, {how}: {r:?}"
                );
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    // ------------------------------------------------------------------ the payments with a second auditor (SAU-0072)

    /// A plain pool entry's job on `TOKEN`, its signed deadlines ahead.
    fn pool_job(kind: &str, entry: &str) -> Value {
        fn live(v: &mut Value) {
            match v {
                Value::Object(o) => o.iter_mut().for_each(|(k, v)| match k.as_str() {
                    "validUntil" | "validUntilBlock" => *v = json!("4000000000"),
                    _ => live(v),
                }),
                Value::Array(a) => a.iter_mut().for_each(live),
                _ => {}
            }
        }
        let mut op = crate::typed::testkit::factory_kind_op(kind, entry, TOKEN);
        live(&mut op);
        json!({"id": 7, "kind": "call", "op": op})
    }

    /// One job of every row with a second auditor: the four payments, the six pool payouts.
    fn second_auditor_jobs() -> Vec<(String, Value)> {
        let rows = crate::typed::rows().iter();
        let rows = rows.filter(|r| crate::typed::second_auditor(r));
        let jobs: Vec<_> = rows
            .map(|r| {
                let kind = r.contracts[0];
                let j = match (r.enveloped, kind) {
                    (true, "pqz") => {
                        with_verdict(pqz_job_of(r.name, 7), verdict_json(2, now() + 600, 0x7e))
                    }
                    (true, _) => conf_job_of(r.name, kind, 7),
                    _ => pool_job(kind, r.entry),
                };
                (format!("{kind} {}", r.entry), j)
            })
            .collect();
        assert_eq!(jobs.len(), 10);
        jobs
    }

    /// SAU-0004, SAU-0072 (row 12): of the refusals about C only what the same bytes never pass is final: each of its final list, by
    /// its own name, and a signed key version below the current one; C without a key, C's key shared with a party and a version
    /// above the current one wait while the payment is valid. The same on every row with C, sent by itself or, a pool's, as a
    /// relay fee's call. `KeyReused` of another party's UA stays what it is on a payment without C. A pool's second step names no
    /// C: its UA is the one that step A recorded, and a record that does not say it ends nothing.
    #[tokio::test]
    async fn second_auditor_verdicts() {
        use crate::abi::{decode_revert, IPqzToken as P, ISecondAuditor as S};
        use crate::guard::Verdict;
        use alloy::sol_types::SolError;
        fn named(v: &Value) -> Option<B256> {
            let inner: Vec<&Value> = match v {
                Value::Object(o) => match o.get("secondAuditorUA") {
                    Some(c) => return c.as_str()?.parse().ok(),
                    None => o.values().collect(),
                },
                Value::Array(a) => a.iter().collect(),
                _ => vec![],
            };
            inner.into_iter().find_map(named)
        }
        let recorded = B256::repeat_byte(0xc0);
        let moved = |signed: u64, current: u64| {
            S::SecondAuditorKeyMoved {
                secondAuditorUA: recorded,
                signedVersion: signed,
                currentVersion: current,
            }
            .abi_encode()
        };
        let reused = |ua: B256| P::KeyReused { ua }.abi_encode();
        let waits = [
            (
                S::SecondAuditorKeyMissing {
                    secondAuditorUA: recorded,
                }
                .abi_encode(),
                "SECOND_AUDITOR_REFUSED: SecondAuditorKeyMissing(",
            ),
            (
                moved(3, 2),
                "SECOND_AUDITOR_KEY_MOVED: SecondAuditorKeyMoved(",
            ),
        ];
        let ends = [
            (
                reused(B256::repeat_byte(0xc1)),
                "PQZ_KEY_REUSED: KeyReused(",
            ),
            (
                moved(2, 13),
                "SECOND_AUDITOR_KEY_MOVED: SecondAuditorKeyMoved(",
            ),
            (
                S::SecondAuditorRequired {}.abi_encode(),
                "SecondAuditorRequired",
            ),
            (
                S::SecondAuditorAsParty {
                    secondAuditorUA: recorded,
                }
                .abi_encode(),
                "SecondAuditorAsParty(",
            ),
            (
                S::RecordModeUnsupported { recordMode: 1 }.abi_encode(),
                "RecordModeUnsupported(",
            ),
            (P::OpUnsupported {}.abi_encode(), "OpUnsupported"),
            (
                S::SecondAuditorPayeesOverCap {
                    payees: U256::from(8),
                    cap: U256::from(4),
                }
                .abi_encode(),
                "SecondAuditorPayeesOverCap(",
            ),
        ];
        // `whole`: the answer of `poolStepASecondAuditor` with its two words after the built record, C and the `payId`
        let chain = |j: &Value, whole: bool| {
            let mut record = record_of(j, 0);
            if let Some((_, Some(b))) = record.as_mut().filter(|_| whole && named(j).is_none()) {
                b.resize(10 * 32, 0);
                b[8 * 32..9 * 32].copy_from_slice(&recorded[..]);
            }
            async move {
                let (url, _) = fake_evm(Evm {
                    mtx_nonce: Some(0),
                    record,
                    ..Default::default()
                })
                .await;
                crate::chain::tests::pinned_chain(&test_cfg(&url), PrivateKeySigner::random())
                    .unwrap()
            }
        };
        let work = |op: &Value| work_of_op(Some(1), op, None).unwrap().0;
        let mut steps = 0;
        for (name, j) in second_auditor_jobs() {
            let short = chain(&j, false).await;
            let chain = chain(&j, true).await;
            let c = named(&j);
            let own = reused(c.unwrap_or(recorded));
            steps += usize::from(c.is_none());
            let want = "SECOND_AUDITOR_REFUSED: KeyReused(";
            let mut works = vec![work(&j["op"])];
            if j["kind"] == "call" {
                let mut fee = relay_job();
                fee["op"]["call"] = j["op"].clone();
                works.push(work(&fee["op"]));
            }
            for w in &works {
                if c.is_none() {
                    let r = revert_verdict(&short, w, decode_revert(&own)).await;
                    assert!(
                        matches!(&r, Verdict::Requeue(e) if e.starts_with("SECOND_AUDITOR_REFUSED read: ")),
                        "{name}: a record without C: {r:?}"
                    );
                }
                for (err, want) in waits.iter().chain([&(own.clone(), want)]) {
                    let r = revert_verdict(&chain, w, decode_revert(err)).await;
                    assert!(
                        matches!(&r, Verdict::Requeue(e) if e.starts_with(want)),
                        "{name}: {want}: {r:?}"
                    );
                }
                for (err, want) in &ends {
                    let r = revert_verdict(&chain, w, decode_revert(err)).await;
                    assert!(
                        matches!(&r, Verdict::Dead(e) if e.starts_with(want)),
                        "{name}: {want}: {r:?}"
                    );
                }
            }
        }
        assert_eq!(steps, 2, "step B and its taxed twin name no C");
        let built = pqz_job(7);
        let r = revert_verdict(
            &chain(&built, true).await,
            &work(&built["op"]),
            decode_revert(&reused(recorded)),
        )
        .await;
        assert!(
            matches!(&r, Verdict::Dead(e) if e.starts_with("PQZ_KEY_REUSED: ")),
            "without C: {r:?}"
        );
    }

    /// SAU-0022, SAU-0072: a PQZ transfer with both auditors to more payees than its token's `secondAuditorBothMaxPayees()` is refused
    /// under the entry's own error, `dead`, nothing simulated or sent; the same job on a token whose view is higher is sent (the
    /// views 4 and 8), and the cap is no cap of C alone. An unanswered view is asked again; a token without it is the
    /// simulation's.
    #[tokio::test]
    async fn the_payee_cap_with_both_auditors_is_the_tokens() {
        use crate::abi::ISecondAuditor::secondAuditorBothMaxPayeesCall as Cap;
        let job = |payees: usize, both: bool| {
            let j = pqz_job_of("UAPqzTransferSecondAuditor", 7);
            let mut j = with_verdict(j, verdict_json(2, now() + 600, 0x7e));
            let legs = j["op"]["args"]["args"]["legs"].as_array_mut().unwrap();
            let mut leg = legs[0].clone();
            leg["vAuditor"] = json!(if both { "0x01" } else { "0x" });
            *legs = vec![leg; payees];
            j
        };
        let run = |cap: Option<u64>, j: Value, view_err| async move {
            let mut e = offchain();
            e.view_err = view_err;
            e.words.extend(cap.map(|c| (Cap::SELECTOR, U256::from(c))));
            let (r, rpc) = outcomes(e, vec![j], |_| {}).await;
            let e = rpc.lock().unwrap();
            let simulated = e.calls.iter().any(|m| m == "eth_estimateGas");
            (r, e.sent.len(), simulated)
        };
        for (cap, payees, both, ok) in [
            (4, 4, true, true),
            (4, 5, true, false),
            (4, 8, true, false),
            (8, 8, true, true),
            (8, 9, true, false),
            (4, 8, false, true),
        ] {
            let why = format!("{payees} payees, both {both}, view {cap}");
            let (r, sent, simulated) = run(Some(cap), job(payees, both), None).await;
            if ok {
                assert_eq!(states_of(&r), ["signed", "broadcast"], "{why}: {r:?}");
                continue;
            }
            let want = format!("SecondAuditorPayeesOverCap: {payees} payees");
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with(&want),
                "{why}: {r:?}"
            );
            assert!(r[0].1.contains(&format!("takes {cap} ")), "{why}: {r:?}");
            assert_eq!((sent, simulated), (0, false), "{why}");
        }
        let down = Some((Cap::SELECTOR, "transport"));
        let (r, sent, _) = run(None, job(8, true), down).await;
        assert!(
            r[0].0 == "queued" && r[0].1.contains("secondAuditorBothMaxPayees()"),
            "{r:?}"
        );
        assert_eq!(sent, 0);
        let (r, sent, _) = run(None, job(8, true), None).await;
        assert_eq!((states_of(&r).len(), sent), (2, 1), "no such view: {r:?}");
    }

    /// SAU-0061, SAU-0072 (row 13): every form with a second auditor is fitted against the connected chain's own block, as read: one
    /// over it is `TX_EXCEEDS_CHAIN_LIMIT`, `dead`, naming the figure and the limit, zero sends; on a larger chain it is sent.
    #[tokio::test]
    async fn second_auditor_exceeds_the_chains_limit() {
        for (name, j) in second_auditor_jobs() {
            for (limit, fits) in [(60_000_000, false), (100_000_000, true)] {
                let e = Evm {
                    estimate: Some(62_000_000),
                    block_gas: Some(limit),
                    record: record_of(&j, 0),
                    domain: None,
                    ..offchain()
                };
                let (r, rpc) =
                    outcomes(e, vec![j.clone()], |c| c.max_gas_per_tx = 100_000_000).await;
                let sent = rpc.lock().unwrap().sent.len();
                if fits {
                    assert_eq!(states_of(&r), ["signed", "broadcast"], "{name}: {r:?}");
                    continue;
                }
                assert!(
                    r.len() == 1
                        && r[0].0 == "dead"
                        && r[0].1.starts_with("TX_EXCEEDS_CHAIN_LIMIT: gas ")
                        && r[0].1.contains(&limit.to_string()),
                    "{name}: {r:?}"
                );
                assert_eq!(sent, 0, "{name}");
            }
        }
    }

    /// SAU-0073's request of a payment with a second auditor: the entry, its arguments, C's part as `second`, the account hint where the
    /// statement view takes one, and the binding; no other field.
    #[tokio::test]
    async fn second_auditor_verdict_request() {
        for (name, fields) in [
            (
                "UAPqzTransferSecondAuditor",
                &["accHint", "args", "binding", "entry", "second"][..],
            ),
            (
                "UAPqzPayWithTaxSecondAuditor",
                &["args", "binding", "entry", "second"],
            ),
        ] {
            let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
            let job = pqz_job_of(name, 7);
            let (r, _) = outcomes(offchain(), vec![job.clone()], endpoints(vec![url])).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{name}: {r:?}");
            let req = ver.lock().unwrap().reqs[0].clone();
            let keys: Vec<_> = req["op"].as_object().unwrap().keys().collect();
            assert_eq!(keys, fields, "{name}");
            let c = &job["op"]["args"]["second"]["secondAuditorUA"];
            let got = req["op"]["second"]["secondAuditorUA"].as_str().unwrap();
            assert!(got.eq_ignore_ascii_case(c.as_str().unwrap()), "{name}");
        }
    }

    // ------------------------------------------------------------------ a proof named by its hash (CTR-PQZ-0082)

    /// An `OFFCHAIN` token that takes the proof's hash.
    fn hash_token() -> Evm {
        let carry = crate::abi::IPqzToken::pqzProofCarryCall::SELECTOR;
        Evm {
            words: HashMap::from([(carry, U256::from(1))]),
            domain: None,
            ..offchain()
        }
    }

    /// `j` with `args.proof_hash`, its proof left out unless `proof`.
    fn by_hash(mut j: Value, h: B256, proof: bool) -> Value {
        let a = j["op"]["args"].as_object_mut().unwrap();
        a.insert("proof_hash".into(), json!(format!("{h:#x}")));
        if !proof {
            a.remove("proof").unwrap();
        }
        if let Some(v) = a.get_mut("pqzVerdict") {
            v["pqzVerdict"]["proofHash"] = json!(format!("{h:#x}"));
        }
        j
    }

    /// job-api.md#pqz-proof-carry: on a `HASH` token every debit lands with `proof_hash` alone, its call's proof empty, and with the
    /// proof beside it; the verdict names that hash either way.
    #[tokio::test]
    async fn a_hash_token_takes_the_proofs_hash() {
        let until = now() + 600;
        for name in crate::typed::testkit::pqz_debits() {
            let j = with_verdict(pqz_job_of(name, 7), verdict_json(2, until, 0x7e));
            let h = alloy::primitives::keccak256(proof_of(&j));
            for proof in [false, true] {
                let j = by_hash(j.clone(), h, proof);
                let (r, rpc) = outcomes(hash_token(), vec![j], |_| {}).await;
                assert_eq!(states_of(&r), ["signed", "broadcast"], "{name}: {r:?}");
                let data = rpc.lock().unwrap().sent[0].2.clone();
                assert_eq!(sent_verdict(name, &data).pqzVerdict.proofHash, h, "{name}");
                let row = crate::typed::testkit::row_of(name, "pqz");
                let vals = crate::typed::call_values(row, &data).unwrap();
                let sent = crate::typed::arg_of(row, &vals, "proof").unwrap().1;
                assert_eq!(sent.as_bytes().unwrap().is_empty(), !proof, "{name}");
            }
        }
    }

    /// job-api.md#pqz-proof-carry: no `proof_hash` on a `HASH` token and one on any other token (`PROOF`, `PRECOMPILE`, one without the
    /// view) are `PROOF_FIELD_MISMATCH`, a carried proof of another hash `PROOF_HASH_MISMATCH`: each `dead`, zero sends. A carry that
    /// is not answered leaves the job queued. The control: each token's own shape, sent.
    #[tokio::test]
    async fn a_proof_field_of_the_other_carry_is_refused() {
        let good = || with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        let h = alloy::primitives::keccak256(proof_of(&good()));
        let proof_token = || {
            let mut e = hash_token();
            e.words.values_mut().for_each(|v| *v = U256::ZERO);
            e
        };
        let precompile = || Evm {
            pqz_cfg: Some((0, B256::ZERO, 0)),
            ..offchain()
        };
        let mut plain = by_hash(pqz_job(7), h, true);
        for (e, j, want) in [
            (hash_token(), good(), "PROOF_FIELD_MISMATCH"),
            (
                proof_token(),
                by_hash(good(), h, true),
                "PROOF_FIELD_MISMATCH",
            ),
            (
                proof_token(),
                by_hash(good(), h, false),
                "PROOF_FIELD_MISMATCH",
            ),
            (offchain(), by_hash(good(), h, true), "PROOF_FIELD_MISMATCH"),
            (precompile(), plain.clone(), "PROOF_FIELD_MISMATCH"),
            (
                hash_token(),
                by_hash(good(), B256::repeat_byte(0xee), true),
                "PROOF_HASH_MISMATCH",
            ),
        ] {
            let (r, rpc) = outcomes(e, vec![j], |_| {}).await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.contains(want),
                "{want}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{want}");
        }
        plain["op"]["args"]
            .as_object_mut()
            .unwrap()
            .remove("proof_hash");
        for (e, j) in [
            (proof_token(), good()),
            (precompile(), plain),
            (hash_token(), by_hash(good(), h, true)),
        ] {
            let (r, _) = outcomes(e, vec![j], |_| {}).await;
            assert_eq!(
                states_of(&r),
                ["signed", "broadcast"],
                "its own shape: {r:?}"
            );
        }
        let carry = crate::abi::IPqzToken::pqzProofCarryCall::SELECTOR;
        let e = Evm {
            view_err: Some((carry, "transport")),
            ..hash_token()
        };
        let (r, rpc) = outcomes(e, vec![by_hash(good(), h, false)], |_| {}).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("pqzProofCarry()"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
    }

    /// job-api.md#pqz-proof-carry: a `HASH` job without its proof whose verdict is missing, expired or of another epoch waits as
    /// `PQZ_VERDICT_MISSING`, and no verifier is asked; with its proof beside the hash, and on a `PROOF` token, the same verdict is
    /// asked for again.
    #[tokio::test]
    async fn a_hash_job_without_its_proof_carries_its_own_verdict() {
        let until = now() + 600;
        let h = alloy::primitives::keccak256(proof_of(&pqz_job(7)));
        let old = || with_verdict(pqz_job(7), verdict_json(2, now() - 1, 0x7e));
        let other = || with_verdict(pqz_job(7), verdict_json(1, until, 0x7e));
        for j in [pqz_job(7), old(), other()] {
            let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
            let job = by_hash(j, h, false);
            let (r, rpc) = outcomes(hash_token(), vec![job], endpoints(vec![url])).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0].1.starts_with(crate::pqz::HASH_OWN_VERDICT),
                "{r:?}"
            );
            assert!(ver.lock().unwrap().reqs.is_empty(), "nobody asked");
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        for (e, j) in [(offchain(), old()), (hash_token(), by_hash(old(), h, true))] {
            let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
            let (r, _) = outcomes(e, vec![j], endpoints(vec![url])).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "renewed: {r:?}");
            assert_eq!(ver.lock().unwrap().reqs.len(), 1);
        }
    }

    /// CTR-PQZ-0082 on the pool's entries, whose verdict is in their arguments: each of them names `proof_hash` on a `HASH` token and
    /// on no other, sent by itself or as a relay fee's call.
    #[tokio::test]
    async fn a_pool_entrys_proof_field_is_its_tokens() {
        let rows = crate::typed::rows().iter();
        let rows = rows.filter(|r| r.fields.iter().any(|f| f.1 == "pqzVerdict"));
        let mut n = 0;
        for row in rows {
            n += 1;
            let j = pool_job("pqz", row.entry);
            let h = alloy::primitives::keccak256(proof_of(&j));
            for (e, hash) in [(hash_token as fn() -> Evm, true), (offchain, false)] {
                let (url, _) = fake_evm(e()).await;
                let (external_pull, _) = fake_external_pull(Fake {
                    tokens: toks(),
                    ..Default::default()
                })
                .await;
                let s = lane(&url, external_pull, 1, InflightSet::default()).await;
                for named in [true, false] {
                    let j = match named {
                        true => by_hash(j.clone(), h, false),
                        false => j.clone(),
                    };
                    let mut fee = relay_job();
                    fee["op"]["call"] = j["op"].clone();
                    for op in [&j["op"], &fee["op"]] {
                        let mut w = work_of_op(Some(7), op, None).unwrap().0;
                        let before = w.data.clone();
                        let r = s.guard.pqz_fill(&s.chain, &mut w).await;
                        assert_eq!(w.data, before, "{}: the job's own call", row.entry);
                        if named == hash {
                            assert!(r.is_ok(), "{}: {r:?}", row.entry);
                            continue;
                        }
                        assert!(
                            matches!(&r, Err(Refusal::Policy(m)) if m.starts_with("PROOF_FIELD_MISMATCH")),
                            "{} named {named}, hash {hash}: {r:?}",
                            row.entry
                        );
                    }
                }
            }
        }
        assert_eq!(n, 12, "the pool's entries with a verdict");
    }

    /// Review Z23-1: the token's kind has answered, so a revert or an empty answer of `shieldScale()` or `confidentialFee()` is the
    /// endpoint's (a backend one block behind), never the token's: the job of either family is queued, zero sends. Control: both
    /// views answer, and it is sent.
    #[tokio::test]
    async fn tax_price_view_unanswered_is_queued() {
        use crate::abi::IPqzToken as P;
        for job in [tax_fee_job as TaxJob, ztax_fee_job] {
            let mut j = job(u64::MAX);
            j["op"]["args"]["args"]["beneficiaryUA"] = json!(format!("{HIDDEN:#x}"));
            let go = |view_err| {
                let e = Evm {
                    view_err,
                    ..tax_evm(U256::from(1), 0)
                };
                outcomes(e, vec![j.clone()], |c| relay_params(c, &[converting("1")]))
            };
            assert_eq!(states_of(&go(None).await.0), ["signed", "broadcast"]);
            for (sel, view) in [
                (P::shieldScaleCall::SELECTOR, "shieldScale()"),
                (P::confidentialFeeCall::SELECTOR, "confidentialFee()"),
            ] {
                for how in ["revert", "empty", "transport"] {
                    let (r, rpc) = go(Some((sel, how))).await;
                    assert!(
                        r.len() == 1 && r[0].0 == "queued" && r[0].1.contains(view),
                        "{} {view}, {how}: {r:?}",
                        j["op"]["contract"]
                    );
                    assert!(rpc.lock().unwrap().sent.is_empty());
                }
            }
        }
    }

    /// Spec §11.1: an `OFFCHAIN` job without `pqz_verdict` is sent to the configured endpoints in order (`POST /v1/pqz-verdict`
    /// with named fields: the token, the chain, the job's named op, the statement and proof the node rebuilt, the epoch); the
    /// first answer decoded with the bounded `UASig` decoder is used. None answers (refused, too long, a `UASig` past the bound, a
    /// non-2xx) ⇒ `PQZ_VERDICT_MISSING` back in the queue, zero sends; no endpoint at all ⇒ `PQZ_VERDICT_MISSING` back in the
    /// queue too, nothing asked: it waits to its deadline (NODE-JOB-0022, owner 2026-12-03).
    #[tokio::test]
    async fn offchain_job_without_pqz_verdict_fetches_or_waits() {
        let until = now() + 600;
        let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
        let (r, rpc) = outcomes(
            offchain(),
            vec![pqz_job(7)],
            endpoints(vec![DEAD.into(), url.clone()]),
        )
        .await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "the second endpoint answers: {r:?}"
        );
        let v = sent_verdict("UAPqzTransferSingle", &rpc.lock().unwrap().sent[0].2);
        assert_eq!(
            (
                v.sig,
                v.pqzVerdict.pqzVerifierEpoch,
                v.pqzVerdict.validUntil
            ),
            (ua_sig(&verdict_auth(0x7f)), 2, until)
        );
        assert_eq!(
            v.pqzVerdict.statementHash,
            alloy::primitives::keccak256(STATEMENT)
        );
        let req = ver.lock().unwrap().reqs[0].clone();
        let keys: Vec<&str> = req
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "chainId",
                "op",
                "pqzVerifierEpoch",
                "proof",
                "statement",
                "token"
            ],
            "named fields only: {req}"
        );
        assert_eq!(
            (
                req["token"].as_str(),
                req["chainId"].as_u64(),
                req["pqzVerifierEpoch"].as_u64()
            ),
            (Some(format!("{TOKEN:#x}").as_str()), Some(31337), Some(2))
        );
        assert_eq!(
            req["statement"],
            json!(format!("0x{}", alloy::hex::encode(STATEMENT)))
        );
        assert_eq!(req["proof"], pqz_job(7)["op"]["args"]["proof"]);
        // `op` as the reference verifier's `Op` reads it: the entry, the args struct (the sol types' serde form), the named auditor, the
        // binding
        let op_keys: Vec<&str> = req["op"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            op_keys,
            [
                "args",
                "auditorCheck",
                "auditorKeyVersion",
                "auditorUA",
                "binding",
                "entry"
            ],
            "the statement's inputs only: {}",
            req["op"]
        );
        assert_eq!(
            (req["op"]["entry"].as_str(), req["op"]["binding"].as_str()),
            (
                Some("mtxConfidentialTransferSingle"),
                Some(format!("{BINDING:#x}").as_str())
            )
        );
        let job_args = &pqz_job(7)["op"]["args"];
        assert_eq!(
            req["op"]["args"],
            crate::typed::to_serde_json(
                "PqzTransferArgs",
                &crate::typed::parse("PqzTransferArgs", &job_args["args"], "args").unwrap()
            ),
            "the job's named args"
        );
        assert!(
            req["op"]["args"]["keyVersion"].is_u64()
                && req["op"]["args"]["validUntilBlock"].is_string(),
            "u64 numbers, u256 strings"
        );
        // none answers: refused, a non-2xx, an answer above `max_response_bytes`, a UASig past the 16-slot bound
        let slot = json!({"index": 0, "members": [], "sig": "0x01"});
        let mut wide = answer_json(2, until, 0x7f);
        wide["pqzVerdictSig"]["members"] = json!(vec![slot; 17]);
        for (answer, cap, why) in [
            (Value::Null, 0, "not an object"),
            (answer_json(2, until, 0x7f), 64, "above max_response_bytes"),
            (wide, 0, "17 slots"),
        ] {
            let (url, _) = fake_verifier(answer).await;
            let (r, rpc) = outcomes(offchain(), vec![pqz_job(7)], move |c| {
                endpoints(vec![DEAD.into(), url])(c);
                if cap > 0 {
                    c.pqz_verifier.max_response_bytes = cap;
                }
            })
            .await;
            assert!(
                r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_VERDICT_MISSING"),
                "{why}: {r:?}"
            );
            // Fable E N-8: the endpoints by index, never their URLs
            assert!(
                r[0].1.contains("endpoint 1: ")
                    && r[0].1.contains("endpoint 2: ")
                    && !r[0].1.contains("127.0.0.1"),
                "{why}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{why}");
        }
        let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
        ver.lock().unwrap().status = 500;
        let (r, rpc) = outcomes(offchain(), vec![pqz_job(7)], endpoints(vec![url])).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_VERDICT_MISSING"),
            "a 500 is no answer: {r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, rpc) = outcomes(offchain(), vec![pqz_job(7)], |_| {}).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_VERDICT_MISSING"),
            "no endpoint: it waits, {r:?}"
        );
        assert!(
            rpc.lock().unwrap().sent.is_empty()
                && !rpc
                    .lock()
                    .unwrap()
                    .calls
                    .iter()
                    .any(|m| m == "eth_estimateGas")
        );
    }

    /// The Fable review's C-1 (NODE-JOB-0034): a pool entry's verdict is the job's own. Step 1 of the hidden deposit on an
    /// `OFFCHAIN` token without one, or with one past its margin, is refused `PQZ_VERDICT_MISSING` back in the queue: the
    /// endpoint that would answer op 1 is never asked, nothing is sent. The control: op 1 on the same node fetches.
    #[tokio::test]
    async fn pool_entry_verdict_is_the_jobs_own() {
        let until = now() + 600;
        let pool = || pqz_job_of("UAPqzPoolDepositHidden", 7);
        for (j, why) in [
            (pool(), "no verdict"),
            (
                with_verdict(pool(), verdict_json(2, now() + 1, 0x7e)),
                "a verdict past its margin",
            ),
            (
                with_verdict(pool(), verdict_json(1, until, 0x7e)),
                "a verdict of another epoch",
            ),
        ] {
            let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
            let (r, rpc) = outcomes(offchain(), vec![j], endpoints(vec![url])).await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0].1.starts_with("PQZ_VERDICT_MISSING: a pool entry"),
                "{why}: {r:?}"
            );
            assert!(
                ver.lock().unwrap().reqs.is_empty(),
                "{why}: the endpoint never asked"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{why}: nothing sent");
        }
        let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
        let (r, _) = outcomes(offchain(), vec![pqz_job(7)], endpoints(vec![url])).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "op 1 fetches: {r:?}"
        );
        assert_eq!(ver.lock().unwrap().reqs.len(), 1, "op 1: one request");
    }

    /// Spec §11.1: a `PRECOMPILE` token takes the empty verdict and never reads one, so a job naming `pqz_verdict` there is
    /// refused `PQZ_VERDICT_NOT_EXPECTED`, zero sends; without it the job is sent with the empty verdict, no endpoint asked. A token
    /// whose `pqzVerifyConfig()` reverts is no `OFFCHAIN` token: the same.
    #[tokio::test]
    async fn precompile_job_with_pqz_verdict_refused() {
        let precompile = || Evm {
            mtx_nonce: Some(0),
            pqz_cfg: Some((0, B256::ZERO, 0)),
            ..Default::default()
        };
        let j = with_verdict(pqz_job(7), verdict_json(0, now() + 600, 0x7e));
        let (url, ver) = fake_verifier(answer_json(0, now() + 600, 0x7f)).await;
        for e in [
            precompile(),
            Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            },
        ] {
            let (r, rpc) = outcomes(e, vec![j.clone()], endpoints(vec![url.clone()])).await;
            assert!(
                r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("PQZ_VERDICT_NOT_EXPECTED"),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        for e in [
            precompile(),
            Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            },
        ] {
            let (r, rpc) = outcomes(e, vec![pqz_job(7)], endpoints(vec![url.clone()])).await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
            let v = sent_verdict("UAPqzTransferSingle", &rpc.lock().unwrap().sent[0].2);
            let empty = crate::abi::IPqzToken::PqzSignedVerdict {
                pqzVerdict: crate::abi::IPqzToken::PqzVerdict {
                    token: Address::ZERO,
                    chainId: U256::ZERO,
                    proofSystemId: B256::ZERO,
                    statementHash: B256::ZERO,
                    proofHash: B256::ZERO,
                    pqzVerifierEpoch: 0,
                    validUntil: 0,
                },
                sig: UASig {
                    keyData: Bytes::new(),
                    signature: Bytes::new(),
                    members: vec![],
                },
            };
            assert_eq!(v, empty, "the empty verdict");
        }
        assert!(
            ver.lock().unwrap().reqs.is_empty(),
            "no endpoint asked for a PRECOMPILE token"
        );
    }

    /// Round 3t (CTR-PQZ-0036, spec §10; N1): the fee pre-check before the verdict fetch, one source (the statement view's word
    /// 256): an `OFFCHAIN` job without `pqz_fee` is `dead` `BAD_PAYLOAD: no pqz_fee`; a wrong one `PQZ_FEE_MISMATCH`, back in the
    /// queue, never `dead` (a decrease may restore the word), zero sends and no endpoint asked; on a `PRECOMPILE` token a named
    /// wrong one is the same, an absent one passes (the control: the right word is sent).
    #[tokio::test]
    async fn pqz_fee_precheck() {
        let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
        let mut none = pqz_job(7);
        none["op"]["args"]
            .as_object_mut()
            .unwrap()
            .remove("pqz_fee");
        let (r, rpc) = outcomes(offchain(), vec![none.clone()], endpoints(vec![url.clone()])).await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("BAD_PAYLOAD: no pqz_fee"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let mut wrong = pqz_job(7);
        wrong["op"]["args"]["pqz_fee"] = json!("1");
        let (r, rpc) = outcomes(
            Evm {
                pqz_vf: 2,
                ..offchain()
            },
            vec![wrong.clone()],
            endpoints(vec![url.clone()]),
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0]
                    .1
                    .starts_with("PQZ_FEE_MISMATCH: proved 1, the token's fee word is 0"),
            "{r:?}"
        );
        assert!(
            r[0].1.contains("verifierFee 2,"),
            "the term in force (N2): {r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        assert!(
            ver.lock().unwrap().reqs.is_empty(),
            "the pre-check runs before the verdict fetch"
        );
        let precompile = || Evm {
            mtx_nonce: Some(0),
            pqz_cfg: Some((0, B256::ZERO, 0)),
            ..Default::default()
        };
        let (r, _) = outcomes(precompile(), vec![wrong], endpoints(vec![url.clone()])).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_FEE_MISMATCH"),
            "PRECOMPILE, named: {r:?}"
        );
        let (r, _) = outcomes(precompile(), vec![none], endpoints(vec![url.clone()])).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast"],
            "PRECOMPILE, absent: {r:?}"
        );
        let (r, _) = outcomes(offchain(), vec![pqz_job(7)], endpoints(vec![url])).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "the control: {r:?}");
    }

    /// Spec §11.1: a verdict at another epoch than the token's is re-fetched once: the job's stale one ⇒ one request; the
    /// endpoint's answer still stale ⇒ back in the queue, zero sends (never a second re-fetch); a job without a verdict ⇒ the
    /// fetch and one re-fetch.
    #[tokio::test]
    async fn pqz_verdict_epoch_mismatch_refetch_once() {
        let until = now() + 600;
        let stale = with_verdict(pqz_job(7), verdict_json(1, until, 0x7e));
        let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
        let (r, rpc) = outcomes(offchain(), vec![stale.clone()], endpoints(vec![url])).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert_eq!(
            sent_verdict("UAPqzTransferSingle", &rpc.lock().unwrap().sent[0].2).sig,
            ua_sig(&verdict_auth(0x7f))
        );
        assert_eq!(ver.lock().unwrap().reqs.len(), 1);
        let (url, ver) = fake_verifier(answer_json(1, until, 0x7f)).await;
        let (r, rpc) = outcomes(offchain(), vec![stale], endpoints(vec![url.clone()])).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_VERDICT_MISSING"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        assert_eq!(
            ver.lock().unwrap().reqs.len(),
            1,
            "one re-fetch on a mismatch"
        );
        let (r, _) = outcomes(offchain(), vec![pqz_job(7)], endpoints(vec![url])).await;
        assert!(r.len() == 1 && r[0].0 == "queued", "{r:?}");
        assert_eq!(
            ver.lock().unwrap().reqs.len(),
            3,
            "the fetch and one re-fetch"
        );
        // an expiring verdict (inside `valid_margin_secs`) is no usable verdict either
        let (url, ver) = fake_verifier(answer_json(2, until, 0x7f)).await;
        let soon = with_verdict(pqz_job(7), verdict_json(2, now() + 5, 0x7e));
        let (r, _) = outcomes(offchain(), vec![soon], endpoints(vec![url])).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        assert_eq!(ver.lock().unwrap().reqs.len(), 1);
    }

    /// Spec §11.1: the token's verdict refusals are named and never `dead` while the op may land with another verdict:
    /// `PqzVerdictMismatch` in the simulation back in the queue; after an indexed `UAPqzKeyCurrent` of a party it is
    /// `PQZ_KEY_ROTATED` (T55); a revoked verifier (`pqzVerifyConfig().verifier == 0`) back in the queue, nothing fetched.
    #[tokio::test]
    async fn pqz_verdict_mismatch_not_dead() {
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        let (r, rpc) = outcomes(
            Evm {
                sim: Some("verdict_mismatch"),
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0]
                    .1
                    .starts_with("PQZ_VERDICT_REFUSED: PqzVerdictMismatch"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        let (r, _) = outcomes(
            Evm {
                sim: Some("verdict_mismatch"),
                pqz_rotated: true,
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0].1.starts_with("PQZ_KEY_ROTATED: PqzVerdictMismatch"),
            "{r:?}"
        );
        let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
        let revoked = Evm {
            pqz_cfg: Some((1, B256::ZERO, 3)),
            ..offchain()
        };
        let (r, rpc) = outcomes(revoked, vec![pqz_job(7)], endpoints(vec![url])).await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.contains("PqzVerifierRevoked"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty() && ver.lock().unwrap().reqs.is_empty());
    }

    /// Round 3t (CTR-PQZ-0036, spec §10; N3): a PQZ debit's simulation reverting `AuthRejected()` or `PqzVerdictMismatch(3)` after
    /// an indexed `VerifierFeeSet` of its token is `PQZ_FEE_MISMATCH`, back in the queue, never `dead`, zero sends; the controls:
    /// `AuthRejected` without the event is `dead`, `PqzVerdictMismatch` without it the plain `PQZ_VERDICT_REFUSED`.
    #[tokio::test]
    async fn auth_rejected_after_fee_set_not_dead() {
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        for sim in ["auth_rejected", "verdict_mismatch"] {
            let (r, rpc) = outcomes(
                Evm {
                    sim: Some(sim),
                    fee_set: true,
                    ..offchain()
                },
                vec![j.clone()],
                |_| {},
            )
            .await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0].1.starts_with("PQZ_FEE_MISMATCH: ")
                    && r[0].1.ends_with("after VerifierFeeSet"),
                "{sim}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{sim}");
        }
        let (r, _) = outcomes(
            Evm {
                sim: Some("auth_rejected"),
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("AuthRejected"),
            "{r:?}"
        );
        // Fable 3r3s3t P3-4: a cancel `VerifierFeeSet(cur, cur)` moves nothing (`dead`); an unreadable log is `PQZ_FEE_LOG_UNREAD`,
        // back in the queue, never counted as a move
        let (r, _) = outcomes(
            Evm {
                sim: Some("auth_rejected"),
                fee_set: true,
                fee_cancel: true,
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "dead" && r[0].1.starts_with("AuthRejected"),
            "a cancel: {r:?}"
        );
        let (r, _) = outcomes(
            Evm {
                sim: Some("auth_rejected"),
                logs_down: true,
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_FEE_LOG_UNREAD: "),
            "{r:?}"
        );
        let (r, _) = outcomes(
            Evm {
                sim: Some("verdict_mismatch"),
                ..offchain()
            },
            vec![j.clone()],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("PQZ_VERDICT_REFUSED: "),
            "{r:?}"
        );
        // Fable E N-11: the field is parsed whole: field 30 after a `VerifierFeeSet` is no fee move
        let (r, _) = outcomes(
            Evm {
                sim: Some("verdict_mismatch_30"),
                fee_set: true,
                ..offchain()
            },
            vec![j],
            |_| {},
        )
        .await;
        assert!(
            r.len() == 1
                && r[0].0 == "queued"
                && r[0]
                    .1
                    .starts_with("PQZ_VERDICT_REFUSED: PqzVerdictMismatch"),
            "{r:?}"
        );
    }

    /// Fable 3r3s3t P3-3 (spec 3t §10: the fee pre-check "again before every send"): a stuck PQZ debit is re-checked before its
    /// replacement; the token's fee word moved since the first send: the nonce is gap-filled (a 0-value self-send, never the
    /// debit again) and the job is `PQZ_FEE_MISMATCH`, back in the queue; the control: the word unchanged, the debit is bumped.
    #[tokio::test]
    async fn a_stuck_pqz_debit_runs_the_fee_check_before_its_replacement() {
        for moved in [false, true] {
            let (url, rpc) = fake_evm(offchain()).await;
            let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![j],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            s.poll_outbox().await;
            assert_eq!(states(&o), ["signed", "broadcast"]);
            if moved {
                rpc.lock().unwrap().stmt_fee = Some(5);
            }
            s.track().await;
            let me = s.address();
            let sent = rpc.lock().unwrap().sent.clone();
            assert_eq!(sent.len(), 2, "{moved}");
            if moved {
                assert!(
                    sent[1].1 == me && sent[1].2.is_empty(),
                    "a gap-filler, never the debit again"
                );
                assert_eq!(states(&o), ["signed", "broadcast"]);
                rpc.lock().unwrap().receipts.insert(sent[1].0, true);
                s.track().await;
                let last = o.lock().unwrap().reports.last().cloned().unwrap();
                assert_eq!(last["chain_state"], "queued");
                assert!(
                    last["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("PQZ_FEE_MISMATCH: proved 0, the token's fee word is 5"),
                    "{last}"
                );
            } else {
                assert_eq!(sent[1].2, sent[0].2, "the debit bumped");
                assert_eq!(states(&o), ["signed", "broadcast", "broadcast"]);
            }
        }
    }

    /// Fable recheck R-1 (and E N-3): a stuck PQZ debit whose verdict ran out while its envelope lives is re-filled with a renewed
    /// verdict and re-sent, and the work's deadline follows the renewed verdict (up to the envelope's): never reported `dead`
    /// while that replacement may land.
    #[tokio::test]
    async fn a_stuck_pqz_debit_with_an_expired_verdict_is_renewed_never_dead() {
        let v2 = now() + 600;
        let (ver, _) = fake_verifier(answer_json(2, v2, 0x7f)).await;
        let (url, rpc) = fake_evm(offchain()).await;
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 2, 0x7e));
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![j],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            endpoints(vec![ver])(c);
            c.pqz_verifier.valid_margin_secs = 0;
        })
        .await
        .unwrap();
        s.poll_outbox().await;
        assert_eq!(states(&o), ["signed", "broadcast"]);
        tokio::time::sleep(Duration::from_secs(3)).await; // the job's own verdict has run out; its envelope lives
        s.track().await;
        assert_eq!(
            states(&o),
            ["signed", "broadcast", "broadcast"],
            "re-sent with a renewed verdict, never dead"
        );
        let sent = rpc.lock().unwrap().sent.clone();
        assert!(
            sent.len() == 2
                && sent[1].2 != sent[0].2
                && sent_verdict("UAPqzTransferSingle", &sent[1].2)
                    .pqzVerdict
                    .validUntil
                    == v2
        );
        let w = s
            .inflight
            .values()
            .next()
            .and_then(|x| x.work.clone())
            .expect("still tracked");
        assert_eq!(
            w.valid_until,
            w.envelope_until.min(v2),
            "the deadline follows the renewed verdict"
        );
    }

    /// CTR-MTX-0027, PTX-0040: a stuck priced taxed payment whose verdict has run out while its envelope lives is renewed and re-sent
    /// at or under the ceiling it was priced at, and waits there; once its envelope is over, the gap-fill (no job) takes the
    /// operator's cap.
    #[tokio::test]
    async fn a_renewed_taxed_debit_stays_under_its_fee_ceiling() {
        let e = Evm {
            domain: offchain().domain,
            ..tax_evm(U256::from(1), 0)
        };
        let (url, rpc) = fake_evm(e).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![tax_fee_job(u64::MAX)],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            relay_params(c, &[converting("1")])
        })
        .await
        .unwrap();
        s.poll_outbox().await;
        for _ in 0..8 {
            let w = s.inflight.values_mut().next().unwrap().work.as_mut();
            w.expect("live").valid_until = now() - 1; // each replacement renews it
            s.track().await;
        }
        let fees = rpc.lock().unwrap().fees.clone();
        let ceiling = guard::fee_ceiling(fees[0]);
        assert_eq!(s.inflight.get(&0).unwrap().ceiling, Some(ceiling));
        assert!(
            fees.len() >= 3 && fees.iter().all(|f| *f <= ceiling),
            "replaced, never above {ceiling}: {fees:?}"
        );
        let w = s.inflight.values_mut().next().unwrap().work.as_mut();
        let w = w.expect("still its job's");
        (w.valid_until, w.envelope_until) = (now() - 1, now() - 1);
        w.enforced_until = Some(crate::typed::Bound::Time(now() - 1));
        s.track().await;
        assert_eq!(states(&o).last().unwrap(), "broadcast", "its nonce is open");
        let last = *rpc.lock().unwrap().fees.last().unwrap();
        assert!(last > ceiling, "the gap-fill: {last} against {ceiling}");
    }

    /// NODE-JOB-0022 (owner 2026-12-03): on a node with no verdict source an `OFFCHAIN` debit without a usable verdict waits,
    /// `queued` with zero sends, to its envelope's deadline; polled again and again, no attempt ends it. Past the deadline it is
    /// `dead` "expired before submit", or `consumed` if it landed. A job whose own verdict ran out waits as `PQZ_VERDICT_EXPIRED`.
    #[tokio::test]
    async fn a_waiting_offchain_job_is_dead_only_past_its_deadline() {
        let stale = with_verdict(pqz_job(7), verdict_json(2, now() - 1, 0x7e));
        for (job, code) in [
            (pqz_job(7), "PQZ_VERDICT_MISSING"),
            (stale, "PQZ_VERDICT_EXPIRED"),
        ] {
            let (url, rpc) = fake_evm(offchain()).await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let last = || o.lock().unwrap().reports.last().cloned().unwrap();
            let (mut w, _) = work_of_op(Some(7), &job["op"], None).unwrap();
            for i in 0..6 {
                s.submit(w.clone()).await;
                let r = last();
                assert_eq!(r["chain_state"], "queued", "{code}, poll {i}: {r}");
                assert!(r["error"].as_str().unwrap().starts_with(code), "{r}");
            }
            (w.valid_until, w.envelope_until) = (now() - 1, now() - 1);
            w.enforced_until = Some(crate::typed::Bound::Time(now() - 1));
            s.submit(w.clone()).await;
            let r = last();
            assert_eq!(
                (r["chain_state"].as_str(), r["error"].as_str()),
                (Some("dead"), Some("expired before submit")),
                "{code}: {r}"
            );
            rpc.lock().unwrap().mtx_nonce = Some(u64::MAX);
            s.submit(w).await;
            assert_eq!(
                last()["chain_state"],
                "consumed",
                "{code}: landed elsewhere"
            );
            let rpc = rpc.lock().unwrap();
            assert!(
                rpc.sent.is_empty() && !rpc.calls.iter().any(|m| m == "eth_estimateGas"),
                "{code}: zero sends, no simulation"
            );
        }
    }

    /// Fable E N-3 (recheck): a job awaiting retry whose verdict, not its envelope, ran out is back in the queue
    /// (`PQZ_VERDICT_EXPIRED`), never `dead`, nothing sent; the control: the envelope expired too, `dead`.
    #[tokio::test]
    async fn a_retry_past_its_verdict_only_requeues() {
        for (envelope_live, state) in [(true, "queued"), (false, "dead")] {
            let (url, rpc) = fake_evm(offchain()).await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let (mut w, _) = work_of_op(Some(7), &pqz_job(7)["op"], None).unwrap();
            (w.valid_until, w.envelope_until) = (
                now() - 1,
                if envelope_live {
                    now() + 600
                } else {
                    now() - 1
                },
            );
            w.enforced_until = Some(crate::typed::Bound::Time(w.envelope_until));
            s.retry.push_back((w, None));
            s.drain_retry().await;
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], state, "{last}");
            if envelope_live {
                assert!(
                    last["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("PQZ_VERDICT_EXPIRED"),
                    "{last}"
                );
            }
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// Fable recheck R-2, review M-11: a re-fill refused by a rule (here: the verdict at an old epoch, no endpoint to renew it)
    /// gap-fills the nonce, and the job stays `broadcast`, its deadline past or not, while a transaction of its own may still
    /// land: the receipt at the nonce settles it. Its first transaction or an earlier replacement: `mined`, or `consumed` when that
    /// one reverted on a nonce another sender spent. The gap-filler, or a transaction the lane does not hold: back in the queue.
    #[tokio::test]
    async fn a_refused_re_fill_requeues_never_dead() {
        for (case, bumped, state) in [
            ("first", false, "mined"),
            ("replacement", true, "mined"),
            ("landed elsewhere", false, "consumed"),
            ("gap-filler", false, "queued"),
            ("gap-filler, expired", true, "queued"),
            ("not held", false, "queued"),
        ] {
            let (url, rpc) = fake_evm(offchain()).await;
            let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![j],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            s.poll_outbox().await;
            if bumped {
                s.track().await;
            }
            let before = states(&o);
            assert_eq!(before.last().unwrap(), "broadcast");
            rpc.lock().unwrap().pqz_cfg = Some((1, VERIFIER, 3));
            s.track().await;
            let sent = rpc.lock().unwrap().sent.clone();
            let filler = sent.last().unwrap();
            assert!(
                sent.len() == 2 + usize::from(bumped)
                    && filler.1 == s.address()
                    && filler.2.is_empty(),
                "a gap-filler"
            );
            assert_eq!(states(&o), before, "{case}: still in flight");
            {
                let mut e = rpc.lock().unwrap();
                match case {
                    "first" => e.receipts.insert(sent[0].0, true),
                    "replacement" => e.receipts.insert(sent[1].0, true),
                    "landed elsewhere" => {
                        e.mtx_nonce = Some(u64::MAX);
                        e.receipts.insert(sent[0].0, false)
                    }
                    "not held" => {
                        e.count = 1;
                        None
                    }
                    _ => None,
                };
            }
            if case == "gap-filler, expired" {
                let w = s.inflight.get_mut(&0).unwrap().work.as_mut();
                if let Some(w) = w {
                    (w.valid_until, w.envelope_until) = (now() - 1, now() - 1);
                    w.enforced_until = Some(crate::typed::Bound::Time(now() - 1));
                }
                s.track().await;
                assert_eq!(states(&o), before, "never `dead` by the clock");
            }
            if state == "queued" && case != "not held" {
                rpc.lock().unwrap().receipts.insert(filler.0, true);
            }
            s.track().await;
            assert_eq!(s.inflight_count(), 0, "{case}");
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], state, "{case}: {last}");
            if state == "queued" {
                let e = last["error"].as_str().unwrap();
                assert!(e.starts_with("PQZ_VERDICT_MISSING"), "{case}: {e}");
            }
            assert_eq!(states(&o).len(), before.len() + 1, "{case}: one report");
            if case != "first" {
                continue;
            }
            // recheck S-1: the debit landed; the job polled again is `consumed`, never `dead`
            rpc.lock().unwrap().mtx_nonce = Some(u64::MAX);
            o.lock()
                .unwrap()
                .jobs
                .push(with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e)));
            s.poll_outbox().await;
            assert_eq!(states(&o).last().unwrap(), "consumed");
        }
    }

    /// Fable recheck S-2: a PQZ job past its envelope is `dead` before the fill (whose refusal, here a fee mismatch, would requeue
    /// it on every poll), nothing sent; the control: the envelope live, the same job is `PQZ_FEE_MISMATCH`, queued.
    #[tokio::test]
    async fn a_job_past_its_envelope_is_dead_before_the_fill() {
        for (expired, state) in [(true, "dead"), (false, "queued")] {
            let (url, rpc) = fake_evm(Evm {
                stmt_fee: Some(5),
                ..offchain()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let (mut w, _) = work_of_op(
                Some(7),
                &with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e))["op"],
                None,
            )
            .unwrap();
            if expired {
                (w.valid_until, w.envelope_until) = (now() - 1, now() - 1);
                w.enforced_until = Some(crate::typed::Bound::Time(now() - 1));
            }
            s.submit(w).await;
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], state, "{last}");
            let want = if expired {
                "expired before submit"
            } else {
                "PQZ_FEE_MISMATCH"
            };
            assert!(last["error"].as_str().unwrap().starts_with(want), "{last}");
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// cx B-2 (NODE-JOB-0022): the envelope's deadline is inclusive, as the contract's (`block.timestamp > validUntil` refuses,
    /// `MtxPipelineLib`): at `T`, nonce unused, a PQZ job reaches its fill (here `PQZ_FEE_MISMATCH`, queued) and a plain job is
    /// sent; at `T + 1` both are `dead` "expired before submit", nothing sent.
    #[tokio::test]
    async fn the_envelope_deadline_is_inclusive() {
        let t = now() + 600;
        for (clock, pqz_state, plain_state) in [(t, "queued", "broadcast"), (t + 1, "dead", "dead")]
        {
            let (url, rpc) = fake_evm(Evm {
                stmt_fee: Some(5),
                ..offchain()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let last = || o.lock().unwrap().reports.last().cloned().unwrap();
            let (mut w, _) = work_of_op(
                Some(7),
                &with_verdict(pqz_job(7), verdict_json(2, t + 600, 0x7e))["op"],
                None,
            )
            .unwrap();
            w.envelope_until = t;
            w.enforced_until = Some(crate::typed::Bound::Time(t));
            CLOCK.with(|c| c.set(Some(clock)));
            s.submit(w).await;
            CLOCK.with(|c| c.set(None));
            let r = last();
            assert_eq!(r["chain_state"], pqz_state, "PQZ at {}: {r}", clock - t);
            if clock == t {
                assert!(
                    r["error"].as_str().unwrap().starts_with("PQZ_FEE_MISMATCH"),
                    "{r}"
                );
            }
            assert!(rpc.lock().unwrap().sent.is_empty());
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let mut w = work_from_job(
                &serde_json::from_value::<Job>(resign(job(7))).unwrap(),
                None,
            )
            .unwrap();
            (w.valid_until, w.envelope_until) = (t, t);
            w.enforced_until = Some(crate::typed::Bound::Time(t));
            CLOCK.with(|c| c.set(Some(clock)));
            s.submit(w).await;
            CLOCK.with(|c| c.set(None));
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(r["chain_state"], plain_state, "plain at {}: {r}", clock - t);
            assert_eq!(rpc.lock().unwrap().sent.len(), usize::from(clock == t));
        }
    }

    /// cx B-1 (NODE-JOB-0022, owner Q1): a PQZ debit tracked after a restart whose verdict cannot be had (no source) is only
    /// gap-filled; the gap-fill winning its lane nonce leaves the subject's nonce unused, so the job is back in the queue with
    /// its verdict reason (the next pass checks consumption and the deadline), never `dead`. Control: its own transaction lands,
    /// `mined`.
    #[tokio::test]
    async fn a_tracked_pqz_job_without_a_verdict_is_requeued_at_the_gap_fill() {
        let tracked = json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
            "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": pqz_job(7)}]);
        for original in [true, false] {
            let (url, rpc) = fake_evm(Evm {
                count: 1,
                ..offchain()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                inflight: tracked.clone(),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            assert!(
                s.inflight.get(&0).expect("tracked").work.is_none(),
                "no verdict: only gap-filled"
            );
            if original {
                rpc.lock()
                    .unwrap()
                    .receipts
                    .insert(B256::repeat_byte(0x77), true);
            } else {
                rpc.lock().unwrap().count = 0;
                s.track().await;
                let fill = rpc.lock().unwrap().sent.last().cloned().expect("gap-fill");
                assert_eq!((fill.1, fill.2.len()), (s.address(), 0));
                rpc.lock().unwrap().receipts.insert(fill.0, true);
            }
            s.track().await;
            assert_eq!(s.inflight_count(), 0);
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            if original {
                assert_eq!(last["chain_state"], "mined", "{last}");
            } else {
                assert!(
                    last["chain_state"] == "queued"
                        && last["error"]
                            .as_str()
                            .unwrap()
                            .starts_with("PQZ_VERDICT_MISSING"),
                    "{last}"
                );
            }
        }
    }

    /// cx B-3 (NODE-JOB-0022, NODE-LANE-0009): the generic runner (Hedera) checks the subject's nonce on a verdict wait before it
    /// reports: spent ⇒ `consumed`; unused ⇒ `queued` under the verdict's own name, never `rpc:`; nothing sent.
    #[tokio::test]
    async fn hedera_checks_the_nonce_on_a_verdict_wait() {
        for (nonce, state, prefix) in [
            (u64::MAX, "consumed", "unknown"),
            (0, "queued", "PQZ_VERDICT_MISSING"),
        ] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(nonce),
                failover_id: Some(296),
                ..offchain()
            })
            .await;
            let mut cfg = test_cfg(&url);
            (cfg.family, cfg.evm_chain_number) = ("hedera".into(), 296);
            let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
            let a = crate::adapters::hedera::HederaAdapter::new(
                &cfg,
                vec![crate::chain::tests::pinned_chain(&cfg, signer).unwrap()],
            )
            .unwrap();
            let nc: crate::external_pull::NodeConfig = serde_json::from_value(json!({"finality_mode": "instant", "finality_depth": 0,
                "finality_quorum": 1, "indexed_block": 0, "tokens": toks(), "journal_max_nonce": null})).unwrap();
            crate::adapter::ChainAdapter::refresh_tokens(&a, &nc);
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![pqz_job(7)],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            crate::adapter::step_once(&a, &external_pull, 0, "n#0", None, &InflightSet::default())
                .await
                .unwrap();
            let last = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], state, "{nonce}: {last}");
            assert!(
                last["error"].as_str().unwrap().starts_with(prefix),
                "{nonce}: {last}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// Review M-12: a journaled job whose nonce this endpoint does not show at start: its transaction may still land (another peer's
    /// mempool), so it stays in flight beside the gap-filler, past its deadline too, and the receipt at the nonce settles it. Its own:
    /// `mined`, or `consumed` when it reverted on a nonce another sender spent. The gap-filler's: back in the queue; a payload the
    /// node cannot read ends `consumed`, unknown. A nonce taken by a transaction the lane does not hold (a restart after the gap-filler landed, its
    /// receipt not read): the subject's nonce decides, `consumed` or back in the queue.
    #[tokio::test]
    async fn a_journaled_job_the_chain_does_not_show_waits_for_its_nonce() {
        let own = B256::repeat_byte(0x77);
        for (case, state) in [
            ("own", "mined"),
            ("own, unknown payload", "mined"),
            ("own, reverted", "consumed"),
            ("gap-filler", "queued"),
            ("gap-filler, expired", "queued"),
            ("gap-filler, unknown payload", "consumed"),
            ("restart, unused", "queued"),
            ("restart, used", "consumed"),
        ] {
            let restart = case.starts_with("restart");
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let mut payload = job(7);
            if case.ends_with("unknown payload") {
                payload = undecodable();
            }
            let fake = || Fake {
                tokens: toks(),
                inflight: json!([{"job_id": 7, "nonce": 0, "state": "signed",
                    "tx_hash": format!("{own:#x}"), "payload": payload}]),
                ..Default::default()
            };
            let (external_pull, o) = fake_external_pull(fake()).await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            let filler = rpc.lock().unwrap().sent[0].clone();
            assert!(filler.1 == s.address() && filler.2.is_empty());
            assert!(states(&o).is_empty(), "{case}: still in flight");
            if case == "gap-filler, expired" {
                let w = s.inflight.get_mut(&0).unwrap().work.as_mut();
                w.expect("its work").valid_until = now() - 1;
            }
            s.track().await;
            assert!(states(&o).is_empty(), "{case}: never final by the clock");
            {
                let mut e = rpc.lock().unwrap();
                assert!(e.sent.iter().all(|t| t.2.is_empty()), "gap-fillers only");
                if case.ends_with("reverted") || case == "restart, used" {
                    e.mtx_nonce = Some(u64::MAX);
                }
                if restart {
                    e.count = 1;
                } else if case.starts_with("own") {
                    e.receipts.insert(own, !case.ends_with("reverted"));
                } else {
                    e.receipts.insert(filler.0, true);
                }
            }
            let (external_pull, o2) = fake_external_pull(fake()).await;
            let mut o = o;
            if restart {
                drop(s);
                s = lane(&url, external_pull, 1, InflightSet::default()).await;
                o = o2;
            }
            s.track().await;
            assert_eq!(s.inflight_count(), 0, "{case}");
            assert_eq!(states(&o), [state], "{case}");
        }
    }

    /// NODE-LANE-0009, the submit path: past its own `validUntil` by the node's clock a job ends at once. Its nonce spent:
    /// `consumed`. Unspent: "expired" only when the block read is past the deadline `T` the bytes sign (`T` is inclusive: the block at
    /// `T` may still hold them), else `SEND_WINDOW_CLOSED`, naming `T`. Nothing is ever sent. The rows: a claimed job, one awaiting a
    /// retry (`send`), one whose simulation the contract refuses inside the job's own window (`MetaTxExpired` on an endpoint ahead of
    /// the block read: back in the queue until a block is past `T`), and a `call` job, whose bytes sign no deadline.
    #[tokio::test]
    async fn an_expired_job_ends_on_a_block_past_its_deadline() {
        use alloy::sol_types::SolError;
        let t = now() - 60;
        let reg = Address::repeat_byte(0x5e);
        for path in [
            "submit",
            "send",
            "simulation",
            "call",
            "submit, narrowed",
            "send, narrowed",
        ] {
            // `op.validUntil` a minute before the signed deadline: no send past it, no end before the chain's
            let t0 = if path.ends_with("narrowed") {
                t - 60
            } else {
                t
            };
            let open = match path {
                "simulation" => "queued",
                _ => "dead",
            };
            for (head, nonce, state) in [
                (t - 1, 0, open),
                (t, 0, open),
                (t, 1, "consumed"),
                (t + 1, 0, "dead"),
                (t + 1, 1, "consumed"),
            ] {
                if (path, nonce) == ("call", 1) {
                    continue;
                }
                let (url, rpc) = fake_evm(Evm {
                    mtx_nonce: Some(nonce),
                    head_time: Some(head),
                    sim_err: (path == "simulation").then(|| {
                        IToken::MetaTxExpired {
                            validUntil: U256::from(t),
                            nowTs: U256::from(t + 1),
                        }
                        .abi_encode()
                    }),
                    ..Default::default()
                })
                .await;
                let (external_pull, o) = fake_external_pull(Fake {
                    tokens: toks(),
                    ..Default::default()
                })
                .await;
                let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                    c.ua_registries = vec![reg]
                })
                .await
                .unwrap();
                let j = match path {
                    "call" => call_job(7, reg, payment_writes()[0].1.clone()),
                    _ => resign(job(7)),
                };
                let mut w =
                    work_from_job(&serde_json::from_value::<Job>(j).unwrap(), None).unwrap();
                if path != "simulation" {
                    (w.valid_until, w.envelope_until) = (t0, t0);
                    // a `call` of a registry write signs no deadline: it ends at the job's own
                    assert_eq!(w.enforced_until.is_none(), path == "call");
                    if path != "call" {
                        w.enforced_until = Some(crate::typed::Bound::Time(t));
                    }
                }
                if path.starts_with("send") {
                    s.retry.push_back((w, None));
                    s.drain_retry().await;
                } else {
                    s.submit(w).await;
                }
                let r = o.lock().unwrap().reports.last().cloned().unwrap();
                assert_eq!(r["chain_state"], state, "{path}, head {head} - {t}: {r}");
                let e = r["error"].as_str().unwrap();
                let named = format!("sign the deadline {t}:");
                let ok = match (state, path) {
                    ("dead", "call") => {
                        e.starts_with(guard::SEND_WINDOW_CLOSED) && e.contains("sign no deadline")
                    }
                    ("dead", "simulation") => e.starts_with("MetaTxExpired"),
                    ("dead", _) if head > t => e == guard::EXPIRED,
                    ("dead", _) => e.starts_with(guard::SEND_WINDOW_CLOSED) && e.contains(&named),
                    ("queued", _) => e.starts_with("MetaTxExpired"),
                    _ => true,
                };
                assert!(ok, "{path}, head {head} - {t}: {e}");
                assert!(rpc.lock().unwrap().sent.is_empty(), "{path}: zero sends");
            }
        }
    }

    /// `ZetherPoolAspRoot` signs a block number and no time.
    fn pool_asp_root_job(id: i64, until_block: u64) -> Value {
        use crate::typed::testkit::{op_of, vectors};
        let mut op = op_of("ZetherPoolAspRoot", "zether", &vectors()).unwrap();
        op["token"] = json!(format!("{TOKEN:#x}"));
        op["args"]["validUntilBlock"] = json!(until_block.to_string());
        json!({"id": id, "kind": "metatx", "op": op})
    }

    /// The venue's settlement of `dex_order_kat.json` with these deadlines signed by its maker (shape 0) and its taker (shape 1).
    fn settle_job(id: i64, maker: u64, taker: u64) -> Value {
        use crate::abi::ISCaaSDex as D;
        let kat: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/evm/test/vectors/dex_order_kat.json"
        ))
        .unwrap();
        let data = alloy::hex::decode(kat["settle_calldata"].as_str().unwrap()).unwrap();
        let mut c = D::mtxSettleCall::abi_decode(&data).unwrap();
        c.s[0].makers[0].order.validUntil = U256::from(maker);
        c.s[0].taker.uaOrder.validUntil = U256::from(taker);
        call_job(id, Address::repeat_byte(0xd0), c.abi_encode())
    }

    /// `mtxCancelOrder` on the token: a signed order's cancel, with no deadline of its own.
    fn cancel_order_job(id: i64) -> Value {
        let k: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/ua/uatrade_kat.json"
        ))
        .unwrap();
        let mut order = k["rows"][0]["order"]["message"].clone();
        order["from"] = json!(format!("{:#x}", payer().into_word()));
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxCancelOrder", "struct": "CancelUAOrder", "contract": "token",
            "token": format!("{TOKEN:#x}"), "args": {"order": order},
            "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}}})
    }

    /// One look at a job past its own `validUntil`, by the state and reason reported and the second it is held to. Zero sends.
    async fn expiry_look(j: Value, mut e: Evm) -> (String, String, Option<u64>) {
        e.domain = j["op"]["contract"]
            .as_str()
            .and_then(crate::typed::domain_name);
        let (url, rpc) = fake_evm(e).await;
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![j],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let dex = |c: &mut ChainCfg| c.dex = Some(Address::repeat_byte(0xd0));
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), dex)
            .await
            .unwrap();
        s.poll_outbox().await;
        assert!(rpc.lock().unwrap().sent.is_empty(), "zero sends");
        let r = o.lock().unwrap().reports.last().cloned().unwrap();
        let of = |k: &str| r[k].as_str().unwrap_or("").to_string();
        (
            of("chain_state"),
            of("error"),
            s.external_pull.held_until(7),
        )
    }

    /// NODE-LANE-0009 class 1 (RC-4): the job's own `validUntil` passed, the signed one 600 s or 2^64 s away: nothing is sent and the
    /// job ends now, `dead` as `SEND_WINDOW_CLOSED` naming the signed deadline; no signer's deadline holds a place in the queue. Past
    /// the signed one on the chain it is `dead` "expired before submit". A spent nonce is `consumed` at either time.
    #[tokio::test]
    async fn a_job_past_its_own_deadline_ends_and_names_the_signed_one() {
        let signed = now() + 600;
        for (signed, head, nonce, want) in [
            (signed, now(), 0, guard::SEND_WINDOW_CLOSED),
            (u64::MAX, now(), 0, guard::SEND_WINDOW_CLOSED),
            (signed, now(), 1, "consumed"),
            (signed, signed + 1, 1, "consumed"),
            (signed, signed + 1, 0, guard::EXPIRED),
        ] {
            let mut j = op_job(7);
            j["op"]["envelope"]["validUntil"] = json!(signed.to_string());
            j["op"]["validUntil"] = json!((now() - 60).to_string());
            j.as_object_mut().unwrap().remove("digest");
            let e = Evm {
                mtx_nonce: Some(nonce),
                head_time: Some(head),
                ..Default::default()
            };
            let (state, why, next) = expiry_look(j, e).await;
            assert_eq!(next, None, "not held: {state} {why}");
            if want == "consumed" {
                assert_eq!(state, want, "{why}");
                continue;
            }
            assert_eq!(state, "dead", "{why}");
            assert!(why.starts_with(want), "{why}");
            let named = why.contains(&format!("sign the deadline {signed}:"));
            assert_eq!(named, want != guard::EXPIRED, "{why}");
        }
    }

    /// NODE-LANE-0009 class 3: an order cancel signs no deadline, so past its own `validUntil` it is `dead` as `SEND_WINDOW_CLOSED`,
    /// which says there is none, never as an expiry; no block and no state read by hash is waited for. (A transaction of its own
    /// unsettled: `an_expired_stuck_job_waits_for_its_nonce`.)
    #[tokio::test]
    async fn a_job_without_a_signed_deadline_ends_send_window_closed() {
        let t = now() - 60;
        for (head, no_pinned_reads) in [(t, false), (t + 1, false), (t + 1, true)] {
            let mut j = cancel_order_job(7);
            j["op"]["validUntil"] = json!(t.to_string());
            let e = Evm {
                mtx_nonce: Some(0),
                head_time: Some(head),
                no_pinned_reads,
                ..Default::default()
            };
            let (state, why, _) = expiry_look(j, e).await;
            assert_eq!(state, "dead", "{why}");
            assert!(why.starts_with(guard::SEND_WINDOW_CLOSED), "{why}");
            assert!(why.contains("sign no deadline"), "{why}");
            assert!(!why.contains("expired"), "{why}");
        }
    }

    /// NODE-LANE-0009 class 2: a pool entry's `validUntilBlock` is a block number. The block's time far past the job's own
    /// `validUntil`, its number (the fake's head, 16) not past the signed one: `SEND_WINDOW_CLOSED` naming the block; one block less
    /// signed: expired.
    #[tokio::test]
    async fn a_block_number_deadline_is_judged_on_the_block_number() {
        for (signed, want) in [(16, guard::SEND_WINDOW_CLOSED), (15, guard::EXPIRED)] {
            let mut j = pool_asp_root_job(7, signed);
            j["op"]["validUntil"] = json!((now() - 3_600).to_string());
            let e = Evm {
                mtx_nonce: Some(0),
                head_time: Some(now()),
                record: record_of(&j, 0),
                ..Default::default()
            };
            let (state, why, next) = expiry_look(j, e).await;
            assert_eq!((state.as_str(), next), ("dead", None), "{why}");
            assert!(why.starts_with(want), "signed {signed}: {why}");
            let named = why.contains("sign the deadline block 16:");
            assert_eq!(named, signed == 16, "{why}");
        }
    }

    /// NODE-LANE-0009: a DEX plan's own `validUntil` passed: the deadline its end names is the earliest of its legs' orders, and past
    /// that one it is expired. As unknown both: nothing read says whether another sender landed the plan.
    #[tokio::test]
    async fn a_plan_ends_on_the_earliest_deadline_of_its_legs() {
        let (maker, taker) = (now() + 300, now() + 900);
        for (head, want) in [
            (maker, guard::SEND_WINDOW_CLOSED),
            (maker + 1, guard::EXPIRED),
        ] {
            let mut j = settle_job(7, maker, taker);
            j["op"]["validUntil"] = json!((now() - 60).to_string());
            let e = Evm {
                mtx_nonce: Some(0),
                head_time: Some(head),
                ..Default::default()
            };
            let (state, why, next) = expiry_look(j, e).await;
            assert_eq!((state.as_str(), next), ("consumed", None), "{why}");
            assert!(why.starts_with(&format!("unknown: {want}")), "{why}");
            assert!(why.ends_with("; not sent by this node"), "{why}");
            let named = why.contains(&format!("sign the deadline {maker}:"));
            assert_eq!(named, head == maker, "{why}");
        }
    }

    /// NODE-LANE-0009, the one hold: jobs whose expiry read fails (`EXPIRY_UNREAD`) are looked at once and then skipped until their
    /// next check, so twelve of them, more than a poll's ten, do not hide the job behind them: the first round looks at ten, the
    /// second at the other two and leases the fresh one.
    #[tokio::test]
    async fn held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting() {
        let t = now() - 60;
        let (url, rpc) = fake_evm(Evm {
            mtx_nonce: Some(0),
            head_time: Some(t + 1),
            no_pinned_reads: true,
            ..Default::default()
        })
        .await;
        let held = |id: i64| {
            let mut j = job(id);
            (j["m"]["validUntil"], j["m"]["batch"]) =
                (json!(t.to_string()), json!((100 + id).to_string()));
            j.as_object_mut().unwrap().remove("digest");
            resign(j)
        };
        let mut jobs: Vec<Value> = (1..=12).map(held).collect();
        jobs.push(resign(job(13)));
        let (external_pull, o) = fake_external_pull(Fake {
            jobs,
            repeat: true,
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
        let of = |id: i64| {
            let o = o.lock().unwrap();
            let r = o.reports.iter().filter(|r| r["job_id"] == id);
            r.map(|r| r["chain_state"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        s.poll_outbox().await;
        assert_eq!([10, 11, 13].map(|i| of(i).len()), [1, 0, 0], "round one");
        s.poll_outbox().await;
        assert_eq!(of(13), ["signed", "broadcast"], "the fresh job, round two");
        for id in 1..=12 {
            assert_eq!(of(id), ["queued"], "job {id}: looked at once");
        }
        assert_eq!(rpc.lock().unwrap().sent.len(), 1, "one send");
        let why = o.lock().unwrap().reports[0]["error"].to_string();
        assert!(
            why.starts_with(&format!("\"{}", guard::EXPIRY_UNREAD)),
            "{why}"
        );
        // a bounded wait, whatever the bytes sign
        let next = s.external_pull.held_until(5).unwrap();
        assert!((now() + 50..=now() + 60).contains(&next), "{next}");
        // at its time a held job is read again, and only that one
        s.external_pull.hold(5, now() - 1);
        s.poll_outbox().await;
        assert_eq!([4, 5, 6].map(|i| of(i).len()), [1, 2, 1], "the next check");
    }

    /// Row M-13, `track`: a stuck job past its deadline is not `dead` before its lane nonce is settled: only gap-fillers follow
    /// and it stays `broadcast`. Its own transaction's receipt settles it (`mined`; reverted: `consumed` on a spent nonce); the
    /// gap-filler's puts it back in the queue, where the next look ends it. A nonce used with no receipt seen, asked twice (RC-3): the
    /// subject's nonce decides; a `call` job has none, so what is known is reported, `consumed` "unknown" with the hashes sent, its
    /// deadline past or not, never dropped, never `dead`. A receipt that appears between the two reads is the job's.
    #[tokio::test]
    async fn an_expired_stuck_job_waits_for_its_nonce() {
        let reg = Address::repeat_byte(0x5e);
        for (case, state) in [
            ("own", "mined"),
            ("own, reverted", "consumed"),
            ("gap-filler", "queued"),
            ("not held", "queued"),
            ("call, gap-filler", "queued"),
            ("call, not held", "consumed"),
            ("call, live, not held", "consumed"),
            ("call, mined between", "mined"),
            ("call, live, mined between", "mined"),
        ] {
            let live = case.contains("live");
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let j = match case.starts_with("call") {
                true => call_job(7, reg, payment_writes()[0].1.clone()),
                false => resign(job(7)),
            };
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![j],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.ua_registries = vec![reg]
            })
            .await
            .unwrap();
            s.poll_outbox().await;
            assert_eq!(states(&o), ["signed", "broadcast"], "{case}");
            // the job's own deadline a minute before the chain's: past it only gap-fillers go out, and it ends at the chain's
            let t = now() - 60;
            let w = s.inflight.get_mut(&0).unwrap().work.as_mut().unwrap();
            if live {
                // its window is open
            } else if case.starts_with("call") {
                (w.valid_until, w.envelope_until) = (t, t); // no signed deadline: its own
            } else {
                (w.valid_until, w.envelope_until) = (t - 60, t - 60);
                w.enforced_until = Some(crate::typed::Bound::Time(t));
            }
            let w = w.clone();
            for _ in 0..2 {
                s.track().await;
            }
            let before = states(&o);
            assert_eq!(before.last().unwrap(), "broadcast", "{case}: no verdict");
            let sent = rpc.lock().unwrap().sent.clone();
            assert!(
                live || sent.len() == 3
                    && sent[1..]
                        .iter()
                        .all(|x| x.1 == s.address() && x.2.is_empty()),
                "{case}: gap-fillers only"
            );
            {
                let mut e = rpc.lock().unwrap();
                if case.ends_with("not held") {
                    e.count = 1;
                } else if case.ends_with("mined between") {
                    e.mined_at_nonce = Some((sent[0].0, true));
                } else if case.ends_with("gap-filler") {
                    e.receipts.insert(sent[1].0, true);
                } else {
                    e.receipts.insert(sent[0].0, case == "own");
                    e.mtx_nonce = Some(1);
                }
            }
            s.track().await;
            assert_eq!(s.inflight_count(), 0, "{case}");
            assert_eq!(states(&o)[before.len()..], [state], "{case}");
            let last = || o.lock().unwrap().reports.last().unwrap()["error"].to_string();
            if case.starts_with("call") && state == "consumed" {
                let (why, h) = (last(), format!("{:#x}", sent[0].0));
                assert!(why.starts_with("\"unknown: ") && why.contains(&h), "{why}");
            }
            if state == "queued" {
                s.submit(w.clone()).await;
                assert_eq!(states(&o).last().unwrap(), "dead", "{case}, then its end");
                let expired = last().contains(guard::EXPIRED);
                assert_eq!(expired, !case.starts_with("call"), "{case}: {}", last());
            }
        }
    }

    /// The review's note on M-12 (NODE-LANE-0009): a job tracked after a restart and refused by the guard is judged by a consumption
    /// read too. Its own transaction reverted, or the gap-filler landed: `consumed` when the nonce is spent; the read failing, it
    /// waits; unspent, `reverted`, or `dead` as refused. A nonce used by a transaction the lane does not hold: `consumed` or back
    /// in the queue. A payload the node cannot rebuild has no such read: a revert puts it back in the queue; with no receipt at all it
    /// may have landed, so it is `consumed` "unknown", as a `call` job is (RC-3). A tree commit has a read, its set's state in its next
    /// pass: back in the queue.
    #[tokio::test]
    async fn a_refused_tracked_job_is_judged_by_its_nonce() {
        let own = B256::repeat_byte(0x77);
        for (case, spent, unspent) in [
            ("own", "consumed", "reverted"),
            ("gap-filler", "consumed", "dead"),
            ("not held", "consumed", "queued"),
            ("own, unknown payload", "consumed", "consumed"),
            ("gap-filler, unknown payload", "consumed", "consumed"),
            ("not held, unknown payload", "consumed", "consumed"),
            ("not held, call", "consumed", "consumed"),
            ("not held, tree", "queued", "queued"),
            ("not held, live tree", "queued", "queued"),
        ] {
            for (nonce, state) in [(1, spent), (0, unspent)] {
                let read = !["unknown payload", "call", "tree"]
                    .iter()
                    .any(|c| case.ends_with(c));
                let mut payload = if case.ends_with("call") {
                    call_job(7, Address::repeat_byte(0x5e), payment_writes()[0].1.clone())
                } else if case.ends_with("tree") {
                    let mut args = crate::tree_set::tests::sets()[0].clone();
                    args.as_object_mut().unwrap().remove("epochId");
                    json!({"id": 7, "kind": "call", "op": {"entry": "commit", "contract": "pqchat",
                        "token": format!("{TOKEN:#x}"), "validUntil": (now() + 300).to_string(), "args": args}})
                } else {
                    job(7)
                };
                if case.ends_with("unknown payload") {
                    payload = undecodable();
                }
                let (url, rpc) = fake_evm(Evm {
                    mtx_nonce: Some(0),
                    uid: Some(0x25), // refused by the guard: `CHAIN_UID_MISMATCH`
                    count: 1,
                    ..Default::default()
                })
                .await;
                let (external_pull, o) = fake_external_pull(Fake {
                    tokens: toks(),
                    inflight: json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
                        "tx_hash": format!("{own:#x}"), "payload": payload.clone()}]),
                    ..Default::default()
                })
                .await;
                let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
                assert!(s.inflight.get(&0).expect("tracked").work.is_none());
                rpc.lock().unwrap().count = 0;
                s.track().await;
                if case.ends_with("live tree") {
                    let w = serde_json::from_value::<Job>(payload.clone()).unwrap();
                    let x = s.inflight.get_mut(&0).unwrap();
                    (x.work, x.orphan) = (work_from_job(&w, None).ok(), None);
                    s.tree_orphans.clear();
                }
                let filler = rpc.lock().unwrap().sent.last().cloned().expect("filler");
                assert!(filler.2.is_empty() && states(&o).is_empty());
                {
                    let mut e = rpc.lock().unwrap();
                    e.mtx_nonce = None;
                    match case {
                        c if c.starts_with("not held") => e.count = 1,
                        c if c.starts_with("gap-filler") => _ = e.receipts.insert(filler.0, true),
                        _ => _ = e.receipts.insert(own, false),
                    }
                }
                if read {
                    s.track().await;
                    assert!(states(&o).is_empty(), "{case}: unread, no verdict");
                }
                rpc.lock().unwrap().mtx_nonce = Some(nonce);
                s.track().await;
                assert_eq!(states(&o), [state], "{case}, nonce {nonce}");
                assert_eq!(s.inflight_count(), 0, "{case}");
                if case.ends_with("unknown payload") {
                    let r = o.lock().unwrap().reports.last().cloned().unwrap();
                    let e = r["error"].as_str().unwrap_or_default().to_string();
                    assert!(e.starts_with("unknown: "), "{case}: {e}");
                }
            }
        }
    }

    /// The same, on a contract that answers no reading of the nonce: the gap-filler of a job this node refuses is no `dead`.
    #[tokio::test]
    async fn a_refused_tracked_job_without_a_reading_is_consumed() {
        let mut many = call_job(
            7,
            Address::repeat_byte(0x4d),
            crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] }.abi_encode(),
        );
        many["payee_fee"] = json!("1");
        for (no_nonce, payload, want) in [
            (true, job(7), "consumed"),
            (false, job(7), "dead"),
            (false, undecodable(), "consumed"),
            // each order keeps its own record, and nobody read them
            (false, many, "consumed"),
        ] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                no_nonce,
                uid: Some(0x25), // refused by the guard: `CHAIN_UID_MISMATCH`
                count: 1,
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                inflight: json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
                    "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": payload}]),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            rpc.lock().unwrap().count = 0;
            s.track().await;
            let filler = rpc.lock().unwrap().sent.last().cloned().expect("filler");
            rpc.lock().unwrap().receipts.insert(filler.0, true);
            s.track().await;
            assert_eq!(states(&o), [want]);
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            let e = r["error"].as_str().unwrap_or_default();
            assert_eq!(e.starts_with("unknown: "), want == "consumed", "{e}");
            // the operator looks for the transaction that the job was tracked by
            let ours = format!("; sent {:#x}", B256::repeat_byte(0x77));
            assert_eq!(e.ends_with(&ours), want == "consumed", "{e}");
        }
    }

    /// A claimed job whose payload cannot be read: `dead` when no transaction of it was recorded; one put back after a send ends
    /// `consumed`, unknown, and so does one of a source that does not declare in `node_config` that its rows say it. Nothing is
    /// sent.
    #[tokio::test]
    async fn an_unreadable_job_sent_before_is_never_dead() {
        let unsaid = "unknown: not known whether a transaction was sent";
        for (undeclared, sent, state, why) in [
            (false, Some(true), "consumed", "unknown: its payload"),
            (false, Some(false), "dead", "bad payload"),
            (false, None, "dead", "bad payload"),
            (true, Some(true), "consumed", "unknown: its payload"),
            (true, None, "consumed", unsaid),
        ] {
            let (url, rpc) = fake_evm(Evm::default()).await;
            let mut j = undecodable();
            if let Some(sent) = sent {
                j["sent"] = json!(sent);
            }
            let (external_pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                jobs: vec![j],
                undeclared,
                ..Default::default()
            })
            .await;
            // the start's read is what counts, whatever the client held before
            external_pull.says_sent.store(undeclared, Ordering::Relaxed);
            external_pull.node_config(1, None).await.unwrap();
            let mut s = lane(&url, external_pull, 1, InflightSet::default()).await;
            s.poll_outbox().await;
            assert_eq!(states(&o), [state], "{undeclared} {sent:?}");
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            let e = r["error"].as_str().unwrap_or_default().to_string();
            assert!(e.starts_with(why) && e.contains("bad payload"), "{e}");
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// A job that carries no operation at all.
    fn undecodable() -> Value {
        json!({"id": 7, "kind": "ua_metatx"})
    }

    /// This lane's row of `every_family_ends_a_refused_job_by_what_was_read`. A job says no network: its token has no code here.
    pub(crate) async fn refused_ends() -> Vec<crate::adapter::tests::Ends> {
        let mut later = job(7);
        later["kind"] = json!("of a later release");
        let mut unread = job(7);
        unread["m"]["batch"] = json!("of a later release");
        let mut ends = vec![];
        for (j, no_nonce) in [
            (later.clone(), false),
            (undecodable(), false),
            (later, true),
            (unread, false),
        ] {
            let e = Evm {
                mtx_nonce: Some(0),
                no_nonce,
                ..Default::default()
            };
            let (r, _) = outcomes(e, vec![j], |_| {}).await;
            let states = r.iter().map(|x| x.0.clone()).collect();
            ends.push((states, r.last().unwrap().1.clone()));
        }
        ends
    }

    /// NODE-LANE-0009: a job this node refuses by a rule of its own though its payload reads (a payee-fee field, a pay's hex `meta`, a kind
    /// of a later release, hex beside the struct or the op, an entry of the other job kind): its nonce is read first. Used, `consumed`; unused, `dead` with the refusal, or `consumed` where it
    /// is not known whether it was sent; unread, back in the queue. The same of one tracked at a restart. Nothing of it is sent.
    #[tokio::test]
    async fn a_refused_evm_job_ends_by_its_nonce() {
        let with = |k: &str| {
            let mut j = job(7);
            j[k] = json!("0x01");
            j
        };
        let mut other_kind = call_job(7, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000));
        let mut beside = other_kind.clone();
        beside["signature"] = json!("0x01");
        let mismatch = pay_job(7, structured(), |t| t.entryRef = B256::repeat_byte(0x42));
        let mut retired = pay_job(7, structured(), |_| {});
        retired["op"]["entry"] = json!("mtxPayMeta");
        // what a later release may land: a further field at any level, a record as hex, no contract kind, a lane that is not the mandate's
        let pay = |at: &str, k: &str, v: Value| {
            let mut j = pay_job(7, structured(), |_| {});
            j.pointer_mut(at).unwrap()[k] = v;
            j
        };
        let mut unnamed = pay("/op", "contract", Value::Null);
        unnamed["op"].as_object_mut().unwrap().remove("contract");
        let mut further = job(7);
        further["m"]["further"] = json!("1");
        let mut unsigned = job(7);
        unsigned.as_object_mut().unwrap().remove("auth");
        let mut address = job(7);
        address["kind"] = json!("metatx");
        address["metatx"] = address["m"].take();
        let mut fee_further = other_kind.clone();
        fee_further["op"]["further"] = json!("1");
        let mut call_further = other_kind.clone();
        call_further["op"]["call"]["further"] = json!("1");
        let mandate = {
            let v = crate::typed::testkit::vectors();
            let mut op = crate::typed::testkit::op_of("UAPayUnderMandate", "wallet", &v).unwrap();
            op["envelope"]["nonce"] = json!("0");
            op["envelope"]["batch"] = json!("7");
            json!({"id": 7, "kind": "ua_metatx", "op": op})
        };
        other_kind["kind"] = json!("metatx");
        for (j, why) in [
            (with("payee_fee"), "PAYEE_FEE_REFUSED"),
            (with("receiver_fee"), "RECEIVER_FEE_REFUSED"),
            (with("meta"), "HEX_ARGS_REFUSED"),
            (with("kind"), "unknown job kind"),
            (with("calldata"), "HEX_DATA_REFUSED"),
            (beside, "BAD_PAYLOAD: an op job is"),
            (mismatch, "PAY_META_MISMATCH"),
            (retired, "ENTRY_RETIRED"),
            (other_kind, "OP_KIND_MISMATCH"),
            (pay("/op", "further", json!("1")), "op.further: unknown"),
            (
                pay("/op/args", "further", json!("1")),
                "args.further: unknown",
            ),
            (
                pay("/op/args/t", "further", json!("1")),
                "args.further: unknown",
            ),
            (pay("/op/args", "meta", json!("0x01")), "BAD_PAYLOAD"),
            (pay("/op", "auth", json!("0x01")), "BAD_PAYLOAD"),
            (pay("/op", "data", json!("0x01")), "HEX_DATA_REFUSED"),
            (unnamed, "ENTRY_AMBIGUOUS"),
            (mandate, "MANDATE_LANE"),
            (fee_further, "op.further: unknown"),
            (call_further, "op.further: unknown"),
            (further, "unknown field"),
            (unsigned, "without op, or token, m and auth"),
            (address, "OP_KIND_MISMATCH"),
        ] {
            let read = work_from_job(&serde_json::from_value(j.clone()).unwrap(), None);
            let read = read.unwrap_err();
            assert!(read.is::<PolicyRefused>(), "{read:#}");
            for (undeclared, nonce, state, starts) in [
                (false, Some(1), "consumed", "unknown"),
                (true, Some(1), "consumed", "unknown"),
                (false, Some(0), "dead", "bad payload: "),
                (true, Some(0), "consumed", "unknown: not known whether"),
                (false, None, "queued", ""),
            ] {
                let (url, rpc) = fake_evm(Evm {
                    mtx_nonce: nonce,
                    ..Default::default()
                })
                .await;
                let (pull, o) = fake_external_pull(Fake {
                    tokens: toks(),
                    jobs: vec![j.clone()],
                    undeclared,
                    ..Default::default()
                })
                .await;
                let mut s = lane(&url, pull, 1, InflightSet::default()).await;
                s.poll_outbox().await;
                let r = o.lock().unwrap().reports.last().cloned().unwrap();
                let e = r["error"].as_str().unwrap_or_default();
                assert_eq!(states(&o), [state], "{why} {nonce:?}: {e}");
                assert!(e.starts_with(starts), "{why}: {e}");
                assert_eq!(e.contains(why), nonce != Some(1), "{e}");
                assert_eq!(e.contains("mtxNonce: "), nonce.is_none(), "{e}");
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
        for (nonce, want) in [(1, "consumed"), (0, "dead")] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(nonce),
                count: 1,
                ..Default::default()
            })
            .await;
            let (pull, o) = fake_external_pull(Fake {
                tokens: toks(),
                inflight: json!([{"job_id": 7, "nonce": 0, "state": "broadcast",
                    "tx_hash": format!("{:#x}", B256::repeat_byte(0x77)), "payload": with("payee_fee")}]),
                ..Default::default()
            })
            .await;
            let mut s = lane(&url, pull, 1, InflightSet::default()).await;
            rpc.lock().unwrap().count = 0;
            s.track().await;
            let filler = rpc.lock().unwrap().sent.last().cloned().expect("filler");
            rpc.lock().unwrap().receipts.insert(filler.0, true);
            s.track().await;
            assert_eq!(states(&o), [want], "tracked");
        }
    }

    /// NODE-LANE-0009: an operation whose nonce this build cannot find is unknown, also when never sent: an entry of another
    /// release, a job of many orders (past its deadline: `a_plan_ends_on_the_earliest_deadline_of_its_legs`). Control: a call that anyone may repeat has nothing to read.
    #[tokio::test]
    async fn an_operation_without_a_nonce_is_never_dead() {
        let settle = |until: u64| {
            let s = crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] };
            let mut j = call_job(7, Address::repeat_byte(0x4d), s.abi_encode());
            j["op"]["validUntil"] = json!(until.to_string());
            j
        };
        let mut later = settle(now() + 600);
        later["op"]["entry"] = json!("mtxOfALaterRelease");
        let write = payment_writes()[0].1.clone();
        let harmless = payment_job(Address::repeat_byte(0x4d), write, now() + 600);
        // the fee's own nonce is unused, and that says nothing of the orders behind it
        let mut behind_fee = call_job(7, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000));
        behind_fee["op"]["call"] = settle(now() + 600)["op"].take();
        let mut refused_behind_fee = behind_fee.clone();
        refused_behind_fee["op"]["further"] = json!("1");
        let mut unread_behind_fee = behind_fee.clone();
        unread_behind_fee["op"]["call"]["entry"] = json!("mtxOfALaterRelease");
        // no nonce of it can be found: its envelope has none, or it is one hex string
        let mut no_nonce = pay_job(7, structured(), |_| {});
        no_nonce["op"]["args"]["t"] = json!("0x01");
        let mut blob = no_nonce.clone();
        blob["op"] = json!("0x01");
        let call = json!({"id": 7, "kind": "call", "call": {"target": format!("{TOKEN:#x}"), "calldata": "0x1234"}});
        let mut harmless_further = harmless.clone();
        harmless_further["op"]["further"] = json!("1");
        for (j, state, why) in [
            (settle(now() + 600), "consumed", "CALL_TARGET_REFUSED"),
            (later, "consumed", "UNKNOWN_ENTRY"),
            (harmless, "dead", "CALL_TARGET_REFUSED"),
            (harmless_further, "dead", "op.further: unknown"),
            (behind_fee, "consumed", "CALL_TARGET_REFUSED"),
            (refused_behind_fee, "consumed", "op.further: unknown"),
            (unread_behind_fee, "consumed", "UNKNOWN_ENTRY"),
            (no_nonce, "consumed", "BAD_PAYLOAD"),
            (blob, "consumed", "HEX_DATA_REFUSED"),
            (call, "consumed", "HEX_DATA_REFUSED"),
        ] {
            let e = Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![j], |_| {}).await;
            assert_eq!(states_of(&r), [state], "{why}: {r:?}");
            assert!(r[0].1.contains(why), "{why}: {r:?}");
            let unknown = r[0].1.starts_with("unknown: ");
            let never = r[0].1.ends_with("; not sent by this node");
            assert_eq!(
                (unknown, never),
                (state == "consumed", state == "consumed"),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// Row N3, submit-lanes.md#expiry-hold: a contract that has no `mtxNonce` answers no reading of it, before and past the deadline: the
    /// job is `consumed` as unknown, never sent or not, and neither held nor queued: `dead` says that the nonce is unused. Controls: a
    /// nonce read unused is `dead` by the refusal; an RPC that does not answer.
    #[tokio::test]
    async fn a_contract_without_a_nonce_holds_no_job() {
        for (past, refusal) in [(false, ""), (true, guard::EXPIRED)] {
            let never = "; not sent by this node";
            for (undeclared, sent, no_nonce, state, why, ends) in [
                (false, None, true, "consumed", "unknown: ", never),
                (
                    true,
                    None,
                    true,
                    "consumed",
                    "unknown: not known whether",
                    "",
                ),
                (
                    false,
                    Some(true),
                    true,
                    "consumed",
                    "unknown: ",
                    "; sent before",
                ),
                (false, None, false, "dead", refusal, ""),
                (false, None, false, "queued", "", ""),
            ] {
                let (url, _) = fake_evm(Evm {
                    no_nonce,
                    sim: Some("revert"),
                    no_pinned_reads: state == "queued",
                    mtx_nonce: (state == "dead").then_some(0),
                    ..Default::default()
                })
                .await;
                let mut j = job(7);
                if past {
                    j["m"]["validUntil"] = json!((now() - 60).to_string());
                    j.as_object_mut().unwrap().remove("digest");
                }
                if let Some(sent) = sent {
                    j["sent"] = json!(sent);
                }
                let (pull, o) = fake_external_pull(Fake {
                    tokens: toks(),
                    jobs: vec![j],
                    undeclared,
                    ..Default::default()
                })
                .await;
                let mut s = lane(&url, pull, 1, InflightSet::default()).await;
                s.poll_outbox().await;
                let r = o.lock().unwrap().reports.last().cloned().unwrap();
                let e = r["error"].as_str().unwrap_or_default();
                let of = format!("{past} {undeclared} {sent:?} {no_nonce}: {e}");
                assert_eq!(states(&o), [state], "{of}");
                assert!(e.starts_with(why) && e.ends_with(ends), "{of}");
            }
        }
    }

    /// Row N1 on the EVM lane, which has the rule already: a fill (`mtxSettle`: the orders sign no nonce) whose nonce a transaction the
    /// lane does not hold used is `consumed` with its hash: one transaction is sent for it.
    #[tokio::test]
    async fn an_evm_fill_is_sent_once() {
        let dex = Address::repeat_byte(0xd0);
        let settle = call_job(7, dex, settle_calldata());
        let (url, rpc) = fake_evm(Evm {
            domain: crate::typed::domain_name("dex"),
            ..Default::default()
        })
        .await;
        let (pull, o) = fake_external_pull(Fake {
            tokens: toks(),
            jobs: vec![settle],
            ..Default::default()
        })
        .await;
        let tweak = |c: &mut ChainCfg| c.dex = Some(dex);
        let s = lane_cfg(&url, pull, 1, InflightSet::default(), tweak).await;
        let mut s = s.unwrap();
        s.poll_outbox().await;
        rpc.lock().unwrap().count = 1;
        for _ in 0..3 {
            s.track().await;
            s.poll_outbox().await;
        }
        assert_eq!(states(&o), ["signed", "broadcast", "consumed"]);
        let sent = rpc.lock().unwrap().sent.clone();
        assert_eq!(sent.len(), 1);
        let end = o.lock().unwrap().reports.last().cloned().unwrap();
        let e = end["error"].as_str().unwrap();
        assert!(
            e.starts_with("unknown: ") && e.contains(&format!("{:#x}", sent[0].0)),
            "{e}"
        );
    }

    /// NODE-LANE-0009 class 3, a direct public-wraps job: its bytes sign no deadline, so past its own `validUntil` it is `dead` as
    /// `SEND_WINDOW_CLOSED`, at whatever block its simulation ran, nothing sent.
    #[tokio::test]
    async fn an_expired_public_wraps_job_ends_send_window_closed() {
        let l = PwLane::new(FakePw::new(PW_R), AMPLE, |_, _| {}).await;
        let (mut s, o) = l.start(vec![]).await;
        let j = serde_json::from_value::<Job>(pw_job(7)).unwrap();
        let mut w = work_from_job(&j, None).unwrap();
        let t = now() - 60;
        (w.valid_until, w.envelope_until) = (t, t);
        assert_eq!(w.enforced_until, None);
        for head in [t, t + 1] {
            l.rpc.lock().unwrap().head_time = Some(head);
            s.submit(w.clone()).await;
            let (st, e) = pw_last(&o);
            assert_eq!(st, "dead", "head {head} - {t}: {e}");
            assert!(e.starts_with(guard::SEND_WINDOW_CLOSED), "{e}");
            assert!(
                e.contains("sign no deadline") && e.contains("sends made []"),
                "{e}"
            );
        }
        assert_eq!(l.pw(|f| f.sends), 0);
    }

    /// Fable recheck S-3: a stuck debit past its verdict whose re-fill renews nothing (the token's view refuses the op) is never
    /// re-sent as it is: its nonce is gap-filled and the job back in the queue at the gap-filler's receipt.
    #[tokio::test]
    async fn a_re_fill_that_renews_nothing_gap_fills() {
        let (url, rpc) = fake_evm(offchain()).await;
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 2, 0x7e));
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![j],
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
            c.pqz_verifier.valid_margin_secs = 0
        })
        .await
        .unwrap();
        s.poll_outbox().await;
        assert_eq!(states(&o), ["signed", "broadcast"]);
        tokio::time::sleep(Duration::from_secs(3)).await;
        rpc.lock().unwrap().stmt_revert = true;
        s.track().await;
        assert_eq!(states(&o), ["signed", "broadcast"]);
        let filler = rpc.lock().unwrap().sent.last().unwrap().0;
        rpc.lock().unwrap().receipts.insert(filler, true);
        s.track().await;
        let last = o.lock().unwrap().reports.last().cloned().unwrap();
        assert_eq!(last["chain_state"], "queued", "{last}");
        assert!(
            last["error"]
                .as_str()
                .unwrap()
                .starts_with("PQZ_VERDICT_EXPIRED"),
            "{last}"
        );
        let sent = rpc.lock().unwrap().sent.clone();
        assert!(
            sent.len() == 2 && sent[1].1 == s.address() && sent[1].2.is_empty(),
            "a gap-filler, never the stale debit"
        );
    }

    /// The node never asks for the PQZ precompile on an `OFFCHAIN` token's job (spec §3, O1: OFFCHAIN ignores whether a
    /// precompile exists): sent on a chain where nothing has code at `0x…5caa0f01`.
    #[tokio::test]
    async fn offchain_job_not_refused_without_precompile() {
        let j = with_verdict(pqz_job(7), verdict_json(2, now() + 600, 0x7e));
        let (r, rpc) = outcomes(offchain(), vec![j], |_| {}).await;
        assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
        let pqz: Address = "0x000000000000000000000000000000005caa0f01"
            .parse()
            .unwrap();
        assert!(!rpc.lock().unwrap().code_asked.contains(&pqz));
    }

    /// A shield (`UAShield`) and a wrap-shield (`WrapShield`) job of the payer on the fake PQZ token.
    fn shield_jobs() -> Vec<Value> {
        let v = crate::typed::testkit::vectors();
        let mut out = vec![];
        for (id, name) in [(7, "UAShield"), (8, "WrapShield")] {
            let mut op = crate::typed::testkit::op_of(name, "pqz", &v).unwrap();
            op["token"] = json!(format!("{TOKEN:#x}"));
            op["validUntil"] = json!((now() + 600).to_string());
            let from = if name == "UAShield" {
                format!("{:#x}", payer().into_word())
            } else {
                format!("{:#x}", payer())
            };
            op["envelope"]["from"] = json!(from);
            op["envelope"]["validUntil"] = json!((now() + 600).to_string());
            let sentinel = json!(format!("0x{}", "11".repeat(65)));
            if name == "UAShield" {
                op["auth"]["signature"] = sentinel
            } else {
                op["signature"] = sentinel
            }
            let kind = if name == "UAShield" {
                "ua_metatx"
            } else {
                "metatx"
            };
            out.push(json!({"id": id, "kind": kind, "op": op}));
        }
        out
    }

    /// Spec §11.1 (C8): with `refuse_shield_when_unserved` on, a shield or wrap-shield into an `OFFCHAIN` token whose verifier
    /// is revoked (the endpoints serving) or whose endpoints none serves it (none answers, its probe refused, none configured;
    /// the verifier set) is refused `PQZ_VERIFIER_UNREACHABLE`, zero sends; the controls: the verifier set and an endpoint whose
    /// probe answers, a `PRECOMPILE` token.
    #[tokio::test]
    async fn shield_refused_when_unserved_and_enabled() {
        let (url, ver) = fake_verifier(answer_json(2, now() + 600, 0x7f)).await;
        let (refusing, r) =
            fake_verifier(json!({"error": "NOT_THIS_VERIFIER", "detail": "x"})).await;
        r.lock().unwrap().status = 422;
        let on = |urls: Vec<String>| {
            move |c: &mut ChainCfg| {
                endpoints(urls)(c);
                c.pqz_verifier.refuse_shield_when_unserved = true;
            }
        };
        let revoked = Evm {
            pqz_cfg: Some((1, B256::ZERO, 3)),
            ..offchain()
        };
        for (e, urls, why) in [
            (revoked, vec![url.clone()], "revoked"),
            (offchain(), vec![refusing.clone()], "probe refused"),
            (offchain(), vec![], "no endpoint"),
        ] {
            let (r, rpc) = outcomes(e, shield_jobs(), on(urls)).await;
            assert!(
                r.len() == 2
                    && r.iter()
                        .all(|x| x.0 == "dead" && x.1.starts_with("PQZ_VERIFIER_UNREACHABLE")),
                "{why}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty(), "{why}");
        }
        // Fable E N-2: a probe with a transport error (nothing listens) or a 5xx (recheck R-5) is no answer: back in the queue,
        // never `dead`
        let (busy, b) = fake_verifier(json!({"error": "upstream"})).await;
        b.lock().unwrap().status = 503;
        for urls in [
            vec![DEAD.to_string()],
            vec![refusing.clone(), DEAD.to_string()],
            vec![busy],
        ] {
            let (r, rpc) = outcomes(offchain(), shield_jobs(), on(urls)).await;
            assert!(
                r.len() == 2
                    && r.iter()
                        .all(|x| x.0 == "queued" && x.1.starts_with("PQZ_VERIFIER_PROBE_UNREAD")),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        let precompile = Evm {
            mtx_nonce: Some(0),
            pqz_cfg: Some((0, B256::ZERO, 0)),
            ..Default::default()
        };
        for (e, urls) in [
            (offchain(), vec![DEAD.to_string(), refusing, url.clone()]),
            (precompile, vec![]),
        ] {
            let (r, rpc) = outcomes(e, shield_jobs(), on(urls)).await;
            assert_eq!(
                states_of(&r),
                ["signed", "broadcast", "signed", "broadcast"],
                "{r:?}"
            );
            assert_eq!(rpc.lock().unwrap().sent.len(), 2);
        }
        let probe = ver.lock().unwrap().reqs.last().cloned().unwrap();
        assert_eq!(
            (probe["token"].as_str(), probe["chainId"].as_u64()),
            (Some(format!("{TOKEN:#x}").as_str()), Some(31337)),
            "the probe"
        );
    }

    /// The switch is off by default: a shield into a token whose verifier is revoked and that no endpoint serves is sent.
    #[tokio::test]
    async fn shield_sent_when_disabled() {
        let revoked = Evm {
            pqz_cfg: Some((1, B256::ZERO, 3)),
            ..offchain()
        };
        let (r, rpc) = outcomes(revoked, shield_jobs(), endpoints(vec![DEAD.into()])).await;
        assert_eq!(
            states_of(&r),
            ["signed", "broadcast", "signed", "broadcast"],
            "{r:?}"
        );
        assert_eq!(rpc.lock().unwrap().sent.len(), 2);
        assert!(!crate::config::PqzVerifierCfg::default().refuse_shield_when_unserved);
    }

    /// Review Focus 5 (spec 2026-11-19-registry-verify-only-kinds §5, N13): a registry-checked job (a derived subject) whose
    /// simulation passes only above the verify budget (the fallback path) is sent with its simulated limit (+20 %) up to the line's
    /// `txGasCap()`, never clamped to a verify budget, and never below the estimate; without the cap read, the lane's cap. A
    /// `UAVerifyGas` simulation waits `queued` (`UA_VERIFY_GAS`); a receipt that reverted with the check starved at the gas it was
    /// sent with (replayed at that limit) waits too; another revert stays `reverted`.
    #[tokio::test]
    async fn submit_gas_up_to_tx_cap() {
        const CAP: u64 = 1 << 24;
        let run = |estimate: u64, cap: Option<u64>| async move {
            let (r, rpc) = outcomes(
                Evm {
                    mtx_nonce: Some(0),
                    estimate: Some(estimate),
                    ..Default::default()
                },
                vec![ua_job(7, &ua_meta(7))],
                move |c| {
                    (c.max_gas_per_tx, c.ua_tx_gas_cap) = (64_000_000, cap);
                },
            )
            .await;
            assert_eq!(states_of(&r), ["signed", "broadcast"], "{r:?}");
            let g = rpc.lock().unwrap().gas[0];
            g
        };
        // the fallback: 6.5 M, far above a verify budget (0.25 M on the consumer path of `mldsa65`)
        assert_eq!(run(6_500_000, Some(CAP)).await, 7_800_000);
        assert_eq!(run(15_000_000, Some(CAP)).await, CAP, "up to txGasCap");
        assert_eq!(
            run(15_000_000, None).await,
            18_000_000,
            "control: no line read"
        );
        assert_eq!(
            run(17_000_000, Some(CAP)).await,
            17_000_000,
            "never below the estimate"
        );
        // a starved check in the simulation: queued by name, nothing sent
        let (r, rpc) = outcomes(
            Evm {
                mtx_nonce: Some(0),
                sim: Some("verify_gas"),
                ..Default::default()
            },
            vec![ua_job(7, &ua_meta(7))],
            |c| c.ua_tx_gas_cap = Some(CAP),
        )
        .await;
        assert!(
            r.len() == 1 && r[0].0 == "queued" && r[0].1.starts_with("UA_VERIFY_GAS: UAVerifyGas"),
            "{r:?}"
        );
        assert!(rpc.lock().unwrap().sent.is_empty());
        // the receipt reverted: replayed at the sent gas, `UAVerifyGas` waits; another revert is `reverted`
        for (sim, want) in [("verify_gas", "queued"), ("revert", "reverted")] {
            let (url, rpc) = fake_evm(Evm {
                mtx_nonce: Some(0),
                ..Default::default()
            })
            .await;
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![ua_job(7, &ua_meta(7))],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let mut s = lane_cfg(&url, external_pull, 1, InflightSet::default(), |c| {
                c.ua_tx_gas_cap = Some(CAP)
            })
            .await
            .unwrap();
            s.poll_outbox().await;
            assert_eq!(states(&o), ["signed", "broadcast"]);
            let h = rpc.lock().unwrap().sent[0].0;
            rpc.lock().unwrap().receipts.insert(h, false);
            rpc.lock().unwrap().sim = Some(sim);
            s.track().await;
            let r = o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(r["chain_state"].as_str(), Some(want), "{sim}: {r}");
            assert_eq!(
                want == "queued",
                r["error"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("UA_VERIFY_GAS: the receipt reverted at gas")),
                "{sim}: {r}"
            );
        }
    }

    /// NODE-JOB-0029 (CTR-UA-0065): a job whose check through a later generation reverts `UAKeyNotCached(ua)` waits `queued`, its
    /// reason naming the holding generation (`holderOf(ua)` through the line's newest generation) where the parts belong; unread,
    /// "the holding generation". A cache part the holding generation refuses (`UAKeyCache`) makes the registration `dead`
    /// `UA_KEY_NOT_CACHEABLE`, nothing sent.
    #[tokio::test]
    async fn nodejob29_target_holder() {
        let (g1, g2) = (Address::repeat_byte(0x61), Address::repeat_byte(0x62));
        for (holder, named) in [
            (
                Some(g1),
                format!(
                    "the parts belong in {g1:#x}, the generation that holds {:#x}",
                    B256::repeat_byte(0xab)
                ),
            ),
            (
                None,
                "the parts belong in the holding generation".to_string(),
            ),
        ] {
            let (r, rpc) = outcomes(
                Evm {
                    mtx_nonce: Some(0),
                    sim: Some("not_cached"),
                    holder,
                    ..Default::default()
                },
                vec![ua_job(7, &ua_meta(7))],
                move |c| c.ua_registries = vec![g1, g2],
            )
            .await;
            assert!(
                r.len() == 1
                    && r[0].0 == "queued"
                    && r[0].1.starts_with("UA_KEY_NOT_CACHED: UAKeyNotCached")
                    && r[0].1.contains(&named),
                "{r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
        let reg = Address::repeat_byte(0x5e);
        // sent before or not: no transaction of it can land without the cache
        for sent in [false, true] {
            let mut j = call_job(9, reg, mldsa65_register());
            j["sent"] = json!(sent);
            let (r, rpc) = outcomes(
                Evm {
                    mtx_nonce: Some(0),
                    estimate: Some(40_000_000),
                    ek: Some([false; 3]),
                    ek_uncacheable: true,
                    ..Default::default()
                },
                vec![j],
                move |c| {
                    c.ua_registries = vec![reg];
                    c.max_gas_per_tx = 64_000_000;
                },
            )
            .await;
            assert!(
                r.len() == 1
                    && r[0].0 == "dead"
                    && r[0]
                        .1
                        .starts_with("UA_KEY_NOT_CACHEABLE: part 0 refused: UAKeyCache"),
                "{sent}: {r:?}"
            );
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    const PW_FACTORY: Address = Address::repeat_byte(0xfa);
    const PW_UNDERLYING: [u8; 20] = [0x11; 20];
    /// One public wrap's stub reserve `R` (PWR-0013): the fake factory makes one wrap per `R` gas of a call's limit.
    const PW_R: u64 = 4_000_000;
    /// A lane cap that holds one creation, and one that holds the three under 2^24.
    const ONE: u64 = PW_R + PW_R / 2;
    const AMPLE: u64 = 64_000_000;

    /// A direct `createPublicWraps(PW_UNDERLYING, ZETHER)` job of the pull path, its op as PWR-0014 documents it.
    fn pw_job(id: i64) -> Value {
        let data = scaas_ua::factory::create_public_wraps_calldata(
            &PW_UNDERLYING,
            scaas_ua::factory::WrapKind::Zether,
        );
        call_job(id, PW_FACTORY, data)
    }

    /// PWR-0014's lane harness: a node store with the lane, a fake chain with `OpenFactory` at `PW_FACTORY`, and lanes started
    /// over them (`token_factory` the fake's factory, `relay_unsigned_public_wraps` on), each poll handing the jobs out again.
    struct PwLane {
        st: Store,
        rpc: Rpc,
        cfg: ChainCfg,
        signer: PrivateKeySigner,
        dir: std::path::PathBuf,
    }

    impl PwLane {
        async fn new(pw: FakePw, cap: u64, tweak: impl FnOnce(&mut ChainCfg, &mut Evm)) -> Self {
            use crate::store::{ConfigSet, LaneRow};
            let dir = std::env::temp_dir().join(format!(
                "scaas-pw-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let st = crate::store::create(
                &format!("sqlite://{}", dir.join("node.db").display()),
                "test",
            )
            .await
            .unwrap();
            let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
            let mut e = Evm {
                pw: Some(pw),
                ..Default::default()
            };
            let mut cfg = test_cfg("http://unused");
            tweak(&mut cfg, &mut e);
            let (url, rpc) = fake_evm(e).await;
            cfg.rpc_urls = vec![url];
            (cfg.max_gas_per_tx, cfg.token_factory) = (cap, Some(PW_FACTORY));
            cfg.params.insert(
                "relay_unsigned_public_wraps".into(),
                toml::Value::Boolean(true),
            );
            let lanes = vec![LaneRow {
                chain_key: cfg.chain_key(),
                label: format!("{:#x}", signer.address()),
                account_index: 0,
                journal_max: None,
            }];
            let set = ConfigSet {
                chains: vec![cfg.chain_row()],
                lanes,
                ..Default::default()
            };
            crate::store::bootstrap(st.as_ref(), &set, 1).await.unwrap();
            Self {
                st,
                rpc,
                cfg,
                signer,
                dir,
            }
        }

        /// A lane (a start, or a restart over the same store and chain) and its pull path handing out `jobs`.
        async fn start(&self, jobs: Vec<Value>) -> (Submitter, Shared) {
            self.start_cfg(self.cfg.clone(), jobs).await
        }

        /// [`PwLane::start`] with another chain config (a restart after an operator's change).
        async fn start_cfg(&self, cfg: ChainCfg, jobs: Vec<Value>) -> (Submitter, Shared) {
            let (external_pull, o) = fake_external_pull(Fake {
                jobs,
                tokens: toks(),
                repeat: true,
                ..Default::default()
            })
            .await;
            let s = Submitter::start_with(
                crate::chain::tests::pinned_chain(&cfg, self.signer.clone()).unwrap(),
                external_pull,
                cfg,
                "t#1".into(),
                InflightSet::default(),
                Some((self.st.clone(), format!("{:#x}", self.signer.address()))),
            )
            .await
            .unwrap();
            (s, o)
        }

        fn pw<T>(&self, f: impl FnOnce(&mut FakePw) -> T) -> T {
            f(self.rpc.lock().unwrap().pw.as_mut().unwrap())
        }

        /// The last send lands (`ok`: its status), the lane's count past its nonce; its hash.
        fn land(&self, ok: bool) -> B256 {
            let mut e = self.rpc.lock().unwrap();
            let h = e.sent.last().unwrap().0;
            e.receipts.insert(h, ok);
            e.count += 1;
            h
        }

        /// The fake's three addresses of the kind, as a result names them.
        fn three(&self) -> String {
            self.pw(|f| format!("d0 {}, d2 {}, d6 {}", f.at(0), f.at(1), f.at(2)))
        }
    }

    impl Drop for PwLane {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Every report of a public-wraps job: `(state, error)`, each an edge from `leased` of the node's table
    /// (`tests/api/transitions.json`; the job is claimed for each pass) and never a send's state (`signed`, `broadcast`, `mined`,
    /// `reverted`): those are its send rows'.
    fn pw_reports(o: &Shared) -> Vec<(String, String)> {
        let r: Vec<(String, String)> = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| {
                let e = r["error"].as_str().unwrap_or_default();
                (
                    r["chain_state"].as_str().unwrap().to_string(),
                    e.to_string(),
                )
            })
            .collect();
        for (st, e) in &r {
            let to = State::try_from(st.clone()).unwrap();
            assert!(
                crate::store::allowed(State::Leased, to)
                    && matches!(to, State::Queued | State::Consumed | State::Dead),
                "{st}: {e}"
            );
        }
        r
    }

    /// The last report of a public-wraps job.
    fn pw_last(o: &Shared) -> (String, String) {
        pw_reports(o).pop().unwrap()
    }

    /// PWR-0014 (public wraps plan A7, Codex review A-1): `publicWraps`' answer decodes as the vector's `answer` column through the
    /// lane's address check and the simulated return as its `returned` column (both by `ua-rs`), and each decoder refuses the
    /// other's length; the same answer read against another factory is `PUBLIC_WRAP_ADDRESS_MISMATCH`.
    #[test]
    fn public_wraps_answers_decode_by_their_vector_columns() {
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/factory/public_wraps.json"
        ))
        .unwrap();
        let bytes = |c: &Value| alloy::hex::decode(&c["bytes"].as_str().unwrap()[2..]).unwrap();
        let addr = |c: &Value| c.as_str().unwrap().parse::<Address>().unwrap();
        let (a, r) = (&v["answer"], &v["returned"]);
        let (f, u) = (addr(&a["factory"]), addr(&a["underlying"]).0 .0);
        let pw = public_wraps_checked(f, &u, &bytes(a)).unwrap();
        for (k, got) in [
            ("zether_d0", pw.zether.d0),
            ("zether_d2", pw.zether.d2),
            ("zether_d6", pw.zether.d6),
            ("pqz_d0", pw.pqz.d0),
            ("pqz_d2", pw.pqz.d2),
            ("pqz_d6", pw.pqz.d6),
        ] {
            assert_eq!(Address::from(got), addr(&a["places"][k]), "{k}");
        }
        let c = scaas_ua::factory::decode_created_public_wraps(&bytes(r)).unwrap();
        for (k, got) in [("d0", c.d0), ("d2", c.d2), ("d6", c.d6)] {
            assert_eq!(Address::from(got), addr(&r["places"][k]), "{k}");
        }
        assert!(
            public_wraps_checked(f, &u, &bytes(r)).is_err(),
            "three words are no answer"
        );
        assert!(
            scaas_ua::factory::decode_created_public_wraps(&bytes(a)).is_err(),
            "six words are no return"
        );
        let e = public_wraps_checked(Address::repeat_byte(1), &u, &bytes(a)).unwrap_err();
        assert!(e.starts_with(PUBLIC_WRAP_ADDRESS_MISMATCH), "{e}");
    }

    /// PWR-0014 steps 1 and 2, nothing sent: a pre-read answering an address that is not PWR-0004's leaves the job `queued`
    /// `PUBLIC_WRAP_ADDRESS_MISMATCH`, nothing simulated; an underlying of 2 decimals whose two wraps exist ends `consumed`
    /// (the simulation reverts `PublicWrapsComplete`); two heads (the first read three zeros, another sender completes the wraps
    /// before the simulation): `consumed` with the second read's three addresses, not zeros; a second read answered one block
    /// behind is not taken (it is on the simulation's endpoint and block); a lane cap under one reserve: `dead`
    /// `PublicWrapGasLow`, simulated once at that cap.
    #[tokio::test]
    async fn a_public_wraps_job_reads_checks_and_simulates_before_any_send() {
        let l = PwLane::new(
            FakePw {
                wrong: true,
                ..FakePw::new(PW_R)
            },
            AMPLE,
            |_, _| {},
        )
        .await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAP_ADDRESS_MISMATCH),
            "{st}: {e}"
        );
        assert_eq!(
            l.pw(|f| (f.sims.len(), f.sends)),
            (0, 0),
            "nothing simulated or sent"
        );
        let decimals2 = FakePw {
            possible: [true, true, false],
            made: [true, true, false],
            ..FakePw::new(PW_R)
        };
        let l = PwLane::new(decimals2, AMPLE, |_, _| {}).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let two = l.pw(|f| format!("d0 {}, d2 {}, d6 {}", f.at(0), f.at(1), Address::ZERO));
        let (st, e) = pw_last(&o);
        assert!(st == "consumed" && e.contains(&two), "{st}: {e}");
        assert_eq!(l.pw(|f| f.sends), 0);
        for (name, pw) in [
            (
                "two heads",
                FakePw {
                    another_after: Some(1),
                    ..FakePw::new(PW_R)
                },
            ),
            (
                "a node behind",
                FakePw {
                    behind: true,
                    made: [true; 3],
                    ..FakePw::new(PW_R)
                },
            ),
        ] {
            let l = PwLane::new(pw, AMPLE, |_, _| {}).await;
            let (mut s, o) = l.start(vec![pw_job(7)]).await;
            s.poll_outbox().await;
            let (st, e) = pw_last(&o);
            assert!(
                st == "consumed" && e.contains(&l.three()),
                "{name}: {st}: {e}"
            );
            assert_eq!(l.pw(|f| f.sends), 0, "{name}");
        }
        let l = PwLane::new(FakePw::new(PW_R), PW_R - 1, |_, _| {}).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "dead" && e.starts_with("PublicWrapGasLow"),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| (f.sims.clone(), f.sends)), (vec![PW_R - 1], 0));
    }

    /// PWR-0013 / PWR-0014 step 2 (M40): with an ample cap and the stub reserve `R`, the job makes the three in one send, simulated
    /// and sent at the direct-send limit, 2^24 (an `eth_estimateGas` limit makes one per send: the estimate here is one
    /// creation); `queued` under `PUBLIC_WRAPS_PENDING` while the send is in flight, then `consumed` with the three and its hash.
    /// The chain's `tx_gas_cap` (the registry line's `txGasCap()`) below 2^24 is the limit: two in one send at `2R + 1`.
    #[tokio::test]
    async fn a_public_wraps_job_makes_the_three_in_one_send_at_the_direct_send_limit() {
        let one = |_: &mut ChainCfg, e: &mut Evm| e.estimate = Some(PW_R + 1);
        let l = PwLane::new(FakePw::new(PW_R), AMPLE, one).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(
            l.pw(|f| (f.sims.clone(), f.sends, f.made)),
            (vec![guard::MAX_TX_GAS], 1, [true; 3])
        );
        assert_eq!(
            l.rpc.lock().unwrap().gas,
            [guard::MAX_TX_GAS],
            "sent at the direct-send limit"
        );
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING),
            "{st}: {e}"
        );
        s.poll_outbox().await;
        assert_eq!(
            l.pw(|f| f.sends),
            1,
            "nothing more while the send is in flight"
        );
        let h = l.land(true);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "consumed" && e.contains(&l.three()) && e.contains(&format!("{h:#x}")),
            "{st}: {e}"
        );
        let capped = |c: &mut ChainCfg, e: &mut Evm| {
            c.ua_tx_gas_cap = Some(2 * PW_R + 1);
            e.estimate = Some(PW_R + 1);
        };
        let l = PwLane::new(FakePw::new(PW_R), AMPLE, capped).await;
        let (mut s, _) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(
            l.pw(|f| (f.sims.clone(), f.made)),
            (vec![2 * PW_R + 1], [true, true, false])
        );
    }

    /// PWR-0014 steps 3 and 4: a lane cap that holds one creation makes three sends, the job `queued` under
    /// `PUBLIC_WRAPS_PENDING` between them and never `mined` at a receipt (its reports are edges from `leased` of the table), then
    /// `consumed` with the three. A restart after the first receipt reads one send from the store and makes two more; a restart
    /// with the third send in flight leaves the job `queued` under `PUBLIC_WRAPS_PENDING`, not `dead`, until its receipt. A job
    /// whose three sends left something to create (one made nothing) ends `dead` after a restart, with no fourth send.
    #[tokio::test]
    async fn a_public_wraps_job_makes_three_sends_across_restarts() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| (f.sends, f.made)), (1, [true, false, false]));
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1, "the send in flight");
        let h1 = l.land(true);
        s.track().await;
        drop(s);
        let (mut s, o2) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(
            l.pw(|f| f.sends),
            2,
            "one send read from the store, a second made"
        );
        let h2 = l.land(true);
        s.track().await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| (f.sends, f.made)), (3, [true; 3]));
        drop(s);
        // the third in the mempool at the restart (pending 3, latest 2)
        let h3 = l.rpc.lock().unwrap().sent.last().unwrap().0;
        (l.rpc.lock().unwrap().count, l.rpc.lock().unwrap().latest) = (3, Some(2));
        let (mut s, o3) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o3);
        assert!(
            st == "queued"
                && e.starts_with(PUBLIC_WRAPS_PENDING)
                && e.contains(&format!("{h3:#x} in flight")),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| f.sends), 3);
        l.rpc.lock().unwrap().receipts.insert(h3, true);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o3);
        assert!(st == "consumed" && e.contains(&l.three()), "{st}: {e}");
        for h in [h1, h2, h3] {
            assert!(e.contains(&format!("{h:#x}")), "{e}");
        }
        for o in [&o, &o2] {
            assert!(pw_reports(o)
                .iter()
                .all(|(st, e)| st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING)));
        }
        // three sends, one of them made nothing: a restart makes no fourth
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, _) = l.start(vec![pw_job(7)]).await;
        for dud in [false, true, false] {
            l.pw(|f| f.dud = dud);
            s.poll_outbox().await;
            l.land(true);
            s.track().await;
        }
        assert_eq!(l.pw(|f| (f.sends, f.made)), (3, [true, true, false]));
        drop(s);
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(st == "dead" && e.starts_with("3 sends made"), "{st}: {e}");
        assert_eq!(l.pw(|f| f.sends), 3, "no fourth send");
    }

    /// PWR-0014 step 4: a job whose `validUntil` passes with a send in flight is `queued` under `PUBLIC_WRAPS_PENDING`, not
    /// `dead`, until that send's receipt; then `consumed` if the send completed the wraps, else `dead` `SEND_WINDOW_CLOSED`
    /// with the send's hash.
    #[tokio::test]
    async fn a_public_wraps_job_past_its_deadline_waits_for_its_send() {
        for (cap, done) in [(AMPLE, true), (ONE, false)] {
            let l = PwLane::new(FakePw::new(PW_R), cap, |_, _| {}).await;
            let (mut s, o) = l.start(vec![pw_job(7)]).await;
            s.poll_outbox().await;
            assert_eq!(l.pw(|f| f.sends), 1);
            CLOCK.with(|c| c.set(Some(now() + 3_600)));
            s.poll_outbox().await;
            let (st, e) = pw_last(&o);
            assert!(
                st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING),
                "{cap}: {st}: {e}"
            );
            let h = l.land(true);
            s.track().await;
            s.poll_outbox().await;
            CLOCK.with(|c| c.set(None));
            let (st, e) = pw_last(&o);
            match done {
                true => assert!(st == "consumed" && e.contains(&l.three()), "{st}: {e}"),
                false => assert!(
                    st == "dead"
                        && e.starts_with(guard::SEND_WINDOW_CLOSED)
                        && e.contains(&format!("{h:#x}")),
                    "{st}: {e}"
                ),
            }
            assert_eq!(l.pw(|f| f.sends), 1);
        }
    }

    /// PWR-0014 steps 2 and 3 after a send: a simulated `VersionNotYetUsable` (a newer release's notice opening) ends the job
    /// `dead` with that error and the send's hash; a send that lost a race (another sender made the wraps first, the receipt
    /// reverted) ends `consumed`; a send that reverted for another reason is not sent again: `dead` by name, one send.
    #[tokio::test]
    async fn a_public_wraps_job_ends_by_the_simulation_after_its_send() {
        use alloy::sol_types::SolError;
        let later = crate::abi::IOpenFactoryPublicWraps::VersionNotYetUsable {
            kind: 3,
            version: 2,
            usableFrom: 99,
        }
        .abi_encode();
        let l = PwLane::new(
            FakePw {
                refuse: Some((1, later)),
                ..FakePw::new(PW_R)
            },
            ONE,
            |_, _| {},
        )
        .await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let h = l.land(true);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "dead" && e.starts_with("VersionNotYetUsable") && e.contains(&format!("{h:#x}")),
            "{st}: {e}"
        );
        let l = PwLane::new(
            FakePw {
                race: true,
                ..FakePw::new(PW_R)
            },
            ONE,
            |_, _| {},
        )
        .await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        l.land(false);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "consumed" && e.contains(&l.three()),
            "the race lost: {st}: {e}"
        );
        let l = PwLane::new(
            FakePw {
                dud: true,
                ..FakePw::new(PW_R)
            },
            ONE,
            |_, _| {},
        )
        .await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let h = l.land(false);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "dead" && e.starts_with(&format!("send {h:#x} reverted")),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| f.sends), 1, "not sent again");
    }

    /// PWR-0014 step 3: one send in flight per `(chain, underlying, wrapKind)`: a second job of the same underlying and kind waits
    /// `queued` under `PUBLIC_WRAPS_PENDING` while the first job's send is in flight; one send.
    #[tokio::test]
    async fn one_public_wraps_send_in_flight_per_underlying_and_kind() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, o) = l.start(vec![pw_job(7), pw_job(8)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1);
        let r = o.lock().unwrap().reports.clone();
        let second = r.iter().find(|r| r["job_id"] == 8).unwrap();
        let e = second["error"].as_str().unwrap();
        assert!(
            second["chain_state"] == "queued"
                && e.starts_with(PUBLIC_WRAPS_PENDING)
                && e.contains("another job"),
            "{e}"
        );
        pw_reports(&o);
        // review B-4: the second job waits before any read or simulation of its own
        assert_eq!(l.pw(|f| f.sims.len()), 1, "one simulation, the first job's");
    }

    /// Review B-2 (Codex G-2; AGENTS.md "never report `dead` while a transaction may still land", PWR-0014 step 4): a job
    /// whose send is in flight, the node restarted with `relay_unsigned_public_wraps` off, waits `queued` under
    /// `PUBLIC_WRAPS_PENDING`, not `dead` by the guard's refusal; once the send settled the refusal is reported (the control).
    #[tokio::test]
    async fn a_guard_refusal_waits_for_a_live_public_wraps_send() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, _) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1);
        drop(s);
        let mut off = l.cfg.clone();
        off.params.insert(
            "relay_unsigned_public_wraps".into(),
            toml::Value::Boolean(false),
        );
        let (mut s, o) = l.start_cfg(off, vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING),
            "{st}: {e}"
        );
        l.land(true);
        s.track().await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "dead" && !e.starts_with(PUBLIC_WRAPS_PENDING),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| f.sends), 1);
    }

    /// Review R1-4 (PWR-0014 step 4): a guard refusal of a job whose send rows cannot be read (the store's job table gone)
    /// is an uncounted put-back under `PUBLIC_WRAPS_PENDING`, never `dead` and never a counted attempt: a send may be live.
    #[tokio::test]
    async fn a_guard_refusal_with_unread_send_rows_waits_uncounted() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, _) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1);
        drop(s);
        let mut off = l.cfg.clone();
        off.params.insert(
            "relay_unsigned_public_wraps".into(),
            toml::Value::Boolean(false),
        );
        let (mut s, o) = l.start_cfg(off, vec![pw_job(7)]).await;
        let db =
            sqlx::SqlitePool::connect(&format!("sqlite://{}", l.dir.join("node.db").display()))
                .await
                .unwrap();
        sqlx::query("ALTER TABLE job RENAME TO job_gone")
            .execute(&db)
            .await
            .unwrap();
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING) && e.contains("send rows unread"),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| f.sends), 1);
    }

    /// Review R2-2 (PWR-0014 step 4): the lane's own read of the send rows (the flag on, past the guard) failing, the store's
    /// job table gone, is an uncounted put-back under `PUBLIC_WRAPS_PENDING`, never `dead` and never a counted attempt;
    /// nothing sent.
    #[tokio::test]
    async fn the_lane_with_unread_send_rows_waits_uncounted() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        let db =
            sqlx::SqlitePool::connect(&format!("sqlite://{}", l.dir.join("node.db").display()))
                .await
                .unwrap();
        sqlx::query("ALTER TABLE job RENAME TO job_gone")
            .execute(&db)
            .await
            .unwrap();
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING) && e.contains("send rows unread"),
            "{st}: {e}"
        );
        assert_eq!(l.pw(|f| f.sends), 0);
    }

    /// Review Codex G-3 (PWR-0014 step 3, one send in flight per `(chain, underlying, wrapKind)`): a journaled send at or above
    /// the endpoint's pending nonce at a restart (the original may still land beside the gap-fill) keeps its call key: another
    /// job of the same underlying and kind waits, no second send.
    #[tokio::test]
    async fn a_recovered_send_above_the_pending_nonce_keeps_its_call_key() {
        let l = PwLane::new(FakePw::new(PW_R), ONE, |_, _| {}).await;
        let (mut s, _) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1);
        drop(s);
        // the endpoint lost the send: its pending nonce is the send's own
        let (mut s, o) = l.start(vec![pw_job(8)]).await;
        s.poll_outbox().await;
        assert_eq!(l.pw(|f| f.sends), 1, "no second send");
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && e.starts_with(PUBLIC_WRAPS_PENDING) && e.contains("another job"),
            "{st}: {e}"
        );
    }

    /// Review B-6 (PWR-0014 step 1's rule for one endpoint's wrong answer): a simulation that succeeds with a return that is
    /// not three address words puts the job back, never `dead`; nothing sent.
    #[tokio::test]
    async fn a_malformed_simulated_return_puts_the_job_back() {
        let l = PwLane::new(
            FakePw {
                malformed: true,
                ..FakePw::new(PW_R)
            },
            AMPLE,
            |_, _| {},
        )
        .await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(st == "queued", "{st}: {e}");
        assert_eq!(l.pw(|f| f.sends), 0);
    }

    /// Review B-4: a send the lane did not make (no fee read: nothing signed) puts the job back counted, not under
    /// `PUBLIC_WRAPS_PENDING` (an outage ends at the attempt cap); review G-3 (Fable): a put-back reason that is not the lane's
    /// own wait never carries the uncounted prefix.
    #[tokio::test]
    async fn a_send_not_made_counts_an_attempt() {
        let down = |_: &mut ChainCfg, e: &mut Evm| e.fees_down = true;
        let l = PwLane::new(FakePw::new(PW_R), AMPLE, down).await;
        let (mut s, o) = l.start(vec![pw_job(7)]).await;
        s.poll_outbox().await;
        let (st, e) = pw_last(&o);
        assert!(
            st == "queued" && !e.starts_with(PUBLIC_WRAPS_PENDING),
            "{st}: {e}"
        );
        let r = put_back_reason(format!("{PUBLIC_WRAPS_PENDING}: an endpoint's text"));
        assert!(!r.starts_with(PUBLIC_WRAPS_PENDING), "{r}");
        assert_eq!(
            put_back_reason("simulate: x".into()),
            "simulate: x",
            "control"
        );
    }

    // ------------------------------------------------------------------ the durable EVM door (NODE-GW-0011)

    /// The own queue of the fake chain on a store of its own, for lanes of key 1: what survives a restart.
    struct Door {
        st: crate::store::Store,
        db: String,
        url: String,
        rpc: Rpc,
    }

    /// A transfer of the payer under `batch`, signed, its deadline `until`.
    fn transfer(batch: u64, until: u64) -> Value {
        let mut j = job(1);
        j["m"]["batch"] = json!(batch.to_string());
        j["m"]["validUntil"] = json!(until.to_string());
        resign(j)
    }

    impl Door {
        fn label() -> String {
            let k = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
            format!("{:#x}", k.address())
        }

        async fn new(e: Evm) -> Self {
            let (url, rpc) = fake_evm(e).await;
            let label = Self::label();
            let own = crate::external_pull::tests::own_store_at("evm:31337", "evm", &label);
            let (st, db) = own.await;
            Self { st, db, url, rpc }
        }

        fn queue(&self) -> crate::external_pull::OwnQueue {
            crate::external_pull::OwnQueue {
                store: self.st.clone(),
                chain_key: "evm:31337".into(),
                labels: [("t#1".to_string(), Self::label())].into(),
                mem: Default::default(),
            }
        }

        /// A lane started on what the store and the chain hold, and its pull path handing out `jobs`.
        async fn lane_of(
            &self,
            jobs: Vec<Value>,
            set: InflightSet,
            tweak: impl FnOnce(&mut ChainCfg),
        ) -> (Submitter, Shared) {
            let (pull, o) = fake_external_pull(Fake {
                jobs,
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let pull = pull.with_queue(self.queue());
            (lane_cfg(&self.url, pull, 1, set, tweak).await.unwrap(), o)
        }

        async fn lane(&self) -> Submitter {
            self.lane_of(vec![], Default::default(), |_| {}).await.0
        }

        /// The row the door writes of `j`; its deadline is `until`, which may have passed.
        async fn put(&self, j: &Value, until: u64) -> i64 {
            self.put_hinted(j, until, None).await
        }

        async fn put_hinted(&self, j: &Value, until: u64, hint: Option<String>) -> i64 {
            let job: Job = serde_json::from_value(j.clone()).unwrap();
            let work = work_from_job(&job, None).ok();
            let digest = work.and_then(|w| w.typed?.digest_on(31337, B256::from(U256::from(UID))));
            let mut p = match j.get("op") {
                Some(op) => op.clone(),
                None => j.clone(),
            };
            for k in ["id", "kind", "digest"] {
                p.as_object_mut().unwrap().remove(k);
            }
            let (payload, kind) = (p.to_string().into_bytes(), j["kind"].as_str().unwrap());
            let hash = alloy::primitives::keccak256(&payload);
            let new = crate::store::NewJob {
                namespace: crate::external_pull::GATEWAY_NAMESPACE.into(),
                origin: crate::store::Origin {
                    scope: "gateway".into(),
                    producer: "gateway".into(),
                    key: format!("{hash:#x}"),
                    generation: 0,
                },
                client_ref: None,
                chain_key: "evm:31337".into(),
                kind: kind.into(),
                digest: (kind != "call").then(|| digest.unwrap_or(hash).0),
                payload,
                payload_hash: hash.0,
                valid_until: until as i64,
                valid_until_block: None,
                lane_hint: hint,
                bus_scope: "restricted".into(),
                private_window_secs: 0,
            };
            let at = crate::store::now_ms().min(1_000 * (until as i64 - 1));
            match self.st.accept(&new, at).await.unwrap() {
                crate::store::Accept::Created(r) => r.uid,
                a => panic!("{a:?}"),
            }
        }

        async fn row(&self, uid: i64) -> crate::store::JobRow {
            self.st.job(uid).await.unwrap().unwrap()
        }

        async fn state(&self, uid: i64) -> String {
            self.row(uid).await.state.as_str().into()
        }

        async fn why(&self, uid: i64) -> String {
            self.row(uid).await.last_error.unwrap_or_default()
        }

        /// The states row `uid` went through.
        async fn path(&self, uid: i64) -> Vec<String> {
            use sqlx::Connection;
            let mut c = sqlx::SqliteConnection::connect(&self.db).await.unwrap();
            sqlx::query_scalar("SELECT state FROM job_event WHERE job_uid = ? ORDER BY seq")
                .bind(uid)
                .fetch_all(&mut c)
                .await
                .unwrap()
        }

        /// The hashes kept at `nonce`, by kind.
        async fn kept(&self, nonce: i64) -> Vec<(String, B256)> {
            let l = Self::label();
            let rows = self.st.nonce_txs("evm:31337", &l, nonce).await.unwrap();
            rows.into_iter()
                .map(|t| (t.kind, t.tx_hash.parse().unwrap()))
                .collect()
        }

        fn chain<T>(&self, f: impl FnOnce(&mut Evm) -> T) -> T {
            f(&mut self.rpc.lock().unwrap())
        }

        fn hashes(&self) -> Vec<B256> {
            self.chain(|e| e.sent.iter().map(|s| s.0).collect())
        }
    }

    fn unspent() -> Evm {
        Evm {
            mtx_nonce: Some(0),
            ..Default::default()
        }
    }

    /// Row -> lease -> the hash kept -> the send, by the store alone; a stop before the broadcast loses no item; no send when the
    /// store does not take the `signed` row.
    #[tokio::test]
    async fn evm_door_item_survives_a_restart_and_is_journaled_before_its_send() {
        let d = Door::new(unspent()).await;
        let uid = d.put(&transfer(1, now() + 600), now() + 600).await;
        drop(d.lane().await); // stopped before its first round
        assert_eq!(d.state(uid).await, "queued");
        let mut s = d.lane().await;
        let block = "CREATE TRIGGER t BEFORE INSERT ON pool_nonce_tx BEGIN SELECT RAISE(ABORT, 'full'); END";
        crate::external_pull::tests::sql(&d.db, block).await;
        s.round().await;
        assert!(d.hashes().is_empty(), "no row, no send");
        crate::external_pull::tests::sql(&d.db, "DROP TRIGGER t").await;
        let mut s = d.lane().await;
        s.poll_outbox().await;
        let sent = d.hashes();
        assert_eq!((sent.len(), d.state(uid).await.as_str()), (1, "broadcast"));
        assert_eq!(d.kept(0).await, [("operation".to_string(), sent[0])]);
        let row = d.row(uid).await;
        assert_eq!((row.outer_nonce, row.attempt_count), (Some(0), 1));
        d.chain(|e| {
            e.receipts.insert(sent[0], true);
            e.count = 1;
        });
        s.round().await;
        assert_eq!(d.state(uid).await, "mined");
        assert!(d.kept(0).await.is_empty(), "the nonce is settled");
    }

    /// The offer: a row hinted to another lane is not offered; its own lane's is.
    #[tokio::test]
    async fn row_hinted_to_another_lane_is_not_offered() {
        let d = Door::new(unspent()).await;
        let until = now() + 600;
        let other = format!("{:#x}", Address::repeat_byte(0xbb));
        let far = d
            .put_hinted(&transfer(1, until), until, Some(other.clone()))
            .await;
        let own = d
            .put_hinted(&transfer(2, until), until, Some(Door::label()))
            .await;
        let gone = d
            .put_hinted(&transfer(3, now() - 9), now() - 9, Some(other))
            .await;
        let mut s = d.lane().await;
        s.round().await;
        assert_eq!(
            (d.state(far).await, d.state(own).await),
            ("queued".into(), "broadcast".into())
        );
        assert_eq!(d.state(gone).await, "queued", "its end is its lane's too");
    }

    /// The order: a window of rows put back under a refusal that waits, one more inserted after: the window's rows are offered once
    /// more, then the new row is leased. The put-backs count no attempt.
    #[tokio::test]
    async fn ten_waiting_rows_do_not_hold_the_window() {
        // a freeze goes straight back; a simulation without an answer is held out of the window
        let d = Door::new(Evm {
            sim: Some("frozen"),
            ..unspent()
        })
        .await;
        let until = now() + 600;
        let mut waiting = vec![];
        for b in 1..=WINDOW as u64 {
            waiting.push(d.put(&transfer(b, until), until).await);
        }
        let mut s = d.lane().await;
        s.round().await;
        for uid in &waiting {
            assert_eq!(d.state(*uid).await, "queued", "{}", d.why(*uid).await);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let fresh = d.put(&transfer(99, until), until).await;
        s.round().await;
        assert!(
            d.path(fresh).await.iter().all(|x| x != "leased"),
            "behind the ten"
        );
        s.round().await;
        assert!(
            d.path(fresh).await.contains(&"leased".to_string()),
            "in the round after next"
        );
        assert_eq!(d.row(waiting[0]).await.attempt_count, 0);
    }

    /// Held rows take none of a poll's places in the node's own queue, however many: the fifty-first job goes on behind fifty. On the pull
    /// path they do (`PULL_MAX`), for its source hands out no more than fifty rows.
    #[tokio::test]
    async fn fifty_held_rows_do_not_stop_the_next() {
        let d = Door::new(unspent()).await;
        let until = now() + 600;
        let mut s = d.lane().await;
        let mut held = vec![];
        for b in 1..=50 {
            let uid = d.put(&transfer(b, until), until).await;
            s.external_pull.hold(-uid, now() + 60);
            held.push(uid);
        }
        let fresh = d.put(&transfer(99, until), until).await;
        s.round().await;
        assert_eq!(d.state(fresh).await, "broadcast");
        for uid in held {
            assert_eq!(d.state(uid).await, "queued");
        }
    }

    /// NODE-LANE-0009: a row of many orders past its deadline, never leased, has no reading: unknown, never `dead`.
    #[tokio::test]
    async fn an_expired_row_of_many_orders_is_unknown() {
        let d = Door::new(unspent()).await;
        let settle = crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] };
        let mut j = call_job(7, Address::repeat_byte(0x4d), settle.abi_encode());
        let until = now() - 9;
        j["op"]["validUntil"] = json!(until.to_string());
        let uid = d.put(&j, until).await;
        d.lane().await.round().await;
        let why = d.why(uid).await;
        assert_eq!(d.state(uid).await, "consumed", "{why}");
        assert!(
            why.starts_with("unknown: ") && why.contains(crate::adapter::NO_NONCE),
            "{why}"
        );
    }

    /// A row whose digest is in flight on another path is skipped before the claim, with no write, and the lane reads past it: a
    /// window of such rows does not hide the row behind them.
    #[tokio::test]
    async fn row_with_its_digest_in_flight_is_skipped_and_read_past() {
        let d = Door::new(unspent()).await;
        let (until, set) = (now() + 600, InflightSet::default());
        let (mut held, mut uids) = (vec![], vec![]);
        for b in 1..=u64::from(WINDOW) + 1 {
            let j = transfer(b, until);
            let uid = d.put(&j, until).await;
            let digest = B256::from_slice(d.row(uid).await.digest.as_ref().unwrap());
            held.push(set.try_acquire(digest).unwrap());
            uids.push(uid);
        }
        let free = d.put(&transfer(99, until), until).await;
        let (mut s, _) = d.lane_of(vec![], set, |_| {}).await;
        s.round().await;
        assert_eq!(d.state(free).await, "broadcast");
        for uid in &uids {
            let row = d.row(*uid).await;
            assert_eq!((row.state.as_str(), row.last_error), ("queued", None));
        }
        assert!(
            !d.path(uids[0]).await.contains(&"leased".to_string()),
            "no lease"
        );
        drop(held);
        s.round().await;
        assert_eq!(d.state(uids[0]).await, "broadcast", "the control");
    }

    /// One digest, a door row and a pulled job: sent once; the row waits in `queued` with no write while the job is in flight.
    #[tokio::test]
    async fn evm_door_digest_live_once_across_door_and_pull() {
        let d = Door::new(unspent()).await;
        let until = now() + 600;
        let j = transfer(1, until);
        let uid = d.put(&j, until).await;
        let mut pulled = j.clone();
        pulled["id"] = json!(7);
        let once = |c: &mut ChainCfg| c.stuck_after_secs = 600; // no replacement
        let (mut s, o) = d.lane_of(vec![pulled], Default::default(), once).await;
        s.round().await;
        s.round().await;
        assert_eq!(d.hashes().len(), 1, "one transaction");
        let one = (states(&o).last().cloned(), d.state(uid).await);
        assert!(
            one == (Some("broadcast".into()), "queued".into()) || one.1 == "broadcast",
            "{one:?}"
        );
    }

    /// "A row never leased still ends": expired rows are judged on the latest block, through a lease, whatever the breaker: spent
    /// `consumed`; unspent past the signed deadline "expired before submit", not past it `SEND_WINDOW_CLOSED` naming it; no read, no
    /// write and the row held. Nothing is sent.
    #[tokio::test]
    async fn expired_row_never_leased_ends_dead_or_consumed() {
        let t = now() - 60;
        for (nonce, head, deaf, want, why) in [
            (0, t + 1, false, "dead", guard::EXPIRED),
            (0, t, false, "dead", guard::SEND_WINDOW_CLOSED),
            (1, t + 1, false, "consumed", ""),
            (1, t, false, "consumed", ""),
            (0, t + 1, true, "queued", ""),
        ] {
            let d = Door::new(Evm {
                mtx_nonce: Some(nonce),
                head_time: Some(head),
                no_pinned_reads: deaf,
                ..Default::default()
            })
            .await;
            let uid = d.put(&transfer(1, t), t).await;
            let budget = |c: &mut ChainCfg| c.breaker.gas_budget_per_hour = Some(1);
            let (mut s, _) = d.lane_of(vec![], Default::default(), budget).await;
            s.breaker().lock().unwrap().spend(now(), 9);
            s.round().await;
            let end = d.why(uid).await;
            assert_eq!(d.state(uid).await, want, "{end}");
            assert!(end.starts_with(why), "{end}");
            assert!(d.hashes().is_empty());
            let path = d.path(uid).await;
            if deaf {
                assert!(!path.contains(&"leased".to_string()), "no write: {path:?}");
                assert!(s.external_pull.held_until(-uid).is_some(), "held");
            } else {
                assert_eq!(path[path.len() - 2..], ["leased", want], "through a lease");
            }
            if why == guard::SEND_WINDOW_CLOSED {
                assert!(end.contains(&format!("the deadline {t}")), "{end}");
            }
        }
        // a row this node refuses by a rule of its own reads its nonce too
        for (nonce, want) in [(1, "consumed"), (0, "dead")] {
            let d = Door::new(Evm {
                mtx_nonce: Some(nonce),
                head_time: Some(t + 1),
                ..Default::default()
            })
            .await;
            let mut j = transfer(1, t);
            j["payee_fee"] = json!("1");
            let uid = d.put(&j, t).await;
            d.lane().await.round().await;
            assert_eq!(d.state(uid).await, want, "{}", d.why(uid).await);
        }
    }

    /// The step's window: rows that stay unreadable do not hold it: a row behind a window of them ends within two rounds; one whose nonce
    /// cannot be told ends as unknown with no read.
    #[tokio::test]
    async fn unreadable_expired_rows_do_not_hold_the_expiry_step() {
        let t = now() - 60;
        let d = Door::new(Evm {
            no_pinned_reads: true,
            head_time: Some(t + 1),
            ..unspent()
        })
        .await;
        let mut deaf = vec![];
        for b in 1..=u64::from(WINDOW) {
            deaf.push(d.put(&transfer(b, t), t).await);
        }
        let mut bad = transfer(50, t);
        bad["m"]["nonce"] = json!("not a number");
        let bad = d.put(&bad, t).await;
        let mut s = d.lane().await;
        s.round().await;
        s.round().await;
        assert_eq!(d.state(bad).await, "consumed");
        assert!(
            d.why(bad).await.starts_with("unknown: bad payload"),
            "{}",
            d.why(bad).await
        );
        for uid in deaf {
            assert_eq!(d.state(uid).await, "queued");
        }
    }

    /// A lost end is written by a later round: the store down while the row is ended, up again after.
    #[tokio::test]
    async fn an_end_lost_by_the_store_is_written_by_the_next_round() {
        let t = now() - 60;
        let d = Door::new(Evm {
            head_time: Some(t + 1),
            ..unspent()
        })
        .await;
        let uid = d.put(&transfer(1, t), t).await;
        let mut s = d.lane().await;
        let block = "CREATE TRIGGER t BEFORE UPDATE ON job WHEN NEW.state = 'dead' BEGIN SELECT RAISE(ABORT, 'full'); END";
        crate::external_pull::tests::sql(&d.db, block).await;
        s.round().await;
        assert_eq!(d.state(uid).await, "leased");
        crate::external_pull::tests::sql(&d.db, "DROP TRIGGER t").await;
        s.round().await;
        assert_eq!(d.state(uid).await, "dead");
    }

    /// In flight past its deadline: only gap-fillers go out, each kept before its send, and the row stays `broadcast`. Its first
    /// transaction mined: `mined`; the gap-filler mined: `queued` only then, and its next look ends it. The nonce used with no
    /// receipt: `consumed` when spent, `queued` when not.
    #[tokio::test]
    async fn a_signed_row_is_queued_only_at_its_gap_filler() {
        for (case, want) in [
            ("own", "mined"),
            ("filler", "queued"),
            ("used, spent", "consumed"),
            ("used, unspent", "queued"),
        ] {
            let d = Door::new(unspent()).await;
            let uid = d.put(&transfer(1, now() + 600), now() + 600).await;
            let mut s = d.lane().await;
            s.poll_outbox().await;
            assert_eq!(d.state(uid).await, "broadcast", "{case}");
            let t = now() - 60;
            let w = s.inflight.get_mut(&0).unwrap().work.as_mut().unwrap();
            (w.valid_until, w.envelope_until) = (t, t);
            w.enforced_until = Some(crate::typed::Bound::Time(t));
            for _ in 0..2 {
                s.track().await;
                assert_eq!(d.state(uid).await, "broadcast", "{case}: no verdict");
            }
            let sent = d.hashes();
            let kept = d.kept(0).await;
            assert_eq!(kept.iter().map(|k| k.1).collect::<Vec<_>>(), sent, "{case}");
            let kinds: Vec<_> = kept.iter().map(|k| k.0.as_str()).collect();
            assert_eq!(kinds, ["operation", "gap_filler", "gap_filler"], "{case}");
            assert!(
                d.why(uid).await.starts_with("expired while stuck"),
                "{case}"
            );
            d.chain(|e| {
                e.count = 1;
                match case {
                    "own" => drop(e.receipts.insert(sent[0], true)),
                    "filler" => drop(e.receipts.insert(sent[2], true)),
                    "used, spent" => e.mtx_nonce = Some(1),
                    _ => {}
                }
            });
            s.track().await;
            assert_eq!(d.state(uid).await, want, "{case}: {}", d.why(uid).await);
            s.round().await;
            assert!(d.kept(0).await.is_empty(), "{case}: settled");
        }
    }

    /// No row, no send, for a replacement too: a hash the store does not keep is not sent, and the next round sends one it keeps.
    #[tokio::test]
    async fn a_replacement_the_store_does_not_keep_is_not_sent() {
        let d = Door::new(unspent()).await;
        d.put(&transfer(1, now() + 600), now() + 600).await;
        let mut s = d.lane().await;
        s.poll_outbox().await;
        let block = "CREATE TRIGGER t BEFORE INSERT ON pool_nonce_tx BEGIN SELECT RAISE(ABORT, 'full'); END";
        crate::external_pull::tests::sql(&d.db, block).await;
        s.track().await;
        assert_eq!(d.hashes().len(), 1);
        crate::external_pull::tests::sql(&d.db, "DROP TRIGGER t").await;
        s.track().await;
        let sent = d.hashes();
        assert_eq!(sent.len(), 2, "the control");
        assert_eq!(d.kept(0).await.last().unwrap().1, sent[1]);
    }

    /// A restart after a replacement (H1, then H2): the row settles by whichever hash landed: H1 mined, H2 mined, H1 reverted with
    /// the nonce spent or not. A row whose gap-filler is out is followed by gap-fillers alone, under the stored reason.
    #[tokio::test]
    async fn replaced_row_after_a_restart_settles_by_any_of_its_hashes() {
        for (case, want) in [
            ("first mined", "mined"),
            ("second mined", "mined"),
            ("first reverted, spent", "consumed"),
            ("first reverted", "reverted"),
        ] {
            let d = Door::new(unspent()).await;
            let uid = d.put(&transfer(1, now() + 600), now() + 600).await;
            let mut s = d.lane().await;
            s.poll_outbox().await;
            s.track().await;
            let sent = d.hashes();
            assert_eq!(sent.len(), 2, "{case}: replaced");
            let kept: Vec<_> = d.kept(0).await;
            let op = "operation".to_string();
            assert_eq!(kept, [(op.clone(), sent[0]), (op, sent[1])], "{case}");
            drop(s);
            d.chain(|e| {
                e.count = 1;
                let i = usize::from(case.starts_with("second"));
                e.receipts.insert(sent[i], !case.contains("reverted"));
                e.mtx_nonce = Some(u64::from(!case.ends_with("reverted")));
            });
            let mut s = d.lane().await;
            s.track().await;
            assert_eq!(d.state(uid).await, want, "{case}: {}", d.why(uid).await);
            assert_eq!(d.hashes().len(), 2, "{case}: nothing sent again");
        }
    }

    /// A `signed` or `broadcast` row whose transaction the chain does not show at start is gap-filled and waits: `broadcast` or
    /// `signed` until a receipt, never requeued at start; the gap-filler's receipt puts it back, and it is sent again.
    #[tokio::test]
    async fn signed_row_unseen_at_start_is_gap_filled_and_waits() {
        let d = Door::new(unspent()).await;
        let uid = d.put(&transfer(1, now() + 600), now() + 600).await;
        let mut s = d.lane().await;
        s.poll_outbox().await;
        drop(s);
        let mut s = d.lane().await;
        assert_eq!(d.state(uid).await, "broadcast", "waits");
        let (sent, kept) = (d.hashes(), d.kept(0).await);
        assert_eq!(sent.len(), 2);
        assert_eq!(kept[1], ("gap_filler".to_string(), sent[1]));
        assert!(d.chain(|e| e.sent[1].2.is_empty()), "a gap-filler");
        s.track().await;
        assert_eq!(d.state(uid).await, "broadcast");
        assert!(
            d.chain(|e| e.sent[1..].iter().all(|x| x.2.is_empty())),
            "gap-fillers alone"
        );
        let filler = *d.hashes().last().unwrap();
        d.chain(|e| {
            e.count = 1;
            e.receipts.insert(filler, true);
        });
        s.track().await;
        assert_eq!(d.state(uid).await, "queued", "{}", d.why(uid).await);
        s.round().await;
        assert_eq!(
            (d.state(uid).await, d.row(uid).await.outer_nonce),
            ("broadcast".into(), Some(1))
        );
    }

    /// NODE-LANE-0009: `dead` says that the nonce is unused, so a refusal by the node's own policy (here a target of another chain) reads
    /// it first, once (an own row's lease has read it before): used, `consumed`; no reading of it, `consumed` as unknown; unused, `dead` by the refusal; a read that failed,
    /// back in the queue, a pull job passed by the next poll. The own queue's rows the same, read at their lease. Control: the
    /// same job with no refusal is sent.
    #[tokio::test]
    async fn a_policy_refusal_reads_the_nonce_first() {
        const REFUSED: &str = "CHAIN_UID_MISMATCH";
        for own in [false, true] {
            // an own row's lease asks before the guard, so only an unused nonce brings it to the refusal
            for (uid, nonce, no_nonce, ends, why) in [
                (Some(1), Some(1), false, &["consumed"][..], ["", ""]),
                (
                    Some(1),
                    None,
                    true,
                    &["consumed"],
                    ["unknown: ", "; not sent by this node"],
                ),
                (Some(1), Some(0), false, &["dead"], [REFUSED, ""]),
                (Some(1), None, false, &["queued"], ["mtxNonce: ", ""]),
                (None, Some(0), false, &["signed", "broadcast"], ["", ""]),
            ] {
                let d = Door::new(Evm {
                    uid,
                    mtx_nonce: nonce,
                    no_nonce,
                    ..Default::default()
                })
                .await;
                let j = transfer(1, now() + 600);
                let of = format!("own {own}, {uid:?}, {nonce:?}, no nonce {no_nonce}");
                let (state, error) = if own {
                    let row = d.put(&j, now() + 600).await;
                    d.lane().await.poll_outbox().await;
                    (d.state(row).await, d.why(row).await)
                } else {
                    let (mut s, o) = d.lane_of(vec![j], Default::default(), |_| {}).await;
                    s.poll_outbox().await;
                    assert_eq!(states(&o), ends, "{of}");
                    if ends == ["queued"] {
                        // the fake offers a job once: the hold is what a pull source that offers it again meets
                        let until = s.external_pull.held_until(1).expect("held");
                        assert!((59..=61).contains(&(until - now())), "{of}: {until}");
                    }
                    let r = o.lock().unwrap().reports.last().cloned().unwrap();
                    let text = |k: &str| r[k].as_str().unwrap_or_default().to_string();
                    (text("chain_state"), text("error"))
                };
                assert_eq!(Some(&state.as_str()), ends.last(), "{of}: {error}");
                assert!(
                    error.starts_with(why[0]) && error.ends_with(why[1]),
                    "{of}: {error}"
                );
                let named = !own && nonce.is_none() || ends == ["dead"];
                assert_eq!(error.contains(REFUSED), named, "{of}: {error}");
                if uid.is_some() {
                    let reads = 1 + usize::from(own && ends == ["dead"]);
                    assert_eq!(d.chain(|e| e.nonce_reads), reads, "{of}");
                    assert!(d.chain(|e| e.sent.is_empty()), "{of}: nothing sent");
                }
            }
        }
    }

    /// The report of a nonce used before a refusal says by what: the digest is computed for it though the guard refused first. The job's
    /// own by another relayer, another operation (a cancel), or no log seen. The token is a PQZ token, so its events carry digests of the
    /// PQZ domain. `superseded`, on which a payer signs again, is said only where the job names that kind and the token is of this chain:
    /// the very payment of a job that leaves its `contract` out reads `unknown`.
    #[tokio::test]
    async fn a_refused_job_whose_nonce_is_used_says_by_what() {
        let mut named = transfer(1, now() + 600);
        named["contract"] = json!("pqz");
        // not in the node's token list: the guard refuses before it asks for kind or chain
        named["token"] = json!(format!("{:#x}", Address::repeat_byte(0x4e)));
        let mut unnamed = named.clone();
        unnamed.as_object_mut().unwrap().remove("contract");
        let w = work_from_job(&serde_json::from_value(named.clone()).unwrap(), None).unwrap();
        let theirs = |uid: u64| {
            let t = w.typed.as_ref().unwrap();
            let name = "SCaaS PqzToken";
            t.digest_in(name, 31337, B256::from(U256::from(uid)))
                .unwrap()
        };
        let other = B256::repeat_byte(0xdd);
        for (j, uid, executed, want) in [
            (&named, UID, Some(theirs(UID)), "landed_elsewhere"),
            (&named, UID, Some(other), "superseded"),
            (&named, UID, None, "unknown"),
            (&unnamed, UID, Some(theirs(UID)), "unknown"),
            (&unnamed, UID, Some(other), "unknown"),
            // a token of another chain
            (&named, UID + 1, Some(theirs(UID + 1)), "unknown"),
        ] {
            let e = Evm {
                mtx_nonce: Some(1),
                domain: Some("SCaaS PqzToken"),
                uid: Some(uid),
                executed: executed.map(|d| (d, Address::repeat_byte(0x99))),
                ..Default::default()
            };
            let (r, rpc) = outcomes(e, vec![j.clone()], |_| {}).await;
            assert_eq!(r, [("consumed".to_string(), want.to_string())]);
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// An own row landed by another relayer after its lease read the nonce unused: the guard's refusal reads it again.
    #[tokio::test]
    async fn an_own_row_landed_while_the_guard_reads_is_consumed() {
        for (used_from_read, want) in [(2, "consumed"), (0, "dead")] {
            let d = Door::new(Evm {
                uid: Some(1),
                mtx_nonce: Some(0),
                used_from_read,
                ..Default::default()
            })
            .await;
            let row = d.put(&transfer(1, now() + 600), now() + 600).await;
            d.lane().await.poll_outbox().await;
            assert_eq!(d.state(row).await, want, "{}", d.why(row).await);
            assert_eq!(d.chain(|e| e.nonce_reads), 2);
        }
    }

    /// `TOKEN_NOT_SERVED` names any address: one without code gives no reading, one that is a token (not served here) its nonce.
    #[tokio::test]
    async fn a_token_not_served_is_dead_only_on_its_own_nonce() {
        let nonce = crate::abi::IMtxIds::mtxNonceCall::SELECTOR;
        for (view_err, want) in [(Some((nonce, "empty")), "consumed"), (None, "dead")] {
            let e = Evm {
                mtx_nonce: Some(0),
                view_err,
                ..Default::default()
            };
            let mut j = transfer(1, now() + 600);
            j["token"] = json!(format!("{:#x}", Address::repeat_byte(0x4e)));
            let (r, rpc) = outcomes(e, vec![j], |_| {}).await;
            assert_eq!(states_of(&r), [want], "{r:?}");
            assert!(r[0].1.contains("TOKEN_NOT_SERVED"), "{r:?}");
            assert_eq!(r[0].1.starts_with("unknown: "), want == "consumed", "{r:?}");
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// A relay fee signs a nonce on the fee token and carries a call with a mark of its own, which anyone may land alone. A refusal says
    /// which one is used; `dead` needs both read unused. Nothing is sent.
    #[tokio::test]
    async fn a_refused_relay_fee_says_which_nonce_is_used() {
        for (fee, inner, want, why) in [
            (Some(0), Some(0), "dead", "CHAIN_UID_MISMATCH"),
            (
                Some(1),
                Some(0),
                "consumed",
                "unknown: the relay fee's mtxNonce says that it is used: this relay cannot land",
            ),
            (
                Some(0),
                Some(1),
                "consumed",
                "unknown: the inner call is used (mtxNonce), the relay fee's nonce is not",
            ),
            (None, Some(0), "consumed", "unknown: CHAIN_UID_MISMATCH"),
            (Some(0), None, "consumed", "unknown: CHAIN_UID_MISMATCH"),
        ] {
            let e = Evm {
                uid: Some(UID + 1),
                nonce_at: HashMap::from([(TOKEN, fee), (TARGET, inner)]),
                ..Default::default()
            };
            let j = call_job(9, ROUTER, relay_data(ROUTER, 100));
            let (r, rpc) = outcomes(e, vec![j], |c| relay_params(c, &[])).await;
            assert_eq!(states_of(&r), [want], "{fee:?} {inner:?}: {r:?}");
            assert!(r[0].1.starts_with(why), "{fee:?} {inner:?}: {r:?}");
            assert_eq!(r[0].1.contains("the inner call: "), inner.is_none());
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// `UA`'s wrap order over `TARGET`, a contract of the job's own choice.
    fn wrap_job(id: i64) -> Value {
        let v = crate::typed::testkit::vectors();
        let mut op = crate::typed::testkit::op_of("UAWrapOrder", "token", &v).unwrap();
        op["token"] = json!(format!("{TOKEN:#x}"));
        op["args"]["from"] = json!(format!("{UA:#x}"));
        op["args"]["underlying"] = json!(format!("{TARGET:#x}"));
        op["args"]["nonce"] = json!(id.to_string());
        json!({"id": id, "kind": "ua_metatx", "op": op})
    }

    /// Orders whose underlying loops, as many as a poll takes and the oldest: each ends at its first look, and the job behind them is sent.
    /// The same while the endpoint does not answer for that contract: each is held, and the polls read past it.
    #[tokio::test]
    async fn a_contract_that_does_not_answer_keeps_no_other_job_waiting() {
        for (why, want) in [
            ("out of gas", "consumed"),
            ("EVM error InvalidFEOpcode", "consumed"),
            ("upstream timeout", "queued"),
        ] {
            let d = Door::new(Evm {
                target_domain: Some(why),
                ..unused()
            })
            .await;
            let mut orders = vec![];
            for i in 1..=i64::from(WINDOW) {
                orders.push(d.put(&wrap_job(i), now() + 600).await);
            }
            let good = d.put(&transfer(1, now() + 600), now() + 600).await;
            let mut s = d.lane().await;
            s.poll_outbox().await;
            for uid in &orders {
                assert_eq!(d.state(*uid).await, want, "{why}: {}", d.why(*uid).await);
                assert_eq!(s.external_pull.held_until(-uid).is_some(), want == "queued");
            }
            s.poll_outbox().await;
            assert_eq!(
                d.state(good).await,
                "broadcast",
                "{why}: {}",
                d.why(good).await
            );
            // a pulled order meets the read in the guard's or the digest's place, not at its lease
            let (mut s, o) = d
                .lane_of(vec![wrap_job(99)], Default::default(), |_| {})
                .await;
            s.poll_outbox().await;
            assert_eq!(states(&o), [want], "{why}");
            assert_eq!(s.external_pull.held_until(99).is_some(), want == "queued");
        }
    }

    /// A read of the guard that gets no answer: the job is held, but one past its deadline ends.
    #[tokio::test]
    async fn an_unanswered_guard_read_holds_a_job_up_to_its_deadline() {
        for (until, want) in [(now() + 600, "queued"), (now() - 10, "dead")] {
            let d = Door::new(Evm {
                uid_err: Some("transport"),
                ..unused()
            })
            .await;
            let jobs = vec![transfer(1, until)];
            let (mut s, o) = d.lane_of(jobs, Default::default(), |_| {}).await;
            s.poll_outbox().await;
            assert_eq!(states(&o), [want]);
            assert_eq!(s.external_pull.held_until(1).is_some(), want == "queued");
        }
    }

    /// A job that was sent, or of a source that does not declare `relay_poll_sent`, never reads `dead` where an earlier transaction of it
    /// could still land: the node's own refusal and the contract's, its mark read unused. Controls: past the deadline, and a job never
    /// sent by a source that declares.
    #[tokio::test]
    async fn a_refused_job_that_may_have_been_sent_is_never_dead() {
        let unsaid = "unknown: not known whether a transaction was sent; ";
        for (at, uid, sim, until, why) in [
            ("policy", UID + 1, None, 600, "CHAIN_UID_MISMATCH"),
            ("simulation", UID, Some("revert"), 600, "MetaTxBadNonce("),
            ("deadline", UID, None, -10, guard::EXPIRED),
            ("content", UID, None, 600, "bad payload: PAYEE_FEE_REFUSED"),
            ("content, deadline", UID, None, -10, guard::EXPIRED),
        ] {
            for (undeclared, sent, starts, ends) in [
                (false, None, "", ""),
                (true, None, unsaid, ""),
                (false, Some(true), "unknown: ", "; sent before"),
            ] {
                let (url, rpc) = fake_evm(Evm {
                    uid: Some(uid),
                    sim,
                    ..unused()
                })
                .await;
                let mut j = transfer(1, now().saturating_add_signed(until));
                if at.starts_with("content") {
                    j["payee_fee"] = json!("1");
                }
                if let Some(sent) = sent {
                    j["sent"] = json!(sent);
                }
                let (pull, o) = fake_external_pull(Fake {
                    tokens: toks(),
                    jobs: vec![j],
                    undeclared,
                    ..Default::default()
                })
                .await;
                let mut s = lane(&url, pull, 1, InflightSet::default()).await;
                s.poll_outbox().await;
                let open = !starts.is_empty() && until > 0;
                assert_eq!(states(&o), [if open { "consumed" } else { "dead" }], "{at}");
                let r = o.lock().unwrap().reports.last().cloned().unwrap();
                let e = r["error"].as_str().unwrap_or_default().to_string();
                let (starts, ends) = if open { (starts, ends) } else { ("", "") };
                let said = e.starts_with(&format!("{starts}{why}")) && e.ends_with(ends);
                assert!(said, "{at} {undeclared} {sent:?}: {e}");
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// The refusals past the guard: a relay fee's price, its L1 data fee, and the digest of an order whose underlying names no domain.
    #[tokio::test]
    async fn a_refusal_past_the_guard_reads_the_marks() {
        let order = wrap_job(1);
        let relay = call_job(9, ROUTER, ua_relay_data(ROUTER.into_word(), 1_000));
        for (at, j, why) in [
            ("price", &relay, "has no rate in the fee file"),
            ("L1 fee", &relay, "getL1Fee"),
            ("digest", &order, "has no eip712Domain()"),
        ] {
            for (nonce, want) in [(Some(1), "consumed"), (Some(0), "dead"), (None, "consumed")] {
                // the order's record is under the digest that nobody can compute
                if at == "digest" && nonce.is_some() {
                    continue;
                }
                let e = Evm {
                    nonce_at: HashMap::from([(TOKEN, Some(0)), (TARGET, nonce)]),
                    ..Default::default()
                };
                let (r, rpc) = outcomes(e, vec![j.clone()], move |c| {
                    match at {
                        "L1 fee" => {
                            priced(u128::MAX / 1_000)(c);
                            c.params.insert("l1_fee".into(), "op-stack".into());
                        }
                        _ => relay_params(c, &[]),
                    };
                })
                .await;
                assert_eq!(states_of(&r), [want], "{at} {nonce:?}: {r:?}");
                assert_eq!(
                    r[0].1.contains(why),
                    nonce != Some(1),
                    "{at} {nonce:?}: {r:?}"
                );
                assert_eq!(r[0].1.starts_with("unknown: "), want == "consumed", "{r:?}");
                assert!(rpc.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// The other places that read a mark, over a relay fee whose inner call another relayer lands while the relay is in flight: a stuck
    /// one is only gap-filled from there on, and a reverted receipt ends `consumed`. Control: neither used, the relay is replaced, and
    /// its reverted receipt is `reverted`.
    #[tokio::test]
    async fn a_relay_fee_in_flight_ends_by_its_inner_calls_mark() {
        for (landed, reverts, want) in [
            (true, true, "consumed"),
            (false, true, "reverted"),
            (true, false, "consumed"),
            (false, false, "broadcast"),
        ] {
            let e = Evm {
                nonce_at: HashMap::from([(TOKEN, Some(0)), (TARGET, Some(0))]),
                ..Default::default()
            };
            let (url, rpc) = fake_evm(e).await;
            let (pull, o) = fake_external_pull(Fake {
                jobs: vec![call_job(9, ROUTER, relay_data(ROUTER, 100))],
                tokens: toks(),
                ..Default::default()
            })
            .await;
            let tweak = |c: &mut ChainCfg| relay_params(c, &[]);
            let mut s = lane_cfg(&url, pull, 1, InflightSet::default(), tweak)
                .await
                .unwrap();
            s.poll_outbox().await;
            assert_eq!(states(&o), ["signed", "broadcast"]);
            {
                let mut e = rpc.lock().unwrap();
                e.nonce_at.insert(TARGET, Some(u64::from(landed)));
                if reverts {
                    let h = e.sent[0].0;
                    e.receipts.insert(h, false);
                }
            }
            for f in s.inflight.values_mut() {
                f.at = Instant::now() - Duration::from_secs(3_600);
            }
            s.track().await;
            let of = format!("landed {landed}, reverts {reverts}");
            assert_eq!(states(&o).last().unwrap(), want, "{of}");
            let e = rpc.lock().unwrap();
            assert_eq!(e.sent.len(), if reverts { 1 } else { 2 }, "{of}");
            if !reverts {
                assert_eq!(e.sent[1].2.is_empty(), landed, "{of}: a gap-filler");
            }
        }
    }

    /// The same past the deadline: the inner call's nonce is read after the pinned read of the fee's, before `dead`.
    #[tokio::test]
    async fn an_expired_relay_fee_whose_inner_call_landed_is_consumed() {
        for (landed, want) in [(true, "consumed"), (false, "dead")] {
            let e = Evm {
                nonce_at: HashMap::from([(TOKEN, Some(0)), (TARGET, Some(u64::from(landed)))]),
                ..Default::default()
            };
            let mut j = call_job(9, ROUTER, relay_data(ROUTER, 100));
            j["op"]["args"]["validUntil"] = json!((now() - 60).to_string());
            let (r, rpc) = outcomes(e, vec![j], |c| relay_params(c, &[])).await;
            assert_eq!(states_of(&r), [want], "{r:?}");
            assert_eq!(r[0].1.contains("the inner call is used"), landed, "{r:?}");
            assert!(rpc.lock().unwrap().sent.is_empty());
        }
    }

    /// A tree commit is several transactions and the first one uses its mark: while a later piece is stuck the job goes on, though the
    /// contract says that the record's nonce is used (the fake answers 1 to `nonceUsed`).
    #[tokio::test]
    async fn a_stuck_piece_of_a_tree_set_is_not_ended_by_the_records_mark() {
        let set = crate::tree_set::tests::sets().into_iter().next().unwrap();
        let mut set = set.clone();
        set.as_object_mut().unwrap().remove("epochId");
        let len = |k: &str| set[k].as_array().map_or(0, Vec::len);
        let (url, rpc) = fake_evm(Evm {
            tree: Some(FakeTree {
                whole_over: true,
                cts: vec![false; len("cts")],
                wraps: vec![false; len("wraps")],
                signed: (
                    set["c"]["treeHash"].as_str().unwrap().parse().unwrap(),
                    set["c"]["ctListHash"].as_str().unwrap().parse().unwrap(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        let (pull, o) = fake_external_pull(Fake {
            tokens: toks(),
            ..Default::default()
        })
        .await;
        let mut s = lane(&url, pull, 1, InflightSet::default()).await;
        let op = json!({"entry": "commit", "contract": "pqchat", "token": format!("{TOKEN:#x}"),
            "validUntil": (now() + 300).to_string(), "args": set});
        let (w, _) = work_of_op(Some(9), &op, None).unwrap();
        assert_eq!(w.marks[0].view, "nonceUsed");
        assert!(s.chain.mark_used(&w.marks[0]).await.unwrap(), "control");
        s.tree(w, None, "commit").await;
        let sent = rpc.lock().unwrap().sent.len();
        assert!(sent > 0);
        for f in s.inflight.values_mut() {
            f.at = Instant::now() - Duration::from_secs(3_600);
        }
        s.track().await;
        assert!(
            !states(&o).iter().any(|x| x == "consumed"),
            "{:?}",
            states(&o)
        );
        let e = rpc.lock().unwrap();
        assert!(e.sent.len() > sent, "replaced");
        assert!(e.sent.iter().all(|x| !x.2.is_empty()), "never gap-filled");
    }

    fn view_of(m: &crate::mark::Mark) -> [u8; 4] {
        match &m.ask {
            crate::mark::Ask::Call(data) => data[..4].try_into().unwrap(),
            _ => IToken::pulledCall::SELECTOR,
        }
    }

    /// The answer of the view that reads `j`'s own mark: `by` above unused.
    fn record_of(j: &Value, by: u64) -> Option<([u8; 4], Option<Vec<u8>>)> {
        let w = work_from_job(&serde_json::from_value(j.clone()).unwrap(), None).unwrap();
        let m = w.marks.first()?;
        let mut b = vec![0; m.word * 32];
        b.extend((m.above + U256::from(by)).to_be_bytes::<32>());
        Some((view_of(m), Some(b)))
    }

    /// Every row with a mark of its own, refused by the node's policy: a used record ends it `consumed` and the report names the view; an
    /// unused one, `dead`; a contract that does not answer the view, `consumed` as unknown. Nothing is sent.
    #[tokio::test]
    async fn a_refused_job_ends_by_the_record_it_signs() {
        let mut seen = std::collections::BTreeSet::new();
        for row in crate::typed::rows() {
            let [kind] = row.contracts else { continue };
            if row.entry.is_empty() || row.entry == "mtxRelayFee" {
                continue;
            }
            let at = Address::repeat_byte(0x4e);
            let op = crate::typed::testkit::factory_kind_op(kind, row.entry, at);
            let kind = match (row.typed, row.ua()) {
                (true, true) => "ua_metatx",
                (true, false) => "metatx",
                _ => "call",
            };
            let j = json!({"id": 1, "kind": kind, "op": op});
            let w = match work_from_job(&serde_json::from_value(j.clone()).unwrap(), None) {
                Ok(w) => w,
                Err(e) => {
                    println!("{} {}: {e:#}", row.name, row.entry);
                    continue;
                }
            };
            let [m] = &w.marks[..] else { continue };
            // two reads: `chain::tests`
            if matches!(m.ask, crate::mark::Ask::AspNonce { .. }) {
                continue;
            }
            let view = view_of(m);
            for (record, want) in [
                (Some(m.above + U256::from(1)), "consumed"),
                (Some(m.above), "dead"),
                (None, "consumed"),
            ] {
                let answer = record.map(|r| {
                    let mut b = vec![0; m.word * 32];
                    b.extend(r.to_be_bytes::<32>());
                    b
                });
                let e = Evm {
                    uid: Some(UID + 1),
                    record: Some((view, answer)),
                    ..Default::default()
                };
                let (r, rpc) = outcomes(e, vec![j.clone()], |_| {}).await;
                let of = format!("{} {} {record:?}: {r:?}", row.name, row.entry);
                assert_eq!(states_of(&r), [want], "{of}");
                assert_eq!(
                    r[0].1 == format!("unknown: {} says that it is used", m.view),
                    want == "consumed" && record.is_some(),
                    "{of}"
                );
                assert_eq!(r[0].1.starts_with("unknown: "), want == "consumed", "{of}");
                assert!(rpc.lock().unwrap().sent.is_empty(), "{of}");
            }
            seen.insert(row.entry);
        }
        println!("{} entries: {seen:?}", seen.len());
        assert!(seen.len() > 30, "{seen:?}");
    }

    /// The same past the guard, for the PQZ fill's refusal. A refused simulation has read the nonce: `dead` by it asks no second time.
    #[tokio::test]
    async fn a_late_refusal_reads_the_nonce_once() {
        let debit = with_verdict(pqz_job(7), verdict_json(0, now() + 600, 0x7e));
        for (j, sim, refusal) in [
            (debit, None, "PQZ_VERDICT_NOT_EXPECTED"),
            (job(7), Some("revert"), "MetaTxBadNonce("),
        ] {
            for (nonce, want) in [(u64::MAX, "consumed"), (0, "dead")] {
                let e = Evm {
                    mtx_nonce: Some(nonce),
                    pqz_cfg: Some((0, B256::ZERO, 0)),
                    sim,
                    ..Default::default()
                };
                let (r, rpc) = outcomes(e, vec![j.clone()], |_| {}).await;
                assert_eq!(states_of(&r), [want], "{refusal}: {r:?}");
                assert_eq!(r[0].1.starts_with(refusal), want == "dead", "{r:?}");
                let e = rpc.lock().unwrap();
                assert_eq!((e.nonce_reads, e.sent.len()), (1, 0), "{refusal}: {r:?}");
            }
        }
    }

    /// "At lease": the consumption read first, before the guard and the simulation; an unreadable one puts the row back. A row whose
    /// op landed is `consumed` though the guard refuses it now; control: unspent, `dead` by the guard's name. The simulation
    /// would pass here, so one that ran shows as an estimate and a send.
    #[tokio::test]
    async fn consumption_is_read_before_the_deadline_and_the_simulation() {
        for (nonce, uid, want) in [
            (Some(1), Some(1), "consumed"),
            (Some(0), Some(1), "dead"),
            (Some(1), None, "consumed"),
            (None, None, "queued"),
        ] {
            let d = Door::new(Evm {
                mtx_nonce: nonce,
                uid,
                ..Default::default()
            })
            .await;
            let row = d.put(&transfer(1, now() + 600), now() + 600).await;
            let mut s = d.lane().await;
            s.poll_outbox().await;
            let why = d.why(row).await;
            assert_eq!(d.state(row).await, want, "{nonce:?} {uid:?}: {why}");
            assert_eq!(why.contains("CHAIN_UID_MISMATCH"), want == "dead", "{why}");
            let sims = d.chain(|e| e.calls.iter().filter(|c| *c == "eth_estimateGas").count());
            assert_eq!(
                (sims, d.chain(|e| e.sent.len())),
                (0, 0),
                "nothing simulated or sent"
            );
        }
    }

    /// A chain that is not active gives no lease (NODE-STO-0002); its control leases.
    #[tokio::test]
    async fn a_paused_chain_leases_no_row() {
        let d = Door::new(unspent()).await;
        let uid = d.put(&transfer(1, now() + 600), now() + 600).await;
        let mut s = d.lane().await;
        crate::external_pull::tests::pause(&s.external_pull, true);
        s.poll_outbox().await;
        assert_eq!(d.state(uid).await, "queued");
        crate::external_pull::tests::pause(&s.external_pull, false);
        s.poll_outbox().await;
        assert_eq!(d.state(uid).await, "broadcast");
    }
}
