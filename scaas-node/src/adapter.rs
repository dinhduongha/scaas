//! `ChainAdapter` (R58): một mạng = một adapter. EVM giữ runner riêng (`submit.rs`: pipeline nonce,
//! thay thế, gap-fill) nhưng cũng cài trait; các họ khác chạy `lane_runner` — mỗi lane MỘT tx đang bay,
//! song song giữa các lane (R62: sequence của relayer không thành khoá toàn cục, chủ thể không có
//! sequence trong đường đi — R30).
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde_json::Value;
use tracing::{info, warn};

use crate::breaker::Breaker;
use crate::chain::SimError;
use crate::external_pull::{ExternalPull, InflightJob, Job, Report, Sent, Slot};
use crate::finality::next_range;
use crate::guard::{self, Verdict, EXPIRY_NOT_PAST, EXPIRY_UNREAD, NOT_PAST_WAIT, UNREAD_WAIT};
use crate::submit::{job_digest, now, InflightGuard, InflightSet};

/// One list: a family that is added is parsed, and is in `ALL`, which the tests over every family walk.
macro_rules! families {
    ($($family:ident = $name:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Family {
            $($family,)*
        }

        impl Family {
            #[cfg(test)]
            pub(crate) const ALL: &[Self] = &[$(Self::$family,)*];

            pub fn parse(s: &str) -> Option<Self> {
                Some(match s {
                    $($name => Self::$family,)*
                    _ => return None,
                })
            }
        }
    };
}

families! {
    Evm = "evm",
    Hedera = "hedera",
    Sui = "sui",
    Soroban = "soroban",
    Cosmos = "cosmos",
    Ton = "ton",
    Solana = "solana",
    Aptos = "aptos",
    Near = "near",
    Algorand = "algorand",
}

/// Một lane relayer: địa chỉ/khoá công khai dạng chuẩn của họ (chỉ để log và báo ExternalPull).
#[derive(Debug, Clone)]
pub struct Lane {
    pub index: u32,
    pub address: String,
}

/// Tx native đã dựng + đã mô phỏng, chưa ký. `valid_until` = hạn của payload chủ thể đã ký.
#[derive(Debug, Clone)]
pub struct Built {
    pub job_id: i64,
    pub body: Vec<u8>,
    pub valid_until: u64,
    pub meta: Value,
}

#[derive(Debug, Clone)]
pub struct Signed {
    pub job_id: i64,
    pub tx_id: String,
    pub raw: Vec<u8>,
    pub valid_until: u64,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxStatus {
    Pending,
    /// `tx_hash` = the transaction whose events the indexer reports, when it is not the signed tx id (TON: the
    /// payer jetton wallet's tx, not the lane wallet's external message) — sent with `mined` so ExternalPull's `final`
    /// matches it as ours. `None` = the tx id itself.
    Mined {
        height: u64,
        tx_hash: Option<String>,
    },
    /// It failed and used its slot, so it can never land again. `height`: the block that shows it, where the family names it
    /// (NODE-LANE-0026, 1); the subject's mark is then read at or above it.
    Reverted {
        height: Option<u64>,
        reason: String,
    },
    /// It failed without using its slot (NODE-LANE-0026, 2).
    Unused(Unused),
    /// Không thấy trên mạng (chưa vào mempool, hoặc đã rơi).
    Unknown,
}

/// A failure that left its transaction's slot unused: the transaction did not run, and while its slot stands it may still land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unused {
    /// The block, round or ledger that shows it.
    pub height: u64,
    pub reason: String,
    pub cause: Cause,
}

/// As a send's error: this node refused the bytes and another may still hold them (NODE-LANE-0026, 4), so the hash is kept.
impl std::fmt::Display for Unused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused at block {}: {}", self.height, self.reason)
    }
}
impl std::error::Error for Unused {}

/// Whose failure it is that left a slot unused (NODE-LANE-0026, 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The slot's own: a wrong nonce or sequence.
    Slot,
    /// The chain's, by what the failure says (a congested shard).
    Chain,
    /// The lane's balance did not cover this cost at the failure's height.
    Balance(u128),
    /// A field of the job may cause it: every failure not shown to be of another kind.
    Job,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub height: u64,
    pub hash: String,
}

#[async_trait]
pub trait ChainAdapter: Send + Sync {
    fn family(&self) -> Family;
    fn chain_key(&self) -> &str;
    fn lanes(&self) -> &[Lane];
    /// Dựng tx native từ job outbox và MÔ PHỎNG. `Revert` = vĩnh viễn (job chết), `Transport` = thử lại.
    async fn build(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError>;
    /// Ký bằng `Signer` của lane với sequence/nonce/seqno đã đọc.
    async fn sign(&self, built: Built, lane: usize, sequence: u64) -> Result<Signed>;
    async fn submit(&self, signed: &Signed) -> Result<()>;
    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus>;
    /// Sequence đã COMMIT của lane (review S14) — không đoán từ bộ nhớ.
    async fn sequence(&self, lane: usize) -> Result<u64>;
    /// Đỉnh đã final (độ sâu/tag/BFT + quorum endpoint) — chỉ vùng này được báo ExternalPull.
    async fn final_head(&self) -> Result<Option<Head>>;
    /// Hash (`0x` + 64 hex) của khối/ledger/checkpoint `height` — đầu cuối vùng báo ExternalPull.
    async fn block_hash(&self, height: u64) -> Result<String>;
    /// Event chuẩn hoá cho `chain_event_ingest` trong [from, to], CHỈ của `contracts` (token ExternalPull đã đăng ký,
    /// dạng chuẩn của họ — review M1: không danh sách tĩnh trong cấu hình node); hash và địa chỉ đã ở dạng
    /// chuẩn (hash `0x`+64 hex; địa chỉ theo họ — R61).
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>>;
    /// Số dư coin gas của lane (đơn vị nhỏ nhất) cho cầu dao sàn số dư (R55). `None` = chưa hỗ trợ.
    async fn lane_balance(&self, _lane: usize) -> Result<Option<u128>> {
        Ok(None)
    }
    /// What a tx that landed paid (smallest unit), mined or reverted, for the hourly gas budget (R55, NODE-LANE-0013). `Ok(None)`:
    /// the family reports none, or it paid nothing. `Err`: unread, logged and counted by `follow`.
    async fn tx_fee(&self, _tx_id: &str) -> Result<Option<u128>> {
        Ok(None)
    }
    /// Khởi động lại (merge TODO b): gửi lại tx của `lane` mà adapter TỰ journal trên đĩa (Sui), để
    /// `recover_lane` thấy nó vào sổ. Mặc định: họ không journal bytes ⇒ không gì để gửi lại.
    async fn resend_journaled(&self, _lane: usize) -> Result<()> {
        Ok(())
    }
    /// R80: `Some(true)` ⇔ nonce lane của chủ thể đã qua nonce của op (ai đó đã dùng nó). `Ok(None)` = không biết
    /// ⇒ không bao giờ dừng job vì nó: mọi loại op mà replay guard không phải nonce lane (review M6). v1 chỉ trả lời
    /// cho `pay` (và meta-tx Hedera qua `mtxNonce`). Lỗi RPC ⇒ `Err`: không gửi lại vòng này (fail closed).
    /// Of a refused job `None` is no reading and ends it as unknown; [`NoOperation`] alone says that there is nothing to read.
    async fn op_consumed(&self, _job: &Job) -> Result<Option<bool>> {
        Ok(None)
    }
    /// NODE-LANE-0026, 1: [`Self::op_consumed`] at a state at or above `height`; one below it, or that names none, is `Err`: unread.
    /// Default: the latest state of the first endpoint, no height asked.
    async fn op_consumed_from(&self, job: &Job, _height: u64) -> Result<Option<bool>> {
        self.op_consumed(job).await
    }
    /// NODE-LANE-0026, 2: whether the bytes of `tx`, signed at `nonce`, that failed without using their slot can land no more, by a
    /// state at or above `height`: the slot has passed, or the bytes expired. `marked`: the job has a mark, which refuses a second
    /// landing; without one an answer that rests on the look for `tx` alone is not enough. The caller asks for `tx` again after it.
    /// Default: unread.
    async fn over(
        &self,
        _lane: usize,
        _tx: &str,
        _nonce: u64,
        _height: u64,
        _marked: bool,
    ) -> Result<bool> {
        bail!("this family's read of an unused slot is not built")
    }
    /// NODE-LANE-0009, the families' read that ends a job by time (submit-lanes.md#expiry-family-read): the op's replay record and the
    /// chain's time in one state of the first endpoint, never the node's clock, at the deadline the job's bytes sign. A state
    /// that names no height, or another than the one asked, is `Err`: unread; an endpoint that answered with no reading of the job's
    /// nonce, [`NoReading`]. The EVM and Hedera end a job by [`crate::guard::revert_verdict`], and one sent before by this read
    /// too. Default: no such read here, so nothing is ever called expired.
    async fn expiry(&self, _job: &Job, _lane: usize) -> Result<Expiry> {
        Err(NoReading::new("this family's read that ends a job by time is not built").into())
    }
    /// The contract's own refusal of the bytes as past the deadline [`Self::expiry`] judges (not an order's, not a mandate's): it
    /// starts that read, and is no verdict by itself. Default: what `build` marked so.
    fn says_expired(&self, reason: &str) -> bool {
        reason.starts_with(OP_EXPIRED)
    }
    /// The second half of G2's key where a job's digest does not fix its bytes: an EVM op (`Work::call_key`, EVM and Hedera);
    /// `None` elsewhere.
    fn call_key(&self, _job: &Job) -> Option<alloy::primitives::B256> {
        None
    }

    /// G2's in-flight key of a claimed job, stated by every adapter (no default, so none inherits the job's field silently):
    /// the digest the node computes where the family has one (an EVM meta-tx's typed digest, review T2 m6; Soroban's), else
    /// the pull path's job field, said so in the adapter. `Revert` = no key (its simulation answers for it).
    async fn digest(
        &self,
        job: &Job,
    ) -> std::result::Result<Option<alloy::primitives::B256>, SimError>;
    /// `POST /v1/ops`' intent digest (gateway.md step 3): the digest the node computes from the op's named fields, never the
    /// client's `op.digest`. `Ok(None)`: this family computes none, and the gateway refuses it by name
    /// (`FAMILY_NOT_SUPPORTED`). The default refuses (fail closed); only a family that rebuilds what the subject signed
    /// overrides it (Soroban today).
    async fn ops_digest(
        &self,
        _job: &Job,
    ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
        Ok(None)
    }
    /// The 0-value self-transfer that takes a slot of `lane` whose transaction never landed (NODE-LANE-0004 on this runner, RC-2),
    /// under the lane's own balance and gas rules; [`Self::sign`] signs it. Default: the family has none, and a job past its
    /// deadline ends on [`Self::op_consumed`] alone.
    async fn filler(&self, _lane: usize) -> std::result::Result<Option<Built>, SimError> {
        Ok(None)
    }
    /// Where the chain stands by its own measure (its newest block's time in seconds, or its height), and how far it moves until no
    /// transaction this lane signed before can land by the time or height it was signed with: what a sent job whose payload
    /// cannot be read waits for (submit-lanes.md, "Cold start"). A family that signs no such bound: [`UNREAD_S`]. `Err`: unread,
    /// and the job stays open.
    async fn unread_clock(&self) -> Result<(u64, u64)> {
        bail!("no clock for an unreadable job on this family")
    }
    /// The gas coins no new transaction of `lane` may take (Sui), for `/metrics`. Default: a family without them.
    fn reserved_coins(&self, _lane: usize) -> Vec<String> {
        vec![]
    }
    /// Review I2: the subject hold key of a claimed job and whether it is a relay-fee job (EVM / Hedera). Default: none.
    fn subject(&self, _job: &Job) -> Option<(alloy::primitives::B256, bool)> {
        None
    }
    /// The deadline of a job picked up after a restart, its bytes gone. Default: `op.valid_until`, 0 when it names none.
    /// Whether the job's bytes sign a deadline at all (Soroban's registry writes sign none).
    fn signs_deadline(&self, _job: &Job) -> bool {
        true
    }
    /// Why this build refuses the job by its content alone, with no chain read (job-api.md#unreadable-in-flight): its payload does not
    /// parse, or `lane` would never build it. Stated by every adapter (no default, so none is silently taken as readable).
    fn unreadable(&self, job: &Job, lane: usize) -> Option<String>;
    fn job_valid_until(&self, job: &Job) -> u64 {
        job.op
            .as_ref()
            .and_then(|o| o["valid_until"].as_u64())
            .unwrap_or(0)
    }
    /// Whether this job counts in the `call` share of the budget, read before its claim. Default: by its kind (`call_share_by_kind`).
    fn in_call_share(&self, job: &Job) -> bool {
        call_share_by_kind(job)
    }
    /// NODE-GW-0007 at lane start: an EVM chain whose RPC's block 0 does not derive the configured `chain_uid` (NET-ALL-0022) never
    /// runs a lane (review T4 I2). Default: nothing to check.
    async fn start_check(&self) -> Result<()> {
        Ok(())
    }
    /// The chain's registered tokens from the client, for the guard (review T4 I2, m1). Default: unused.
    fn refresh_tokens(&self, _nc: &crate::external_pull::NodeConfig) {}
    /// The job's simulation refused it because what it asks already holds (`mtxInvalidateNonces` past its minimum,
    /// MT-8): done, never dead. Default: no such job.
    fn already_done(&self, _job: &Job, _reason: &str) -> bool {
        false
    }
    /// NODE-LANE-0009: what a refused build (the guard, the simulation) means for the job. Default: done ([`Self::already_done`]),
    /// or the op's replay guard used ⇒ `consumed`, else `dead`; an unreadable guard ⇒ back in the queue. An EVM family (`evm`,
    /// Hedera) answers the `Submitter`'s one classifier, [`crate::guard::revert_verdict`] (Fable E N-1).
    async fn revert_verdict(&self, job: &Job, reason: String) -> crate::guard::Verdict {
        use crate::guard::Verdict;
        if self.already_done(job, &reason) {
            return Verdict::Consumed(Some("already_invalidated".into()));
        }
        match recorded(self.op_consumed(job).await) {
            Ok(Some(true)) => Verdict::Consumed(None),
            Ok(_) if self.unread_refusal(&reason) => {
                Verdict::Consumed(Some(format!("unknown: simulation: {reason}")))
            }
            Ok(_) => Verdict::Dead(format!("simulation: {reason}")),
            Err(e) => Verdict::Requeue(format!("op_consumed: {e:#}")),
        }
    }
    /// A refusal this adapter cannot tell from a used lane nonce or a passed deadline: the op may have landed, so never `dead`.
    fn unread_refusal(&self, _reason: &str) -> bool {
        false
    }
}

/// What a family's expiry read found ([`ChainAdapter::expiry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// The op's record is spent: final at any block.
    Spent,
    /// Not spent, inside the time the chain keeps the record; the deadline its bytes sign, and whether the state read is past it.
    Unspent(crate::typed::Bound, bool),
    /// An op with no record to read, the deadline as above; the lane key's next sequence in that state decides for a transaction of
    /// ours not seen (submit-lanes.md#expiry-family-read, 4). Last, only of a family whose transaction signs its own time bound
    /// (Soroban): the time of that state, which alone proves that a transaction past its bound did not run.
    NoRead(crate::typed::Bound, bool, Option<u64>, Option<u64>),
    /// The chain may have removed the record since, or it cannot be read (submit-lanes.md#expiry-retention).
    OutOfReach,
}

impl Expiry {
    /// Of a record read in a state of time `t`, the deadline `until` (inclusive) in seconds; `kept`: how long past the deadline
    /// the chain keeps the record the op would have written (`None`: for ever).
    pub fn at(spent: bool, until: u64, kept: Option<u64>, t: u64) -> Self {
        let bound = crate::typed::Bound::Time(until);
        match kept {
            _ if spent => Self::Spent,
            Some(k) if t > until.saturating_add(k) => Self::OutOfReach,
            _ => Self::Unspent(bound, bound.past(t, 0)),
        }
    }
}

/// How a job past its deadline ends on `read`. `refused`: the contract called its bytes expired, so a state not past the deadline is
/// only behind the one that refused, and the job is looked at again; without it this node sends the job no more, and says until
/// when the bytes stay valid.
async fn expiry_verdict(
    adapter: &dyn ChainAdapter,
    job: &Job,
    read: Result<Expiry>,
    refused: Option<String>,
) -> Verdict {
    let held = |why: String| Verdict::Hold(format!("{EXPIRY_UNREAD}: {why}"), now() + UNREAD_WAIT);
    match (read, refused) {
        (Ok(Expiry::Spent), _) => Verdict::Consumed(None),
        (Ok(Expiry::OutOfReach), _) => Verdict::Consumed(Some(OUT_OF_REACH.into())),
        // not sent, so `until` is the job's own; a transaction of ours that is out is judged below, by `until` as its bound
        (Ok(Expiry::Unspent(..) | Expiry::NoRead(..)), None) if !adapter.signs_deadline(job) => {
            Verdict::Dead(guard::window_closed(None))
        }
        (Ok(Expiry::Unspent(_, true) | Expiry::NoRead(_, true, ..)), r) => {
            Verdict::Dead(r.unwrap_or_else(|| guard::EXPIRED.into()))
        }
        (Ok(Expiry::Unspent(until, false) | Expiry::NoRead(until, false, ..)), None) => {
            Verdict::Dead(guard::window_closed(Some(until)))
        }
        (Ok(Expiry::Unspent(until, false) | Expiry::NoRead(until, false, ..)), Some(r)) => {
            let why = format!("{EXPIRY_NOT_PAST}: {r}: the state read is not past {until}");
            // the deadline far ahead: most likely a wrapped call's own expiry, under the same text (Cosmos)
            let left = match until {
                crate::typed::Bound::Time(d) => d.saturating_sub(now()),
                _ => 0,
            };
            Verdict::Hold(why, now() + left.clamp(NOT_PAST_WAIT, UNREAD_WAIT))
        }
        // a spent record is final in any state
        (Err(_), _) if matches!(adapter.op_consumed(job).await, Ok(Some(true))) => {
            Verdict::Consumed(None)
        }
        (Err(e), r) => held(r.map_or(String::new(), |r| format!("{r}: ")) + &format!("{e:#}")),
    }
}

/// How a claimed job that is not built or not sent ends (submit-lanes.md#sent-before-refused-build, #expiry-family-read). `refused`:
/// why its simulation, or the network at its send, refused it; `None`: its deadline is past by the node's clock. A job never sent
/// is `dead` on that alone where its nonce was read unused, and unknown where nothing reads it. One that was sent is `dead` only on a
/// state past its deadline, and held until then; with no record to read it is `consumed` as unknown. One nobody says anything of is
/// taken as sent at its deadline only: held on a refusal, a wrapped call's own expiry included, it would cost its sender nothing and
/// hide the jobs behind it.
async fn claim_end(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    job: &Job,
    lane: usize,
    refused: Option<String>,
) -> Verdict {
    let sent = external_pull.sent(job);
    let never = sent == Sent::No;
    // GRAM's read is PLANNED: a job of ours waits for it
    let waits = adapter.family() == Family::Ton && matches!(sent, Sent::Yes(_));
    let why = match refused {
        None => (!never).then(|| guard::EXPIRED.to_string()),
        // the contract's own word, and nothing of ours to wait for: only a nonce already used says more
        Some(r) if adapter.says_expired(&r) && !matches!(sent, Sent::Yes(_)) => {
            let why = format!("{}: {r}", guard::EXPIRED);
            return refused_end(adapter, &sent, job, why, EXPIRY_UNREAD).await;
        }
        // one of ours may land until the finalised state is past it (Hedera's adapter gives the deadline by the node's clock)
        Some(r) if adapter.says_expired(&r) || (r == EXPIRED && !never) => Some(r),
        Some(r) => match (adapter.revert_verdict(job, r.clone()).await, &sent) {
            (Verdict::Dead(why), Sent::Unsaid) => {
                return Verdict::Consumed(Some(sent.unknown(&why)))
            }
            (Verdict::Dead(why), Sent::Yes(_)) => Some(why),
            // `dead` says that the nonce is unused: what this read says of it is the end, whatever one before it said
            (Verdict::Dead(why), Sent::No) => {
                return refused_end(adapter, &sent, job, why, "op_consumed").await
            }
            // its nonce unread because the contract answers nothing of it: asked again it answers the same
            (Verdict::Requeue(back), _) if !waits => match adapter.op_consumed(job).await {
                Err(e) if e.is::<NoReading>() => {
                    let what = format!("simulation: {r}; {e:#}");
                    return Verdict::Consumed(Some(sent.unknown(&what)));
                }
                _ => return Verdict::Requeue(back),
            },
            (v, _) => return v,
        },
    };
    let read = adapter.expiry(job, lane).await;
    if matches!(read, Ok(Expiry::NoRead(..)) | Err(_)) {
        let op = no_reading(adapter.op_consumed(job).await);
        let answer = read.as_ref().err();
        let answer = answer.filter(|e| !waits && e.downcast_ref::<NoReading>().is_some());
        let what = match (answer, &op) {
            (_, Ok(Some(true))) => return Verdict::Consumed(None),
            (Some(e), _) => Some(format!("{e:#}")),
            (None, _) if !never && read.is_ok() => Some(NO_RECORD.to_string()),
            // nobody can land it any more, or with this node; whether somebody did, nothing read says
            (None, Ok(None)) => match read {
                Ok(Expiry::NoRead(until, past, ..)) => {
                    let end = match (adapter.signs_deadline(job), past) {
                        (true, true) => guard::EXPIRED.to_string(),
                        (signs, _) => guard::window_closed(signs.then_some(until)),
                    };
                    Some(format!("{end}; {NO_NONCE}"))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(what) = what {
            let why = why.map_or(String::new(), |r| format!("{r}; "));
            return Verdict::Consumed(Some(sent.unknown(&format!("{why}{what}"))));
        }
    }
    expiry_verdict(adapter, job, read, why).await
}

/// Reports how `job` ends. `Some(why)`: it is back in the queue and the lane backs off; a held one is skipped by the next polls,
/// so the lane goes on with the job behind it.
async fn end(external_pull: &ExternalPull, job: i64, verdict: Verdict) -> Option<String> {
    let (state, error) = match verdict {
        Verdict::Consumed(label) => ("consumed", label.unwrap_or_else(|| "unknown".into())),
        Verdict::Dead(e) => ("dead", e),
        Verdict::Hold(e, next) => {
            external_pull.hold(job, next);
            ("queued", e)
        }
        Verdict::Requeue(e) => {
            let r = Report {
                error: Some(e.clone()),
                ..rep(job, "queued")
            };
            report(external_pull, r).await;
            return Some(e);
        }
    };
    let r = Report {
        error: Some(error),
        ..rep(job, state)
    };
    report(external_pull, r).await;
    None
}

/// Lỗi `submit` khi mạng TỪ CHỐI tx trước mempool (sequence lệch, thiếu phí, chữ ký sai…): gửi lại cùng bytes
/// không bao giờ qua, nên runner trả job về hàng đợi để dựng lại với sequence mới thay vì giữ lane tới hạn
/// payload (review L1). Lỗi khác của `submit` (mạng, mempool đầy) vẫn là thử lại cùng bytes.
/// `tx_status` cũng trả `Rejected` khi tx đã vào sổ nhưng mạng từ chối mà KHÔNG chạy nó (Hedera `WRONG_NONCE`,
/// `INSUFFICIENT_PAYER_BALANCE`…): chữ ký chủ thể còn nguyên ⇒ job về hàng đợi, không `reverted` (review M2 S6).
#[derive(Debug)]
pub struct Rejected(pub String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rejected before mempool: {}", self.0)
    }
}

impl std::error::Error for Rejected {}

/// The error of an expiry read the endpoint did answer, but with no reading of the job's nonce: the contract refuses the query, or
/// the family's read is not built. Asked again it answers the same, so no job is held for it unless a transaction of ours may be out.
#[derive(Debug)]
pub struct NoReading(String);

impl NoReading {
    /// The answer is a contract's own text: its first 200 characters.
    pub fn new(what: impl std::fmt::Display) -> Self {
        Self(what.to_string().chars().take(200).collect())
    }

    /// This node's own words, whole.
    pub(crate) fn whole(what: impl std::fmt::Display) -> Self {
        Self(what.to_string())
    }
}

impl std::fmt::Display for NoReading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoReading {}

/// `submit`'s error when the network refuses a transaction for good, at no fee, and a rebuilt one would be refused the same: the
/// job's own state, so it ends on its claim. The queue is per chain and oldest first, so back in it the job would hold every lane
/// and every job behind it. Only Soroban's `txSOROBAN_INVALID` today.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused for good: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// The pay kinds every family serves (CTR-MTX-0026 / -0027); a family adds its own wrapper kinds, if any.
pub const PAY_KINDS: [&str; 2] = ["pay_meta", "relay_fee"];

/// `op.kind` of a `signed_op` job, one rule for every family (T17, controller ruling 2026-10-28): absent (or null) =
/// the plain pay; one of `known` = that kind; any other string, or a present non-string (`7`, `true`, `{}`), is
/// refused, never a plain pay (a typo must not burn the `(payer, payId)` lane as one). A kind-less job carrying
/// `salt` / `meta` is refused too: that is a pay-meta without its kind.
pub fn op_kind<'a>(op: &'a Value, known: &[&str]) -> anyhow::Result<Option<&'a str>> {
    match op.get("kind").filter(|k| !k.is_null()) {
        None if op.get("salt").is_some_and(|v| !v.is_null())
            || op.get("meta").is_some_and(|v| !v.is_null()) =>
        {
            anyhow::bail!(
                "a plain pay carries no salt / meta (a pay-meta is op.kind = \"pay_meta\")"
            )
        }
        None => Ok(None),
        Some(Value::String(k)) if known.contains(&k.as_str()) => Ok(Some(k.as_str())),
        Some(k) => anyhow::bail!(
            "unknown op.kind {k} ({}, or none for a plain pay)",
            known.join(", ")
        ),
    }
}

/// Whose fee a relay-fee job is, one rule for every family (T17, controller ruling 2026-10-28): the node relays a job
/// whose fee reaches its own lane (open mode, or a bound payee that is the lane); a fee bound to anyone else only with
/// `params.relay_fee.relay_bound_payee = true`, and then as a sponsored job. The fee's amount meets the fee file's
/// rules (NODE-JOB-0037): only the conversion is enforced today, after the family's quote.
pub fn relay_fee_ours(
    open: bool,
    payee_is_lane: bool,
    p: &crate::config::RelayParams,
) -> anyhow::Result<()> {
    if open || payee_is_lane || p.relay_bound_payee {
        return Ok(());
    }
    anyhow::bail!("{FEE_NOT_OURS} (params.relay_fee.relay_bound_payee is false)")
}
const FEE_NOT_OURS: &str = "the fee is bound to another payee, not this lane";

/// Whether another lane of this node takes the fee that `lane` was refused as bound to another payee: the job is that lane's to send.
async fn another_lanes(adapter: &dyn ChainAdapter, job: &Job, lane: usize) -> bool {
    for l in (0..adapter.lanes().len()).filter(|l| *l != lane) {
        let built = adapter.build(job, l).await;
        if !matches!(built, Err(SimError::Revert(r)) if r.contains(FEE_NOT_OURS)) {
            return true;
        }
    }
    false
}

const STATUS_POLL: Duration = Duration::from_millis(500);
/// Lùi khi lane lỗi (RPC/ExternalPull chết): 1 s nhân đôi tới 60 s; một vòng thành công đặt lại (merge TODO c).
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
const EXPIRY_GRACE: u64 = 30;
/// Rounds in a row (a minute, the pause doubling) a job in flight past its deadline is asked for before it is held, or, of a kind
/// with no record to read, ends `unknown`.
const ASK_ROUNDS: u32 = if cfg!(test) { 3 } else { 7 };
/// The same minute at a used slot, asked every [`STATUS_POLL`]: a status may lag the sequence.
const UNSEEN_ROUNDS: u32 = if cfg!(test) { 4 } else { 120 };
const NO_RECORD: &str = "no record tells how it ended";
const OUT_OF_REACH: &str =
    "unknown: past its deadline, and no read of its record can show whether it ran: read the event feed";
/// Before the reason of a refusal that `build` found to be the op's own deadline by the chain's clock at the state that refused,
/// where the contract gives an order's or a mandate's the same code.
pub const OP_EXPIRED: &str = "OP_EXPIRED";
/// The Hedera lane's end of a job past its deadline.
pub const EXPIRED: &str = "expired before inclusion";
/// `relay_poll`'s limit while `call` jobs are stopped: the most the client hands out, its own clamp.
const HELD_CALLS_POLL: u32 = 50;
/// The most rows a round asks for, and the most expired ones it reads.
const WINDOW: u32 = 5;

async fn report(external_pull: &ExternalPull, r: Report) -> bool {
    match external_pull.relay_report(&r).await {
        Ok(()) => {
            if matches!(
                r.chain_state.as_str(),
                "mined" | "reverted" | "consumed" | "dead"
            ) {
                external_pull.ended(r.job_id);
            }
            true
        }
        Err(e) => {
            warn!(job = r.job_id, state = %r.chain_state, "relay_report: {e:#}");
            false
        }
    }
}

fn rep(job: i64, state: &str) -> Report {
    Report {
        job_id: job,
        chain_state: state.into(),
        ..Default::default()
    }
}

/// Một lane: claim → build/simulate → sign → journal `signed` → submit → theo dõi tới mined/reverted.
/// Cầu dao (R55) chỉ chặn việc claim job MỚI (`step_once`); job đang bay của lane được `follow` theo dõi tới cùng.
#[allow(clippy::too_many_arguments)]
pub async fn lane_runner(
    adapter: Arc<dyn ChainAdapter>,
    external_pull: ExternalPull,
    lane: usize,
    worker: String,
    poll: Duration,
    breaker: Arc<Mutex<Breaker>>,
    inflight: InflightSet,
    mut open: Unsettled,
) {
    let key = adapter.chain_key().to_string();
    // Review P5 m1: a failed chain_uid check (a wrong pin, or an RPC that errors on block 0) keeps THIS lane stopped and
    // asks again with backoff; the node and its other chains keep running (fail closed per lane).
    let mut backoff = BACKOFF_MIN;
    while let Err(e) = adapter.start_check().await {
        tracing::error!(chain = %key, lane, retry_in = ?backoff, "lane not started: {e:#}");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
    info!(chain = %key, lane, address = %adapter.lanes()[lane].address, "lane ready");
    backoff = BACKOFF_MIN;
    let unread = loop {
        let (a, o) = (adapter.as_ref(), &external_pull);
        match recover_into(a, o, lane, &worker, &inflight, &mut open).await {
            Ok(jobs) => break jobs,
            Err(e) => warn!(chain = %key, lane, "restart recovery: {e:#}"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    };
    // dropped, so stopped, with this lane
    let mut beside = tokio::task::JoinSet::new();
    for j in unread {
        let (a, o) = (adapter.clone(), external_pull.clone());
        beside.spawn(async move { _ = rejoin(a.as_ref(), &o, lane, &j).await });
    }
    backoff = BACKOFF_MIN;
    let (mut tripped, mut sampled, mut calls_held) = (None, None::<std::time::Instant>, false);
    loop {
        if sampled.is_none_or(|t| t.elapsed() >= Duration::from_secs(15)) {
            sampled = Some(std::time::Instant::now());
            match external_pull
                .node_config_ref(key.clone().into(), None, None)
                .await
            {
                Ok(nc) => adapter.refresh_tokens(&nc),
                Err(e) => warn!(chain = %key, lane, "token refresh: {e:#}"),
            }
            match adapter.lane_balance(lane).await {
                Ok(Some(b)) => breaker.lock().map(|mut k| k.balance(b)).unwrap_or(()),
                Ok(None) => {}
                Err(e) => warn!(chain = %key, lane, "lane balance: {e:#}"),
            }
        }
        let stop = breaker.lock().map(|mut k| k.open(now())).unwrap_or(None);
        if stop != tripped {
            match stop {
                Some(b) => {
                    warn!(chain = %key, lane, breaker = b, "circuit breaker open: new work paused")
                }
                None => info!(chain = %key, lane, "circuit breakers closed"),
            }
            tripped = stop;
        }
        let held = calls_stopped(adapter.as_ref(), Some(&breaker));
        if held != calls_held {
            warn!(chain = %key, lane, held, "jobs of the `call` share at their part of the gas budget");
            calls_held = held;
        }
        let why = match step_lane(
            adapter.as_ref(),
            &external_pull,
            lane,
            &worker,
            Some(&breaker),
            &inflight,
            &mut open,
        )
        .await
        {
            Ok(Step::Done) => {
                backoff = BACKOFF_MIN;
                continue;
            }
            Ok(Step::Idle) => None,
            Ok(Step::Retry(why)) => Some(why),
            Err(e) => Some(format!("{e:#}")),
        };
        if let Some(why) = why {
            warn!(chain = %key, lane, retry_in = ?backoff, "lane: {why}");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
            continue;
        }
        backoff = BACKOFF_MIN;
        tokio::time::sleep(poll).await;
    }
}

/// Khởi động lại (merge TODO b): job lane này để lại giữa chừng được chốt TRƯỚC khi nhận việc mới, nếu không
/// job `signed`/`broadcast` treo mãi và payment request bị chặn qua `_live_job()`. Bytes đã ký mất theo tiến trình
/// (trừ họ tự journal — `resend_journaled`), nên chỉ còn hỏi `tx_status`: vào sổ ⇒ chốt; từ chối ⇒ hàng đợi;
/// không thấy ⇒ chờ tới khi slot sequence của nó bị dùng (không bao giờ vào được nữa ⇒ hàng đợi) hoặc payload hết
/// hạn (`dead` ⇒ payer ký lại). Dựng lại một job mà tx cũ vẫn vào sổ không trả hai lần: contract chặn replay (R30).
/// Returned, not waited for: the sent jobs whose payload cannot be read, on a family without a gap-filler. Each may take days to
/// end, so the lane goes on and the caller runs [`rejoin`] beside it: the chain takes one of two transactions at a slot, and the
/// loser's job goes back to the queue.
pub async fn recover_lane(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
) -> Result<Vec<InflightJob>> {
    let (inflight, mut open) = Default::default();
    recover_into(adapter, external_pull, lane, worker, &inflight, &mut open).await
}

/// [`recover_lane`], a job whose transaction failed with its slot unused kept in `open` as one of this process.
async fn recover_into(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    inflight: &InflightSet,
    open: &mut Unsettled,
) -> Result<Vec<InflightJob>> {
    adapter.resend_journaled(lane).await?;
    let address = adapter.lanes()[lane].address.clone();
    let nc = external_pull
        .node_config_ref(
            adapter.chain_key().into(),
            Some(address),
            Some(worker.into()),
        )
        .await?;
    adapter.refresh_tokens(&nc);
    let mut beside = vec![];
    for j in nc.inflight {
        if j.tx_hash.is_none() {
            // Chưa ký ⇒ chưa gửi gì: journal `signed` luôn có trước lần gửi đầu.
            report(
                external_pull,
                Report {
                    error: Some("node restarted before signing".into()),
                    ..rep(j.job_id, "queued")
                },
            )
            .await;
            continue;
        }
        if adapter.unreadable(&j.payload, lane).is_some() && !evm_rules(adapter) {
            beside.push(j);
            continue;
        }
        if let Some(failed) = rejoin(adapter, external_pull, lane, &j).await {
            let digest = adapter.digest(&j.payload).await.ok().flatten();
            let held = digest.and_then(|d| match adapter.call_key(&j.payload) {
                Some(c) => inflight.try_acquire_op(d, c),
                None => inflight.try_acquire(d),
            });
            let subject = adapter.subject(&j.payload);
            let subject = subject.and_then(|(k, relay)| inflight.hold_subject(k, relay));
            let held = inflight.with_hold(held, subject);
            let (tx, nonce) = (j.tx_hash.unwrap_or_default(), j.nonce.unwrap_or_default());
            open.add(external_pull, j.payload, (&tx, (lane, nonce)), failed, held)
                .await;
        }
    }
    Ok(beside)
}

/// Follows a job an earlier process sent to its end, its bytes gone. `Some`: its transaction failed with its slot unused, or is not
/// seen while its slot stands, which only the lane's next transaction would change.
pub(crate) async fn rejoin(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    j: &InflightJob,
) -> Option<Unused> {
    let tx_id = j.tx_hash.as_ref()?;
    info!(chain = %adapter.chain_key(), lane, job = j.job_id, tx = %tx_id, "re-checking in-flight job after restart");
    external_pull.found(&j.payload, tx_id, (lane, j.nonce.unwrap_or_default()));
    let f = InFlight {
        job: &j.payload,
        tx_id,
        // what a job that cannot be read says of its deadline is no deadline
        valid_until: match adapter.unreadable(&j.payload, lane) {
            Some(_) => 0,
            None => adapter.job_valid_until(&j.payload),
        },
        lane,
        signed: None,
        nonce: j.nonce,
        past: 0,
    };
    match follow(adapter, external_pull, f, Ok(()), None).await {
        Followed::Open(failed) => Some(failed),
        _ => None,
    }
}

/// NODE-LANE-0013: a tx that landed was billed, mined or reverted, so its fee goes to the lane's budget. A failed read never holds
/// the job's report: the budget misses that fee, which is logged and counted (`scaas_fee_unread_total`).
async fn meter(adapter: &dyn ChainAdapter, breaker: Option<&Mutex<Breaker>>, tx_id: &str) {
    let Some(k) = breaker else { return };
    let fee = adapter.tx_fee(tx_id).await;
    if let Err(e) = &fee {
        warn!(chain = %adapter.chain_key(), tx = tx_id, "tx_fee unread, not in the gas budget: {e:#}");
    }
    if let Ok(mut k) = k.lock() {
        match fee {
            Ok(Some(fee)) => k.spend(now(), fee),
            Ok(None) => {}
            Err(_) => k.fee_unread(),
        }
    }
}

const LOST: &str = "its transaction was not seen; its lane sequence moved on";

/// Why a job past its deadline is back in the queue: its lane's own transfer took the slot.
const FILLED: &str = "expired while unseen; its slot gap-filled";
/// A job past its deadline stays `broadcast` under this name while its lane's own transfer cannot be sent (RC-2).
const GAP_FILL_WAITS: &str = "GAP_FILL_WAITS";
/// How long, in the chain's own time, the transaction of a job whose payload cannot be read stays unseen where its signed bytes name
/// no limit: before the lane's own transfer may take its slot (Hedera), or before the job ends (Cosmos, Solana). Hedera's
/// documentation: "Transactions have a valid duration of up to 180 seconds" (transaction properties; the network's setting
/// `transaction.maxValidDuration`), so past it none is on its way.
pub(crate) const UNREAD_S: u64 = 600;
const UNREAD_OVER: &str = "its transaction was not seen for as long as one can be on its way";
/// Rounds a used slot waits for the receipt of the transfer sent for it (a minute), before its user counts as another.
const FILL_ROUNDS: u32 = 120;
/// Rounds a sent transfer stays unseen before it is sent again (5 s: consensus takes 3 to 5).
const FILL_RESEND: u32 = 10;

/// Tx chỉ vào được đúng slot sequence của nó. Slot đã bị dùng mà hỏi lại vẫn không thấy tx ⇒ nó không bao giờ vào sổ nữa.
/// Hedera's committed nonce only grows, so an endpoint that answers a lower one is behind (RC-5); Solana's sequence is a hash.
async fn lost(adapter: &dyn ChainAdapter, f: &InFlight<'_>) -> bool {
    let used = |n, s| match adapter.family() {
        Family::Hedera => s > n,
        _ => s != n,
    };
    let moved = matches!((f.nonce, adapter.sequence(f.lane).await), (Some(n), Ok(s)) if used(n, s));
    let gone = |s| matches!(s, Ok(TxStatus::Unknown | TxStatus::Unused(_)));
    moved && gone(adapter.tx_status(f.tx_id).await)
}

/// A transaction not seen whose bytes are gone, its slot free: it waits as one that left its slot unused (NODE-LANE-0026, 3).
async fn at_rest(adapter: &dyn ChainAdapter, f: &InFlight<'_>) -> Option<Unused> {
    let next = adapter.sequence(f.lane).await.ok()?;
    if !slotted(adapter) || f.nonce != Some(next) {
        return None;
    }
    // NEAR counts the life of the bytes from this height; elsewhere nothing was seen at one
    let height = match adapter.family() {
        Family::Near => adapter.unread_clock().await.ok()?.0,
        _ => 0,
    };
    Some(Unused {
        height,
        reason: "its transaction is not seen since the restart, and its slot stands".into(),
        cause: Cause::Slot,
    })
}

/// How a job that was sent and cannot be read ends: another relayer may have landed the same signed call, which only the payload
/// could tell, so it is neither `dead` nor sent again.
pub(crate) fn unread_end(why: &str) -> String {
    format!("unknown: its payload cannot be read here; {why}")
}

/// The end of a claimed job whose payload cannot be read (job-api.md#unreadable-in-flight): `None`, `dead`, only where none of
/// its transactions was recorded; from a source that does not say, it is not known whether one was sent.
pub(crate) fn unread_claim(sent: &Sent, why: &str) -> Option<String> {
    let what = format!("its payload cannot be read here; {why}");
    (*sent != Sent::No).then(|| sent.unknown(&what))
}

/// Why the nonce of a relay-fee payment through a router's escrow is no reading of its job.
pub(crate) const REFUND_SPENDS: &str =
    "a relay that was refunded has used the payment's nonce too: it does not say how the job ended";

/// [`ChainAdapter::op_consumed`]'s answer for a job with nothing that somebody could have landed for its subject: its op is absent or
/// has nothing in it ([`op_of`]), or its entry changes nothing a second time ([`crate::mark::NO_MARK`]). What this build does not decode
/// or does not know the form of is not among them: a newer node may land it ([`NoReading`]). The one answer on which a refused job
/// never sent ends `dead` with nothing read (NODE-LANE-0009): an adapter says it, it is never the default.
#[derive(Debug)]
pub struct NoOperation;

impl std::fmt::Display for NoOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no operation that has a nonce")
    }
}

impl std::error::Error for NoOperation {}

/// What `None` of [`ChainAdapter::op_consumed`] says of a refused job.
pub(crate) const NO_NONCE: &str = "no record of this kind tells whether another sender landed it";

/// Whether nothing stands in `v`: null, an empty text or `0x`, or a list or an object of such alone.
fn empty(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Null => true,
        Value::String(s) => matches!(s.trim(), "" | "0x"),
        Value::Array(a) => a.iter().all(empty),
        Value::Object(o) => o.values().all(empty),
        _ => false,
    }
}

/// The op a job carries, or [`NoOperation`] where there is none or nothing in it. In any other form it may be the operation of a later
/// release, so what does not read of it is [`NoReading`].
pub(crate) fn op_of(job: &Job) -> Result<&serde_json::Value, NoOperation> {
    job.op.as_ref().filter(|o| !empty(o)).ok_or(NoOperation)
}

/// The op a job's `payload` signs, for the read of its nonce alone: this node's own rules may refuse the job, and the op has a nonce all
/// the same (NODE-LANE-0009). [`NoOperation`]: by [`op_of`]. [`NoReading`]: the payload is no hex, or this build does not decode it
/// (another label, a holder tag, a further field, bytes behind it), where a later one may; or `elsewhere` says why the nonce cannot be read on
/// this chain or with this configuration.
pub(crate) fn signed_op<T>(
    job: &Job,
    decode: impl FnOnce(&[u8]) -> Result<T>,
    elsewhere: impl FnOnce(&T, &serde_json::Value) -> Option<&'static str>,
) -> Result<T> {
    let o = op_of(job)?;
    let hex = o["payload"].as_str().unwrap_or_default().trim();
    let bytes = alloy::hex::decode(hex.trim_start_matches("0x")).ok();
    let bytes = bytes.filter(|b| !b.is_empty());
    let bytes = bytes.ok_or_else(|| NoReading::new("its op has no payload in hex"))?;
    let op = decode(&bytes)
        .map_err(|e| NoReading::new(format!("its payload does not decode here: {e:#}")))?;
    match elsewhere(&op, o) {
        Some(why) => Err(NoReading::new(why).into()),
        None => Ok(op),
    }
}

/// The longest answer read of a contract that a job names, where a nonce or a flag is asked of it. The sender may have deployed it, so an
/// answer over this bound, or nested over the reader's, is its own and no reading ([`over_bound`]), never an endpoint that failed: that
/// would hold the job for as long as its sender likes.
pub(crate) const VIEW_MAX: usize = 64 << 10;

/// One request to the first endpoint for such an answer: its status and its JSON (`null` for no body). The status comes first: of one
/// other than 2xx the body bounds nothing, and is `null` where it is no JSON within [`VIEW_MAX`] (an error page).
pub(crate) async fn view_first<P: scaas_rpc::pool::Probe>(
    client: &scaas_rpc::family::Client,
    probe: &P,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<(u16, serde_json::Value)> {
    use scaas_rpc::family::{admit_first, FamilyError, ANSWER_MAX};
    admit_first(client, probe, 0).await?;
    let method = match body {
        Some(_) => reqwest::Method::POST,
        None => reqwest::Method::GET,
    };
    let (body, json) = (body.map(|b| b.to_string().into()), "application/json");
    let answer = client.raw_any_at(0, method, path, body, json, ANSWER_MAX, None);
    let read = answer.await.and_then(|(status, b)| {
        let v = scaas_rpc::http::decode(&b, VIEW_MAX);
        if b.iter().all(u8::is_ascii_whitespace) || !(200..300).contains(&status) {
            return Ok((status, v.unwrap_or_default()));
        }
        let failed = |k| scaas_rpc::EndpointFailure::new(0, k, "the answer");
        Ok((status, v.map_err(|k| FamilyError::Failure(failed(k)))?))
    });
    read.map_err(|e| over_bound(&e).map_or_else(|| e.into(), Into::into))
}

/// [`NoReading`] of an answer over a bound, [`VIEW_MAX`]'s or the nesting's.
pub(crate) fn over_bound(e: &scaas_rpc::family::FamilyError) -> Option<NoReading> {
    use scaas_rpc::{family::FamilyError, FailureKind};
    match e {
        FamilyError::Failure(f)
            if matches!(
                f.kind,
                FailureKind::AnswerTooLarge | FailureKind::AnswerTooDeep
            ) =>
        {
            Some(NoReading::new(format!("the contract's answer: {e}")))
        }
        _ => None,
    }
}

/// How a job that is refused, and of which no transaction of ours is out, ends: an op has a nonce, which another relayer or an earlier
/// build may have used, so it is read first (NODE-LANE-0009). Only a nonce read unused and [`NoOperation`] end it `dead`, never sent;
/// every other answer is unknown. `unread` names the hold of a read that failed.
async fn refused_end(
    adapter: &dyn ChainAdapter,
    sent: &Sent,
    job: &Job,
    why: String,
    unread: &str,
) -> Verdict {
    match adapter.op_consumed(job).await {
        Ok(Some(true)) => Verdict::Consumed(None),
        Ok(Some(false)) if *sent == Sent::No => Verdict::Dead(why),
        Ok(Some(false)) => Verdict::Consumed(Some(sent.unknown(&why))),
        Ok(None) => Verdict::Consumed(Some(sent.unknown(&format!("{why}; {NO_NONCE}")))),
        Err(e) if e.is::<NoOperation>() => match unread_claim(sent, &why) {
            Some(e) => Verdict::Consumed(Some(e)),
            None => Verdict::Dead(why),
        },
        Err(e) if e.is::<NoReading>() => {
            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))
        }
        // a job of ours waits for the read; another no longer than its own deadline for an answer that may be its contract's
        Err(e)
            if adapter.family() == Family::Ton
                && !matches!(sent, Sent::Yes(_))
                && crate::adapters::ton::waited(&e, adapter.job_valid_until(job)) =>
        {
            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))
        }
        Err(e) => Verdict::Hold(format!("{unread}: {e:#}; {why}"), now() + UNREAD_WAIT),
    }
}

/// [`refused_end`] of a claimed job whose content this node refuses, by a rule of its own or because it does not read
/// (job-api.md#unreadable-in-flight).
async fn content_end(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    job: &Job,
    why: String,
) -> Verdict {
    refused_end(adapter, &external_pull.sent(job), job, why, "op_consumed").await
}

/// Whether the revert of `f`, one of several transactions of its job, is the second one billed with the op's nonce unused, none of the
/// others seen: nothing is left to wait for, and the subject makes the lane pay no third time. A first revert is forgotten, so its
/// job may be built again.
async fn twice_billed(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    f: &InFlight<'_>,
    op: Option<bool>,
) -> bool {
    let again = external_pull.billed_again(f.job.id);
    if !again || op != Some(false) {
        external_pull.never_ran(f.job.id, f.tx_id);
        return false;
    }
    let Sent::Yes(all) = external_pull.sent(f.job) else {
        return true;
    };
    for (tx, _) in all.iter().filter(|t| t.0 != f.tx_id) {
        if !matches!(adapter.tx_status(tx).await, Ok(TxStatus::Unknown)) {
            return false;
        }
    }
    true
}

/// Before a claimed job is built: one of its transactions went out before, and another beside it could run too. A payment's nonce
/// refuses the second; an order's fill has none (Soroban's `settle` of two UA makers, Hedera's `mtxSettle`), so a kind without a
/// consumption read is built again only at the standing slot that its transaction failed to use (NODE-LANE-0026, 3).
async fn settle_sent(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    job: &Job,
    lane: usize,
    breaker: Option<&Mutex<Breaker>>,
) -> Gate {
    let Sent::Yes(known) = external_pull.sent(job) else {
        return Gate::Build(None);
    };
    // one that landed: it ran, or else failed while each of the others is unknown
    let mut landed = None;
    for one in &known {
        let tx = &one.0;
        let v = match adapter.tx_status(tx).await {
            Ok(TxStatus::Unknown | TxStatus::Unused(_)) => continue,
            Ok(TxStatus::Mined { .. }) => {
                landed = Some(one);
                break;
            }
            Ok(TxStatus::Reverted { .. }) => {
                if let Some((failed, _)) = landed.replace(one) {
                    external_pull.never_ran(job.id, failed);
                }
                continue;
            }
            Ok(TxStatus::Pending) => {
                let why = format!("{}: {tx}", guard::SEND_PENDING);
                Verdict::Hold(why, now() + NOT_PAST_WAIT)
            }
            Err(e) if e.is::<Rejected>() => {
                external_pull.never_ran(job.id, tx);
                continue;
            }
            Err(e) => {
                let why = format!("{EXPIRY_UNREAD}: the status of {tx}: {e:#}");
                Verdict::Hold(why, now() + UNREAD_WAIT)
            }
        };
        return Gate::Told(end(external_pull, job.id, v).await);
    }
    // the row takes its hash again, and `follow` reports how it ended
    if let Some((tx, (at, nonce))) = landed {
        let r = Report {
            tx_hash: Some(tx.clone()),
            outer_nonce: Some(*nonce),
            ..rep(job.id, "signed")
        };
        if !report(external_pull, r).await {
            let v = Verdict::Requeue("journal write failed".into());
            return Gate::Told(end(external_pull, job.id, v).await);
        }
        let f = InFlight {
            job,
            tx_id: tx,
            valid_until: 0,
            lane: *at,
            signed: None,
            nonce: Some(*nonce),
            past: 0,
        };
        return Gate::Told(
            match follow(adapter, external_pull, f, Ok(()), breaker).await {
                Followed::Ended => None,
                Followed::Back(why) => Some(why),
                Followed::Open(u) => end(external_pull, job.id, Verdict::Requeue(u.reason)).await,
            },
        );
    }
    let sent = external_pull.sent(job);
    let Sent::Yes(known) = &sent else {
        return Gate::Build(None);
    };
    let read = recorded(adapter.op_consumed(job).await);
    let why = match &read {
        Err(e) => format!("{e:#}"),
        Ok(_) => NO_RECORD.into(),
    };
    let v = match no_reading(read) {
        Ok(Some(false)) => return Gate::Build(None),
        Ok(Some(true)) => Verdict::Consumed(None),
        // one failed with its slot unused: the next one signs that slot, so at most one lands, or the job waits as before
        Ok(None) => match external_pull.unsettled(job.id) {
            Some(last) if !external_pull.forgot(job.id) => {
                return match at_its_slot(adapter, lane, known).await {
                    Ok(true) => Gate::Build(Some(last.1)),
                    _ => Gate::Wait(last.1 .0),
                }
            }
            _ => Verdict::Consumed(Some(sent.unknown(&why))),
        },
        Err(_) => Verdict::Hold(format!("{EXPIRY_UNREAD}: {why}"), now() + UNREAD_WAIT),
    };
    Gate::Told(end(external_pull, job.id, v).await)
}

/// What [`settle_sent`] says of a claimed job.
enum Gate {
    /// Build it. `Some`: it has no mark, so at this slot alone, which one of its transactions left unused.
    Build(Option<Slot>),
    /// It has no mark and another slot stands: it goes back to the unsettled ones of this lane, which signed it last.
    Wait(usize),
    /// It is reported, as [`end`] tells.
    Told(Option<String>),
}

/// [`ChainAdapter::op_consumed`] of a job whose transaction is followed: a contract that answers no reading of its nonce ([`NoReading`])
/// leaves it without a record, or a revert of ours would be asked about for ever and the lane with it.
async fn consumption(adapter: &dyn ChainAdapter, job: &Job) -> Result<Option<bool>> {
    no_reading(recorded(adapter.op_consumed(job).await))
}

/// [`consumption`] at or above the height that shows a failure (NODE-LANE-0026, 1).
async fn consumption_from(
    adapter: &dyn ChainAdapter,
    job: &Job,
    height: Option<u64>,
) -> Result<Option<bool>> {
    match height {
        Some(h) => no_reading(recorded(adapter.op_consumed_from(job, h).await)),
        None => consumption(adapter, job).await,
    }
}

/// [`NoReading`] as `None`: both say that nothing was read.
fn no_reading(read: Result<Option<bool>>) -> Result<Option<bool>> {
    match read {
        Err(e) if e.is::<NoReading>() => Ok(None),
        r => r,
    }
}

/// [`ChainAdapter::op_consumed`] where only a record counts: [`NoOperation`] has none, as `None`.
pub(crate) fn recorded<T>(read: Result<Option<T>>) -> Result<Option<T>> {
    match read {
        Err(e) if e.is::<NoOperation>() => Ok(None),
        r => r,
    }
}

/// What a job whose slot is used, its transaction not seen, is reported as. On Hedera (NODE-LANE-0009, RC-3) the subject's nonce
/// decides: spent `consumed`, unspent back in the queue, and without such a read what is known, never sent again; `None`:
/// unread, asked again. The other families: back in the queue, where the contract's replay guard answers; an op with no record to
/// read is not (a second build would be refused, and `dead`, though it ran): a minute without a status, and it ends as Hedera's.
async fn lost_end(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    f: &InFlight<'_>,
    rounds: u32,
) -> Option<(&'static str, String)> {
    if adapter.family() != Family::Hedera {
        return match consumption(adapter, f.job).await {
            Ok(None) if rounds < UNSEEN_ROUNDS => None,
            Ok(None) => Some(("consumed", external_pull.sent(f.job).unknown(LOST))),
            _ => Some(("queued", LOST.into())),
        };
    }
    match consumption(adapter, f.job).await {
        Ok(Some(true)) => Some(("consumed", "unknown".into())),
        Ok(Some(false)) => Some(("queued", LOST.into())),
        Ok(None) => Some(("consumed", external_pull.sent(f.job).unknown(LOST))),
        Err(e) => {
            warn!(chain = %adapter.chain_key(), job = f.job.id, "slot used, op_consumed unreadable; asked again: {e:#}");
            None
        }
    }
}

/// One round of the transfer for `f`'s slot: sent while the slot is free, and again, signed at the current price, after
/// [`FILL_RESEND`] rounds unseen. `sent` keeps every hash the relay may have taken (F-1): a refused resend drops none, since one
/// of them may be why. `Ok(true)`: a receipt is there, so nothing else can land at the slot. `Err`: not sent, by whom and why.
async fn fill(
    adapter: &dyn ChainAdapter,
    f: &InFlight<'_>,
    built: Built,
    sent: &mut Vec<String>,
    unseen: &mut u32,
    breaker: Option<&Mutex<Breaker>>,
) -> Result<bool> {
    for tx in sent.clone() {
        match adapter.tx_status(&tx).await {
            Ok(TxStatus::Mined { .. } | TxStatus::Reverted { .. }) => {
                meter(adapter, breaker, &tx).await;
                return Ok(true);
            }
            Ok(TxStatus::Pending) => return Ok(false),
            Ok(TxStatus::Unknown) => {}
            Ok(TxStatus::Unused(u)) => {
                sent.retain(|t| *t != tx);
                bail!("{}", u.reason);
            }
            // the network refused it without running it: it never lands
            Err(e) if e.downcast_ref::<Rejected>().is_some() => {
                sent.retain(|t| *t != tx);
                return Err(e);
            }
            Err(e) => {
                warn!(chain = %adapter.chain_key(), job = f.job.id, "gap-filler's status unread; asked again: {e:#}");
                return Ok(false);
            }
        }
    }
    *unseen += 1;
    if !sent.is_empty() && *unseen < FILL_RESEND {
        return Ok(false);
    }
    let Some(n) = f.nonce else {
        bail!("the slot of its transaction is not known");
    };
    if adapter.sequence(f.lane).await? != n {
        return Ok(false); // used (`lost` decides), or an endpoint behind
    }
    let s = adapter.sign(built, f.lane, n).await?;
    let r = adapter.submit(&s).await;
    let refused = matches!(&r, Err(e) if e.downcast_ref::<Rejected>().is_some());
    if !refused && !sent.contains(&s.tx_id) {
        sent.push(s.tx_id);
    }
    *unseen = 0;
    r.map(|()| false)
}

/// Một tx đang bay. `signed` = bytes còn trong tay (gửi lại được); `None` sau khởi động lại.
struct InFlight<'a> {
    job: &'a Job,
    tx_id: &'a str,
    valid_until: u64,
    lane: usize,
    signed: Option<&'a Signed>,
    nonce: Option<u64>,
    /// The height of a failure of these very bytes that is counted already ([`ExternalPull::failed_at`]), or 0.
    past: u64,
}

/// How [`follow`] leaves a job.
enum Followed {
    Ended,
    /// Back in the queue, and why.
    Back(String),
    /// `broadcast`: its transaction failed with its slot unused (NODE-LANE-0026).
    Open(Unused),
}

impl From<Option<String>> for Followed {
    fn from(back: Option<String>) -> Self {
        back.map_or(Self::Ended, Self::Back)
    }
}

/// Theo dõi tới mined/reverted/consumed/queued/dead. `sent` = kết quả lần gửi gần nhất. `Some(why)` = the job is back in the queue.
/// R80: revert ⇒ kiểm `op_consumed` trước (review H3); trước MỖI lần gửi lại cũng vậy. Đã tiêu thụ ⇒ báo `consumed`
/// một lần, thôi gửi lại, vẫn giữ lane theo dõi tx tới trạng thái cuối hoặc hết hạn (không báo gì thêm ngoài `mined`).
async fn follow(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    f: InFlight<'_>,
    mut sent: Result<()>,
    breaker: Option<&Mutex<Breaker>>,
) -> Followed {
    let job = f.job.id;
    let (mut consumed, mut metered) = (false, false);
    // rounds in a row that saw the slot used; the transfers sent for it, the rounds since the last one, a refusal reported
    let (mut used, mut fills, mut unseen, mut waits) = (0, vec![], 0, false);
    let mut pause = STATUS_POLL;
    // NODE-LANE-0009: a family's job ends on the chain's time; the EVM contracts' (Hedera here) by the slot's gap-filler
    let family = !evm_rules(adapter);
    let mut asked = 0;
    // a job that cannot be read goes back to no queue: its next claim could only call it `dead`
    let unread = f.signed.is_none() && adapter.unreadable(f.job, f.lane).is_some();
    let back = |why: String| match unread {
        true => ("consumed", unread_end(&format!("{why}; sent {}", f.tx_id))),
        false => ("queued", why),
    };
    // where the chain stood ([`ChainAdapter::unread_clock`]) at the first round that did not see its transaction
    let mut since = None;
    // rounds unseen with its bytes in hand
    let mut held = 0u32;
    // another of its transactions may have run: how this one ended does not end the job
    let beside = !unread && external_pull.sent_beside(job, f.tx_id);
    let mut told = sent.is_ok();
    loop {
        let status = match adapter.tx_status(f.tx_id).await {
            // counted already: the same bytes went out again; and how a job that cannot be read ends, its slot tells
            Ok(TxStatus::Unused(u)) if unread || u.height <= f.past => Ok(TxStatus::Unknown),
            s => s,
        };
        match status {
            Ok(TxStatus::Mined { tx_hash, .. }) => {
                meter(adapter, breaker, f.tx_id).await;
                report(
                    external_pull,
                    Report {
                        tx_hash,
                        ..rep(job, "mined")
                    },
                )
                .await;
                return Followed::Ended;
            }
            Ok(TxStatus::Unused(_)) if consumed => return Followed::Ended,
            Ok(TxStatus::Unused(failed)) => return Followed::Open(failed),
            Ok(TxStatus::Reverted { height, reason }) => {
                // once: this arm runs again while `op_consumed` is unreadable
                if !std::mem::replace(&mut metered, true) {
                    meter(adapter, breaker, f.tx_id).await;
                }
                if consumed {
                    return Followed::Ended;
                }
                match consumption_from(adapter, f.job, height).await {
                    Ok(Some(true)) => {
                        report(
                            external_pull,
                            Report {
                                error: Some(format!("unknown; ours reverted: {reason}")),
                                ..rep(job, "consumed")
                            },
                        )
                        .await;
                        return Followed::Ended;
                    }
                    // NODE-LANE-0014, NODE-GEN-0011: built again once, for the earlier one may land; the second billed revert ends
                    // the job. Not while the earlier one is pending or unread: then this hash stays known, and the next claim
                    // settles the job by all of them
                    Ok(op) if beside && !twice_billed(adapter, external_pull, &f, op).await => {
                        let why = Some(format!("{} reverted: {reason}", f.tx_id));
                        let v = claim_end(adapter, external_pull, f.job, f.lane, why).await;
                        return end(external_pull, job, v).await.into();
                    }
                    Ok(_) => {
                        let (state, error) = match unread {
                            true => back(format!("ours reverted: {reason}")),
                            false => ("reverted", reason),
                        };
                        report(
                            external_pull,
                            Report {
                                error: Some(error),
                                ..rep(job, state)
                            },
                        )
                        .await;
                        return Followed::Ended;
                    }
                    Err(e) => {
                        warn!(chain = %adapter.chain_key(), job, "reverted, op_consumed unreadable; retry: {e:#}")
                    }
                }
            }
            Ok(TxStatus::Pending) => since = None,
            Err(e) if e.downcast_ref::<Rejected>().is_some() => {
                if consumed {
                    return Followed::Ended;
                }
                external_pull.never_ran(job, f.tx_id);
                let (state, why) = back(e.to_string());
                report(
                    external_pull,
                    Report {
                        error: Some(why.clone()),
                        ..rep(job, state)
                    },
                )
                .await;
                return (state == "queued").then_some(why).into();
            }
            // Fable recheck 6 R6-1: an unread status is no answer: asked again, never a verdict (the pipelined lane's `track`)
            Err(e) => {
                warn!(chain = %adapter.chain_key(), job, "tx_status unread; asked again: {e:#}")
            }
            Ok(TxStatus::Unknown) => {
                // the network's answer leaves the outcome open and names a cause the operator can lift: said once
                let open = sent.as_ref().err().map(|e| format!("{e:#}"));
                let open = open.filter(|e| e.starts_with(guard::SEND_NOT_TAKEN) && !waits);
                if let Some(why) = open {
                    waits = true;
                    let r = Report {
                        error: Some(why),
                        ..rep(job, "broadcast")
                    };
                    report(external_pull, r).await;
                }
                // Hỏi trạng thái TRƯỚC: bị từ chối khi gửi lại có thể vì tx lần trước đã vào khối.
                if let Some(r) = sent
                    .as_ref()
                    .err()
                    .and_then(|e| e.downcast_ref::<Refused>())
                {
                    if consumed {
                        return Followed::Ended;
                    }
                    // as a simulation that refused; an earlier send of these bytes may have landed
                    let why = Some(r.0.clone());
                    let v = match claim_end(adapter, external_pull, f.job, f.lane, why).await {
                        Verdict::Dead(_) if !adapter.says_expired(&r.0) => {
                            Verdict::Dead(r.to_string())
                        }
                        v => v,
                    };
                    return end(external_pull, job, v).await.into();
                }
                let refused = sent.as_ref().err().and_then(|e| e.downcast_ref::<Unused>());
                if let Some(u) = refused {
                    return match consumed {
                        true => Followed::Ended,
                        false => Followed::Open(u.clone()),
                    };
                }
                // Before `Rejected`: a job past its deadline back in the queue would be rejected the same way on every claim.
                // A deadline that cannot be read (0) is no deadline: its slot settles it.
                let grace = if family { 0 } else { EXPIRY_GRACE };
                let expired = f.valid_until != 0 && now() > f.valid_until.saturating_add(grace);
                // no deadline to wait for: past this its transaction cannot be on its way any more
                let over = unread
                    && match adapter.unread_clock().await {
                        Ok((at, limit)) => at.saturating_sub(*since.get_or_insert(at)) >= limit,
                        Err(e) => {
                            warn!(chain = %adapter.chain_key(), job, "payload not readable, the chain's clock unread; asked again: {e:#}");
                            false
                        }
                    };
                if expired && consumed {
                    return Followed::Ended;
                }
                if f.signed.is_none() && !unread && !expired {
                    if let Some(waits) = at_rest(adapter, &f).await {
                        return Followed::Open(waits);
                    }
                }
                if expired && family {
                    let read = adapter.expiry(f.job, f.lane).await;
                    // Soroban: its transaction's own time bound is shorter than the signed deadline, so its bytes can land no more:
                    // a new one is built, at the same sequence number
                    let ahead = match &read {
                        Ok(Expiry::Unspent(until, false)) => Some(until),
                        // no record would refuse a second one: its slot is free in a state itself past the bound its bytes sign,
                        // whatever the node's clock says of an endpoint that lags
                        Ok(Expiry::NoRead(until, false, next, Some(t)))
                            if *next == f.nonce && *t > f.valid_until =>
                        {
                            Some(until)
                        }
                        _ => None,
                    };
                    let shorter = ahead.is_some_and(|until| match until {
                        crate::typed::Bound::Time(d)
                        | crate::typed::Bound::First { time: d, .. } => *d > f.valid_until,
                        crate::typed::Bound::Block(_) => true,
                    });
                    if shorter && now() > f.valid_until.saturating_add(EXPIRY_GRACE) {
                        if matches!(read, Ok(Expiry::NoRead(..))) {
                            external_pull.never_ran(job, f.tx_id);
                        }
                        let why = "its transaction's time bound passed before the signed deadline";
                        report(
                            external_pull,
                            Report {
                                error: Some(why.into()),
                                ..rep(job, "queued")
                            },
                        )
                        .await;
                        return Followed::Back(why.into());
                    }
                    // nothing yet says how it ends: the chain unread, or a kind with no record whose slot is used
                    let open = match &read {
                        Err(_) => true,
                        Ok(Expiry::NoRead(_, true, next, _)) => match (next, f.nonce) {
                            (Some(next), Some(n)) => *next > n,
                            _ => true,
                        },
                        Ok(_) => false,
                    };
                    asked = if open { asked + 1 } else { 0 };
                    let over = asked >= ASK_ROUNDS;
                    let v = if over && matches!(consumption(adapter, f.job).await, Ok(None)) {
                        // no read will ever tell: its transaction may have run
                        Verdict::Consumed(Some(external_pull.sent(f.job).unknown(LOST)))
                    } else if open && read.is_ok() {
                        Verdict::Requeue("its slot is used, its transaction not seen".into())
                    } else {
                        let ours = Some(guard::EXPIRED.to_string());
                        match expiry_verdict(adapter, f.job, read, ours).await {
                            Verdict::Dead(_) if beside => {
                                claim_end(adapter, external_pull, f.job, f.lane, None).await
                            }
                            v => v,
                        }
                    };
                    match v {
                        // read again as a claimed job, never built
                        v @ Verdict::Hold(..) if over => {
                            return end(external_pull, job, v).await.into()
                        }
                        // its transaction may still land: `broadcast` while the state is not past the deadline
                        Verdict::Requeue(why) | Verdict::Hold(why, _) => {
                            warn!(chain = %adapter.chain_key(), job, "in flight past its deadline; asked again: {why}");
                            pause = (pause * 2).min(BACKOFF_MAX);
                        }
                        v => return end(external_pull, job, v).await.into(),
                    }
                } else if expired || (over && !family) {
                    // Fable recheck 6 R6-1: the op may have landed (an unseen transaction, another relayer): `consumed` first; an
                    // unreadable answer is asked again, never `dead`
                    let op = consumption(adapter, f.job).await;
                    if let Err(e) = &op {
                        warn!(chain = %adapter.chain_key(), job, "expired, op_consumed unreadable; asked again: {e:#}");
                    }
                    let built = match (&op, adapter.filler(f.lane).await) {
                        (Ok(Some(true)), _) => {
                            report(
                                external_pull,
                                Report {
                                    error: Some("unknown".into()),
                                    ..rep(job, "consumed")
                                },
                            )
                            .await;
                            return Followed::Ended;
                        }
                        (Ok(_), Ok(None)) => {
                            report(
                                external_pull,
                                Report {
                                    error: Some(EXPIRED.into()),
                                    ..rep(job, "dead")
                                },
                            )
                            .await;
                            return Followed::Ended;
                        }
                        (Err(_), Ok(None)) => None,
                        (_, Ok(Some(b))) => Some(Ok(b)),
                        (_, Err(e)) => Some(Err(anyhow!("{e}"))),
                    };
                    // RC-1, RC-2: its transaction may still land, so the job stays `broadcast` until its slot is settled: the
                    // transfer's receipt puts it back in the queue, where its next look ends it
                    let filled = match built {
                        None => Ok(false),
                        Some(Ok(b)) => fill(adapter, &f, b, &mut fills, &mut unseen, breaker).await,
                        Some(Err(e)) => Err(e),
                    };
                    match filled {
                        Ok(true) => {
                            external_pull.never_ran(job, f.tx_id);
                            let (state, why) = back(match unread {
                                true => "its transaction was not seen; its slot gap-filled".into(),
                                false => FILLED.into(),
                            });
                            report(
                                external_pull,
                                Report {
                                    error: Some(why.clone()),
                                    ..rep(job, state)
                                },
                            )
                            .await;
                            return (state == "queued").then_some(why).into();
                        }
                        Ok(false) => pause = STATUS_POLL,
                        Err(e) => {
                            pause = (pause * 2).min(BACKOFF_MAX);
                            let why = format!("{GAP_FILL_WAITS}: {e:#}");
                            warn!(chain = %adapter.chain_key(), job, "{why}");
                            // once a slot: the relay's text may name each request (F-2)
                            if !std::mem::replace(&mut waits, true) {
                                let r = Report {
                                    error: Some(why),
                                    ..rep(job, "broadcast")
                                };
                                report(external_pull, r).await;
                            }
                        }
                    }
                }
                if let Some(r) = sent
                    .as_ref()
                    .err()
                    .filter(|_| !expired || family)
                    .and_then(|e| e.downcast_ref::<Rejected>())
                {
                    if consumed {
                        return Followed::Ended;
                    }
                    report(
                        external_pull,
                        Report {
                            error: Some(r.to_string()),
                            ..rep(job, "queued")
                        },
                    )
                    .await;
                    return Followed::Back(r.to_string());
                }
                match f.signed {
                    // the same bytes again, the pause between two sends doubling, for a minute; then its slot is looked at too
                    Some(signed)
                        if sent.is_err() && !consumed && !expired && held < UNSEEN_ROUNDS =>
                    {
                        held += 1;
                        match consumption(adapter, f.job).await {
                            Ok(Some(true)) => {
                                consumed = true;
                                report(
                                    external_pull,
                                    Report {
                                        error: Some("unknown".into()),
                                        ..rep(job, "consumed")
                                    },
                                )
                                .await;
                            }
                            Ok(_) if !held.is_power_of_two() => {}
                            Ok(_) => {
                                sent = adapter.submit(signed).await;
                                match &sent {
                                    Ok(()) => held = 0,
                                    Err(e) => {
                                        warn!(chain = %adapter.chain_key(), job, "sent again: {e:#}")
                                    }
                                }
                                if sent.is_ok() && !std::mem::replace(&mut told, true) {
                                    report(external_pull, rep(job, "broadcast")).await;
                                }
                            }
                            Err(e) => {
                                warn!(chain = %adapter.chain_key(), job, "op_consumed: {e:#}; no resend this round")
                            }
                        }
                    }
                    // a minute unseen: another transaction may have taken its slot after the network accepted it
                    Some(_) if !expired && held < UNSEEN_ROUNDS => held += 1,
                    _ => {
                        // Algorand's sequence is its round: it tells of no slot, only that the chain goes on
                        let slot =
                            adapter.family() != Family::Algorand || !(unread || f.signed.is_some());
                        let over = over && family;
                        used = match over || (slot && lost(adapter, &f).await) {
                            true => used + 1,
                            false => 0,
                        };
                        // its slot not seen used: the network dropped it, so the same bytes go out again (their own bound passed: `Rejected`)
                        if used == 0 && f.signed.is_some() && !expired && !consumed {
                            (held, sent) = (0, Err(anyhow!("unseen for a minute")));
                        }
                        if unread && family {
                            // it may take days: the chain is asked less often
                            pause = match used {
                                0 => (pause * 2).min(BACKOFF_MAX),
                                _ => STATUS_POLL,
                            };
                        }
                        // seen on two rounds: a receipt may lag the nonce (RC-5)
                        let end = match used {
                            0 | 1 => None,
                            _ if over => Some(("queued", UNREAD_OVER.into())),
                            _ if !fills.is_empty() && used < FILL_ROUNDS => None,
                            _ => lost_end(adapter, external_pull, &f, used).await,
                        };
                        let end = end.map(|(state, why)| match state {
                            "queued" => back(why),
                            _ => (state, why),
                        });
                        if let Some((state, why)) = end {
                            if consumed {
                                return Followed::Ended;
                            }
                            report(
                                external_pull,
                                Report {
                                    error: Some(why.clone()),
                                    ..rep(job, state)
                                },
                            )
                            .await;
                            return (state == "queued").then_some(why).into();
                        }
                    }
                }
            }
        }
        tokio::time::sleep(pause).await;
    }
}

/// `true` = đã xử lý một job (đi tiếp ngay).
pub async fn lane_step(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
) -> Result<bool> {
    lane_step_metered(adapter, external_pull, lane, worker, None).await
}

/// `lane_step` + ghi phí thực trả của tx đã vào sổ (mined hoặc reverted) vào ngân sách gas của lane.
pub async fn lane_step_metered(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
) -> Result<bool> {
    Ok(!matches!(
        step_once(
            adapter,
            external_pull,
            lane,
            worker,
            breaker,
            &InflightSet::default()
        )
        .await?,
        Step::Idle
    ))
}

/// Kết quả một vòng lane. `Retry` = job đã về hàng đợi, every cause: the queue is oldest first, so it comes straight back, and
/// the runner backs off (merge TODO c) so a job put back is never a tight loop.
pub(crate) enum Step {
    Idle,
    Done,
    Retry(String),
}

/// Owner rulings I-2 and 2026-11-02: `call` jobs and a plain `signed_op` (no `op.kind`; a job with no kind is one) stop at
/// `call_budget_pct` of the hour's budget, every other kind runs to all of it; `in_call_share` lets a family refine it. Soroban's,
/// whose `call` job is free to the client; Hedera's run on this runner with the EVM rules, and EVM has its own runner.
pub fn call_share_by_kind(j: &Job) -> bool {
    match j.kind.as_deref() {
        Some("call") => true,
        None | Some("signed_op") => j.op.as_ref().is_none_or(|o| o["kind"].is_null()),
        _ => false,
    }
}

/// The adapters whose jobs [`crate::guard::revert_verdict`] ends (one rule for every runner of the EVM contracts).
fn evm_rules(adapter: &dyn ChainAdapter) -> bool {
    matches!(adapter.family(), Family::Evm | Family::Hedera)
}

fn calls_stopped(adapter: &dyn ChainAdapter, breaker: Option<&Mutex<Breaker>>) -> bool {
    adapter.family() == Family::Soroban
        && breaker.is_some_and(|k| k.lock().is_ok_and(|mut k| k.calls_stopped(now(), 0)))
}

/// NODE-GW-0011 "A row never leased still ends", as the EVM lane's `end_expired`: each expired row of the own queue, by one read of
/// the chain and through a lease. It sends nothing, so it runs whatever the breaker. One put back after a send is leased first, asked
/// for by its transactions, and ends as a claimed job ([`settle_sent`], [`claim_end`]).
async fn end_expired(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
    inflight: &InflightSet,
) -> Result<()> {
    let chain = adapter.chain_key().into();
    for (id, sent, job) in external_pull.expired(chain, worker, WINDOW).await? {
        let bad = |why: String| match unread_claim(&sent, &why) {
            Some(e) => Verdict::Consumed(Some(e)),
            None => Verdict::Dead(why),
        };
        let v = match job {
            Err(e) => bad(format!("bad payload: {e:#}")),
            // in flight on another path, which may still land
            Ok(j) if job_digest(&j).is_some_and(|d| inflight.contains(&d)) => continue,
            Ok(j) => match adapter.ops_digest(&j).await {
                Err(SimError::Revert(e)) => {
                    let why = format!("bad payload: {e}");
                    content_end(adapter, external_pull, &j, why).await
                }
                _ if sent != Sent::No => {
                    if external_pull.relay_claim(&[id], worker).await? == [id] {
                        let gate = settle_sent(adapter, external_pull, &j, lane, breaker).await;
                        if !matches!(gate, Gate::Told(_)) {
                            let v = claim_end(adapter, external_pull, &j, lane, None).await;
                            end(external_pull, id, v).await;
                        }
                    }
                    continue;
                }
                _ => {
                    let read = adapter.expiry(&j, lane).await;
                    expiry_verdict(adapter, &j, read, None).await
                }
            },
        };
        match v {
            // unread: no write, the step and the poll pass it until then
            Verdict::Hold(_, next) => external_pull.hold(id, next),
            Verdict::Requeue(_) => {}
            v => {
                if external_pull.relay_claim(&[id], worker).await? == [id] {
                    end(external_pull, id, v).await;
                }
            }
        }
    }
    Ok(())
}

/// [`step_lane`] of a lane with no unsettled job; one left unsettled is let go.
pub(crate) async fn step_once(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
    inflight: &InflightSet,
) -> Result<Step> {
    let open = &mut Unsettled::default();
    step_lane(
        adapter,
        external_pull,
        lane,
        worker,
        breaker,
        inflight,
        open,
    )
    .await
}

/// One round of a lane: its unsettled jobs are looked at, then one job is claimed and followed, or an unsettled one built again.
async fn step_lane(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
    inflight: &InflightSet,
    open: &mut Unsettled,
) -> Result<Step> {
    end_expired(adapter, external_pull, lane, worker, breaker, inflight).await?;
    open.settle(adapter, external_pull, lane, breaker).await;
    if breaker.is_some_and(|k| {
        k.lock()
            .map(|mut k| k.open(now()))
            .unwrap_or(None)
            .is_some()
    }) {
        return Ok(Step::Idle);
    }
    let held = calls_stopped(adapter, breaker);
    if open.full() {
        return rebuild(adapter, external_pull, lane, worker, breaker, open).await;
    }
    // ponytail: the pull path has no notion of kind, so a wider read reaches a payment behind stopped `call` jobs. A backlog over
    // 50 can hide a payment across windows here; the node's own queue claims by kind (NODE-JOB-0021, SPECIFIED).
    let jobs = external_pull
        .relay_poll_ref(
            adapter.chain_key().into(),
            worker,
            inflight.held(),
            if held { HELD_CALLS_POLL } else { WINDOW },
        )
        .await?;
    let mut job = None;
    for j in jobs {
        if held && adapter.in_call_share(&j) {
            continue;
        }
        // N2: digest đang bay ở lane/đường khác ⇒ bỏ qua TRƯỚC claim (không claim, không báo).
        if job_digest(&j).is_some_and(|d| inflight.contains(&d))
            || adapter.call_key(&j).is_some_and(|c| inflight.contains(&c))
        {
            continue;
        }
        if external_pull
            .relay_claim(&[j.id], worker)
            .await?
            .contains(&j.id)
        {
            job = Some(j);
            break;
        }
    }
    let Some(job) = job else {
        return rebuild(adapter, external_pull, lane, worker, breaker, open).await;
    };
    // Before its deadline (job-api.md#unreadable-in-flight). CTR-MTX-0086, one rule on every family: a payee-fee field is refused by
    // name, never relayed without it
    let fee = crate::submit::refuse_payee_fee_fields(&job);
    if let Some(why) = fee
        .err()
        .map(|e| e.to_string())
        .or_else(|| adapter.unreadable(&job, lane))
    {
        let v = content_end(adapter, external_pull, &job, why).await;
        end(external_pull, job.id, v).await;
        return Ok(Step::Done);
    }
    // G2: giữ digest tới khi `follow` xong (guard rơi ở mọi lối ra của hàm này).
    let digest = match adapter.digest(&job).await {
        Ok(d) => d,
        Err(SimError::Revert(_)) => None,
        Err(SimError::Transport(r)) => {
            report(
                external_pull,
                Report {
                    error: Some(format!("rpc: {r}")),
                    ..rep(job.id, "queued")
                },
            )
            .await;
            return Ok(Step::Retry(format!("rpc: {r}")));
        }
    };
    let call = adapter.call_key(&job);
    let _guard = match digest.map(|d| {
        call.map_or_else(
            || inflight.try_acquire(d),
            |c| inflight.try_acquire_op(d, c),
        )
    }) {
        Some(None) => {
            report(
                external_pull,
                Report {
                    error: Some("in flight on another path".into()),
                    ..rep(job.id, "queued")
                },
            )
            .await;
            return Ok(Step::Retry("in flight on another path".into()));
        }
        Some(g) => g,
        None => None,
    };
    let hold = match adapter.subject(&job) {
        None => None,
        Some((key, relay)) => match inflight.hold_subject(key, relay) {
            Some(h) => Some(h),
            None => {
                report(external_pull, Report { error: Some("SUBJECT_HELD: a relay-fee job and another job of its payer are never in flight \
                    together".into()), ..rep(job.id, "queued") }).await;
                return Ok(Step::Retry("SUBJECT_HELD".into()));
            }
        },
    };
    let held = inflight.with_hold(_guard, hold);
    send(
        adapter,
        external_pull,
        lane,
        worker,
        breaker,
        job,
        held,
        open,
    )
    .await
}

/// A claimed job, its digest and its subject held: settled by what it sent before, or built, signed, sent and followed.
#[allow(clippy::too_many_arguments)]
async fn send(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
    job: Job,
    guard: Option<InflightGuard>,
    open: &mut Unsettled,
) -> Result<Step> {
    let slot = match settle_sent(adapter, external_pull, &job, lane, breaker).await {
        Gate::Build(slot) => slot,
        // another lane's to look at, and to build at its slot
        Gate::Wait(at) if at != lane => {
            external_pull.pass_over(job.id, worker, now() + UNREAD_WAIT);
            let why = format!("lane {at} waits for its transaction");
            end(external_pull, job.id, Verdict::Requeue(why)).await;
            return Ok(Step::Done);
        }
        Gate::Wait(_) => return Ok(open.take_back(external_pull, job, guard).await),
        Gate::Told(back) => return Ok(back.map_or(Step::Done, Step::Retry)),
    };
    // NODE-GW-0011 "At lease": an own-queue row's consumption read before its deadline, the guard and the simulation
    if job.id < 0 {
        let v = match consumption(adapter, &job).await {
            Ok(Some(true)) => Some(Verdict::Consumed(None)),
            Ok(_) => None,
            Err(e) => Some(Verdict::Requeue(format!("op_consumed: {e:#}"))),
        };
        if let Some(v) = v {
            let back = end(external_pull, job.id, v).await;
            return Ok(back.map_or(Step::Done, Step::Retry));
        }
    }
    // NODE-LANE-0009: past its deadline a family's job is not built or sent: one read of the chain ends it
    let until = adapter.job_valid_until(&job);
    if !evm_rules(adapter) && until != 0 && now() > until {
        let v = claim_end(adapter, external_pull, &job, lane, None).await;
        let back = end(external_pull, job.id, v).await;
        return Ok(back.map_or(Step::Done, Step::Retry));
    }
    let built = match adapter.build(&job, lane).await {
        Ok(b) => b,
        // R80, NODE-LANE-0009: done on chain ⇒ `consumed`; a liftable refusal by name ⇒ back in the queue; else `dead`
        Err(SimError::Revert(r)) => {
            if r.contains(FEE_NOT_OURS) && another_lanes(adapter, &job, lane).await {
                // it stays the other lane's: this one goes on with the job behind it, however long the other is busy
                external_pull.pass_over(job.id, worker, now() + UNREAD_WAIT);
                end(external_pull, job.id, Verdict::Requeue(r)).await;
                return Ok(Step::Done);
            }
            let v = claim_end(adapter, external_pull, &job, lane, Some(r)).await;
            let back = end(external_pull, job.id, v).await;
            return Ok(back.map_or(Step::Done, Step::Retry));
        }
        // cx B-3 (NODE-JOB-0022): a PQZ debit waiting for its verdict is checked against its subject's nonce first, as the
        // `Submitter` does: spent ⇒ `consumed`; unused ⇒ back in the queue under the verdict's name, never `rpc:`
        Err(SimError::Transport(r))
            if r.starts_with("PQZ_VERDICT_MISSING") || r.starts_with("PQZ_VERDICT_EXPIRED") =>
        {
            let (state, error) = match adapter.op_consumed(&job).await {
                Ok(Some(true)) => ("consumed", "unknown".to_string()),
                Ok(_) => ("queued", r),
                Err(e) => ("queued", format!("op_consumed: {e:#}")),
            };
            report(
                external_pull,
                Report {
                    error: Some(error.clone()),
                    ..rep(job.id, state)
                },
            )
            .await;
            return Ok(if state == "consumed" {
                Step::Done
            } else {
                Step::Retry(error)
            });
        }
        // the lane can sign nothing: every job behind this one would meet the same, so the lane waits, no attempt counted
        Err(SimError::Transport(r)) if r.starts_with(guard::LANE_JOURNAL_FULL) => {
            let back = end(external_pull, job.id, Verdict::Requeue(r)).await;
            return Ok(back.map_or(Step::Done, Step::Retry));
        }
        Err(SimError::Transport(r)) => {
            report(
                external_pull,
                Report {
                    error: Some(format!("rpc: {r}")),
                    ..rep(job.id, "queued")
                },
            )
            .await;
            return Ok(Step::Retry(format!("rpc: {r}")));
        }
    };
    // Claimed: a failure here is the job's to report, as `Transport`, or it stays claimed with nobody holding it.
    let signed = async {
        let seq = adapter.sequence(lane).await?;
        // its slot was used while it was built, perhaps by one of its own
        if slot.is_some_and(|s| s != (lane, seq)) {
            return Ok(None);
        }
        anyhow::Ok(Some((seq, adapter.sign(built, lane, seq).await?)))
    };
    let (seq, signed) = match signed.await {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(open.take_back(external_pull, job, guard).await),
        Err(e) => {
            report(
                external_pull,
                Report {
                    error: Some(format!("before signing: {e:#}")),
                    ..rep(job.id, "queued")
                },
            )
            .await;
            return Ok(Step::Retry(format!("before signing: {e:#}")));
        }
    };
    let signer = adapter.lanes()[lane].address.clone();
    external_pull.sent_before(&job, &signed.tx_id, (lane, seq));
    // Journal TRƯỚC khi gửi (review I5): không ghi được thì không gửi, job về hàng đợi.
    if !report(
        external_pull,
        Report {
            tx_hash: Some(signed.tx_id.clone()),
            outer_nonce: Some(seq),
            signer_address: Some(signer),
            ..rep(job.id, "signed")
        },
    )
    .await
    {
        external_pull.never_ran(job.id, &signed.tx_id);
        report(
            external_pull,
            Report {
                error: Some("journal write failed".into()),
                ..rep(job.id, "queued")
            },
        )
        .await;
        return Ok(Step::Retry("journal write failed".into()));
    }
    let sent = adapter.submit(&signed).await;
    if sent.is_ok() {
        report(external_pull, rep(job.id, "broadcast")).await;
    }
    let f = InFlight {
        job: &job,
        tx_id: &signed.tx_id,
        valid_until: signed.valid_until,
        lane,
        signed: Some(&signed),
        nonce: Some(seq),
        past: external_pull.failed_at(job.id, &signed.tx_id),
    };
    // the network's first answer to these bytes: they are nowhere. To a resend it proves nothing
    let refused = |e: &anyhow::Error| e.is::<Refused>() || e.is::<Rejected>();
    if sent.as_ref().err().is_some_and(refused) {
        external_pull.never_ran(job.id, &signed.tx_id);
    }
    Ok(
        match follow(adapter, external_pull, f, sent, breaker).await {
            Followed::Ended => Step::Done,
            Followed::Back(why) => Step::Retry(why),
            Followed::Open(failed) => {
                let sent = (signed.tx_id.as_str(), (lane, seq));
                open.add(external_pull, job, sent, failed, guard).await;
                Step::Done
            }
        },
    )
}

/// NODE-LANE-0026, 3: the jobs of one lane whose transaction failed with its slot unused. Each stays `broadcast`, its digest and its
/// subject held, until its slot tells; the lane goes on with the next job, which signs the same slot.
pub struct Unsettled {
    /// Seconds between two builds of one such job.
    pause: u64,
    /// The lane claims no further job while this many of them wait.
    max: usize,
    jobs: Vec<Open>,
    /// The lane's balance, last read where a job that waits for it was due.
    balance: Option<u128>,
    /// The last round found it full, said once.
    told: bool,
}

struct Open {
    job: Job,
    failed: Unused,
    /// It failed the same way before, so it is built no more (point 2).
    again: bool,
    /// When it was last built.
    built: u64,
    /// It has no mark and its slot has passed: it is built no more at that slot, and waits for the end of its bytes.
    idle: bool,
    /// When it was last looked at.
    looked: u64,
    guard: Option<InflightGuard>,
}

impl Open {
    /// It waits for something the lane's next jobs do not wait for: the lane's balance, or the end of its bytes.
    fn waits(&self) -> bool {
        self.idle || self.dear()
    }

    fn dear(&self) -> bool {
        matches!(self.failed.cause, Cause::Balance(_))
    }

    /// One that waits is not looked at before every claim, only every [`WAIT_PAUSE`].
    fn due(&self) -> bool {
        !self.waits() || now() >= self.looked + WAIT_PAUSE
    }
}

/// The unsettled jobs of a lane with a slot (NODE-LANE-0026, 3).
pub const UNSETTLED_MAX: usize = 2;

impl Default for Unsettled {
    fn default() -> Self {
        Self::new(60, UNSETTLED_MAX)
    }
}

impl Unsettled {
    pub fn new(pause: u64, max: usize) -> Self {
        let (jobs, balance, told) = (vec![], None, false);
        Self {
            pause,
            max,
            jobs,
            balance,
            told,
        }
    }

    /// A job that [waits](Open::waits) takes no place.
    // ponytail: how many of those wait is bounded by what the source hands out alone; a round looks at [`WAIT_LOOKS`] of them
    fn full(&self) -> bool {
        self.jobs.iter().filter(|o| !o.waits()).count() >= self.max
    }

    /// `sent`: the failed transaction and its slot.
    async fn add(
        &mut self,
        external_pull: &ExternalPull,
        job: Job,
        sent: (&str, Slot),
        failed: Unused,
        guard: Option<InflightGuard>,
    ) {
        let again = external_pull.failed_again(job.id, sent, &failed);
        let why = format!("{UNSETTLED}: {}", failed.reason);
        let r = Report {
            error: Some(why),
            ..rep(job.id, "broadcast")
        };
        report(external_pull, r).await;
        self.jobs.push(Open {
            job,
            failed,
            again,
            built: now(),
            idle: false,
            looked: 0,
            guard,
        });
    }

    /// A claimed job that is not built now: its row takes the hash of its last failure again.
    async fn take_back(
        &mut self,
        external_pull: &ExternalPull,
        job: Job,
        guard: Option<InflightGuard>,
    ) -> Step {
        if let Some((tx, slot, failed)) = external_pull.unsettled(job.id) {
            let r = Report {
                tx_hash: Some(tx.clone()),
                outer_nonce: Some(slot.1),
                ..rep(job.id, "signed")
            };
            if report(external_pull, r).await {
                self.add(external_pull, job, (&tx, slot), failed, guard)
                    .await;
                return Step::Done;
            }
        }
        let v = Verdict::Requeue("journal write failed".into());
        let back = end(external_pull, job.id, v).await;
        back.map_or(Step::Done, Step::Retry)
    }

    async fn settle(
        &mut self,
        adapter: &dyn ChainAdapter,
        external_pull: &ExternalPull,
        lane: usize,
        breaker: Option<&Mutex<Breaker>>,
    ) {
        if self.jobs.iter().any(|o| o.dear() && o.due()) {
            self.balance = adapter.lane_balance(lane).await.ok().flatten();
        }
        let (mut looks, mut seen) = (0, vec![]);
        for mut o in std::mem::take(&mut self.jobs) {
            looks += usize::from(o.waits() && o.due());
            if o.waits() && (!o.due() || looks > WAIT_LOOKS) {
                self.jobs.push(o); // before the ones looked at: the next round's first
                continue;
            }
            o.looked = now();
            let short = self.short(&o);
            if !settle_open(adapter, external_pull, lane, breaker, &mut o, short).await {
                seen.push(o);
            }
        }
        self.jobs.append(&mut seen);
        let full = self.full();
        if full && !self.told {
            let why = self.jobs.iter().map(|o| (o.job.id, &o.failed.reason));
            let why: Vec<_> = why.collect();
            warn!(chain = %adapter.chain_key(), lane, jobs = ?why, "no new job is claimed: transactions of the lane failed with its slot unused");
        }
        self.told = full;
    }

    /// Whether the lane's balance does not cover, or does not say that it covers, what the failure of `o` names.
    fn short(&self, o: &Open) -> bool {
        match o.failed.cause {
            Cause::Balance(cost) => self.balance.is_none_or(|b| b < cost),
            _ => false,
        }
    }
}

/// The jobs that [wait](Open::waits) one round looks at.
const WAIT_LOOKS: usize = 8;
/// Seconds between two looks at one of them.
const WAIT_PAUSE: u64 = 10;

/// The error of a job that stays `broadcast` after a failure that left its slot unused.
pub const UNSETTLED: &str = "SLOT_UNUSED";

/// One look at an unsettled job. `true`: it is reported, ended or back in the queue.
async fn settle_open(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    breaker: Option<&Mutex<Breaker>>,
    o: &mut Open,
    short: bool,
) -> bool {
    let (job, height) = (&o.job, o.failed.height);
    let sent = external_pull.sent(job);
    let Sent::Yes(known) = &sent else {
        let v = Verdict::Requeue(o.failed.reason.clone());
        end(external_pull, job.id, v).await;
        return true;
    };
    for (tx, slot) in known {
        match adapter.tx_status(tx).await {
            Ok(TxStatus::Unknown | TxStatus::Unused(_)) => {}
            Ok(TxStatus::Mined { tx_hash, .. }) => {
                meter(adapter, breaker, tx).await;
                let r = Report {
                    tx_hash: tx_hash.or_else(|| Some(tx.clone())),
                    ..rep(job.id, "mined")
                };
                report(external_pull, r).await;
                return true;
            }
            Ok(TxStatus::Reverted { .. }) => {
                // it used the slot, so no other at that slot can land
                if slotted(adapter) {
                    for (other, _) in known.iter().filter(|t| t.1 == *slot && t.0 != *tx) {
                        external_pull.never_ran(job.id, other);
                    }
                }
                let f = InFlight {
                    job,
                    tx_id: tx,
                    valid_until: 0,
                    lane: slot.0,
                    signed: None,
                    nonce: Some(slot.1),
                    past: 0,
                };
                return match follow(adapter, external_pull, f, Ok(()), breaker).await {
                    Followed::Open(failed) => {
                        o.failed = failed;
                        false
                    }
                    _ => true,
                };
            }
            Ok(TxStatus::Pending) => return false,
            Err(e) => {
                warn!(chain = %adapter.chain_key(), job = job.id, "{tx}: status unread; asked again: {e:#}");
                return false;
            }
        }
    }
    // the contract refuses its bytes from here on, whatever their slot: the read at the deadline ends it
    if past_deadline(adapter, job) {
        return match claim_end(adapter, external_pull, job, lane, None).await {
            Verdict::Hold(..) | Verdict::Requeue(_) => false,
            v => {
                end(external_pull, job.id, v).await;
                true
            }
        };
    }
    let mut mark = consumption_from(adapter, job, Some(height)).await;
    let mut over = Ok(true);
    for (tx, (at, nonce)) in known {
        let marked = matches!(mark, Ok(Some(_)));
        match adapter.over(*at, tx, *nonce, height, marked).await {
            Ok(true) => {}
            r => over = r,
        }
    }
    // the slot first, then the mark that decides, then the hashes: one that landed before the mark's read is seen
    if matches!(over, Ok(true)) {
        mark = consumption_from(adapter, job, Some(height)).await;
    }
    // with no mark its slot alone keeps a second one from landing
    let passed = match mark {
        Ok(None) => matches!(at_its_slot(adapter, lane, known).await, Ok(false)),
        _ => false,
    };
    o.idle = matches!((&mark, &over), (Ok(None), Ok(false))) && passed;
    // a hash seen meanwhile is asked for first, in the next round
    for (tx, _) in known {
        let seen = adapter.tx_status(tx).await;
        if !matches!(seen, Ok(TxStatus::Unknown | TxStatus::Unused(_))) {
            return false;
        }
    }
    let why = o.failed.reason.clone();
    let v = match (mark, over) {
        (Err(e), _) => {
            warn!(chain = %adapter.chain_key(), job = job.id, "its mark unread at or above {height}; asked again: {e:#}");
            return false;
        }
        (Ok(Some(true)), _) => {
            Verdict::Consumed(Some(format!("unknown; ours failed without running: {why}")))
        }
        // no mark, and one of its hashes is not known: no read will tell whether that one ran. At the standing slot its next build
        // says so, a pause later
        (Ok(None), Ok(over)) if (over || passed) && external_pull.forgot(job.id) => {
            Verdict::Consumed(Some(sent.unknown(NO_RECORD)))
        }
        (_, Err(e)) => {
            warn!(chain = %adapter.chain_key(), job = job.id, "its slot unread at or above {height}; asked again: {e:#}");
            return false;
        }
        (Ok(Some(false)), Ok(true)) if o.again => Verdict::Dead(why),
        (Ok(_), Ok(_)) if o.again => Verdict::Consumed(Some(sent.unknown(&why))),
        (Ok(_), Ok(true)) if !short => {
            for (tx, _) in known {
                external_pull.never_ran(job.id, tx);
            }
            Verdict::Requeue(why)
        }
        _ => return false,
    };
    end(external_pull, job.id, v).await;
    true
}

/// NODE-LANE-0026, 3: of the unsettled jobs whose pause is over the one built longest ago, built again at the standing slot.
async fn rebuild(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    lane: usize,
    worker: &str,
    breaker: Option<&Mutex<Breaker>>,
    open: &mut Unsettled,
) -> Result<Step> {
    let due = now().saturating_sub(open.pause);
    let mut next: Vec<usize> = (0..open.jobs.len()).collect();
    next.sort_by_key(|i| open.jobs[*i].built);
    let mut found = None;
    for i in next {
        let o = &open.jobs[i];
        if o.again || o.built > due || past_deadline(adapter, &o.job) {
            continue;
        }
        let stopped = calls_stopped(adapter, breaker) && adapter.in_call_share(&o.job);
        if stopped || open.short(o) {
            continue;
        }
        // with no mark only the slot keeps two from landing
        let twice = match consumption(adapter, &o.job).await {
            Ok(Some(spent)) => spent,
            Ok(None) => match external_pull.sent(&o.job) {
                Sent::Yes(known) => !matches!(at_its_slot(adapter, lane, &known).await, Ok(true)),
                _ => true,
            },
            Err(_) => true,
        };
        if !twice {
            found = Some(i);
            break;
        }
    }
    let Some(i) = found else {
        return Ok(Step::Idle);
    };
    let o = open.jobs.remove(i);
    let r = Report {
        error: Some(o.failed.reason.clone()),
        ..rep(o.job.id, "queued")
    };
    if !report(external_pull, r).await {
        open.jobs.push(o);
        return Ok(Step::Idle);
    }
    let id = o.job.id;
    if !external_pull
        .relay_claim(&[id], worker)
        .await?
        .contains(&id)
    {
        return Ok(Step::Done);
    }
    send(
        adapter,
        external_pull,
        lane,
        worker,
        breaker,
        o.job,
        o.guard,
        open,
    )
    .await
}

fn past_deadline(adapter: &dyn ChainAdapter, job: &Job) -> bool {
    let until = adapter.job_valid_until(job);
    until != 0 && now() > until
}

/// Whether the lane's transactions use a slot that one of them can leave unused, so that of two at one slot at most one lands
/// (NODE-LANE-0026). Algorand's and Sui's have none; on Soroban and GRAM a failure uses it; Hedera's part is not built.
fn slotted(adapter: &dyn ChainAdapter) -> bool {
    use Family::{Aptos, Cosmos, Near, Solana};
    matches!(adapter.family(), Near | Cosmos | Solana | Aptos)
}

/// Whether each of `known` was signed at the slot the lane signs next.
async fn at_its_slot(
    adapter: &dyn ChainAdapter,
    lane: usize,
    known: &[(String, Slot)],
) -> Result<bool> {
    let next = adapter.sequence(lane).await?;
    Ok(slotted(adapter) && known.iter().all(|t| t.1 == (lane, next)))
}

/// Indexer chung cho adapter không phải EVM: đỉnh final → event → `chain_event_ingest`.
pub async fn index_runner(
    adapter: Arc<dyn ChainAdapter>,
    external_pull: ExternalPull,
    poll: Duration,
) {
    loop {
        match index_step(adapter.as_ref(), &external_pull).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => warn!(chain = %adapter.chain_key(), "indexer: {e:#}"),
        }
        tokio::time::sleep(poll).await;
    }
}

pub async fn index_step(adapter: &dyn ChainAdapter, external_pull: &ExternalPull) -> Result<bool> {
    let key: Value = adapter.chain_key().into();
    let nc = external_pull
        .node_config_ref(key.clone(), None, None)
        .await?;
    let Some(head) = adapter.final_head().await? else {
        return Ok(false);
    };
    let Some((from, to)) = next_range(nc.indexed_block, head.height, 1000) else {
        return Ok(false);
    };
    // Không token nào đăng ký: không ai lọc được vùng này ⇒ giữ con trỏ (review M1), đọc lại khi có token.
    let contracts: Vec<String> = nc.tokens.iter().map(|t| t.address.clone()).collect();
    if contracts.is_empty() {
        return Ok(false);
    }
    let events = adapter.events(from, to, &contracts).await?;
    let hash = if to == head.height {
        head.hash.clone()
    } else {
        adapter.block_hash(to).await?
    };
    let r = external_pull
        .ingest_ref(key, from, to, &hash, &events)
        .await?;
    Ok(r.indexed_block >= to && to < head.height)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    /// T17: one job-kind rule and one payee rule for every family.
    #[test]
    fn one_kind_rule_and_one_payee_rule() {
        use serde_json::json;
        let k = |op: Value| {
            op_kind(&op, &PAY_KINDS)
                .map(|o| o.map(str::to_string))
                .map_err(|e| e.to_string())
        };
        assert_eq!(k(json!({})), Ok(None));
        assert_eq!(k(json!({"kind": null})), Ok(None));
        assert_eq!(k(json!({"kind": "pay_meta"})), Ok(Some("pay_meta".into())));
        assert_eq!(
            k(json!({"kind": "relay_fee"})),
            Ok(Some("relay_fee".into()))
        );
        for bad in [
            json!("pay"),
            json!("PAY_META"),
            json!(7),
            json!(true),
            json!({}),
            json!([]),
        ] {
            assert!(
                k(json!({"kind": bad}))
                    .unwrap_err()
                    .contains("unknown op.kind"),
                "{bad}"
            );
        }
        assert!(
            k(json!({"salt": "0x00"})).is_err() && k(json!({"meta": "0x"})).is_err(),
            "a pay-meta without its kind"
        );
        assert_eq!(
            op_kind(&json!({"kind": "wrap"}), &["pay_meta", "wrap"]).unwrap(),
            Some("wrap"),
            "a family's own kind"
        );
        let p = crate::config::RelayParams::default();
        assert!(relay_fee_ours(true, false, &p).is_ok(), "open");
        assert!(relay_fee_ours(false, true, &p).is_ok(), "bound to the lane");
        assert!(relay_fee_ours(false, false, &p)
            .unwrap_err()
            .to_string()
            .contains("relay_bound_payee"));
        let sponsored = crate::config::RelayParams {
            relay_bound_payee: true,
            ..p
        };
        assert!(
            relay_fee_ours(false, false, &sponsored).is_ok(),
            "sponsored"
        );
    }

    #[test]
    fn families_parse() {
        assert_eq!(Family::parse("sui"), Some(Family::Sui));
        assert_eq!(Family::parse("solana"), Some(Family::Solana));
        assert_eq!(Family::parse("aptos"), Some(Family::Aptos));
        assert_eq!(Family::parse("near"), Some(Family::Near));
        assert_eq!(Family::parse("algorand"), Some(Family::Algorand));
    }

    /// T28 fail closed: an adapter that states no `ops_digest` refuses `/v1/ops` (`None`), whatever digest its job names; its
    /// G2 key, stated, is the job's (the control: the job does name one).
    #[tokio::test]
    async fn the_default_ops_digest_refuses() {
        let job: Job = serde_json::from_value(
            serde_json::json!({"id": 0, "kind": "signed_op", "op": {"digest": format!("0x{}", "77".repeat(32))}}),
        )
        .unwrap();
        let m = Mock::default();
        assert_eq!(m.ops_digest(&job).await.unwrap(), None);
        assert!(
            m.digest(&job).await.unwrap().is_some(),
            "control: the job names a digest"
        );
    }

    /// Adapter giả: lane luôn bị CheckTx từ chối, indexer ghi lại tập contract được đưa vào; `.1` đếm `refresh_tokens`.
    #[derive(Default)]
    struct Mock(
        std::sync::Mutex<Vec<Vec<String>>>,
        std::sync::atomic::AtomicU32,
    );

    #[async_trait]
    impl ChainAdapter for Mock {
        async fn digest(
            &self,
            job: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            Ok(job_digest(job))
        }
        fn family(&self) -> Family {
            Family::Cosmos
        }
        fn chain_key(&self) -> &str {
            "cosmos:t"
        }
        fn unreadable(&self, _: &Job, _: usize) -> Option<String> {
            None
        }
        fn lanes(&self) -> &[Lane] {
            static L: std::sync::OnceLock<Vec<Lane>> = std::sync::OnceLock::new();
            L.get_or_init(|| {
                vec![Lane {
                    index: 0,
                    address: "wasm1lane".into(),
                }]
            })
        }
        async fn build(&self, job: &Job, _: usize) -> std::result::Result<Built, SimError> {
            Ok(Built {
                job_id: job.id,
                body: vec![],
                valid_until: now() + 600,
                meta: Value::Null,
            })
        }
        async fn sign(&self, b: Built, _: usize, sequence: u64) -> Result<Signed> {
            Ok(Signed {
                job_id: b.job_id,
                tx_id: "0x01".into(),
                raw: vec![],
                valid_until: b.valid_until,
                sequence,
            })
        }
        async fn submit(&self, _: &Signed) -> Result<()> {
            Err(Rejected("code 32: account sequence mismatch".into()).into())
        }
        async fn tx_status(&self, _: &str) -> Result<TxStatus> {
            Ok(TxStatus::Unknown)
        }
        async fn sequence(&self, _: usize) -> Result<u64> {
            Ok(3)
        }
        async fn final_head(&self) -> Result<Option<Head>> {
            Ok(Some(Head {
                height: 5,
                hash: format!("0x{}", "ab".repeat(32)),
            }))
        }
        async fn block_hash(&self, _: u64) -> Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, contracts: &[String]) -> Result<Vec<Value>> {
            self.0.lock().unwrap().push(contracts.to_vec());
            Ok(vec![])
        }
        fn refresh_tokens(&self, _: &crate::external_pull::NodeConfig) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Review T4 I2/m1: the running lane re-reads the registered tokens (every 15 s, the first round at once), not only
    /// at recovery: a token registered after the lane started is served without a restart.
    #[tokio::test]
    async fn the_lane_loop_refreshes_the_registered_tokens() {
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let a = Arc::new(Mock::default());
        let k = Arc::new(Mutex::new(Breaker::new(
            crate::config::BreakerCfg::default(),
        )));
        let run = lane_runner(
            a.clone(),
            external_pull,
            0,
            "n#0".into(),
            Duration::from_millis(10),
            k,
            InflightSet::default(),
            Unsettled::default(),
        );
        let _ = tokio::time::timeout(Duration::from_millis(500), run).await;
        assert_eq!(
            a.1.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "recovery, then the loop's first round"
        );
    }

    #[derive(Default)]
    pub(crate) struct Fake {
        pub tokens: Value,
        pub jobs: Vec<Value>,
        pub reports: Vec<Value>,
        pub ingests: u32,
        /// `node_config.inflight` (Null = []).
        pub inflight: Value,
        /// `relay_poll` keeps returning `jobs` instead of draining them.
        pub repeat: bool,
        pub claims: u32,
        /// `dex_sync`'s answer (Null = the generic reply).
        pub dex_sync: Value,
        /// Every `dex_book_commit` body, in order.
        pub commits: Vec<Value>,
        /// `dex_book_load`'s rows and `dex_markets`'s answer (Null = the generic reply).
        pub dex_book: Value,
        pub dex_markets: Value,
        /// The source does not declare `relay_poll_sent`.
        pub undeclared: bool,
    }
    pub(crate) type Shared = Arc<std::sync::Mutex<Fake>>;

    pub(crate) async fn fake_external_pull(mut fake: Fake) -> (ExternalPull, Shared) {
        fake.jobs = fake
            .jobs
            .into_iter()
            .map(crate::submit::tests::resign)
            .collect();
        if let Some(a) = fake.inflight.as_array_mut() {
            for j in a {
                j["payload"] = crate::submit::tests::resign(j["payload"].clone());
            }
        }
        use axum::extract::{Path, State};
        use axum::Json;
        async fn h(
            State(s): State<Shared>,
            Path((_m, method)): Path<(String, String)>,
            Json(b): Json<Value>,
        ) -> Json<Value> {
            let mut o = s.lock().unwrap();
            Json(match method.as_str() {
                "node_config" => {
                    serde_json::json!({"finality_mode": "instant", "finality_depth": 0, "finality_quorum": 1,
                    "indexed_block": 0, "tokens": o.tokens, "journal_max_nonce": null, "relay_poll_sent": !o.undeclared,
                    "inflight": if o.inflight.is_null() { serde_json::json!([]) } else { o.inflight.clone() }})
                }
                // the client's own clamp on `limit`
                "relay_poll" if o.repeat => Value::Array(
                    o.jobs
                        .iter()
                        .take(b["limit"].as_u64().unwrap().min(50) as usize)
                        .cloned()
                        .collect(),
                ),
                "relay_poll" => Value::Array(std::mem::take(&mut o.jobs)),
                "relay_claim" => {
                    o.claims += 1;
                    b["job_ids"].clone()
                }
                "relay_report" => {
                    o.reports.push(b);
                    serde_json::json!({"ok": true})
                }
                "dex_sync" if !o.dex_sync.is_null() => std::mem::take(&mut o.dex_sync),
                "dex_book_load" if !o.dex_book.is_null() => serde_json::json!({"rows": o.dex_book}),
                "dex_markets" if !o.dex_markets.is_null() => o.dex_markets.clone(),
                "dex_book_commit" => {
                    o.commits.push(b);
                    serde_json::json!({"ok": true})
                }
                _ => {
                    o.ingests += 1;
                    serde_json::json!({"indexed_block": 5, "created": 0})
                }
            })
        }
        let s: Shared = Arc::new(std::sync::Mutex::new(fake));
        let app = axum::Router::new()
            .route("/json/2/{m}/{method}", axum::routing::post(h))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = crate::config::ExternalPullCfg {
            url,
            database: "t".into(),
            relay_api_key_env: String::new(),
            indexer_api_key_env: String::new(),
        };
        let external_pull = ExternalPull::with_key(&cfg, "k".into()).unwrap();
        // as after the start's `node_config`
        let declared = !s.lock().unwrap().undeclared;
        external_pull
            .says_sent
            .store(declared, std::sync::atomic::Ordering::Relaxed);
        (external_pull, s)
    }

    /// Review H1+M1: tập contract đến từ ExternalPull (địa chỉ dạng chuẩn của họ, không phải EVM), và khi tập rỗng
    /// con trỏ KHÔNG tiến — event của token kích hoạt sau vẫn được đọc lại.
    #[tokio::test]
    async fn index_step_filters_on_external_pull_tokens_and_holds_the_cursor_without_them() {
        let a = Mock::default();
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        assert!(!index_step(&a, &external_pull).await.unwrap());
        assert_eq!(
            (o.lock().unwrap().ingests, a.0.lock().unwrap().len()),
            (0, 0),
            "no contracts => no ingest"
        );
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: serde_json::json!([{"address": "wasm1tok", "decimals": 6}]),
            ..Default::default()
        })
        .await;
        index_step(&a, &external_pull).await.unwrap();
        assert_eq!(o.lock().unwrap().ingests, 1);
        assert_eq!(
            a.0.lock().unwrap().as_slice(),
            [vec!["wasm1tok".to_string()]]
        );
    }

    /// Review L1: CheckTx từ chối vĩnh viễn ⇒ lane nhả ngay, job về hàng đợi kèm lý do (không chờ tới hạn payload).
    #[tokio::test]
    async fn rejected_broadcast_releases_the_lane_at_once() {
        let job = serde_json::json!({"id": 7, "kind": "signed_op", "op": {}});
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job],
            ..Default::default()
        })
        .await;
        let mock = Mock::default();
        let step = lane_step(&mock, &external_pull, 0, "n#0");
        assert!(tokio::time::timeout(Duration::from_secs(5), step)
            .await
            .expect("lane held")
            .unwrap());
        let o = o.lock().unwrap();
        let states: Vec<&str> = o
            .reports
            .iter()
            .filter_map(|r| r["chain_state"].as_str())
            .collect();
        assert_eq!(states, ["signed", "queued"]);
        assert!(o.reports[1]["error"]
            .as_str()
            .unwrap()
            .contains("sequence mismatch"));
    }

    /// NODE-GW-0011 on a family's lane: at lease the consumption read comes before the build, an unreadable one puts the row back; a
    /// row past its deadline ends by one read of the chain and through a lease, the breaker open or not, an unread one is held.
    #[tokio::test]
    async fn an_own_row_on_a_family_lane_is_read_first_and_ends_with_the_breaker_open() {
        use crate::external_pull::tests::own_store;
        use crate::typed::Bound;
        let t = now() - 60;
        let unspent = |past| Some(Expiry::Unspent(Bound::Time(t), past));
        for (until, consumed, deaf, read, want, why) in [
            (now() + 600, Some(true), 0, None, "consumed", ""),
            (now() + 600, Some(false), 9, None, "queued", "op_consumed"),
            (t, Some(false), 0, unspent(true), "dead", guard::EXPIRED),
            (
                t,
                Some(false),
                0,
                unspent(false),
                "dead",
                guard::SEND_WINDOW_CLOSED,
            ),
            (t, Some(false), 0, Some(Expiry::Spent), "consumed", ""),
            (t, Some(false), 9, None, "queued", ""),
        ] {
            let st = own_store("sui:t", "sui", "pk:aa").await;
            let op = serde_json::json!({"family": "sui", "valid_until": until});
            let payload = op.to_string().into_bytes();
            let new = crate::store::NewJob {
                namespace: crate::external_pull::GATEWAY_NAMESPACE.into(),
                origin: crate::store::Origin {
                    scope: "gateway".into(),
                    producer: "gateway".into(),
                    key: "0x07".into(),
                    generation: 0,
                },
                client_ref: None,
                chain_key: "sui:t".into(),
                kind: "signed_op".into(),
                digest: Some([7; 32]),
                payload_hash: alloy::primitives::keccak256(&payload).0,
                payload,
                valid_until: until as i64,
                valid_until_block: None,
                lane_hint: None,
                bus_scope: "restricted".into(),
                private_window_secs: 0,
            };
            let at = 1_000 * (until as i64 - 700);
            let crate::store::Accept::Created(row) = st.accept(&new, at).await.unwrap() else {
                panic!("not inserted")
            };
            let (pull, _) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let pull = pull.with_queue(crate::external_pull::OwnQueue {
                store: st.clone(),
                chain_key: "sui:t".into(),
                labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
                mem: Default::default(),
            });
            let a = Racy {
                consumed_unreadable: deaf.into(),
                reads: std::sync::Mutex::new([read].into()),
                ..racy(true, consumed, &[], &[])
            };
            let k = Mutex::new(Breaker::new(crate::config::BreakerCfg {
                gas_budget_per_hour: Some(1),
                ..Default::default()
            }));
            let late = until == t;
            if late {
                k.lock().unwrap().spend(now(), 9);
            }
            step_once(&a, &pull, 0, "n#0", Some(&k), &InflightSet::default())
                .await
                .unwrap();
            let row = st.job(row.uid).await.unwrap().unwrap();
            let error = row.last_error.unwrap_or_default();
            assert_eq!(row.state.as_str(), want, "{error}");
            assert!(error.starts_with(why), "{error}");
            assert_eq!(a.builds.load(std::sync::atomic::Ordering::SeqCst), 0);
            let held = pull.held_until(-row.uid).is_some();
            assert_eq!(held, late && want == "queued", "held only when unread");
        }
    }

    /// Plan T28: a `~gateway` job runs on the family's lane through the same calls as a pulled one: leased by the lane's label,
    /// `signed` journaled with its nonce, back to `queued` on a refused broadcast (the Mock's `Rejected`), nothing reported to the
    /// pull path; after a restart a row leased and never signed goes back to the queue.
    #[tokio::test]
    async fn a_gateway_job_runs_on_the_lane_through_the_store() {
        use crate::external_pull::tests::{own_job, own_store};
        use crate::store::State;
        let st = own_store("cosmos:t", "cosmos", "pk:aa").await;
        let uid = own_job(
            &st,
            "cosmos:t",
            7,
            serde_json::json!({"family": "cosmos", "valid_until": now() + 600}),
        )
        .await;
        let (pull, o) = fake_external_pull(Fake {
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let queue = |labels: &[(&str, &str)]| crate::external_pull::OwnQueue {
            store: st.clone(),
            chain_key: "cosmos:t".into(),
            labels: labels
                .iter()
                .map(|(w, l)| (w.to_string(), l.to_string()))
                .collect(),
            mem: Default::default(),
        };
        // the control: a lane the queue does not know leases nothing
        let other = pull.clone().with_queue(queue(&[]));
        assert!(!lane_step(&Mock::default(), &other, 0, "n#0").await.unwrap());
        assert_eq!(st.job(uid).await.unwrap().unwrap().state, State::Queued);
        let pull = pull.with_queue(queue(&[("n#0", "pk:aa")]));
        assert!(tokio::time::timeout(
            Duration::from_secs(5),
            lane_step(&Mock::default(), &pull, 0, "n#0")
        )
        .await
        .expect("lane held")
        .unwrap());
        let row = st.job(uid).await.unwrap().unwrap();
        assert_eq!((row.state, row.attempt_count), (State::Queued, 1));
        assert!(row
            .last_error
            .unwrap_or_default()
            .contains("sequence mismatch"));
        let states: Vec<String> = st
            .job_events(0, 100)
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.job_uid == uid)
            .map(|e| e.state)
            .collect();
        assert_eq!(states, ["queued", "leased", "signed", "queued"]);
        assert!(
            o.lock().unwrap().reports.is_empty(),
            "nothing to the pull path"
        );
        // a restart: leased by the lane, never signed ⇒ back in the queue
        let lease = crate::store::Fields {
            lane_label: Some("pk:aa".into()),
            ..Default::default()
        };
        st.transition(
            uid,
            State::Queued,
            State::Leased,
            &lease,
            crate::store::now_ms(),
        )
        .await
        .unwrap();
        recover_lane(&Mock::default(), &pull, 0, "n#0")
            .await
            .unwrap();
        assert_eq!(st.job(uid).await.unwrap().unwrap().state, State::Queued);
    }

    /// CTR-MTX-0086, one rule on every family (Fable N-4): a job carrying `payee_fee` or `receiver_fee` is refused by name
    /// before any build on a non-EVM adapter, never relayed without it; the plain job is built (the control).
    #[tokio::test]
    async fn payee_fee_fields_are_refused_on_every_family() {
        for (field, code) in [
            (None, "signed"),
            (Some("payee_fee"), "PAYEE_FEE_REFUSED"),
            (Some("receiver_fee"), "RECEIVER_FEE_REFUSED"),
        ] {
            let mut job = serde_json::json!({"id": 7, "kind": "signed_op", "op": {}});
            if let Some(f) = field {
                job[f] = serde_json::json!({"fee": "1", "feeRecipient": "0x00000000000000000000000000000000000000aa"});
            }
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job],
                ..Default::default()
            })
            .await;
            lane_step(&Mock::default(), &external_pull, 0, "n#0")
                .await
                .unwrap();
            let o = o.lock().unwrap();
            let r = &o.reports[0];
            match field {
                None => assert_eq!(r["chain_state"], "signed", "control: {r}"),
                Some(_) => {
                    assert_eq!(
                        (r["chain_state"].as_str(), o.reports.len()),
                        (Some("consumed"), 1),
                        "{r}"
                    );
                    // this adapter reads no nonce, so nobody knows what became of the operation
                    let why = format!("unknown: {code}");
                    assert!(r["error"].as_str().unwrap().starts_with(&why), "{r}");
                }
            }
        }
    }

    /// Adapter giả: trạng thái tx theo tx id, sequence lane = 4, RPC mô phỏng luôn lỗi mạng.
    #[derive(Default)]
    struct Scripted {
        resent: std::sync::atomic::AtomicBool,
        builds: std::sync::atomic::AtomicU32,
    }

    #[async_trait]
    impl ChainAdapter for Scripted {
        async fn digest(
            &self,
            job: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            Ok(job_digest(job))
        }
        fn family(&self) -> Family {
            Family::Ton
        }
        fn chain_key(&self) -> &str {
            "ton:t"
        }
        fn unreadable(&self, _: &Job, _: usize) -> Option<String> {
            None
        }
        fn lanes(&self) -> &[Lane] {
            static L: std::sync::OnceLock<Vec<Lane>> = std::sync::OnceLock::new();
            L.get_or_init(|| {
                vec![Lane {
                    index: 0,
                    address: "lane0".into(),
                }]
            })
        }
        async fn build(&self, _: &Job, _: usize) -> std::result::Result<Built, SimError> {
            self.builds
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(SimError::Transport("connection refused".into()))
        }
        async fn sign(&self, _: Built, _: usize, _: u64) -> Result<Signed> {
            unreachable!()
        }
        async fn submit(&self, _: &Signed) -> Result<()> {
            unreachable!("recovery has no bytes to send")
        }
        async fn op_consumed(&self, _: &Job) -> Result<Option<bool>> {
            Ok(Some(false))
        }
        async fn expiry(&self, _: &Job, _: usize) -> Result<Expiry> {
            Ok(Expiry::Unspent(crate::typed::Bound::Time(9), true))
        }
        async fn tx_status(&self, tx: &str) -> Result<TxStatus> {
            match tx {
                "0x0a" => Ok(TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                }),
                "0x0d" => Err(Rejected("WRONG_NONCE".into()).into()),
                "0x0e" => Ok(TxStatus::Reverted {
                    height: None,
                    reason: "boom".into(),
                }),
                _ => Ok(TxStatus::Unknown),
            }
        }
        async fn sequence(&self, _: usize) -> Result<u64> {
            Ok(4)
        }
        async fn final_head(&self) -> Result<Option<Head>> {
            Ok(None)
        }
        async fn block_hash(&self, _: u64) -> Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, _: &[String]) -> Result<Vec<Value>> {
            unreachable!()
        }
        async fn resend_journaled(&self, _: usize) -> Result<()> {
            self.resent.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// Merge TODO b: sau crash, job lane này để lại `nonce_leased`/`signed`/`broadcast` được chốt TRƯỚC việc mới —
    /// không job nào treo mãi chặn `_live_job()` của payment request.
    #[tokio::test]
    async fn restart_settles_the_lanes_inflight_jobs() {
        let live = now() + 600;
        let job = |id: i64, state: &str, tx: Option<&str>, nonce: Option<u64>, vu: u64| {
            serde_json::json!({
            "job_id": id, "state": state, "tx_hash": tx, "nonce": nonce,
            "payload": {"id": id, "kind": "signed_op", "op": {"valid_until": vu}}})
        };
        let inflight = serde_json::json!([
            job(1, "nonce_leased", None, None, live), // claimed, never signed ⇒ back to the queue
            job(2, "broadcast", Some("0x0a"), Some(3), live), // landed while we were down ⇒ mined
            job(3, "signed", Some("0x0b"), Some(4), now() - 100), // never seen, payload expired ⇒ dead
            job(4, "signed", Some("0x0c"), Some(3), live), // never seen, lane sequence moved on ⇒ never lands ⇒ queued
            job(5, "broadcast", Some("0x0d"), Some(4), live), // refused without running ⇒ queued
            job(6, "broadcast", Some("0x0e"), Some(3), live), // ran and reverted
        ]);
        let (external_pull, o) = fake_external_pull(Fake {
            inflight,
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let a = Scripted::default();
        let run = recover_lane(&a, &external_pull, 0, "n#0");
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("recovery hung")
            .unwrap();
        assert!(
            a.resent.load(std::sync::atomic::Ordering::SeqCst),
            "journaled bytes re-sent first"
        );
        let o = o.lock().unwrap();
        let got: Vec<(i64, &str)> = o
            .reports
            .iter()
            .map(|r| {
                (
                    r["job_id"].as_i64().unwrap(),
                    r["chain_state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (1, "queued"),
                (2, "mined"),
                (3, "dead"),
                (4, "queued"),
                (5, "queued"),
                (6, "reverted")
            ]
        );
    }

    /// Merge TODO c: RPC chết ⇒ job về hàng đợi rồi lane LÙI dần (mũ, có trần), không quay vòng claim/build.
    #[tokio::test]
    async fn transport_errors_back_off() {
        let job = serde_json::json!({"id": 9, "kind": "signed_op", "op": {}});
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job],
            repeat: true,
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let a = Arc::new(Scripted::default());
        let k = Arc::new(Mutex::new(Breaker::new(
            crate::config::BreakerCfg::default(),
        )));
        let run = lane_runner(
            a.clone(),
            external_pull,
            0,
            "n#0".into(),
            Duration::from_millis(10),
            k,
            InflightSet::default(),
            Unsettled::default(),
        );
        let _ = tokio::time::timeout(Duration::from_millis(2500), run).await;
        let n = a.builds.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=3).contains(&n), "{n} builds in 2.5 s");
        assert!(o
            .lock()
            .unwrap()
            .reports
            .iter()
            .all(|r| r["chain_state"] == "queued"));
    }

    type OpReads =
        Mutex<std::collections::VecDeque<std::result::Result<Option<bool>, &'static str>>>;

    /// Adapter giả cho R80: build/gửi/trạng thái theo kịch bản, `op_consumed` cố định.
    struct Racy {
        build_revert: bool,
        /// `build`'s refusal in place of [`Racy::build_revert`]'s; `EXPIRED_TEXT` is the contract's own expiry.
        refusal: Option<&'static str>,
        builds: std::sync::atomic::AtomicU32,
        /// The expiry reads one by one (`None`: unread), the last repeated; none: by `consumed`, past the deadline.
        reads: std::sync::Mutex<std::collections::VecDeque<Option<Expiry>>>,
        consumed: Option<bool>,
        /// The answers of `op_consumed` one by one, before `consumed`.
        op_reads: OpReads,
        /// Kết quả `submit` lần lượt (`true` = vào mempool); hết ⇒ lỗi mạng.
        sends: std::sync::Mutex<std::collections::VecDeque<bool>>,
        /// `tx_status` lần lượt; phần tử cuối lặp lại.
        statuses: std::sync::Mutex<std::collections::VecDeque<TxStatus>>,
        submits: std::sync::atomic::AtomicU32,
        /// `tx_fee`'s answer; `fee_unreadable` = an RPC failure.
        fee: Option<u128>,
        fee_unreadable: bool,
        /// `op_consumed` fails this many times first.
        consumed_unreadable: std::sync::atomic::AtomicU32,
        /// `subject`'s key, a relay-fee job's.
        subject: Option<alloy::primitives::B256>,
        /// `submit` answers `Refused`.
        refused: bool,
        /// `submit` answers `Refused` after this many sends.
        refused_after: Option<u32>,
        /// `submit` answers `Rejected`.
        rejected: bool,
        /// every `submit` after the first answers `Rejected`
        rejected_again: bool,
        /// The refusal of its jobs' bytes, which decode to no operation unless `consumed` says that their nonce was read.
        unreadable: Option<&'static str>,
        /// The endpoint answers the lane's read with none ([`NoReading`]).
        no_reading: bool,
        /// `build`'s deadline, past: `now() - 600`.
        expired: bool,
        /// its jobs' bytes sign no deadline
        no_deadline: bool,
        /// `sign` fails.
        unsignable: bool,
        /// `tx_status` fails this many times first (Fable recheck 6 R6-1).
        status_errors: std::sync::atomic::AtomicU32,
        /// The transactions signed: `0x0f`, `0x1f` and on.
        signs: std::sync::atomic::AtomicU32,
        /// The lane's sequence moves on, by another transaction, at this many sends.
        moves_at: Option<u32>,
        /// `submit`'s failure is one the operator can lift ([`guard::SEND_NOT_TAKEN`]).
        not_taken: bool,
        /// `build` takes its fee on this lane only, of two.
        fee_of: Option<usize>,
    }

    fn racy(
        build_revert: bool,
        consumed: Option<bool>,
        sends: &[bool],
        statuses: &[TxStatus],
    ) -> Racy {
        Racy {
            build_revert,
            refusal: None,
            builds: Default::default(),
            reads: Default::default(),
            consumed,
            op_reads: Default::default(),
            sends: std::sync::Mutex::new(sends.iter().copied().collect()),
            statuses: std::sync::Mutex::new(statuses.iter().cloned().collect()),
            submits: Default::default(),
            fee: None,
            fee_unreadable: false,
            consumed_unreadable: Default::default(),
            subject: None,
            refused: false,
            refused_after: None,
            rejected: false,
            rejected_again: false,
            unreadable: None,
            no_reading: false,
            expired: false,
            no_deadline: false,
            unsignable: false,
            status_errors: Default::default(),
            signs: Default::default(),
            moves_at: None,
            not_taken: false,
            fee_of: None,
        }
    }

    #[async_trait]
    impl ChainAdapter for Racy {
        async fn digest(
            &self,
            job: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            Ok(job_digest(job))
        }
        fn family(&self) -> Family {
            Family::Sui
        }
        fn chain_key(&self) -> &str {
            "sui:t"
        }
        fn unreadable(&self, _: &Job, _: usize) -> Option<String> {
            self.unreadable.map(Into::into)
        }
        fn lanes(&self) -> &[Lane] {
            static L: std::sync::OnceLock<Vec<Lane>> = std::sync::OnceLock::new();
            let all = L.get_or_init(|| {
                let address = "0xlane".to_string();
                let lane = |index| Lane {
                    index,
                    address: address.clone(),
                };
                vec![lane(0), lane(1)]
            });
            &all[..1 + usize::from(self.fee_of.is_some())]
        }
        async fn build(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
            if self.fee_of.is_some_and(|l| l != lane && job.id == 5) {
                let e = relay_fee_ours(false, false, &Default::default()).unwrap_err();
                return Err(SimError::Revert(format!("bad payload: {e:#}")));
            }
            self.builds
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.build_revert {
                return Err(SimError::Revert("lane nonce already used".into()));
            }
            if let Some(r) = self.refusal.filter(|_| job.id == 5) {
                return Err(SimError::Revert(r.into()));
            }
            Ok(Built {
                job_id: job.id,
                body: vec![],
                valid_until: if self.expired {
                    now() - 600
                } else {
                    now() + 600
                },
                meta: Value::Null,
            })
        }
        async fn sign(&self, b: Built, _: usize, sequence: u64) -> Result<Signed> {
            if self.unsignable {
                anyhow::bail!("signer down");
            }
            let n = self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Signed {
                job_id: b.job_id,
                tx_id: format!("0x{n:x}f"),
                raw: vec![],
                valid_until: b.valid_until,
                sequence,
            })
        }
        async fn submit(&self, _: &Signed) -> Result<()> {
            let sent = self
                .submits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.refused || self.refused_after.is_some_and(|n| sent >= n) {
                return Err(Refused("for good".into()).into());
            }
            if self.rejected || (self.rejected_again && sent > 0) {
                return Err(Rejected("txTOO_LATE".into()).into());
            }
            match self.sends.lock().unwrap().pop_front() {
                Some(true) => Ok(()),
                _ if self.not_taken => Err(anyhow!("{}: NotEnoughBalance", guard::SEND_NOT_TAKEN)),
                _ => Err(anyhow::anyhow!("timeout")),
            }
        }
        async fn tx_status(&self, _: &str) -> Result<TxStatus> {
            if self.status_errors.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                self.status_errors
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                anyhow::bail!("rpc down");
            }
            let mut q = self.statuses.lock().unwrap();
            Ok(if q.len() > 1 {
                q.pop_front().unwrap()
            } else {
                q[0].clone()
            })
        }
        async fn sequence(&self, _: usize) -> Result<u64> {
            let sent = self.submits.load(std::sync::atomic::Ordering::SeqCst);
            Ok(self.moves_at.is_some_and(|n| sent >= n).into())
        }
        async fn final_head(&self) -> Result<Option<Head>> {
            Ok(None)
        }
        async fn block_hash(&self, _: u64) -> Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, _: &[String]) -> Result<Vec<Value>> {
            unreachable!()
        }
        async fn op_consumed(&self, _: &Job) -> Result<Option<bool>> {
            if self
                .consumed_unreadable
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0
            {
                self.consumed_unreadable
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                anyhow::bail!("rpc down");
            }
            if let Some(read) = self.op_reads.lock().unwrap().pop_front() {
                return read.map_err(|e| anyhow!(e));
            }
            if self.no_reading {
                return Err(NoReading::new("nonce query: no such method").into());
            }
            if self.unreadable.is_some() && self.consumed.is_none() {
                return Err(NoOperation.into());
            }
            Ok(self.consumed)
        }
        async fn expiry(&self, job: &Job, _: usize) -> Result<Expiry> {
            let read = {
                let mut q = self.reads.lock().unwrap();
                if q.len() > 1 {
                    q.pop_front()
                } else {
                    q.front().copied()
                }
            };
            match read {
                Some(r) => r.ok_or_else(|| anyhow!("no block")),
                None if self.op_consumed(job).await? == Some(true) => Ok(Expiry::Spent),
                None => Ok(NOT_SPENT_PAST),
            }
        }
        async fn ops_digest(
            &self,
            _: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            match self.unreadable {
                Some(why) => Err(SimError::Revert(why.into())),
                None => Ok(None),
            }
        }
        async fn tx_fee(&self, _: &str) -> Result<Option<u128>> {
            if self.fee_unreadable {
                anyhow::bail!("rpc down");
            }
            Ok(self.fee)
        }
        fn signs_deadline(&self, _: &Job) -> bool {
            !self.no_deadline
        }
        fn subject(&self, _: &Job) -> Option<(alloy::primitives::B256, bool)> {
            self.subject.map(|k| (k, true))
        }
    }

    /// What becomes of a transaction in [`OneSlot`].
    #[derive(Clone, Copy)]
    enum Do {
        /// It runs and spends its job's mark.
        Land,
        /// It fails and uses its slot.
        Fail,
        /// It fails with its slot unused.
        Unused(Cause),
        /// Nothing is known of it but what was known before.
        Same,
        /// This node refuses it at the send.
        Refuse(Cause),
    }

    /// A chain with slots: every transaction takes its lane's standing one, unless it fails without using it.
    struct Chain {
        seq: u64,
        /// Lane 1's; `seq` is lane 0's, which the tests of one lane run on.
        seq1: u64,
        height: u64,
        /// The height the subject's marks are read at; ahead of `height` by default.
        marks_at: u64,
        next: HashMap<i64, Vec<Do>>,
        txs: HashMap<String, TxStatus>,
        spent: std::collections::HashSet<i64>,
        /// Each signature: job, slot, hash.
        signed: Vec<(i64, u64, String)>,
        balance: u128,
        /// The kind of its jobs has no mark.
        markless: bool,
        /// Their contract answers that with no reading, as NEAR's router.
        no_reading: bool,
        /// A failure is shown once, as by Cosmos's look from block to block.
        shown_once: bool,
        /// The builds that fail on the endpoint.
        unbuilt: usize,
        /// The lane's sequence is not read.
        no_sequence: bool,
        /// Another transaction takes the standing slot while the next job is built.
        taken: bool,
        /// The bytes of a job signed twice at one slot are the same.
        fixed: bool,
        /// The bytes signed so far have expired.
        expired: bool,
        /// Another sender lands every job while its slot is read.
        raced: bool,
        /// The reads of the lane's balance.
        balances: usize,
        /// The transactions asked for.
        asked: Vec<String>,
        /// Every status read fails.
        down: bool,
        /// The read at a deadline fails.
        stale: bool,
        until: u64,
        family: Family,
    }

    struct OneSlot(Mutex<Chain>);

    fn one_slot(next: &[(i64, &[Do])]) -> OneSlot {
        OneSlot(Mutex::new(Chain {
            seq: 3,
            seq1: 3,
            height: 10,
            marks_at: 1_000,
            next: next.iter().map(|(id, d)| (*id, d.to_vec())).collect(),
            txs: Default::default(),
            spent: Default::default(),
            signed: vec![],
            balance: 0,
            markless: false,
            no_reading: false,
            shown_once: false,
            unbuilt: 0,
            no_sequence: false,
            taken: false,
            fixed: false,
            expired: false,
            raced: false,
            balances: 0,
            asked: vec![],
            down: false,
            stale: false,
            until: 0,
            family: Family::Near,
        }))
    }

    impl Chain {
        fn seq_of(&mut self, lane: usize) -> &mut u64 {
            match lane {
                0 => &mut self.seq,
                _ => &mut self.seq1,
            }
        }
    }

    impl OneSlot {
        fn at(&self) -> std::sync::MutexGuard<'_, Chain> {
            self.0.lock().unwrap()
        }
        /// Slot and hash of each signature of `job`.
        fn signed(&self, job: i64) -> Vec<(u64, String)> {
            let c = self.at();
            let mine = c.signed.iter().filter(|s| s.0 == job);
            mine.map(|s| (s.1, s.2.clone())).collect()
        }
    }

    #[async_trait]
    impl ChainAdapter for OneSlot {
        fn family(&self) -> Family {
            self.at().family
        }
        fn chain_key(&self) -> &str {
            "near:t"
        }
        fn lanes(&self) -> &[Lane] {
            static L: std::sync::OnceLock<Vec<Lane>> = std::sync::OnceLock::new();
            L.get_or_init(|| {
                let lane = |index| Lane {
                    index,
                    address: format!("lane{index}"),
                };
                vec![lane(0), lane(1)]
            })
        }
        fn unreadable(&self, _: &Job, _: usize) -> Option<String> {
            None
        }
        async fn digest(
            &self,
            job: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            Ok(job_digest(job))
        }
        fn job_valid_until(&self, _: &Job) -> u64 {
            self.at().until
        }
        async fn build(&self, job: &Job, _: usize) -> std::result::Result<Built, SimError> {
            let mut c = self.at();
            if c.unbuilt > 0 {
                c.unbuilt -= 1;
                return Err(SimError::Transport("down".into()));
            }
            c.seq += u64::from(std::mem::take(&mut c.taken));
            Ok(Built {
                job_id: job.id,
                body: vec![],
                valid_until: now() + 600,
                meta: Value::Null,
            })
        }
        async fn sign(&self, b: Built, lane: usize, sequence: u64) -> Result<Signed> {
            let mut c = self.at();
            let n = if c.fixed { 0 } else { c.signed.len() };
            let tx_id = format!("0x{:x}{sequence:x}{n:x}f", b.job_id);
            c.signed.push((b.job_id, sequence, tx_id.clone()));
            Ok(Signed {
                job_id: b.job_id,
                tx_id,
                raw: vec![lane as u8],
                valid_until: b.valid_until,
                sequence,
            })
        }
        async fn submit(&self, s: &Signed) -> Result<()> {
            let mut c = self.at();
            c.height += 1;
            let height = c.height;
            let mine = c.next.entry(s.job_id).or_default();
            let what = match mine.is_empty() {
                true => Do::Land,
                false => mine.remove(0),
            };
            let slot = c.seq_of(s.raw[0].into());
            let status = match what {
                _ if s.sequence != *slot => TxStatus::Unknown,
                Do::Land => {
                    *slot += 1;
                    c.spent.insert(s.job_id);
                    TxStatus::Mined {
                        height,
                        tx_hash: None,
                    }
                }
                Do::Fail => {
                    *slot += 1;
                    TxStatus::Reverted {
                        height: Some(height),
                        reason: "boom".into(),
                    }
                }
                Do::Refuse(cause) => {
                    let reason = "refused".into();
                    return Err(Unused {
                        height,
                        reason,
                        cause,
                    }
                    .into());
                }
                Do::Same => c.txs.get(&s.tx_id).cloned().unwrap_or(TxStatus::Unknown),
                Do::Unused(cause) => TxStatus::Unused(Unused {
                    height,
                    reason: "not run".into(),
                    cause,
                }),
            };
            c.txs.insert(s.tx_id.clone(), status);
            Ok(())
        }
        async fn tx_status(&self, tx: &str) -> Result<TxStatus> {
            let mut c = self.at();
            c.asked.push(tx.into());
            if c.down {
                bail!("rpc down");
            }
            let status = c.txs.get(tx).cloned().unwrap_or(TxStatus::Unknown);
            if c.shown_once && matches!(status, TxStatus::Unused(_)) {
                c.txs.remove(tx);
            }
            Ok(status)
        }
        async fn sequence(&self, lane: usize) -> Result<u64> {
            if self.at().no_sequence {
                bail!("rpc down");
            }
            Ok(*self.at().seq_of(lane))
        }
        async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
            let c = self.at();
            if c.markless && c.no_reading {
                return Err(NoReading::new(REFUND_SPENDS).into());
            }
            Ok((!c.markless).then(|| c.spent.contains(&job.id)))
        }
        async fn op_consumed_from(&self, job: &Job, height: u64) -> Result<Option<bool>> {
            if self.at().marks_at < height {
                bail!("a state below {height}");
            }
            self.op_consumed(job).await
        }
        async fn over(
            &self,
            lane: usize,
            _: &str,
            nonce: u64,
            height: u64,
            marked: bool,
        ) -> Result<bool> {
            let mut c = self.at();
            if c.height < height {
                bail!("a state below {height}");
            }
            if c.raced {
                let all: Vec<_> = c.signed.iter().map(|s| s.0).collect();
                c.spent.extend(all);
            }
            Ok(c.expired || marked && *c.seq_of(lane) > nonce)
        }
        async fn expiry(&self, job: &Job, _: usize) -> Result<Expiry> {
            if self.at().stale {
                bail!("rpc down");
            }
            Ok(match no_reading(self.op_consumed(job).await)? {
                Some(true) => Expiry::Spent,
                Some(false) => NOT_SPENT_PAST,
                None => Expiry::NoRead(
                    crate::typed::Bound::Time(9),
                    true,
                    Some(self.at().seq),
                    None,
                ),
            })
        }
        async fn lane_balance(&self, _: usize) -> Result<Option<u128>> {
            self.at().balances += 1;
            Ok(Some(self.at().balance))
        }
        async fn unread_clock(&self) -> Result<(u64, u64)> {
            Ok((self.at().height, 100))
        }
        async fn final_head(&self) -> Result<Option<Head>> {
            Ok(None)
        }
        async fn block_hash(&self, _: u64) -> Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, _: &[String]) -> Result<Vec<Value>> {
            unreachable!()
        }
    }

    /// One lane of [`OneSlot`] with its unsettled jobs, fed by a job source of its own.
    struct Run {
        lane: usize,
        a: OneSlot,
        pull: ExternalPull,
        o: Shared,
        inflight: InflightSet,
        open: Unsettled,
    }

    fn job_no(id: i64) -> Value {
        let digest = format!("0x{id:064x}");
        serde_json::json!({"id": id, "kind": "signed_op", "op": {"op_kind": "pay", "digest": digest}})
    }

    impl Run {
        async fn new(next: &[(i64, &[Do])]) -> Self {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            Self {
                lane: 0,
                a: one_slot(next),
                pull,
                o,
                inflight: Default::default(),
                open: Default::default(),
            }
        }
        /// One round of the lane, `jobs` waiting in the queue: the states it reported, with their jobs.
        async fn round(&mut self, jobs: &[i64]) -> Vec<(i64, String)> {
            let before = {
                let mut o = self.o.lock().unwrap();
                o.jobs = jobs.iter().map(|id| job_no(*id)).collect();
                o.reports.len()
            };
            let (a, pull, set) = (&self.a, &self.pull, &self.inflight);
            let worker = format!("n#{}", self.lane);
            let step = step_lane(a, pull, self.lane, &worker, None, set, &mut self.open);
            let step = tokio::time::timeout(Duration::from_secs(20), step).await;
            step.expect("lane held").unwrap();
            let o = self.o.lock().unwrap();
            let new = o.reports[before..].iter();
            let new = new.map(|r| {
                let state = r["chain_state"].as_str().unwrap();
                (r["job_id"].as_i64().unwrap(), state.to_string())
            });
            new.collect()
        }
        /// The process starts again, `inflight` its rows.
        async fn again(&mut self, inflight: Value) {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                inflight,
                ..Default::default()
            })
            .await;
            (self.pull, self.o) = (pull, o);
            (self.inflight, self.open) = Default::default();
            let (a, pull, set) = (&self.a, &self.pull, &self.inflight);
            let run = recover_into(a, pull, 0, "n#0", set, &mut self.open);
            let run = tokio::time::timeout(Duration::from_secs(5), run).await;
            run.expect("the start waits for no slot").unwrap();
        }
        /// The unsettled jobs were built a pause ago.
        fn wait(&mut self) {
            for o in &mut self.open.jobs {
                o.built -= self.open.pause;
            }
            self.rest();
        }
        /// Those that wait were looked at some seconds ago.
        fn rest(&mut self) {
            for o in &mut self.open.jobs {
                o.looked = 0;
            }
        }
        fn why(&self) -> String {
            let o = self.o.lock().unwrap();
            let last = o.reports.last().unwrap();
            last["error"].as_str().unwrap_or_default().into()
        }
        fn claims(&self) -> u32 {
            self.o.lock().unwrap().claims
        }
        fn held(&self, id: i64) -> bool {
            let d = format!("{id:064x}").parse().unwrap();
            self.inflight.contains(&d)
        }
    }

    /// A lane's start, its unsettled jobs into `open`.
    pub(crate) async fn restart(a: &dyn ChainAdapter, pull: &ExternalPull, open: &mut Unsettled) {
        let set = InflightSet::default();
        let run = recover_into(a, pull, 0, "n#0", &set, open);
        let run = tokio::time::timeout(Duration::from_secs(20), run).await;
        run.expect("lane held").unwrap();
    }

    /// One look at a lane's unsettled jobs, some seconds after the last.
    pub(crate) async fn look(a: &dyn ChainAdapter, pull: &ExternalPull, open: &mut Unsettled) {
        open.jobs.iter_mut().for_each(|o| o.looked = 0);
        open.settle(a, pull, 0, None).await;
    }

    fn told(all: &[(i64, &str)]) -> Vec<(i64, String)> {
        all.iter().map(|(id, s)| (*id, s.to_string())).collect()
    }

    const FIRST: [&str; 3] = ["signed", "broadcast", "broadcast"];

    /// NODE-LANE-0026, 3: a failure that left its slot unused ends nothing and stops no lane: the job stays `broadcast`, its digest held, and
    /// the next job is built at the standing slot. Once that slot is used the first job never ran: back in the queue, unbilled, and it
    /// lands.
    #[tokio::test]
    async fn an_unsettled_job_does_not_stop_its_lane() {
        for cause in [Cause::Slot, Cause::Chain, Cause::Job] {
            let mut r = Run::new(&[(5, &[Do::Unused(cause)])]).await;
            let first = r.round(&[5]).await;
            assert_eq!(first, told(&FIRST.map(|s| (5, s))), "{cause:?}");
            assert!(r.why().starts_with(UNSETTLED), "{}", r.why());
            assert!(r.held(5) && r.round(&[5]).await.is_empty(), "{cause:?}");
            let next = r.round(&[6]).await;
            assert_eq!(next.last().unwrap(), &(6, "mined".into()), "{cause:?}");
            assert_eq!(r.a.signed(5)[0].0, r.a.signed(6)[0].0, "the same slot");
            assert_eq!(r.round(&[]).await, told(&[(5, "queued")]), "{cause:?}");
            assert!(!r.held(5) && !r.pull.billed_again(5));
            let again = r.round(&[5]).await;
            assert_eq!(again.last().unwrap(), &(5, "mined".into()), "{cause:?}");
        }
    }

    /// NODE-LANE-0026, 1: a failure that used its slot ends its job by the mark read at or above the failure's height; a lower read ends
    /// nothing.
    #[tokio::test]
    async fn a_failure_ends_by_the_mark_at_its_height() {
        for (spent, end) in [(false, "reverted"), (true, "consumed")] {
            let mut r = Run::new(&[(5, &[Do::Fail])]).await;
            r.a.at().marks_at = 10; // the failure's height is 11
            let (o, a) = (r.o.clone(), &r.a);
            let (pull, set, open) = (&r.pull, &r.inflight, &mut r.open);
            o.lock().unwrap().jobs = vec![job_no(5)];
            let step = step_lane(a, pull, 0, "n#0", None, set, open);
            let reads = async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                let told = o.lock().unwrap().reports.len();
                let mut c = a.at();
                if spent {
                    c.spent.insert(5);
                }
                c.marks_at = 11;
                told
            };
            let (step, before) = tokio::join!(step, reads);
            step.unwrap();
            assert_eq!(before, 2, "nothing past `broadcast` on a lower read");
            let reports = o.lock().unwrap().reports.clone();
            assert_eq!(reports.last().unwrap()["chain_state"], end);
        }
    }

    /// NODE-LANE-0026, 3: the look for the hash goes on: a transaction that failed and is included later is `mined`, or `reverted` once it used
    /// its slot; one whose status is not read ends nothing, whatever its mark says.
    #[tokio::test]
    async fn an_unsettled_transaction_that_lands_later_ends_its_job() {
        let mined = TxStatus::Mined {
            height: 20,
            tx_hash: None,
        };
        let failed = TxStatus::Reverted {
            height: Some(20),
            reason: "boom".into(),
        };
        for (status, end) in [(mined, "mined"), (failed, "reverted")] {
            let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
            r.round(&[5]).await;
            let tx = r.a.signed(5)[0].1.clone();
            {
                let mut c = r.a.at();
                (c.down, c.seq) = (true, 4);
                c.txs.insert(tx, status);
            }
            assert!(r.round(&[]).await.is_empty(), "unread");
            r.a.at().down = false;
            assert_eq!(r.round(&[]).await, told(&[(5, end)]));
            assert!(r.open.jobs.is_empty() && !r.held(5));
        }
    }

    /// NODE-LANE-0026, 1: the slot passed, and the mark decides: spent by another sender, `consumed`; read below the failure's height, or
    /// the slot read below it, nothing.
    #[tokio::test]
    async fn an_unsettled_job_ends_by_reads_at_its_failures_height() {
        let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
        r.round(&[5]).await;
        r.a.at().seq = 4;
        for (marks, height) in [(10, 11), (11, 10)] {
            (r.a.at().marks_at, r.a.at().height) = (marks, height);
            assert!(r.round(&[]).await.is_empty(), "{marks} {height}");
        }
        // the mark spent while the slot is read
        (r.a.at().height, r.a.at().raced) = (11, true);
        assert_eq!(r.round(&[]).await, told(&[(5, "consumed")]));
    }

    /// NODE-LANE-0026, 3: with two unsettled jobs no third is claimed. Not before the pause, and after it the older one is built again at the
    /// standing slot, and lands; the other one lost that slot and goes back to the queue.
    #[tokio::test]
    async fn two_unsettled_jobs_and_no_third() {
        let once: &[Do] = &[Do::Unused(Cause::Chain)];
        let mut r = Run::new(&[(5, once), (6, once)]).await;
        r.round(&[5]).await;
        r.round(&[6]).await;
        let claims = r.claims();
        assert!(r.round(&[7]).await.is_empty(), "no third");
        assert_eq!(r.claims(), claims);
        r.wait();
        r.open.jobs[0].built -= 1;
        let built = r.round(&[7]).await;
        let want = ["queued", "signed", "broadcast", "mined"];
        assert_eq!(built, told(&want.map(|s| (5, s))));
        assert_eq!(r.a.signed(5)[1].0, 3, "the standing slot");
        let next = r.round(&[7]).await;
        assert_eq!(next[0], (6, "queued".into()));
        assert_eq!(next.last().unwrap(), &(7, "mined".into()));
    }

    /// NODE-LANE-0026, 3: a lane whose one unsettled job has no next job behind it builds it again after the pause, not before; and again
    /// a pause later while the slot stands. Bytes that come out the same are the same failure until a later block shows them again.
    #[tokio::test]
    async fn a_lone_unsettled_job_is_built_again_after_the_pause() {
        for fixed in [false, true] {
            let twice: &[Do] = &[Do::Unused(Cause::Chain), Do::Unused(Cause::Chain)];
            let mut r = Run::new(&[(5, twice)]).await;
            r.a.at().fixed = fixed;
            r.round(&[5]).await;
            for n in 2..4 {
                assert!(r.round(&[]).await.is_empty(), "before the pause");
                r.wait();
                r.round(&[]).await;
                assert_eq!(r.a.signed(5).len(), n);
            }
            assert_eq!(
                r.o.lock().unwrap().reports.last().unwrap()["chain_state"],
                "mined"
            );
            assert!(r.a.signed(5).iter().all(|s| s.0 == 3), "one slot");
        }
    }

    /// NODE-LANE-0026, 4: a refusal at the send keeps the hash: another node lands it, and the job is `mined`. A second refusal, which is the
    /// node's own, does not call it `dead` while the first one's bytes may land.
    #[tokio::test]
    async fn a_refused_send_keeps_its_hash() {
        let mut r = Run::new(&[(5, &[Do::Refuse(Cause::Job), Do::Refuse(Cause::Job)])]).await;
        assert_eq!(
            r.round(&[5]).await,
            told(&[(5, "signed"), (5, "broadcast")])
        );
        let first = r.a.signed(5)[0].1.clone();
        r.wait();
        r.round(&[]).await;
        assert_eq!(r.round(&[]).await, told(&[(5, "consumed")]));
        assert!(r.why().contains(&first), "{}", r.why());

        let mut r = Run::new(&[(5, &[Do::Refuse(Cause::Job)])]).await;
        r.round(&[5]).await;
        let first = r.a.signed(5)[0].1.clone();
        let mined = TxStatus::Mined {
            height: 20,
            tx_hash: None,
        };
        r.a.at().txs.insert(first, mined);
        assert_eq!(r.round(&[]).await, told(&[(5, "mined")]));
    }

    /// NODE-LANE-0026, 2: one failure is counted once: the same bytes sent again show the old failure until a block takes them.
    #[tokio::test]
    async fn an_old_failure_of_the_same_bytes_is_no_second_one() {
        let next: &[Do] = &[Do::Unused(Cause::Job), Do::Same];
        let mut r = Run::new(&[(5, next)]).await;
        r.a.at().fixed = true;
        r.round(&[5]).await;
        r.wait();
        let built = r.round(&[]).await;
        assert_eq!(built.last().unwrap(), &(5, "mined".into()));
    }

    /// NODE-LANE-0026, 2: a failure that counts as the job's is built again once, the second ends the job after its mark's read: `dead` only where
    /// none of its bytes can land. One of the chain's is refused only where another transaction of the lane used a slot between the two;
    /// one of the slot's own never.
    #[tokio::test]
    async fn a_job_that_fails_twice_is_refused_by_its_cause() {
        // between: another transaction of the lane used a slot
        for (cause, between, state) in [
            (Cause::Job, false, Some("consumed")),
            (Cause::Job, true, Some("consumed")),
            (Cause::Chain, false, None),
            (Cause::Chain, true, Some("consumed")),
            (Cause::Slot, false, None),
            (Cause::Slot, true, None),
        ] {
            let twice: &[Do] = &[Do::Unused(cause), Do::Unused(cause)];
            let mut r = Run::new(&[(5, twice)]).await;
            r.round(&[5]).await;
            let queue: &[i64] = if between { &[5] } else { &[] };
            if between {
                r.round(&[6]).await;
            } else {
                r.wait();
            }
            r.round(&[]).await;
            r.round(queue).await;
            assert_eq!(r.a.signed(5).len(), 2, "{cause:?} {between}");
            let end = r.round(&[]).await;
            let want: Vec<_> = state.iter().map(|s| (5, *s)).collect();
            // `between` settles in the round that follows the failure, the other in the one after the rebuild
            let last = r.o.lock().unwrap().reports.last().cloned().unwrap();
            assert!(
                end == told(&want) || Some(last["chain_state"].as_str().unwrap()) == state,
                "{cause:?} {between}: {end:?} {last}"
            );
            if state.is_some() {
                let e = last["error"].as_str().unwrap();
                assert!(
                    e.starts_with("unknown: not run; sent "),
                    "its bytes may still land: {e}"
                );
                assert!(r.open.jobs.is_empty());
                assert_eq!(r.a.signed(5).len(), 2, "no third build");
            } else {
                assert!(r.held(5), "{cause:?} {between}: it has not ended: {last}");
            }
        }
        // its slot used before the end is read: nothing of it can land
        let twice: &[Do] = &[Do::Unused(Cause::Job), Do::Unused(Cause::Job)];
        let mut r = Run::new(&[(5, twice)]).await;
        r.round(&[5]).await;
        r.wait();
        r.round(&[]).await;
        r.a.at().seq = 4;
        assert_eq!(r.round(&[]).await, told(&[(5, "dead")]));
        assert_eq!(r.why(), "not run");
    }

    /// NODE-LANE-0026, 2: a failure of the lane's balance holds its job alone: no place taken, no build while the balance is below the cost, a later
    /// one once it covers it, never a refusal; past its deadline it ends by its mark's read.
    #[tokio::test]
    async fn a_job_too_dear_holds_itself_alone() {
        let dear: &[Do] = &[
            Do::Unused(Cause::Balance(100)),
            Do::Unused(Cause::Balance(100)),
        ];
        let mut r = Run::new(&[(5, dear), (6, dear), (7, dear)]).await;
        for id in [5, 6, 7] {
            assert_eq!(r.round(&[id]).await.len(), 3, "{id}");
        }
        let next = r.round(&[8]).await;
        assert_eq!(
            next,
            told(&["signed", "broadcast", "mined"].map(|s| (8, s)))
        );
        r.wait();
        assert!(r.round(&[]).await.is_empty(), "the balance is short");
        r.a.at().balance = 100;
        r.rest();
        let back = r.round(&[]).await;
        assert_eq!(back, told(&[(5, "queued"), (6, "queued"), (7, "queued")]));
        r.round(&[5]).await;
        assert!(r.open.jobs.iter().all(|o| !o.again));
        r.a.at().until = now() - 1;
        r.rest();
        assert_eq!(r.round(&[]).await, told(&[(5, "dead")]));
        assert_eq!(r.why(), guard::EXPIRED);
    }

    /// However many jobs wait for the lane's balance, a round reads it once and looks at a few of them, each in its turn.
    #[tokio::test]
    async fn many_jobs_too_dear_cost_a_round_one_balance_read() {
        let dear: &[Do] = &[Do::Unused(Cause::Balance(100))];
        let next: Vec<_> = (1..=WAIT_LOOKS as i64 + 2).map(|id| (id, dear)).collect();
        let mut r = Run::new(&next).await;
        for (id, _) in &next {
            r.round(&[*id]).await;
        }
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..2 {
            r.rest();
            (r.a.at().balances, r.a.at().asked) = (0, vec![]);
            r.round(&[]).await;
            assert_eq!(r.a.at().balances, 1);
            let asked: std::collections::BTreeSet<_> = r.a.at().asked.drain(..).collect();
            assert_eq!(asked.len(), WAIT_LOOKS);
            seen.extend(asked);
        }
        assert_eq!(seen.len(), next.len(), "each in its turn");
        r.round(&[]).await; // the ones the last round left
        (r.a.at().balances, r.a.at().asked) = (0, vec![]);
        r.round(&[]).await;
        assert!(r.a.at().asked.is_empty(), "none again within some seconds");
        assert_eq!(r.a.at().balances, 0);
    }

    /// NODE-LANE-0026, 3: an unsettled job is built no more past its deadline, whatever the pause.
    #[tokio::test]
    async fn an_unsettled_job_is_not_built_past_its_deadline() {
        let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
        r.round(&[5]).await;
        r.wait();
        (r.a.at().until, r.a.at().stale) = (now() - 1, true);
        assert!(r.round(&[]).await.is_empty(), "the read failed");
        r.a.at().stale = false;
        assert_eq!(r.round(&[]).await, told(&[(5, "dead")]));
        assert_eq!(r.a.signed(5).len(), 1);
    }

    /// NODE-LANE-0026, 3: a kind with no mark is built again only where its slot keeps two from landing.
    #[tokio::test]
    async fn an_unsettled_job_without_a_mark_is_built_at_its_slot_only() {
        for family in [Family::Near, Family::Algorand] {
            let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
            (r.a.at().markless, r.a.at().family) = (true, family);
            r.round(&[5]).await;
            r.wait();
            r.round(&[]).await;
            let builds = 1 + usize::from(family == Family::Near);
            assert_eq!(r.a.signed(5).len(), builds, "{family:?}");
        }
        // its slot passed: it waits for the end of its bytes, and takes no place
        let once: &[Do] = &[Do::Unused(Cause::Chain)];
        let mut r = Run::new(&[(5, once), (6, once)]).await;
        r.a.at().markless = true;
        r.round(&[5]).await;
        r.round(&[6]).await;
        assert!(r.round(&[7]).await.is_empty(), "two at the standing slot");
        r.a.at().seq = 4;
        let next = r.round(&[7]).await;
        assert_eq!(next.last().unwrap(), &(7, "mined".into()));
        r.wait();
        assert!(r.round(&[]).await.is_empty(), "built at no other slot");
        r.a.at().expired = true;
        r.rest();
        assert_eq!(r.round(&[]).await, told(&[(5, "queued"), (6, "queued")]));
        // or for its deadline, where no read tells how it ended
        let mut r = Run::new(&[(5, once)]).await;
        r.a.at().markless = true;
        r.round(&[5]).await;
        r.a.at().seq = 4;
        assert!(r.round(&[]).await.is_empty());
        r.a.at().until = now() - 1;
        r.rest();
        assert_eq!(r.round(&[]).await, told(&[(5, "consumed")]));
        assert!(r.why().starts_with("unknown: "), "{}", r.why());
        assert!(r.open.jobs.is_empty() && !r.held(5));
        // more hashes than are kept: the oldest cannot be asked for any more
        for (markless, end) in [(true, "consumed"), (false, "broadcast")] {
            let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain); 18])]).await;
            r.a.at().markless = markless;
            r.round(&[5]).await;
            for _ in 0..16 {
                r.wait();
                r.round(&[]).await;
            }
            assert_eq!(r.a.signed(5).len(), 17);
            r.wait();
            r.round(&[]).await;
            let last = r.o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], end, "{last}");
            assert_eq!(r.why().starts_with("unknown: "), markless, "{last}");
        }
    }

    /// NODE-LANE-0026, 3 and 4, as the families answer: a job with no mark is built again at its slot, whatever its contract answers of a
    /// nonce, and also where its failure is shown no more (Cosmos) or was a refusal at the send (Solana, Aptos).
    #[tokio::test]
    async fn an_unsettled_job_without_a_mark_lands_at_its_slot() {
        for no_reading in [false, true] {
            for (shown_once, first) in [
                (false, Do::Unused(Cause::Chain)),
                (true, Do::Unused(Cause::Chain)),
                (false, Do::Refuse(Cause::Job)),
            ] {
                let mut r = Run::new(&[(5, &[first])]).await;
                {
                    let mut c = r.a.at();
                    (c.markless, c.no_reading, c.shown_once) = (true, no_reading, shown_once);
                }
                r.round(&[5]).await;
                assert!(r.round(&[]).await.is_empty(), "before the pause");
                r.wait();
                let built = r.round(&[]).await;
                assert_eq!(built.last().unwrap(), &(5, "mined".into()), "{}", r.why());
                let slots: Vec<_> = r.a.signed(5).iter().map(|s| s.0).collect();
                assert_eq!(slots, [3, 3]);
            }
        }
        // none of its transactions is known to have left its slot unused: another of its fills could run beside it. On Sui the sequence is
        // the same for ever, so it says nothing of a slot
        for (family, no_reading) in [
            (Family::Near, true),
            (Family::Sui, false),
            (Family::Soroban, false),
        ] {
            let mut r = Run::new(&[]).await;
            (r.a.at().markless, r.a.at().no_reading) = (true, no_reading);
            r.a.at().family = family;
            let job = serde_json::from_value(job_no(5)).unwrap();
            r.pull.sent_before(&job, "0x0e", (0, 3));
            assert_eq!(r.round(&[5]).await, told(&[(5, "consumed")]));
            let why = if no_reading { REFUND_SPENDS } else { NO_RECORD };
            assert_eq!(r.why(), format!("unknown: {why}; sent 0x0e"));
            assert!(r.a.signed(5).is_empty());
        }
    }

    /// NODE-LANE-0026, 3: a job with no mark is signed at the slot that its transactions left unused and at no other: where that slot is used
    /// while it is built, or before it is claimed again, it is an unsettled job as before.
    #[tokio::test]
    async fn a_job_without_a_mark_is_signed_at_no_other_slot() {
        let mined = TxStatus::Mined {
            height: 20,
            tx_hash: None,
        };
        for early in [false, true] {
            let mut r = Run::new(&[(5, &[Do::Unused(Cause::Job)])]).await;
            (r.a.at().markless, r.a.at().no_reading) = (true, true);
            r.round(&[5]).await;
            let tx = r.a.signed(5)[0].1.clone();
            r.wait();
            let want = ["queued", "signed", "broadcast"].map(|s| (5, s));
            if early {
                r.a.at().unbuilt = 1;
                let back = r.round(&[]).await;
                assert_eq!(back, told(&[(5, "queued"), (5, "queued")]));
                r.a.at().seq = 4;
                assert_eq!(r.round(&[5]).await, told(&want[1..]));
            } else {
                r.a.at().taken = true;
                assert_eq!(r.round(&[]).await, told(&want));
            }
            assert_eq!(r.a.signed(5).len(), 1);
            let row = r.o.lock().unwrap().reports.iter().rev().nth(1).cloned();
            assert_eq!(row.unwrap()["tx_hash"], tx.as_str());
            assert!(r.held(5) && !r.open.jobs[0].again, "one failure so far");
            r.a.at().txs.insert(tx, mined.clone());
            assert_eq!(r.round(&[]).await, told(&[(5, "mined")]));
        }
        // the slot of its last one stands, but another of its hashes was signed at a slot that passed and may have landed unseen
        let mut r = Run::new(&[]).await;
        (r.a.at().markless, r.a.at().no_reading) = (true, true);
        let job = serde_json::from_value(job_no(5)).unwrap();
        r.pull.sent_before(&job, "0x0e", (0, 2));
        r.pull.sent_before(&job, "0x0f", (0, 3));
        let failed = Unused {
            height: 10,
            reason: "not run".into(),
            cause: Cause::Job,
        };
        r.pull.failed_again(5, ("0x0f", (0, 3)), &failed);
        r.round(&[5]).await;
        assert!(r.a.signed(5).is_empty(), "built beside 0x0e");
        assert!(r.held(5) && r.open.jobs.len() == 1);
    }

    /// NODE-LANE-0026, 2 and 3: a hash is judged by the slot of the lane that signed it. Lane 1's build of its unsettled job fails, the row goes
    /// back to the queue, and lane 0 takes it: while lane 1's slot stands the first hash may land, whatever lane 0's sequence is. A
    /// job with no mark stays lane 1's.
    #[tokio::test]
    async fn a_hash_is_judged_by_its_own_lanes_slot() {
        for markless in [false, true] {
            let twice: &[Do] = &[Do::Unused(Cause::Chain), Do::Unused(Cause::Chain)];
            let mut r = Run::new(&[(5, twice)]).await;
            (r.a.at().markless, r.a.at().seq, r.a.at().seq1) = (markless, 8, 7);
            r.lane = 1;
            r.round(&[5]).await;
            r.wait();
            r.a.at().unbuilt = 1;
            let back = r.round(&[]).await;
            assert_eq!(back, told(&[(5, "queued"), (5, "queued")]));
            assert!(r.open.jobs.is_empty());
            r.lane = 0;
            if markless {
                assert_eq!(r.round(&[5]).await, told(&[(5, "queued")]));
                assert!(r.round(&[5]).await.is_empty(), "passed over");
                r.lane = 1;
                r.round(&[5]).await;
                assert_eq!(r.a.signed(5)[1].0, 7);
                continue;
            }
            r.round(&[5]).await;
            assert_eq!(r.a.signed(5)[1].0, 8);
            assert!(!r.open.jobs[0].again, "lane 1's slot says nothing of it");
            r.a.at().seq = 9;
            assert!(r.round(&[]).await.is_empty(), "lane 1's may land");
            r.a.at().seq1 = 8;
            assert_eq!(r.round(&[]).await, told(&[(5, "queued")]));
        }
    }

    /// NODE-LANE-0026 across a restart: neither the start nor the lane waits for a job whose transaction is not seen while its slot stands
    /// (a refused send, of which only the process that is gone knew). It lands when it is seen, never ran once its slot is used by
    /// another, and is built again after the pause.
    #[tokio::test]
    async fn a_restart_waits_for_no_unseen_transaction_at_a_standing_slot() {
        for (family, height) in [
            (Family::Near, 11),
            (Family::Cosmos, 0),
            (Family::Solana, 0),
            (Family::Aptos, 0),
        ] {
            let mut r = Run::new(&[(5, &[Do::Refuse(Cause::Job)])]).await;
            r.a.at().family = family;
            r.round(&[5]).await;
            let tx = r.a.signed(5)[0].1.clone();
            let row = serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 3, "payload": job_no(5)}]);
            r.again(row.clone()).await;
            assert!(r.held(5) && r.why().starts_with(UNSETTLED), "{}", r.why());
            assert_eq!(r.open.jobs[0].failed.height, height, "{family:?}");
            let next = r.round(&[6]).await;
            assert_eq!(next.last().unwrap(), &(6, "mined".into()), "{family:?}");
            assert_eq!(r.round(&[]).await, told(&[(5, "queued")]), "{family:?}");
            // its slot used meanwhile: back in the queue at the start, as before
            r.again(row).await;
            let last = r.o.lock().unwrap().reports.last().cloned().unwrap();
            assert_eq!(last["chain_state"], "queued", "{family:?}");
        }
        let mut r = Run::new(&[(5, &[Do::Refuse(Cause::Job)])]).await;
        r.round(&[5]).await;
        let tx = r.a.signed(5)[0].1.clone();
        r.again(serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 3, "payload": job_no(5)}]))
            .await;
        r.wait();
        let built = r.round(&[]).await;
        assert_eq!(built.last().unwrap(), &(5, "mined".into()));
        assert_eq!(r.a.signed(5)[1].0, 3);
        for family in [
            Family::Sui,
            Family::Soroban,
            Family::Ton,
            Family::Hedera,
            Family::Algorand,
        ] {
            r.a.at().family = family;
            assert!(!slotted(&r.a), "{family:?}");
        }
    }

    /// NODE-LANE-0026 across a restart, a job with no mark: a row that does not say whether an earlier transaction went out is not built
    /// again, one that says none did is.
    #[tokio::test]
    async fn a_restart_builds_no_job_without_a_mark_whose_sends_are_not_said() {
        for (sent, end) in [(None, "consumed"), (Some(false), "mined")] {
            let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
            r.a.at().markless = true;
            r.round(&[5]).await;
            let tx = r.a.signed(5)[0].1.clone();
            r.again(
                serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx,
                "nonce": 3, "payload": said(job_no(5), sent)}]),
            )
            .await;
            r.a.at().no_sequence = true;
            assert!(r.round(&[]).await.is_empty(), "its slot is not read");
            r.a.at().no_sequence = false;
            assert!(r.round(&[]).await.is_empty(), "its bytes may land");
            r.wait();
            let last = r.round(&[]).await;
            assert_eq!(last.last().unwrap(), &(5, end.into()), "{}", r.why());
        }
    }

    /// NODE-LANE-0026 across a restart: the job is found unsettled again, its digest held, and the lane starts.
    #[tokio::test]
    async fn a_restart_keeps_an_unsettled_job() {
        let mut r = Run::new(&[(5, &[Do::Unused(Cause::Chain)])]).await;
        r.round(&[5]).await;
        let tx = r.a.signed(5)[0].1.clone();
        r.again(serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 3, "payload": job_no(5)}]))
            .await;
        assert!(r.held(5) && r.open.jobs.len() == 1);
        let next = r.round(&[6]).await;
        assert_eq!(next.last().unwrap(), &(6, "mined".into()));
        assert_eq!(r.round(&[]).await, told(&[(5, "queued")]));
    }

    const EXPIRED_TEXT: &str = "OP_EXPIRED: contract: expired";
    const NOT_SPENT_PAST: Expiry = Expiry::Unspent(crate::typed::Bound::Time(9), true);
    const NOT_SPENT_YET: Expiry = Expiry::Unspent(crate::typed::Bound::Time(9), false);

    const DIGEST: &str = "0x7777777777777777777777777777777777777777777777777777777777777777";

    async fn race(a: &Racy, inflight: &InflightSet) -> (Vec<String>, Shared) {
        race_metered(a, inflight, None).await
    }

    async fn race_metered(
        a: &Racy,
        inflight: &InflightSet,
        k: Option<&Mutex<Breaker>>,
    ) -> (Vec<String>, Shared) {
        let job = serde_json::json!({"id": 5, "kind": "signed_op", "op": {"op_kind": "pay", "digest": DIGEST}});
        let (states, o, _) = race_job(a, inflight, k, job).await;
        (states, o)
    }

    /// One claim of `job` on `a`, its source silent of what it sent (`undeclared`) or not: the states reported, and the last reason.
    pub(crate) async fn claimed(
        a: &dyn ChainAdapter,
        job: Value,
        undeclared: bool,
    ) -> (Vec<String>, String) {
        let (pull, o) = fake_external_pull(Fake {
            jobs: vec![job],
            tokens: serde_json::json!([]),
            undeclared,
            ..Default::default()
        })
        .await;
        claimed_from(a, &pull, &o).await
    }

    /// The next claim from `pull` alone.
    async fn claimed_from(
        a: &dyn ChainAdapter,
        pull: &ExternalPull,
        o: &Shared,
    ) -> (Vec<String>, String) {
        let before = o.lock().unwrap().reports.len();
        let inflight = InflightSet::default();
        let step = step_once(a, pull, 0, "n#0", None, &inflight);
        let step = tokio::time::timeout(Duration::from_secs(20), step).await;
        step.expect("lane held").unwrap();
        let got = o.lock().unwrap().reports[before..].to_vec();
        let states = got
            .iter()
            .map(|r| r["chain_state"].as_str().unwrap().into());
        let why = got.last().and_then(|r| r["error"].as_str());
        (states.collect(), why.unwrap_or_default().into())
    }

    async fn race_job(
        a: &Racy,
        inflight: &InflightSet,
        k: Option<&Mutex<Breaker>>,
        job: Value,
    ) -> (Vec<String>, Shared, ExternalPull) {
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job],
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let step = step_once(a, &external_pull, 0, "n#0", k, inflight);
        tokio::time::timeout(Duration::from_secs(10), step)
            .await
            .expect("lane held")
            .unwrap();
        let states = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| r["chain_state"].as_str().unwrap().to_string())
            .collect();
        (states, o, external_pull)
    }

    /// A job of a family, its signed deadline `until`.
    fn timed_job(until: u64) -> Value {
        serde_json::json!({"id": 5, "kind": "signed_op",
            "op": {"op_kind": "pay", "digest": DIGEST, "valid_until": until}})
    }

    /// The rows of a refusal by the job's content alone: `(undeclared, sent, state, how its reason starts)`.
    pub(crate) const BY_CONTENT: [(bool, Option<bool>, &str, &str); 4] = [
        (false, Some(true), "consumed", "unknown: its payload"),
        (true, None, "consumed", UNSAID),
        (false, Some(false), "dead", ""),
        (false, None, "dead", ""),
    ];
    const UNSAID: &str = "unknown: not known whether a transaction was sent; ";

    fn said(mut job: Value, sent: Option<bool>) -> Value {
        if let Some(sent) = sent {
            job["sent"] = serde_json::json!(sent);
        }
        job
    }

    /// Every row of [`BY_CONTENT`] for `job`, which `a` refuses by a reason that contains `why`.
    pub(crate) async fn ends_by_content(a: &dyn ChainAdapter, job: &Value, why: &str) {
        for (undeclared, sent, state, starts) in BY_CONTENT {
            let (states, e) = claimed(a, said(job.clone(), sent), undeclared).await;
            assert_eq!(states, [state], "{undeclared} {sent:?}: {e}");
            assert!(e.starts_with(starts) && e.contains(why), "{e}");
        }
    }

    /// NODE-LANE-0009: `job(nonce)` signs an op that reads, and `a`, whose chain's next nonce is 1, refuses it by a rule of its own,
    /// `why`. Used, `consumed`; unused, `dead` with the refusal only where the job is known never sent; `down`, whose endpoint does not
    /// answer, puts it back and holds it. The same of a payee-fee field, which every family refuses.
    pub(crate) async fn ends_by_its_nonce(
        a: &dyn ChainAdapter,
        down: &dyn ChainAdapter,
        job: &dyn Fn(u64) -> Value,
        why: &str,
    ) {
        for (field, why) in [(None, why), (Some("payee_fee"), "PAYEE_FEE_REFUSED")] {
            let job = |nonce: u64| {
                let mut j = job(nonce);
                if let Some(f) = field {
                    j[f] = serde_json::json!("1");
                }
                j
            };
            for (undeclared, sent, nonce, state, starts) in [
                (false, None, 0, "consumed", "unknown"),
                (true, None, 0, "consumed", "unknown"),
                (false, None, 1, "dead", ""),
                (false, Some(true), 1, "consumed", "unknown: "),
                (true, None, 1, "consumed", UNSAID),
            ] {
                let (states, e) = claimed(a, said(job(nonce), sent), undeclared).await;
                assert_eq!(states, [state], "{nonce} {undeclared} {sent:?}: {e}");
                assert!(e.starts_with(starts), "{e}");
                assert_eq!(e.contains(why), nonce == 1, "{e}");
            }
            let (states, e) = claimed(down, job(1), false).await;
            assert_eq!(states, ["queued"], "{e}");
            assert!(e.starts_with("op_consumed: ") && e.contains(why), "{e}");
        }
    }

    /// Of a job whose nonce this chain or this configuration cannot read: `consumed` as unknown, never `dead`, whatever its number is here.
    pub(crate) async fn ends_without_a_reading(a: &dyn ChainAdapter, job: &Value) {
        let (states, e) = claimed(a, job.clone(), false).await;
        assert_eq!(states, ["consumed"], "{e}");
        let refused = [
            "unknown: bad payload",
            "unknown: PAYEE_FEE_REFUSED",
            "unknown: simulation: ",
        ];
        assert!(refused.iter().any(|r| e.starts_with(r)), "{e}");
        assert!(e.ends_with("; not sent by this node"), "{e}");
    }

    /// job-api.md#unreadable-in-flight: what refuses a job by its content alone comes first, before its deadline: with no nonce to read,
    /// `dead` only where the job is known never sent. The families' own content: each family's tests of `ends_by_content` and
    /// `ends_by_its_nonce`.
    #[tokio::test]
    async fn a_content_refusal_ends_by_what_was_sent() {
        for until in [now() + 600, now() - 600] {
            let mut fee = timed_job(until);
            fee["payee_fee"] = serde_json::json!("1");
            // an operation all the same, and this adapter reads no nonce of it: `None` is not "nothing to read"
            let a = racy(false, None, &[], &[TxStatus::Unknown]);
            ends_without_a_reading(&a, &fee).await;
            let a = Racy {
                unreadable: Some("bad payload: no operation"),
                ..racy(false, None, &[], &[TxStatus::Unknown])
            };
            ends_by_content(&a, &fee, "PAYEE_FEE_REFUSED").await;
            ends_by_content(&a, &timed_job(until), "bad payload").await;
            assert_eq!(a.builds.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// submit-lanes.md#sent-before-refused-build: a job with no record that says whether it ran (a NEAR router job, a Cosmos entry
    /// other than `pay`), its first send's outcome unknown and its resend rejected: its next claim, whose simulation would refuse it or
    /// which is past its deadline, ends `consumed` with the hash, not built. Never sent, it is `consumed` as unknown as well: no record says whether another sender landed it. From a source that does
    /// not say, past its deadline: `consumed` too, for an earlier process may have sent it.
    #[tokio::test]
    async fn a_sent_job_without_a_read_never_ends_dead_on_its_next_claim() {
        let slot_used = Some(Expiry::NoRead(
            crate::typed::Bound::Time(9),
            true,
            Some(1),
            None,
        ));
        for refused in [true, false] {
            let next = Racy {
                reads: Mutex::new([slot_used].into()),
                ..racy(refused, None, &[], &[TxStatus::Unknown])
            };
            let job = timed_job(if refused { now() + 600 } else { now() - 1 });
            let (states, e) = claimed(&next, job.clone(), false).await;
            assert_eq!(states, ["consumed"], "never sent, {refused}: {e}");
            assert!(e.contains(NO_NONCE), "{e}");
            assert!(e.ends_with("; not sent by this node"), "{e}");
            if !refused {
                let (states, e) = claimed(&next, job.clone(), true).await;
                assert_eq!(states, ["consumed"], "undeclared: {e}");
                assert!(e.starts_with(UNSAID) && e.contains(NO_RECORD), "{e}");
            }

            let first = Racy {
                rejected_again: true,
                ..racy(false, None, &[false], &[TxStatus::Unknown])
            };
            let (pull, o) = fake_external_pull(Fake {
                jobs: vec![timed_job(now() + 600)],
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let (states, e) = claimed_from(&first, &pull, &o).await;
            assert_eq!(states, ["signed", "queued"], "{refused}: {e}");
            o.lock().unwrap().jobs.push(job);
            let (states, e) = claimed_from(&next, &pull, &o).await;
            assert_eq!(states, ["consumed"], "{refused}: {e}");
            assert!(
                e.starts_with("unknown: ") && e.ends_with("sent 0x0f"),
                "{e}"
            );
            assert!(e.contains(NO_RECORD), "{e}");
            let builds = next.builds.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(builds, u32::from(refused), "the control's alone");
            let row = serde_json::from_value(timed_job(0)).unwrap();
            assert_eq!(pull.sent(&row), Sent::Unsaid, "an ended job's hashes go");
        }
    }

    /// NODE-LANE-0009, the deadline ends of a job never sent: the chain's time proves that nobody can land it any more, not that nobody did.
    /// Where nothing reads its nonce it is unknown, under the text of its deadline; read unused, or no operation at all, `dead`.
    #[tokio::test]
    async fn a_deadline_ends_dead_only_where_the_nonce_was_read() {
        let bound = crate::typed::Bound::Time(9);
        for (past, no_deadline, why) in [
            (true, false, guard::EXPIRED),
            (false, false, guard::SEND_WINDOW_CLOSED),
            (true, true, guard::SEND_WINDOW_CLOSED),
            (false, true, guard::SEND_WINDOW_CLOSED),
        ] {
            for (consumed, no_reading, unreadable, state) in [
                (None, false, None, "consumed"),
                (None, true, None, "consumed"),
                (Some(false), false, None, "dead"),
                (None, false, Some("bad payload: no operation"), "dead"),
            ] {
                let a = Racy {
                    reads: Mutex::new([Some(Expiry::NoRead(bound, past, None, None))].into()),
                    no_deadline,
                    no_reading,
                    unreadable,
                    ..racy(false, consumed, &[], &[TxStatus::Unknown])
                };
                let of = format!("{why} {consumed:?} {no_reading} {unreadable:?}");
                let job = said(timed_job(now() - 1), Some(false));
                let job = serde_json::from_value(job).unwrap();
                let (pull, _o) = fake_external_pull(Fake::default()).await;
                let v = claim_end(&a, &pull, &job, 0, None).await;
                let (got, e) = match v {
                    guard::Verdict::Consumed(e) => ("consumed", e.unwrap_or_default()),
                    guard::Verdict::Dead(e) => ("dead", e),
                    v => panic!("{of}: {v:?}"),
                };
                assert_eq!(got, state, "{of}: {e}");
                assert_eq!(e.contains("sign no deadline"), no_deadline, "{of}: {e}");
                if state == "dead" {
                    assert!(e.starts_with(why), "{of}: {e}");
                    continue;
                }
                let (starts, ends) = (format!("unknown: {why}"), "; not sent by this node");
                assert!(e.starts_with(&starts) && e.ends_with(ends), "{of}: {e}");
                assert!(e.contains(NO_NONCE), "{of}: {e}");
            }
        }
    }

    /// NODE-LANE-0009: a simulation refuses a job never sent, and the read before it ends says that its nonce is used, that nothing reads
    /// it, or fails: that is the end, whatever the read before it said. Control: unused both times.
    #[tokio::test]
    async fn the_last_read_of_a_refused_job_is_its_end() {
        for (last, state, why) in [
            (Ok(Some(true)), "consumed", "unknown"),
            (Ok(None), "consumed", NO_NONCE),
            (Err("rpc down"), "queued", "op_consumed: rpc down"),
            (Ok(Some(false)), "dead", "simulation: "),
        ] {
            for first in [Ok(Some(false)), Ok(None)] {
                let a = Racy {
                    op_reads: Mutex::new([first, last].into()),
                    ..racy(true, None, &[], &[TxStatus::Unknown])
                };
                let job = said(timed_job(now() + 600), Some(false));
                let (states, e) = claimed(&a, job, false).await;
                assert_eq!(states, [state], "{first:?} {last:?}: {e}");
                assert!(e.contains(why), "{first:?} {last:?}: {e}");
            }
        }
    }

    /// How each of `jobs`, never sent, ends on one claim: its states and its reason.
    pub(crate) async fn ends_of(a: &dyn ChainAdapter, jobs: [Value; 4]) -> Vec<Ends> {
        let mut ends = vec![];
        for job in jobs {
            ends.push(claimed(a, job, false).await);
        }
        ends
    }

    pub(crate) type Ends = (Vec<String>, String);

    /// `job` with nothing in its op, and with a payload that this build does not decode.
    pub(crate) fn without_op(job: &Value) -> [Value; 2] {
        let (mut none, mut later) = (job.clone(), job.clone());
        none["op"] = serde_json::json!({"payload": ""});
        later["op"]["payload"] = serde_json::json!("00");
        [none, later]
    }

    /// NODE-LANE-0009: a job carries no operation where its op is absent or has nothing in it. Whatever stands there in a form this build
    /// does not read may be the operation of a later release, which a newer node may land: no reading.
    #[test]
    fn an_op_in_another_form_is_no_reading() {
        use serde_json::json;
        for (op, none) in [
            (json!(null), true),
            (json!({}), true),
            (json!(" "), true),
            (json!({"payload": null}), true),
            (json!({"payload": " "}), true),
            (json!({"payload": "0x"}), true),
            (json!({"payload": {}, "auth": []}), true),
            (json!({"payload": {"nonce": 0}}), false),
            (json!({"payload": "AAECAw=="}), false),
            (json!({"payload": 0}), false),
            (json!({"payload": [1]}), false),
            (json!({"payload": "", "body": "0x00"}), false),
            (json!({"body": {"further": {"nonce": 1}}}), false),
            (json!("0x00"), false),
            (json!([1]), false),
        ] {
            let job = json!({"id": 7, "kind": "signed_op", "op": op});
            let job: Job = serde_json::from_value(job).unwrap();
            let e = signed_op(&job, |_| Ok(()), |_, _| None).unwrap_err();
            assert_eq!(e.is::<NoOperation>(), none, "{op}: {e:#}");
            assert_eq!(e.is::<NoReading>(), !none, "{op}: {e:#}");
        }
    }

    /// NODE-LANE-0009 over every family of the enum, of jobs never sent: one that this node's own rule refuses, its nonce read unused; one
    /// that carries no operation; one of another network, or whose contract is not on this one; one whose bytes a later release may
    /// read. Only the first two are `dead`. A family that has no row does not compile.
    #[tokio::test]
    async fn every_family_ends_a_refused_job_by_what_was_read() {
        use crate::adapters as of;
        for family in Family::ALL {
            let ends = match family {
                Family::Evm => crate::submit::tests::refused_ends().await,
                Family::Hedera => of::hedera::tests::refused_ends().await,
                Family::Sui => of::sui::tests::refused_ends().await,
                Family::Soroban => of::soroban::tests::refused_ends().await,
                Family::Cosmos => of::cosmos::tests::refused_ends().await,
                Family::Ton => of::ton::tests::refused_ends().await,
                Family::Solana => of::solana::tests::refused_ends().await,
                Family::Aptos => of::aptos::tests::refused_ends().await,
                Family::Near => of::near::tests::refused_ends().await,
                Family::Algorand => of::algorand::tests::refused_ends().await,
            };
            let want = [
                ("by policy", "dead"),
                ("undecodable", "dead"),
                ("elsewhere", "consumed"),
                ("of a later release", "consumed"),
            ];
            assert_eq!(ends.len(), want.len());
            for ((states, e), (job, state)) in ends.iter().zip(want) {
                assert_eq!(states, &[state], "{family:?}, {job}: {e}");
                let unknown = e.starts_with("unknown: ") && e.ends_with("; not sent by this node");
                assert_eq!(unknown, state == "consumed", "{family:?}, {job}: {e}");
            }
        }
    }

    /// The next claim of job 5 from `pull`, on `a`.
    async fn next_claim(a: &Racy, pull: &ExternalPull, o: &Shared) -> (Vec<String>, String) {
        pull.hold(5, 0);
        o.lock().unwrap().jobs.push(timed_job(now() + 600));
        claimed_from(a, pull, o).await
    }

    /// Row N1, one fill, one transaction: a job with no record that says whether it ran (a fill's signatures carry no nonce), its
    /// first send's outcome unknown, is not signed a second time though its build passes. Controls: a kind whose used nonce refuses
    /// the second is built again, and so is a job whose first send the network refused to take.
    #[tokio::test]
    async fn a_job_without_a_read_is_signed_once() {
        for (name, consumed, rejected, signs, end) in [
            ("no record", None, false, 1, "consumed"),
            ("a nonce", Some(false), false, 2, "queued"),
            ("never taken", None, true, 2, "queued"),
        ] {
            let a = Racy {
                rejected,
                rejected_again: true,
                ..racy(false, consumed, &[false], &[TxStatus::Unknown])
            };
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states, ["signed", "queued"], "{name}: {e}");
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states.last().unwrap(), end, "{name}: {e}");
            let signed = a.signs.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(signed, signs, "{name}: {e}");
            let named = e.starts_with("unknown: ") && e.ends_with("sent 0x0f");
            assert_eq!(named, end == "consumed", "{name}: {e}");
        }
    }

    /// Row N1: before a job is built again each transaction it sent is asked for. One that landed ends it under its hash, one that
    /// waits or is not read holds it. Nothing is built.
    #[tokio::test]
    async fn a_claim_asks_for_what_was_sent_before_it_builds() {
        let mined = TxStatus::Mined {
            height: 1,
            tx_hash: None,
        };
        let failed = || TxStatus::Reverted {
            height: None,
            reason: "boom".into(),
        };
        for (status, errors, want, why) in [
            (mined.clone(), 0, vec!["signed", "mined"], ""),
            (failed(), 0, vec!["signed", "reverted"], "boom"),
            (
                TxStatus::Pending,
                0,
                vec!["queued"],
                crate::guard::SEND_PENDING,
            ),
            (TxStatus::Unknown, 1, vec!["queued"], EXPIRY_UNREAD),
        ] {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let job = serde_json::from_value(timed_job(0)).unwrap();
            pull.sent_before(&job, "0x0e", (0, 7));
            let a = Racy {
                status_errors: errors.into(),
                ..racy(false, Some(false), &[], &[status])
            };
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states, want, "{e}");
            assert!(e.starts_with(why), "{e}");
            assert_eq!(a.builds.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(pull.held_until(5).is_some(), want == ["queued"], "{e}");
            if want[0] == "signed" {
                let first = o.lock().unwrap().reports[0].clone();
                assert_eq!(
                    (&first["tx_hash"], &first["outer_nonce"]),
                    (&serde_json::json!("0x0e"), &serde_json::json!(7))
                );
            }
        }
        // one failed, the other ran: the order they were sent in does not matter
        for (statuses, hash) in [
            ([failed(), mined.clone()], "0x0e"),
            ([mined.clone(), mined], "0x0d"),
        ] {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let job = serde_json::from_value(timed_job(0)).unwrap();
            pull.sent_before(&job, "0x0d", (0, 6));
            pull.sent_before(&job, "0x0e", (0, 7));
            let a = racy(false, None, &[], &statuses);
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states, ["signed", "mined"], "{e}");
            let first = o.lock().unwrap().reports[0]["tx_hash"].clone();
            assert_eq!(first, hash);
        }
    }

    /// Row N1: how the followed transaction ended does not end a job when another of its transactions may have run: neither `reverted`
    /// nor `dead`. Controls: it is the only one.
    #[tokio::test]
    async fn a_followed_job_with_an_earlier_send_ends_by_both() {
        let bound = crate::typed::Bound::Time(9);
        let failed = TxStatus::Reverted {
            height: None,
            reason: "boom".into(),
        };
        let free = Expiry::NoRead(bound, true, Some(8), None);
        for (status, consumed, read, earlier, end, why) in [
            (
                failed.clone(),
                Some(false),
                NOT_SPENT_YET,
                true,
                "queued",
                EXPIRY_NOT_PAST,
            ),
            (
                failed.clone(),
                Some(false),
                NOT_SPENT_YET,
                false,
                "reverted",
                "boom",
            ),
            (failed.clone(), None, free, true, "consumed", "sent 0x0d"),
            (
                TxStatus::Unknown,
                None,
                free,
                true,
                "consumed",
                "sent 0x0d, 0x0e",
            ),
            (
                TxStatus::Unknown,
                None,
                free,
                false,
                "dead",
                crate::guard::EXPIRED,
            ),
        ] {
            let (pull, o) = fake_external_pull(Fake::default()).await;
            let job = serde_json::from_value(timed_job(now() - 600)).unwrap();
            if earlier {
                pull.sent_before(&job, "0x0d", (0, 7));
            }
            pull.sent_before(&job, "0x0e", (0, 8));
            let a = Racy {
                reads: Mutex::new([Some(read)].into()),
                ..racy(false, consumed, &[], &[status])
            };
            let f = InFlight {
                job: &job,
                tx_id: "0x0e",
                valid_until: now() - 600,
                lane: 0,
                signed: None,
                nonce: Some(8),
                past: 0,
            };
            let ended = follow(&a, &pull, f, Ok(()), None);
            let ended = tokio::time::timeout(Duration::from_secs(20), ended).await;
            assert!(ended.is_ok(), "{earlier} {end}: lane held");
            let (states, e) = reported(&o, 5);
            assert_eq!(states, [end], "{earlier}: {e}");
            assert!(e.contains(why), "{earlier}: {e}");
        }
    }

    /// Row M5 (NODE-LANE-0014, NODE-GEN-0011): with an earlier transaction not seen and the nonce unused, a billed revert is retried once and
    /// the second one ends the job `reverted`. Not while the earlier one is pending: the job waits, and once that is not seen
    /// either it ends by the second revert, with no third transaction. Control: the only transaction's revert ends it at once.
    #[tokio::test]
    async fn a_second_billed_revert_ends_the_job() {
        let (gone, pending) = (TxStatus::Unknown, TxStatus::Pending);
        let failed = TxStatus::Reverted {
            height: None,
            reason: "boom".into(),
        };
        let f = || failed.clone();
        for (earlier, statuses, ends, signs) in [
            (
                true,
                vec![gone.clone(), f(), gone.clone(), f(), gone.clone()],
                &["queued", "reverted"][..],
                2,
            ),
            (
                true,
                vec![
                    gone.clone(),
                    f(),
                    gone.clone(),
                    f(),
                    pending,
                    gone.clone(),
                    f(),
                    f(),
                    gone,
                ],
                &["queued", "queued", "reverted"][..],
                2,
            ),
            (false, vec![f()], &["reverted"][..], 1),
        ] {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let job = timed_job(now() + 600);
            if earlier {
                pull.sent_before(
                    &serde_json::from_value(job.clone()).unwrap(),
                    "0x0d",
                    (0, 7),
                );
            }
            let a = Racy {
                reads: Mutex::new([Some(NOT_SPENT_YET)].into()),
                ..racy(false, Some(false), &[true, true, true], &statuses)
            };
            for end in ends {
                o.lock().unwrap().jobs = vec![job.clone()];
                pull.hold(5, 0);
                let (states, e) = claimed_from(&a, &pull, &o).await;
                assert_eq!(states.last().unwrap(), end, "{ends:?}: {states:?} {e}");
                assert!(e.contains("boom"), "{e}");
            }
            assert_eq!(a.signs.load(std::sync::atomic::Ordering::SeqCst), signs);
        }
    }

    /// Row N6, the own queue: a row put back before anything was signed was not sent, and counts no attempt: refused on its next claim
    /// it is `dead`, after a restart too.
    #[tokio::test]
    async fn an_own_row_put_back_unsigned_was_not_sent() {
        for restart in [false, true] {
            let store = crate::external_pull::tests::own_store("sui:t", "sui", "pk:aa").await;
            let op = serde_json::json!({"op_kind": "pay", "valid_until": now() + 600});
            let own = crate::external_pull::tests::own_job(&store, "sui:t", 9, op).await;
            let pull = || async {
                let queue = crate::external_pull::OwnQueue {
                    store: store.clone(),
                    chain_key: "sui:t".into(),
                    labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
                    mem: Default::default(),
                };
                let (pull, o) = fake_external_pull(Fake::default()).await;
                (pull.with_queue(queue), o)
            };
            let (first, o) = pull().await;
            let a = Racy {
                unsignable: true,
                ..racy(false, None, &[], &[TxStatus::Unknown])
            };
            claimed_from(&a, &first, &o).await;
            let row = store.job(own).await.unwrap().unwrap();
            assert_eq!(row.state, crate::store::State::Queued);
            let (next, o) = match restart {
                true => pull().await,
                false => (first, o),
            };
            // the chain's time unread: one that was sent would wait for it
            let a = Racy {
                reads: Mutex::new([None].into()),
                ..racy(true, Some(false), &[], &[TxStatus::Unknown])
            };
            claimed_from(&a, &next, &o).await;
            let row = store.job(own).await.unwrap().unwrap();
            let end = crate::store::State::Dead;
            assert_eq!(row.state, end, "{restart}: {:?}", row.last_error);
        }
    }

    /// Row N1 at the expiry step: an own row put back after a send whose outcome is unknown, its deadline past before its next lease, ends
    /// as a claimed job: with no record to read `consumed`, with the hash, never `dead`. Row M7: so does one this build can no longer
    /// read. Control: its nonce read unused past its deadline.
    #[tokio::test]
    async fn an_expired_own_row_that_was_sent_is_not_dead_without_a_record() {
        use crate::external_pull::tests::{own_job_until, own_store};
        for (consumed, unreadable, end) in [
            (None, None, "consumed"),
            (Some(false), Some("another release's shape"), "consumed"),
            (Some(false), None, "dead"),
        ] {
            let store = own_store("sui:t", "sui", "pk:aa").await;
            let until = now() + 2;
            let op = serde_json::json!({"op_kind": "pay", "valid_until": until});
            let own = own_job_until(&store, "sui:t", 9, op, until as i64).await;
            let queue = crate::external_pull::OwnQueue {
                store: store.clone(),
                chain_key: "sui:t".into(),
                labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
                mem: Default::default(),
            };
            let (pull, o) = fake_external_pull(Fake::default()).await;
            let pull = pull.with_queue(queue);
            let read = match consumed {
                None => Expiry::NoRead(crate::typed::Bound::Time(until), true, None, None),
                Some(_) => NOT_SPENT_PAST,
            };
            let mut a = Racy {
                rejected_again: true,
                reads: Mutex::new([Some(read)].into()),
                ..racy(false, consumed, &[false], &[TxStatus::Unknown])
            };
            claimed_from(&a, &pull, &o).await;
            let row = store.job(own).await.unwrap().unwrap();
            assert_eq!(row.state.as_str(), "queued", "{:?}", row.last_error);
            a.unreadable = unreadable;
            tokio::time::sleep(Duration::from_secs(3)).await;
            claimed_from(&a, &pull, &o).await;
            let row = store.job(own).await.unwrap().unwrap();
            let e = row.last_error.unwrap_or_default();
            assert_eq!(row.state.as_str(), end, "{e}");
            assert_eq!(e.ends_with("sent 0x0f"), end == "consumed", "{e}");
            assert_eq!(a.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// submit-lanes.md#expiry-deadline, 1: past its deadline by the node's clock, a job sent, or perhaps sent, is held while the state
    /// read is not past it, and `dead` once it is. The row says so, the source says nothing, or this process sent it and held it.
    /// Control: the never sent row of `a_family_job_ends_only_on_a_state_past_its_deadline`.
    #[tokio::test]
    async fn a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline() {
        for (name, undeclared, sent) in [
            ("row", false, Some(true)),
            ("unsaid", true, None),
            ("held", false, None),
        ] {
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                undeclared,
                ..Default::default()
            })
            .await;
            if name == "held" {
                let a = Racy {
                    reads: Mutex::new([None].into()),
                    expired: true,
                    ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
                };
                o.lock().unwrap().jobs.push(timed_job(now() + 600));
                let (states, e) = claimed_from(&a, &pull, &o).await;
                assert_eq!(states, ["signed", "broadcast", "queued"], "{e}");
                assert!(e.starts_with(EXPIRY_UNREAD), "{e}");
                pull.hold(5, 0);
            }
            let job = said(timed_job(now() - 1), sent);
            let a = Racy {
                reads: Mutex::new([Some(NOT_SPENT_YET), Some(NOT_SPENT_PAST)].into()),
                ..racy(false, Some(false), &[], &[TxStatus::Unknown])
            };
            for (state, why) in [("queued", EXPIRY_NOT_PAST), ("dead", crate::guard::EXPIRED)] {
                o.lock().unwrap().jobs.push(job.clone());
                let (states, e) = claimed_from(&a, &pull, &o).await;
                assert_eq!(states, [state], "{name}: {e}");
                assert!(e.starts_with(why), "{name}: {e}");
                pull.hold(5, 0);
            }
        }
    }

    /// submit-lanes.md#expiry-hold: an endpoint that does not answer holds the job, sent or not; one that answers with no reading of
    /// its nonce ends it `consumed` as unknown on its first claim, so nobody makes a held job for nothing. The same for a refused
    /// simulation. A spent nonce is `consumed` before either.
    #[tokio::test]
    async fn an_answer_that_reads_no_nonce_holds_nothing() {
        for (refused, sent, no_reading, state, starts, ends) in [
            (false, false, false, "queued", EXPIRY_UNREAD, "no block"),
            (false, true, false, "queued", EXPIRY_UNREAD, "no block"),
            (
                false,
                false,
                true,
                "consumed",
                "unknown: nonce query",
                "; not sent by this node",
            ),
            (
                false,
                true,
                true,
                "consumed",
                "unknown: nonce query",
                "; sent before",
            ),
            (
                true,
                false,
                true,
                "consumed",
                "unknown: simulation",
                "; not sent by this node",
            ),
            (
                true,
                true,
                true,
                "consumed",
                "unknown: nonce query",
                "; sent before",
            ),
        ] {
            let a = Racy {
                // unset, `expiry` asks `op_consumed`, which answers so
                reads: Mutex::new((!no_reading).then_some(None).into_iter().collect()),
                no_reading,
                ..racy(refused, Some(false), &[], &[TxStatus::Unknown])
            };
            let until = if refused { now() + 600 } else { now() - 1 };
            let (states, e) = claimed(&a, said(timed_job(until), Some(sent)), false).await;
            assert_eq!(states, [state], "{refused} {sent}: {e}");
            assert!(e.starts_with(starts) && e.ends_with(ends), "{e}");
        }
        let a = racy(true, Some(true), &[], &[TxStatus::Unknown]);
        for sent in [false, true] {
            let job = said(timed_job(now() + 600), Some(sent));
            let (states, _) = claimed(&a, job, false).await;
            assert_eq!(states, ["consumed"], "spent, {sent}");
        }
    }

    /// NODE-LANE-0009: the default verdict of a refused build, asked alone: behind it `claim_end` reads the nonce again and hides what it
    /// said. Used: `consumed`. Control, unused: `dead`.
    #[tokio::test]
    async fn the_default_verdict_of_a_refused_build_reads_the_nonce() {
        let job = serde_json::from_value(timed_job(now() + 600)).unwrap();
        for (used, end) in [
            (true, Verdict::Consumed(None)),
            (false, Verdict::Dead("simulation: refused".into())),
        ] {
            let a = racy(false, Some(used), &[], &[TxStatus::Unknown]);
            assert_eq!(a.revert_verdict(&job, "refused".into()).await, end);
        }
    }

    /// Row M8: a fee bound to another lane of this node, claimed by this one, was never sent and is that lane's to send: back in the
    /// queue. Controls: bound to no lane of it, `dead`; to this one, sent.
    #[tokio::test]
    async fn a_fee_bound_to_another_lane_goes_back_for_it() {
        for (fee_of, end) in [(1, "queued"), (2, "dead"), (0, "mined")] {
            let a = Racy {
                fee_of: Some(fee_of),
                ..racy(
                    false,
                    Some(false),
                    &[true],
                    &[TxStatus::Mined {
                        height: 7,
                        tx_hash: None,
                    }],
                )
            };
            let (states, e) = claimed(&a, timed_job(now() + 600), false).await;
            assert_eq!(
                states.last().map(|s| s.as_str()),
                Some(end),
                "{fee_of}: {e}"
            );
            assert_eq!(e.contains(FEE_NOT_OURS), fee_of != 0, "{fee_of}: {e}");
        }
    }

    /// Row L1: the lane the fee is not bound to passes over that job, so the job behind it is sent while the other lane is busy; the
    /// other lane's poll still hands the job out.
    #[tokio::test]
    async fn a_job_of_another_lane_does_not_stall_this_one() {
        let second = serde_json::json!({"id": 6, "kind": "signed_op",
            "op": {"op_kind": "pay", "digest": format!("0x{}", "66".repeat(32)), "valid_until": now() + 600}});
        let (pull, o) = fake_external_pull(Fake {
            jobs: vec![timed_job(now() + 600), second],
            tokens: serde_json::json!([]),
            repeat: true,
            ..Default::default()
        })
        .await;
        let mined = TxStatus::Mined {
            height: 7,
            tx_hash: None,
        };
        let a = Racy {
            fee_of: Some(1),
            ..racy(false, Some(false), &[true, true], &[mined])
        };
        assert_eq!(claimed_from(&a, &pull, &o).await.0, ["queued"], "job 5");
        let sent = ["signed", "broadcast", "mined"];
        assert_eq!(claimed_from(&a, &pull, &o).await.0, sent, "job 6");
        let before = o.lock().unwrap().reports.len();
        step_once(&a, &pull, 1, "n#1", None, &InflightSet::default())
            .await
            .unwrap();
        let of_lane_1 = o.lock().unwrap().reports[before..].to_vec();
        assert!(of_lane_1.iter().all(|r| r["job_id"] == 5), "{of_lane_1:?}");
        assert_eq!(of_lane_1.last().unwrap()["chain_state"], "mined");
    }

    /// The controller's ruling of 2026-12-26: a refused simulation of a job its source says nothing of ends at once, neither `dead`
    /// nor held; a source that wants `dead` declares `relay_poll_sent`.
    #[tokio::test]
    async fn a_refused_job_of_a_source_that_says_nothing_is_consumed_at_once() {
        for (undeclared, state) in [(true, "consumed"), (false, "dead")] {
            let a = racy(true, Some(false), &[], &[TxStatus::Unknown]);
            let (states, e) = claimed(&a, timed_job(now() + 600), undeclared).await;
            assert_eq!(states, [state], "{e}");
            assert_eq!(e.starts_with(UNSAID), undeclared, "{e}");
            assert!(e.contains("already used"), "{e}");
        }
    }

    /// A send the network refuses for good after one whose outcome is unknown: the first may have run, so the job with no record is
    /// `consumed` with its hash. Control: the first send is refused, so the job was not sent: `consumed` too, for no record tells of another
    /// sender, and with a nonce read unused `dead` (`a_refused_send_ends_the_job`).
    #[tokio::test]
    async fn a_refusal_for_good_after_an_unknown_send_is_never_dead() {
        for (sends, past, end) in [
            (1, true, "consumed"),
            (1, false, "consumed"),
            (0, false, "consumed"),
        ] {
            let a = Racy {
                refused_after: Some(sends),
                reads: Mutex::new(
                    [Some(Expiry::NoRead(
                        crate::typed::Bound::Time(9),
                        past,
                        None,
                        None,
                    ))]
                    .into(),
                ),
                ..racy(false, None, &[false], &[TxStatus::Unknown])
            };
            let (states, e) = claimed(&a, timed_job(now() + 600), false).await;
            assert_eq!(states, ["signed", end], "past {past}: {e}");
            assert_eq!(e.ends_with("sent 0x0f"), sends == 1, "{e}");
            assert_eq!(e.ends_with("not sent by this node"), sends == 0, "{e}");
            assert_eq!(e.contains(NO_RECORD), sends == 1, "{e}");
        }
    }

    /// A contract that answers no reading of the nonce holds no lane: a revert of ours is `reverted`, and a transaction not seen past
    /// its deadline ends `consumed` with its hash.
    #[tokio::test]
    async fn a_followed_job_whose_contract_reads_no_nonce_ends() {
        let reason = "boom".to_string();
        for (status, end, why) in [
            (
                TxStatus::Reverted {
                    height: None,
                    reason,
                },
                "reverted",
                "boom",
            ),
            (TxStatus::Unknown, "consumed", "sent 0x0f"),
        ] {
            let a = Racy {
                no_reading: true,
                expired: true,
                ..racy(false, None, &[true], &[status])
            };
            let (states, e) = claimed(&a, timed_job(now() + 600), false).await;
            assert_eq!(states, ["signed", "broadcast", end], "{e}");
            assert!(e.ends_with(why), "{e}");
        }
    }

    /// How a job this process sent ends when its next build is refused with `reason`; a refusal that is no expiry, as one never sent.
    pub(crate) async fn refused_after_a_send(
        a: &dyn ChainAdapter,
        job: &Job,
        reason: String,
    ) -> Verdict {
        if !a.says_expired(&reason) {
            return a.revert_verdict(job, reason).await;
        }
        let (pull, _) = fake_external_pull(Fake::default()).await;
        pull.sent_before(job, "0x0f", (0, 0));
        claim_end(a, &pull, job, 0, Some(reason)).await
    }

    /// submit-lanes.md#expiry-family-read, 5: the contract calls the bytes expired, by a wrapped call's own deadline, the payment's a
    /// month ahead. Nobody parks a job for that month: only one that was sent waits for the finalised state. A used nonce ends each, and
    /// a nonce not read holds each.
    #[tokio::test]
    async fn a_wrapped_calls_expiry_holds_only_a_job_that_was_sent() {
        let month = now() + 2_592_000;
        for (undeclared, sent, state, why) in [
            (false, Some(true), "queued", EXPIRY_NOT_PAST.to_string()),
            (
                false,
                None,
                "dead",
                format!("expired before submit: {EXPIRED_TEXT}"),
            ),
            (
                true,
                None,
                "consumed",
                format!("{UNSAID}expired before submit: {EXPIRED_TEXT}"),
            ),
        ] {
            // an answer that reads no nonce: nothing to wait for
            let a = Racy {
                refusal: Some(EXPIRED_TEXT),
                no_reading: true,
                ..racy(false, None, &[], &[TxStatus::Unknown])
            };
            let (states, e) = claimed(&a, said(timed_job(month), sent), undeclared).await;
            assert_eq!(states, ["consumed"], "{undeclared} {sent:?}: {e}");
            assert!(e.starts_with("unknown: "), "{undeclared} {sent:?}: {e}");
            for (consumed, unread) in [(false, false), (true, false), (false, true)] {
                let unspent = Expiry::Unspent(crate::typed::Bound::Time(month), false);
                let read = match (unread, consumed) {
                    (true, _) => None,
                    (_, true) => Some(Expiry::Spent),
                    _ => Some(unspent),
                };
                let a = Racy {
                    refusal: Some(EXPIRED_TEXT),
                    reads: std::sync::Mutex::new([read].into()),
                    consumed_unreadable: if unread { 9 } else { 0 }.into(),
                    ..racy(false, Some(consumed), &[], &[TxStatus::Unknown])
                };
                let (states, e) = claimed(&a, said(timed_job(month), sent), undeclared).await;
                let (state, why) = match (unread, consumed) {
                    (true, _) => ("queued", EXPIRY_UNREAD),
                    (_, true) => ("consumed", "unknown"),
                    _ => (state, why.as_str()),
                };
                assert_eq!(states, [state], "{undeclared} {sent:?}: {e}");
                assert!(e.starts_with(why), "{undeclared} {sent:?}: {e}");
            }
        }
    }

    /// A transaction the network took and then dropped, its slot free: after a minute unseen the same bytes go out again, one signature
    /// and one `broadcast` report. Bytes the network takes no more send the job back to be built again.
    #[tokio::test]
    async fn an_accepted_transaction_that_vanishes_is_sent_again() {
        for rejected_again in [false, true] {
            let mut statuses = vec![TxStatus::Unknown; UNSEEN_ROUNDS as usize + 4];
            statuses.push(TxStatus::Mined {
                height: 1,
                tx_hash: None,
            });
            let a = Racy {
                rejected_again,
                ..racy(false, Some(false), &[true, true], &statuses)
            };
            let (states, e) = claimed(&a, timed_job(now() + 600), false).await;
            let end = if rejected_again { "queued" } else { "mined" };
            assert_eq!(states, ["signed", "broadcast", end], "{e}");
            let sends = a.submits.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(sends, 2, "{rejected_again}");
        }
    }

    /// Row N2: a transaction taken and then dropped, whose every resend fails: its slot is still looked at, so a lane whose sequence
    /// another transaction moved goes on after a minute; and its bytes go out three times in the four rounds of the test's
    /// minute, not at each. Control: the sequence stands still, and they go out again until the network takes them.
    #[tokio::test]
    async fn a_failing_resend_does_not_hide_a_used_slot() {
        for (moves_at, sends, end) in [(Some(2), 4, "queued"), (None, 5, "mined")] {
            let mut statuses = vec![TxStatus::Unknown; 2 * UNSEEN_ROUNDS as usize + 3];
            statuses.push(match moves_at {
                Some(_) => TxStatus::Unknown,
                None => TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                },
            });
            let a = Racy {
                moves_at,
                ..racy(
                    false,
                    Some(false),
                    &[true, false, false, false, true],
                    &statuses,
                )
            };
            let (states, e) = claimed(&a, timed_job(now() + 600), false).await;
            assert_eq!(states, ["signed", "broadcast", end], "{e}");
            assert_eq!(e.contains(LOST), end == "queued", "{e}");
            let sent = a.submits.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(sent, sends, "{moves_at:?}");
        }
    }

    /// Row N1 at a resend: the network took a transaction, then shows it no more and refuses its bytes: it may have run. A job with no
    /// record is signed once and ends `consumed` with its hash. Control: one whose used nonce refuses the second is built again.
    #[tokio::test]
    async fn a_refused_resend_after_an_accepted_send_builds_no_second_fill() {
        for (consumed, signs, end) in [(None, 1, "consumed"), (Some(false), 2, "queued")] {
            let a = Racy {
                rejected_again: true,
                ..racy(false, consumed, &[true], &[TxStatus::Unknown])
            };
            let (pull, o) = fake_external_pull(Fake {
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states, ["signed", "broadcast", "queued"], "{e}");
            let (states, e) = next_claim(&a, &pull, &o).await;
            assert_eq!(states.last().unwrap(), end, "{e}");
            let signed = a.signs.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(signed, signs, "{e}");
            assert_eq!(e.ends_with("sent 0x0f"), end == "consumed", "{e}");
        }
    }

    /// A held job is off the lane: the jobs behind it go on, on the pull path and in the node's own queue.
    #[tokio::test]
    async fn a_held_job_lets_the_jobs_behind_it_go_on() {
        let second = serde_json::json!({"id": 6, "kind": "signed_op",
            "op": {"op_kind": "pay", "digest": format!("0x{}", "66".repeat(32)), "valid_until": now() + 600}});
        let (pull, o) = fake_external_pull(Fake {
            jobs: vec![said(timed_job(now() - 1), Some(true)), second],
            tokens: serde_json::json!([]),
            repeat: true,
            ..Default::default()
        })
        .await;
        let store = crate::external_pull::tests::own_store("sui:t", "sui", "pk:aa").await;
        let op = serde_json::json!({"op_kind": "pay", "valid_until": now() + 600});
        let own = crate::external_pull::tests::own_job(&store, "sui:t", 9, op).await;
        let mined = TxStatus::Mined {
            height: 1,
            tx_hash: None,
        };
        let a = Racy {
            reads: Mutex::new([Some(NOT_SPENT_YET)].into()),
            ..racy(false, Some(false), &[true, true], &[mined])
        };
        assert_eq!(claimed_from(&a, &pull, &o).await.0, ["queued"], "job 5");
        let sent = ["signed", "broadcast", "mined"];
        assert_eq!(claimed_from(&a, &pull, &o).await.0, sent, "job 6");
        o.lock().unwrap().jobs.pop();
        let labels = [("n#0".to_string(), "pk:aa".to_string())].into();
        let queue = crate::external_pull::OwnQueue {
            store: store.clone(),
            chain_key: "sui:t".into(),
            labels,
            mem: Default::default(),
        };
        let pull = pull.with_queue(queue);
        assert!(
            claimed_from(&a, &pull, &o).await.0.is_empty(),
            "the own row"
        );
        let row = store.job(own).await.unwrap().unwrap();
        assert_eq!(row.state, crate::store::State::Mined);
    }

    /// A chain that takes one transaction at each sequence. An earlier process left `0x01` at sequence 7, for job 5, whose payload this
    /// build cannot read.
    struct Slots {
        family: Family,
        /// the committed sequence, the transactions that landed, those sent here
        state: Mutex<(u64, Vec<String>, Vec<String>)>,
        /// `0x01` lands as the first one is sent here, which is then taken and dropped, or refused at once
        old_lands: Option<bool>,
        /// a transaction sent here shows no receipt until its landed slot was read this many times
        receipt_after: u32,
        slot_reads: std::sync::atomic::AtomicU32,
        /// job 6's `op_consumed` reads; the first `op_behind` come from a node that has not seen its transaction
        op_reads: std::sync::atomic::AtomicU32,
        op_behind: u32,
        /// `0x01`'s statuses while it has not landed, then `Unknown`
        statuses: Mutex<std::collections::VecDeque<TxStatus>>,
        /// The state read is past a job's deadline.
        past: std::sync::atomic::AtomicBool,
        /// `unread_clock`'s answers (`None`: unread), the last repeated
        clock: Mutex<std::collections::VecDeque<Option<(u64, u64)>>>,
    }

    impl Slots {
        fn ours_landed(&self) -> bool {
            let c = self.state.lock().unwrap();
            c.1.iter().any(|t| t != "0x01")
        }
    }

    fn slots(family: Family, sequence: u64, clock: &[Option<(u64, u64)>]) -> Slots {
        Slots {
            family,
            state: Mutex::new((sequence, vec![], vec![])),
            old_lands: None,
            receipt_after: 0,
            slot_reads: Default::default(),
            op_reads: Default::default(),
            op_behind: 1,
            statuses: Default::default(),
            past: Default::default(),
            clock: Mutex::new(clock.iter().copied().collect()),
        }
    }

    #[async_trait]
    impl ChainAdapter for Slots {
        async fn digest(
            &self,
            job: &Job,
        ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
            Ok(job_digest(job))
        }
        fn family(&self) -> Family {
            self.family
        }
        fn chain_key(&self) -> &str {
            "slots:t"
        }
        fn unreadable(&self, job: &Job, _: usize) -> Option<String> {
            (job.id == 5).then(|| "bad payload".into())
        }
        fn lanes(&self) -> &[Lane] {
            static L: std::sync::OnceLock<Vec<Lane>> = std::sync::OnceLock::new();
            L.get_or_init(|| {
                vec![Lane {
                    index: 0,
                    address: "lane0".into(),
                }]
            })
        }
        async fn build(&self, job: &Job, _: usize) -> std::result::Result<Built, SimError> {
            if self.ours_landed() {
                return Err(SimError::Revert("lane nonce already used".into()));
            }
            Ok(Built {
                job_id: job.id,
                body: vec![],
                valid_until: now() + 600,
                meta: Value::Null,
            })
        }
        async fn sign(&self, b: Built, _: usize, sequence: u64) -> Result<Signed> {
            Ok(Signed {
                job_id: b.job_id,
                tx_id: format!("0x1{sequence}"),
                raw: vec![],
                valid_until: b.valid_until,
                sequence,
            })
        }
        async fn submit(&self, s: &Signed) -> Result<()> {
            let mut c = self.state.lock().unwrap();
            c.2.push(s.tx_id.clone());
            if let (1, Some(taken)) = (c.2.len(), self.old_lands) {
                c.0 += 1;
                c.1.push("0x01".into());
                return match taken {
                    true => Ok(()),
                    false => Err(Rejected("sequence mismatch".into()).into()),
                };
            }
            assert_eq!(s.sequence, c.0);
            c.0 += 1;
            c.1.push(s.tx_id.clone());
            Ok(())
        }
        async fn tx_status(&self, tx: &str) -> Result<TxStatus> {
            let shown = tx == "0x01"
                || self.slot_reads.load(std::sync::atomic::Ordering::SeqCst) >= self.receipt_after;
            if shown && self.state.lock().unwrap().1.iter().any(|t| t == tx) {
                return Ok(TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                });
            }
            let next = match tx {
                "0x01" => self.statuses.lock().unwrap().pop_front(),
                _ => None,
            };
            Ok(next.unwrap_or(TxStatus::Unknown))
        }
        async fn sequence(&self, _: usize) -> Result<u64> {
            if self.ours_landed() {
                self.slot_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(self.state.lock().unwrap().0)
        }
        async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
            if job.id == 5 {
                return Ok(None);
            }
            let asked = self
                .op_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Some(asked >= self.op_behind && self.ours_landed()))
        }
        async fn expiry(&self, job: &Job, _: usize) -> Result<Expiry> {
            let until = crate::typed::Bound::Time(self.job_valid_until(job));
            let past = self.past.load(std::sync::atomic::Ordering::SeqCst);
            Ok(match self.op_consumed(job).await? {
                Some(true) => Expiry::Spent,
                Some(false) => Expiry::Unspent(until, past),
                None => Expiry::NoRead(until, past, None, None),
            })
        }
        async fn unread_clock(&self) -> Result<(u64, u64)> {
            let mut q = self.clock.lock().unwrap();
            let c = match q.len() {
                1 => q[0],
                _ => q.pop_front().unwrap(),
            };
            c.ok_or_else(|| anyhow!("no head"))
        }
        async fn final_head(&self) -> Result<Option<Head>> {
            Ok(None)
        }
        async fn block_hash(&self, _: u64) -> Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, _: &[String]) -> Result<Vec<Value>> {
            unreachable!()
        }
    }

    /// The pull source of [`Slots`]' chain: job 5 in flight, `jobs` in the queue.
    async fn slots_pull(jobs: Vec<Value>) -> (ExternalPull, Shared) {
        fake_external_pull(Fake {
            jobs,
            inflight: serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": "0x01", "nonce": 7,
                "payload": {"id": 5, "kind": "signed_op", "op": {"payload": "0x00"}}}]),
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await
    }

    /// The states reported for `job`, `broadcast` left out, and the last error.
    fn reported(o: &Shared, job: i64) -> (Vec<String>, String) {
        let o = o.lock().unwrap();
        let of = o.reports.iter().filter(|r| r["job_id"] == job);
        let of: Vec<_> = of.filter(|r| r["chain_state"] != "broadcast").collect();
        let states = of.iter().map(|r| r["chain_state"].as_str().unwrap().into());
        let e = of.last().and_then(|r| r["error"].as_str());
        (states.collect(), e.unwrap_or_default().into())
    }

    /// NODE-LANE-0014: a job sent before a restart that this build cannot read ends `consumed` as unknown once its transaction was
    /// unseen for the family's limit by the chain's own clock, counted anew when it was seen pending; or once its slot is used.
    /// Algorand has no slot: a round that went on ends nothing before the limit. An unread clock ends nothing.
    #[tokio::test]
    async fn an_unreadable_sent_job_ends_by_its_familys_clock() {
        let mut rows = tokio::task::JoinSet::new();
        let at = |t, limit| Some((t, limit));
        for (name, family, sequence, clock, statuses, end) in [
            (
                "under the limit",
                Family::Cosmos,
                7,
                vec![at(100, 600), at(699, 600)],
                vec![],
                None,
            ),
            (
                "at the limit",
                Family::Cosmos,
                7,
                vec![at(100, 600), at(700, 600)],
                vec![],
                Some(UNREAD_OVER),
            ),
            (
                "seen pending",
                Family::Cosmos,
                7,
                vec![at(100, 600), at(700, 600)],
                vec![TxStatus::Unknown, TxStatus::Pending],
                None,
            ),
            ("no clock", Family::Near, 7, vec![None], vec![], None),
            (
                "its slot used",
                Family::Ton,
                8,
                vec![at(100, 2_592_000)],
                vec![],
                Some(LOST),
            ),
            (
                "a round on",
                Family::Algorand,
                8,
                vec![at(8, 1_000), at(1_007, 1_000)],
                vec![],
                None,
            ),
            (
                "past LastValid",
                Family::Algorand,
                8,
                vec![at(8, 1_000), at(1_008, 1_000)],
                vec![],
                Some(UNREAD_OVER),
            ),
        ] {
            rows.spawn(async move {
                let mut a = slots(family, sequence, &clock);
                a.statuses = Mutex::new(statuses.into());
                let (pull, o) = slots_pull(vec![]).await;
                let beside = recover_lane(&a, &pull, 0, "n#0");
                let beside = tokio::time::timeout(Duration::from_secs(3), beside).await;
                let beside = beside.expect("the lane waits for it").unwrap();
                assert_eq!(beside.len(), 1, "{name}");
                let run = rejoin(&a, &pull, 0, &beside[0]);
                let ended = tokio::time::timeout(Duration::from_secs(5), run).await;
                let (states, why) = reported(&o, 5);
                assert_eq!(ended.is_ok(), end.is_some(), "{name}: {why}");
                match end {
                    None => assert!(states.is_empty(), "{name}: {states:?}"),
                    Some(end) => {
                        assert_eq!(states, ["consumed"], "{name}");
                        assert!(
                            why.starts_with("unknown")
                                && why.contains(end)
                                && why.ends_with("sent 0x01"),
                            "{name}: {why}"
                        );
                    }
                }
            });
        }
        while let Some(r) = rows.join_next().await {
            r.unwrap();
        }
        // control: Hedera's lane fills the slot, so it waits
        let a = slots(Family::Hedera, 7, &[at(100, 600)]);
        let (pull, _o) = slots_pull(vec![]).await;
        let run = recover_lane(&a, &pull, 0, "n#0");
        assert!(tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .is_err());
    }

    /// The lane goes on beside such a job, at the same sequence. The new transaction lands, so the old one can no more.
    #[tokio::test]
    async fn an_unreadable_sent_job_does_not_hold_its_lane() {
        let a = Arc::new(slots(Family::Cosmos, 7, &[Some((100, 600))]));
        let mut job = timed_job(now() + 600);
        job["id"] = serde_json::json!(6);
        let (pull, o) = slots_pull(vec![job]).await;
        let breaker = Breaker::new(crate::config::BreakerCfg::default());
        let run = lane_runner(
            a.clone(),
            pull,
            0,
            "n#0".into(),
            Duration::from_millis(50),
            Arc::new(Mutex::new(breaker)),
            InflightSet::default(),
            Unsettled::default(),
        );
        let _ = tokio::time::timeout(Duration::from_secs(6), run).await;
        assert_eq!(reported(&o, 6).0, ["signed", "mined"]);
        let (states, why) = reported(&o, 5);
        assert_eq!(states, ["consumed"], "{why}");
        assert!(why.starts_with("unknown") && why.contains(LOST), "{why}");
        assert_eq!(a.state.lock().unwrap().2, ["0x17"]);
    }

    /// The slot was used by the job's own transaction, its receipt late. The receipt is asked again after each read that finds the
    /// slot used, before the job is put back: shown then, `mined`. Never shown, and the subject's nonce first read in an older state:
    /// put back, and its second build, refused as already used, ends `consumed`. Never `dead`, and sent once. Refused with the nonce
    /// still read as unused: held until the state read is past the deadline, and `dead` only then.
    #[tokio::test]
    async fn a_slot_used_by_the_jobs_own_transaction_is_never_dead() {
        for (receipt_after, op_behind, want) in [
            (2, 1, vec!["signed", "mined"]),
            (u32::MAX, 1, vec!["signed", "queued", "consumed"]),
            (u32::MAX, 4, vec!["signed", "queued", "queued", "consumed"]),
            (
                u32::MAX,
                u32::MAX,
                vec!["signed", "queued", "queued", "queued", "dead"],
            ),
        ] {
            let mut a = slots(Family::Cosmos, 7, &[None]);
            (a.receipt_after, a.op_behind) = (receipt_after, op_behind);
            let mut job = timed_job(now() + 600);
            job["id"] = serde_json::json!(6);
            let (pull, o) = slots_pull(vec![job.clone()]).await;
            let inflight = InflightSet::default();
            let steps = async {
                for round in 0..4 {
                    let step = step_once(&a, &pull, 0, "n#0", None, &inflight).await;
                    let back = matches!(step.unwrap(), Step::Retry(_));
                    assert!(!back || round == 0, "the lane goes on");
                    if reported(&o, 6).0.last().unwrap() != "queued" {
                        break;
                    }
                    if round > 0 {
                        assert!(pull.held_until(6).unwrap() > now() + 50);
                        pull.hold(6, 0);
                    }
                    if round == 2 {
                        a.past.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    o.lock().unwrap().jobs.push(job.clone());
                }
            };
            let ended = tokio::time::timeout(Duration::from_secs(10), steps).await;
            let (states, why) = reported(&o, 6);
            assert!(ended.is_ok(), "{receipt_after}: {states:?}");
            assert_eq!(states, want, "{receipt_after}: {why}");
            assert_eq!(a.state.lock().unwrap().2, ["0x17"], "{receipt_after}");
        }
    }

    /// The old transaction lands first: the new job, refused at once or taken and dropped, goes back to the queue and is sent again
    /// once, at the next sequence; never `dead`.
    #[tokio::test]
    async fn a_new_job_that_loses_its_slot_is_sent_again_once() {
        for taken in [false, true] {
            let mut a = slots(Family::Cosmos, 7, &[Some((100, 600))]);
            a.old_lands = Some(taken);
            let mut job = timed_job(now() + 600);
            job["id"] = serde_json::json!(6);
            let (pull, o) = slots_pull(vec![job]).await;
            let beside = recover_lane(&a, &pull, 0, "n#0").await.unwrap();
            let inflight = InflightSet::default();
            let steps = async {
                let mut again = None;
                for _ in 0..2 {
                    if let Some(j) = again.take() {
                        o.lock().unwrap().jobs.push(j);
                    }
                    let queued = o.lock().unwrap().jobs.clone();
                    let step = step_once(&a, &pull, 0, "n#0", None, &inflight).await;
                    if matches!(step.unwrap(), Step::Retry(_)) {
                        again = queued.into_iter().next();
                    }
                }
            };
            let both = async { tokio::join!(rejoin(&a, &pull, 0, &beside[0]), steps) };
            let both = tokio::time::timeout(Duration::from_secs(15), both).await;
            assert!(both.is_ok(), "{taken}: {:?}", reported(&o, 6));
            let (states, why) = reported(&o, 6);
            assert_eq!(
                states,
                ["signed", "queued", "signed", "mined"],
                "{taken}: {why}"
            );
            assert_eq!(a.state.lock().unwrap().2, ["0x17", "0x18"], "{taken}");
            assert_eq!(reported(&o, 5).0, ["mined"], "{taken}");
        }
    }

    /// NODE-LANE-0009 on the families (submit-lanes.md#expiry-family-read): a claimed job past its deadline by the node's clock is
    /// not built: one read ends it, `dead` as expired only on a state past the deadline. Control: a deadline ahead is built.
    #[tokio::test]
    async fn a_family_job_ends_only_on_a_state_past_its_deadline() {
        for (read, state, error) in [
            (Some(Expiry::Spent), "consumed", "unknown"),
            (Some(NOT_SPENT_PAST), "dead", crate::guard::EXPIRED),
            (
                Some(NOT_SPENT_YET),
                "dead",
                crate::guard::SEND_WINDOW_CLOSED,
            ),
            (None, "queued", crate::guard::EXPIRY_UNREAD),
        ] {
            let a = Racy {
                reads: std::sync::Mutex::new([read].into()),
                ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
            };
            let (states, o, pull) =
                race_job(&a, &InflightSet::default(), None, timed_job(now() - 1)).await;
            assert_eq!(states, [state], "{read:?}");
            let e = o.lock().unwrap().reports[0]["error"].clone();
            assert!(e.as_str().unwrap().starts_with(error), "{read:?}: {e}");
            assert_eq!(a.builds.load(std::sync::atomic::Ordering::SeqCst), 0);
            match pull.held_until(5) {
                Some(next) => assert!(read.is_none() && next > now() + 50),
                None => assert!(read.is_some()),
            }
        }
        let a = racy(
            false,
            Some(false),
            &[true],
            &[TxStatus::Mined {
                height: 1,
                tx_hash: None,
            }],
        );
        let job = timed_job(now() + 600);
        let (states, ..) = race_job(&a, &InflightSet::default(), None, job).await;
        assert_eq!(states, ["signed", "broadcast", "mined"], "control");
    }

    /// submit-lanes.md#expiry-retention: a lane read outside the time its record is kept says nothing: `consumed` with `unknown`,
    /// never `dead`, claimed or in flight. Control: inside it, `dead`.
    #[tokio::test]
    async fn an_expired_job_with_its_lane_out_of_reach_is_consumed_unknown_never_dead() {
        for (read, state) in [(Expiry::OutOfReach, "consumed"), (NOT_SPENT_PAST, "dead")] {
            let a = Racy {
                reads: std::sync::Mutex::new([Some(read)].into()),
                expired: true,
                ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
            };
            let (states, o, _) =
                race_job(&a, &InflightSet::default(), None, timed_job(now() - 1)).await;
            assert_eq!(states, [state], "claimed");
            let e = o.lock().unwrap().reports[0]["error"].clone();
            assert_eq!(
                e.as_str().unwrap().starts_with("unknown"),
                state == "consumed"
            );
            let (states, _) = race(&a, &InflightSet::default()).await;
            assert_eq!(states, ["signed", "broadcast", state], "in flight");
        }
    }

    /// submit-lanes.md#expiry-family-read, 4: a family without a gap-filler ends its job on the read while its own transaction is
    /// unseen; while the state is not past the deadline the job stays `broadcast`, and one that stays unread is held, its lane
    /// free.
    #[tokio::test]
    async fn an_unseen_transaction_does_not_keep_an_expired_job() {
        for (reads, end) in [
            (
                vec![
                    Some(NOT_SPENT_YET),
                    Some(NOT_SPENT_YET),
                    Some(NOT_SPENT_PAST),
                ],
                "dead",
            ),
            (vec![Some(NOT_SPENT_YET), Some(Expiry::Spent)], "consumed"),
            (vec![None, Some(NOT_SPENT_PAST)], "dead"),
            (vec![None], "queued"),
        ] {
            let a = Racy {
                reads: std::sync::Mutex::new(reads.clone().into()),
                expired: true,
                ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
            };
            let job = timed_job(now() + 600);
            let (states, _, pull) = race_job(&a, &InflightSet::default(), None, job).await;
            assert_eq!(states, ["signed", "broadcast", end], "{reads:?}");
            assert_eq!(pull.held_until(5).is_some(), end == "queued", "{reads:?}");
            assert_eq!(a.submits.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
        // the last read repeats: it is asked again, never a verdict, until the transaction shows
        let a = Racy {
            reads: std::sync::Mutex::new([Some(NOT_SPENT_YET)].into()),
            expired: true,
            ..racy(
                false,
                Some(false),
                &[true],
                &[
                    TxStatus::Unknown,
                    TxStatus::Unknown,
                    TxStatus::Mined {
                        height: 1,
                        tx_hash: None,
                    },
                ],
            )
        };
        let (states, _) = race(&a, &InflightSet::default()).await;
        assert_eq!(states, ["signed", "broadcast", "mined"]);
    }

    /// submit-lanes.md#expiry-deadline: bytes that sign no deadline end `SEND_WINDOW_CLOSED`, as unknown without a nonce to read, only while
    /// they were never handed out; once they were, the kind without a read's rule decides (submit-lanes.md#expiry-family-read, 4).
    #[tokio::test]
    async fn a_job_whose_bytes_sign_no_deadline_ends_by_what_was_sent() {
        use crate::typed::Bound;
        let slot = |next, past| Some(Expiry::NoRead(Bound::Time(9), past, Some(next), None));
        for (sent, read, end, why) in [
            (
                false,
                slot(0, true),
                "consumed",
                "unknown: SEND_WINDOW_CLOSED",
            ),
            (
                false,
                slot(0, false),
                "consumed",
                "unknown: SEND_WINDOW_CLOSED",
            ),
            (true, slot(0, true), "dead", crate::guard::EXPIRED),
            (true, slot(1, true), "consumed", "unknown:"),
        ] {
            let a = Racy {
                reads: std::sync::Mutex::new([read].into()),
                expired: true,
                no_deadline: true,
                ..racy(false, None, &[true], &[TxStatus::Unknown])
            };
            let until = if sent { now() + 600 } else { now() - 1 };
            let (states, o, _) =
                race_job(&a, &InflightSet::default(), None, timed_job(until)).await;
            assert_eq!(states.last().unwrap(), end, "{sent} {read:?}");
            assert_eq!(states.len() > 1, sent);
            let last = o.lock().unwrap().reports.last().unwrap()["error"].clone();
            let last = last.as_str().unwrap();
            assert!(last.starts_with(why), "{sent} {read:?}: {last}");
            assert!(sent || last.contains("sign no deadline"), "{last}");
        }
    }

    /// NET-SOR-0015: a transaction whose own time bound is shorter than the signed deadline can land no more once that passed, while the
    /// op still can: the job is built again. Control: the bound is the deadline itself, so it stays `broadcast` and is asked again.
    #[tokio::test]
    async fn a_transaction_whose_own_bound_passed_first_is_built_again() {
        use crate::typed::Bound;
        for (until, end) in [
            (Bound::Time(now() + 60), "queued"),
            (Bound::Block(9), "queued"),
            (Bound::Time(9), "dead"),
        ] {
            let reads = [Some(Expiry::Unspent(until, false)), Some(NOT_SPENT_PAST)];
            let a = Racy {
                reads: std::sync::Mutex::new(reads.into()),
                expired: true,
                ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
            };
            let job = timed_job(now() + 600);
            let (states, _, pull) = race_job(&a, &InflightSet::default(), None, job).await;
            assert_eq!(states, ["signed", "broadcast", end], "{until}");
            assert_eq!(pull.held_until(5), None, "{until}: built again at once");
        }
    }

    /// Row M1: with no record to read, a transaction past its own bound is taken as never run only on a free slot in a state itself past
    /// that bound. A state behind it (an endpoint that lags) or a family whose transaction signs no bound (Cosmos: no time) keeps the
    /// hash, and no second one is signed. Control: a state past the bound, built again.
    #[tokio::test]
    async fn a_transaction_is_never_run_only_by_a_state_past_its_bound() {
        use crate::typed::Bound;
        let (bound, ahead) = (now() - 600, Bound::Time(now() + 60));
        for (time, kept) in [(Some(bound), true), (None, true), (Some(bound + 60), false)] {
            let reads = [
                Some(Expiry::NoRead(ahead, false, Some(0), time)),
                Some(Expiry::NoRead(ahead, true, Some(1), time)),
            ];
            let a = Racy {
                reads: std::sync::Mutex::new(reads.into()),
                expired: true,
                ..racy(false, None, &[true], &[TxStatus::Unknown])
            };
            let job = timed_job(now() + 600);
            let (states, o, _) = race_job(&a, &InflightSet::default(), None, job).await;
            let end = if kept { "consumed" } else { "queued" };
            assert_eq!(states, ["signed", "broadcast", end], "{time:?}");
            let e = o.lock().unwrap().reports[2]["error"].clone();
            let e = e.as_str().unwrap();
            assert_eq!(e.ends_with("sent 0x0f"), kept, "{time:?}: {e}");
            assert_eq!(a.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// Row M2: bytes the network did not take for a cause that may pass (a lane short of balance) are sent again, and the job says the
    /// cause once. Control: a send with no answer names none.
    #[tokio::test]
    async fn a_send_not_taken_names_its_cause_and_goes_out_again() {
        for not_taken in [true, false] {
            let mined = TxStatus::Mined {
                height: 7,
                tx_hash: None,
            };
            let unknown = TxStatus::Unknown;
            let a = Racy {
                not_taken,
                ..racy(
                    false,
                    Some(false),
                    &[false, false, true],
                    &[unknown.clone(), unknown.clone(), unknown, mined],
                )
            };
            let (states, o) = race(&a, &InflightSet::default()).await;
            let named = |r: &&Value| {
                let e = r["error"].as_str().unwrap_or_default();
                e.starts_with(guard::SEND_NOT_TAKEN)
            };
            let said = o.lock().unwrap().reports.iter().filter(named).count();
            assert_eq!(said, usize::from(not_taken), "{states:?}");
            assert_eq!(states.last().unwrap(), "mined", "{states:?}");
            assert_eq!(a.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(a.submits.load(std::sync::atomic::Ordering::SeqCst) > 1);
        }
    }

    /// submit-lanes.md#expiry-family-read, 5: the wait of a job put back after an expiry refusal is its own next try, never the lane's:
    /// the poll is oldest first, and the job behind it is sent by the next step, with no pause between.
    #[tokio::test]
    async fn a_put_back_job_does_not_stall_its_lane() {
        let second = serde_json::json!({"id": 6, "kind": "signed_op",
            "op": {"op_kind": "pay", "digest": format!("0x{}", "66".repeat(32)), "valid_until": now() + 600}});
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![said(timed_job(now() + 2_592_000), Some(true)), second],
            tokens: serde_json::json!([]),
            repeat: true,
            ..Default::default()
        })
        .await;
        let mined = TxStatus::Mined {
            height: 1,
            tx_hash: None,
        };
        let a = Racy {
            refusal: Some(EXPIRED_TEXT),
            reads: std::sync::Mutex::new([Some(NOT_SPENT_YET)].into()),
            ..racy(false, Some(false), &[true], &[mined])
        };
        let set = InflightSet::default();
        for _ in 0..2 {
            let step = step_once(&a, &external_pull, 0, "n#0", None, &set);
            assert!(
                matches!(step.await.unwrap(), Step::Done),
                "no pause of the lane"
            );
        }
        let o = o.lock().unwrap();
        let seen = |r: &Value| {
            (
                r["job_id"].as_i64().unwrap(),
                r["chain_state"].as_str().unwrap().to_string(),
            )
        };
        let seen: Vec<_> = o.reports.iter().map(seen).collect();
        let want = [(5, "queued"), (6, "signed"), (6, "broadcast"), (6, "mined")];
        assert_eq!(seen, want.map(|(id, s)| (id, s.to_string())));
    }

    /// submit-lanes.md#expiry-family-read, 4, row LT-1: an op with no record to read, its transaction unseen past the deadline (a status
    /// may lag): `dead` only while the lane key is still at the job's slot in that state; past it, or unread, the transaction's
    /// status decides, and with none it is `consumed` with `unknown` and the hash. At a used slot before the deadline (a restart) as
    /// well: never back to a build the contract would refuse.
    #[tokio::test]
    async fn a_job_without_a_read_is_never_dead_with_its_transaction_unseen() {
        let bound = crate::typed::Bound::Time(9);
        let mined = TxStatus::Mined {
            height: 1,
            tx_hash: None,
        };
        let unknown = TxStatus::Unknown;
        for (read, statuses, end) in [
            (
                Some(Expiry::NoRead(bound, true, Some(0), None)),
                vec![unknown.clone()],
                "dead",
            ), // the slot of `race` is 0
            (
                Some(Expiry::NoRead(bound, true, Some(1), None)),
                vec![unknown.clone()],
                "consumed",
            ),
            (
                Some(Expiry::NoRead(bound, true, None, None)),
                vec![unknown.clone()],
                "consumed",
            ),
            (None, vec![unknown.clone()], "consumed"),
            (
                Some(Expiry::NoRead(bound, true, Some(1), None)),
                vec![unknown.clone(), mined.clone()],
                "mined",
            ),
            (
                Some(Expiry::NoRead(bound, false, Some(1), None)),
                vec![unknown.clone(), mined.clone()],
                "mined",
            ),
        ] {
            let a = Racy {
                reads: std::sync::Mutex::new([read].into()),
                expired: true,
                ..racy(false, None, &[true], &statuses)
            };
            let (states, o) = race(&a, &InflightSet::default()).await;
            assert_eq!(states, ["signed", "broadcast", end], "{read:?}");
            if end == "consumed" {
                let e = o.lock().unwrap().reports[2]["error"].clone();
                let e = e.as_str().unwrap();
                assert!(e.starts_with("unknown") && e.ends_with("sent 0x0f"), "{e}");
            }
        }
        // after a restart, its deadline ahead, its slot used
        for (consumed, end) in [(None, "consumed"), (Some(false), "queued")] {
            let inflight = serde_json::json!([{"job_id": 5, "state": "broadcast", "tx_hash": "0x0f", "nonce": 7,
                "payload": timed_job(now() + 600)}]);
            let (external_pull, o) = fake_external_pull(Fake {
                inflight,
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let a = racy(false, consumed, &[], &[TxStatus::Unknown]);
            recover_lane(&a, &external_pull, 0, "n#0").await.unwrap();
            let r = o.lock().unwrap().reports[0].clone();
            assert_eq!(r["chain_state"], end, "{r}");
        }
    }

    /// submit-lanes.md#expiry-family-read, 5: the contract's own refusal of the bytes as expired starts the read, whose answer
    /// decides: not past yet, back in the queue as the EVM's; unread, held; never `dead` from the refusal alone. A transaction
    /// of ours that failed so was billed: `reverted`. Control: another refusal asks nothing of the chain's time.
    #[tokio::test]
    async fn an_expiry_refusal_takes_the_read_and_is_never_held() {
        let far = Expiry::Unspent(crate::typed::Bound::Time(now() + 2_592_000), false);
        for (read, state, error) in [
            (Some(Expiry::Spent), "consumed", "unknown"),
            (Some(Expiry::OutOfReach), "consumed", "unknown"),
            (Some(NOT_SPENT_PAST), "dead", EXPIRED_TEXT),
            (Some(NOT_SPENT_YET), "queued", EXPIRY_NOT_PAST),
            (Some(far), "queued", EXPIRY_NOT_PAST),
            (None, "queued", crate::guard::EXPIRY_UNREAD),
        ] {
            let a = Racy {
                refusal: Some(EXPIRED_TEXT),
                reads: std::sync::Mutex::new([read].into()),
                ..racy(false, Some(false), &[], &[TxStatus::Unknown])
            };
            let job = said(timed_job(now() + 600), Some(true));
            let (states, o, pull) = race_job(&a, &InflightSet::default(), None, job).await;
            assert_eq!(states, [state], "{read:?}");
            let e = o.lock().unwrap().reports[0]["error"].clone();
            assert!(e.as_str().unwrap().starts_with(error), "{read:?}: {e}");
            // LT-14: the poll reads past a job put back, for seconds where the chain was read
            let wait = pull.held_until(5).map(|next| next.saturating_sub(now()));
            let want = match read {
                Some(NOT_SPENT_YET) => 9..=NOT_PAST_WAIT,
                Some(r) if r == far => 59..=UNREAD_WAIT,
                None => 59..=UNREAD_WAIT,
                _ => {
                    assert_eq!(wait, None, "{read:?}");
                    continue;
                }
            };
            assert!(
                wait.is_some_and(|w| want.contains(&w)),
                "{read:?}: {wait:?}"
            );
        }
        let reason = EXPIRED_TEXT.to_string();
        let a = racy(
            false,
            Some(false),
            &[true],
            &[TxStatus::Reverted {
                height: None,
                reason,
            }],
        );
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "reverted"]
        );
        let a = Racy {
            refusal: Some("contract: paused"),
            reads: std::sync::Mutex::new([None].into()),
            ..racy(false, Some(false), &[], &[TxStatus::Unknown])
        };
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["dead"],
            "control"
        );
    }

    /// A send rejected past the job's deadline: every claim would be rejected the same way, so `dead`, not back at the head of the queue.
    /// Inside the deadline `Rejected` stays a free requeue.
    #[tokio::test]
    async fn a_rejected_send_past_its_deadline_is_dead() {
        let a = Racy {
            rejected: true,
            expired: true,
            ..racy(false, Some(false), &[], &[TxStatus::Unknown])
        };
        let (states, o) = race(&a, &InflightSet::default()).await;
        assert_eq!(states, ["signed", "dead"]);
        assert_eq!(o.lock().unwrap().reports[1]["error"], crate::guard::EXPIRED);
        let a = Racy {
            rejected: true,
            ..racy(false, Some(false), &[], &[TxStatus::Unknown])
        };
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "queued"]
        );
    }

    /// Fable recheck 6 R6-1: past the deadline a sent job whose transaction is not seen reads `op_consumed` first: landed is
    /// `consumed`, never `dead`; an unreadable answer and an unread status are asked again (no verdict). Control: not consumed is
    /// `dead` (`a_rejected_send_past_its_deadline_is_dead` too).
    #[tokio::test]
    async fn an_expired_job_is_dead_only_when_its_op_did_not_land() {
        let a = Racy {
            expired: true,
            ..racy(false, Some(true), &[true], &[TxStatus::Unknown])
        };
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "consumed"],
            "landed elsewhere: consumed"
        );
        let a = Racy {
            expired: true,
            status_errors: 2.into(),
            consumed_unreadable: 1.into(),
            ..racy(false, Some(true), &[true], &[TxStatus::Unknown])
        };
        let (states, _) = race(&a, &InflightSet::default()).await;
        assert_eq!(
            states,
            ["signed", "broadcast", "consumed"],
            "unread twice, then landed: read again, never dead"
        );
        let a = Racy {
            expired: true,
            ..racy(false, Some(false), &[true], &[TxStatus::Unknown])
        };
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "dead"],
            "control: not landed"
        );
        assert_eq!(
            (
                a.status_errors.load(std::sync::atomic::Ordering::SeqCst),
                a.consumed_unreadable
                    .load(std::sync::atomic::Ordering::SeqCst)
            ),
            (0, 0)
        );
        let a = Racy {
            expired: true,
            status_errors: 2.into(),
            ..racy(
                false,
                Some(false),
                &[true],
                &[TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                }],
            )
        };
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "mined"],
            "an unread status is no verdict"
        );
    }

    /// A failure between the claim and the journal, on any family: the job goes back with its reason, or it stays claimed with no report.
    #[tokio::test]
    async fn a_failed_sign_puts_the_claimed_job_back() {
        let a = Racy {
            unsignable: true,
            ..racy(false, Some(false), &[], &[TxStatus::Unknown])
        };
        let (states, o) = race(&a, &InflightSet::default()).await;
        assert_eq!(states, ["queued"]);
        assert!(o.lock().unwrap().reports[0]["error"]
            .as_str()
            .unwrap()
            .contains("signer down"));
        assert_eq!(a.submits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// R80 (§8.4 `follow`): đã tiêu thụ trước lần gửi lại ⇒ `consumed`, KHÔNG gửi lại, vẫn theo tx tới trạng thái cuối
    /// rồi mới nhả lane (và không báo `reverted` cho revert của chính nó).
    #[tokio::test]
    async fn consumed_before_resend_stops_resending_and_releases_the_lane_at_the_end() {
        let a = racy(
            false,
            Some(true),
            &[],
            &[
                TxStatus::Unknown,
                TxStatus::Unknown,
                TxStatus::Reverted {
                    height: None,
                    reason: "nonce".into(),
                },
            ],
        );
        let set = InflightSet::default();
        let (states, _) = race(&a, &set).await;
        assert_eq!(states, ["signed", "consumed"]);
        assert_eq!(
            a.submits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "never resent"
        );
        assert!(
            !set.contains(&DIGEST.parse().unwrap()),
            "digest released with the lane"
        );
    }

    /// Review H3: tx của ta revert vì người khác đã dùng nonce ⇒ `consumed`, không `reverted` (ExternalPull: failed + dependents).
    #[tokio::test]
    async fn reverted_status_of_a_consumed_op_reports_consumed() {
        let a = racy(
            false,
            Some(true),
            &[true],
            &[TxStatus::Reverted {
                height: None,
                reason: "nonce".into(),
            }],
        );
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "consumed"]
        );
    }

    /// Review M6: `op_consumed = None` (op không có nonce lane) không bao giờ dừng job: vẫn gửi lại, revert vẫn `reverted`.
    #[tokio::test]
    async fn unknown_consumption_never_stops_a_job() {
        let a = racy(
            false,
            None,
            &[false, true],
            &[
                TxStatus::Unknown,
                TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                },
            ],
        );
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "mined"]
        );
        assert_eq!(a.submits.load(std::sync::atomic::Ordering::SeqCst), 2);
        let a = racy(
            false,
            None,
            &[true],
            &[TxStatus::Reverted {
                height: None,
                reason: "boom".into(),
            }],
        );
        assert_eq!(
            race(&a, &InflightSet::default()).await.0,
            ["signed", "broadcast", "reverted"]
        );
    }

    /// TON (mesh S2): `mined` carries the hash the indexer will report (payer wallet tx), so ExternalPull's `final` sees ours;
    /// other families send none and ExternalPull keeps the signed tx id.
    #[tokio::test]
    async fn mined_report_carries_the_final_tx_hash_when_the_adapter_has_one() {
        let h = "0x".to_string() + &"ab".repeat(32);
        let a = racy(
            false,
            None,
            &[true],
            &[TxStatus::Mined {
                height: 1,
                tx_hash: Some(h.clone()),
            }],
        );
        let (_, o) = race(&a, &InflightSet::default()).await;
        let mined = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .find(|r| r["chain_state"] == "mined")
            .cloned()
            .unwrap();
        assert_eq!(mined["tx_hash"].as_str(), Some(h.as_str()));
        let a = racy(
            false,
            None,
            &[true],
            &[TxStatus::Mined {
                height: 1,
                tx_hash: None,
            }],
        );
        let (_, o) = race(&a, &InflightSet::default()).await;
        let mined = o
            .lock()
            .unwrap()
            .reports
            .iter()
            .find(|r| r["chain_state"] == "mined")
            .cloned()
            .unwrap();
        assert!(mined.get("tx_hash").is_none(), "{mined}");
    }

    /// `a` once on a lane with this hourly budget: its states, the breaker open, the fee reads that failed.
    async fn metered(a: Racy, budget: u128) -> (Vec<String>, Option<&'static str>, u64) {
        let k = Mutex::new(Breaker::new(crate::config::BreakerCfg {
            gas_budget_per_hour: Some(budget),
            ..Default::default()
        }));
        let (states, _) = race_metered(&a, &InflightSet::default(), Some(&k)).await;
        let mut k = k.lock().unwrap();
        (states, k.open(now()), k.fees_unread())
    }

    /// NODE-LANE-0013: a tx that landed and failed was billed, so it counts as a mined one does. The budget of exactly its fee opens,
    /// one above does not, whatever the path out of `follow`.
    #[tokio::test]
    async fn a_landed_failure_counts_against_the_budget_once() {
        let mined = || Racy {
            fee: Some(10),
            ..racy(
                false,
                None,
                &[true],
                &[TxStatus::Mined {
                    height: 1,
                    tx_hash: None,
                }],
            )
        };
        assert_eq!(metered(mined(), 10).await.1, Some("gas_budget"));
        let reverted = || Racy {
            fee: Some(10),
            ..racy(
                false,
                None,
                &[true],
                &[TxStatus::Reverted {
                    height: None,
                    reason: "boom".into(),
                }],
            )
        };
        let (states, open, _) = metered(reverted(), 10).await;
        assert_eq!(
            (states.as_slice(), open),
            (
                ["signed", "broadcast", "reverted"]
                    .map(String::from)
                    .as_slice(),
                Some("gas_budget")
            )
        );
        assert_eq!(metered(reverted(), 11).await.1, None, "one over its fee");
        // the arm runs again while `op_consumed` is unreadable; the fee was billed once
        let retried = Racy {
            consumed_unreadable: 2.into(),
            ..reverted()
        };
        let (states, open, _) = metered(retried, 11).await;
        assert_eq!(
            (states.last().map(String::as_str), open),
            (Some("reverted"), None),
            "counted once: {states:?}"
        );
        // someone else's copy consumed the op and ours still landed, and failed: ours was billed too
        let consumed = Racy {
            fee: Some(10),
            ..racy(
                false,
                Some(true),
                &[],
                &[
                    TxStatus::Unknown,
                    TxStatus::Unknown,
                    TxStatus::Reverted {
                        height: None,
                        reason: "nonce".into(),
                    },
                ],
            )
        };
        let (states, open, _) = metered(consumed, 10).await;
        assert_eq!(
            (states.as_slice(), open),
            (
                ["signed", "consumed"].map(String::from).as_slice(),
                Some("gas_budget")
            )
        );
    }

    /// A failed read never holds the job's report, and the budget's blind spot is counted, for `Mined` and `Reverted` alike; a
    /// family that reports no fee (`Ok(None)`) is not a failed read.
    #[tokio::test]
    async fn an_unread_fee_reports_the_job_and_is_counted() {
        let (states, open, unread) = metered(
            Racy {
                fee_unreadable: true,
                ..racy(
                    false,
                    None,
                    &[true],
                    &[TxStatus::Reverted {
                        height: None,
                        reason: "boom".into(),
                    }],
                )
            },
            1,
        )
        .await;
        assert_eq!(
            (states.last().map(String::as_str), open, unread),
            (Some("reverted"), None, 1)
        );
        let (states, open, unread) = metered(
            Racy {
                fee_unreadable: true,
                ..racy(
                    false,
                    None,
                    &[true],
                    &[TxStatus::Mined {
                        height: 1,
                        tx_hash: None,
                    }],
                )
            },
            1,
        )
        .await;
        assert_eq!(
            (states.last().map(String::as_str), open, unread),
            (Some("mined"), None, 1)
        );
        let (states, open, unread) = metered(
            racy(
                false,
                None,
                &[true],
                &[TxStatus::Reverted {
                    height: None,
                    reason: "boom".into(),
                }],
            ),
            1,
        )
        .await;
        assert_eq!(
            (states.last().map(String::as_str), open, unread),
            (Some("reverted"), None, 0)
        );
    }

    /// A send the network refuses for good ends the job on its one claim, `consumed` if the op already ran, and is not a retry: it
    /// must not hold the queue. An unreadable `op_consumed` is the one case that goes back, as at `build`.
    #[tokio::test]
    async fn a_refused_send_ends_the_job() {
        let run = |consumed: Option<bool>, unreadable: u32| async move {
            let a = Racy {
                refused: true,
                consumed_unreadable: unreadable.into(),
                ..racy(false, consumed, &[], &[TxStatus::Unknown])
            };
            let job = serde_json::json!({"id": 5, "kind": "signed_op", "op": {}});
            let (external_pull, o) = fake_external_pull(Fake {
                jobs: vec![job],
                tokens: serde_json::json!([]),
                ..Default::default()
            })
            .await;
            let retry = matches!(
                step_once(&a, &external_pull, 0, "n#0", None, &InflightSet::default())
                    .await
                    .unwrap(),
                Step::Retry(_)
            );
            let last = o.lock().unwrap().reports.last().unwrap()["chain_state"]
                .as_str()
                .unwrap()
                .to_string();
            (
                last,
                retry,
                a.submits.load(std::sync::atomic::Ordering::SeqCst),
            )
        };
        assert_eq!(run(None, 0).await, ("consumed".to_string(), false, 1));
        assert_eq!(run(Some(false), 0).await, ("dead".to_string(), false, 1));
        assert_eq!(run(Some(true), 0).await, ("consumed".to_string(), false, 1));
        assert_eq!(run(None, 1).await, ("queued".to_string(), true, 1));
    }

    /// The `call` share is Soroban's: another family's `call` job (Hedera's run on this runner) still runs to the whole budget.
    #[tokio::test]
    async fn the_call_share_stops_only_soroban() {
        let k = Mutex::new(Breaker::new(crate::config::BreakerCfg {
            gas_budget_per_hour: Some(1_000),
            ..Default::default()
        }));
        k.lock().unwrap().spend(now(), 500);
        let a = racy(
            false,
            None,
            &[true],
            &[TxStatus::Mined {
                height: 1,
                tx_hash: None,
            }],
        );
        let job = serde_json::json!({"id": 5, "kind": "call", "op": {}});
        let (external_pull, o) = fake_external_pull(Fake {
            jobs: vec![job],
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        step_once(
            &a,
            &external_pull,
            0,
            "n#0",
            Some(&k),
            &InflightSet::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            o.lock().unwrap().reports.last().unwrap()["chain_state"],
            "mined"
        );
    }

    /// A step that puts its job back never counts as done: `lane_runner` backs off on `Retry`, whatever the family. A held
    /// subject here; `rejected_send_backs_off` in `adapters::soroban` for `Rejected`.
    #[tokio::test]
    async fn a_job_put_back_is_a_retry() {
        let a = racy(true, None, &[], &[TxStatus::Unknown]);
        let job = serde_json::json!({"id": 5, "kind": "signed_op", "op": {"digest": DIGEST}});
        let (external_pull, _) = fake_external_pull(Fake {
            jobs: vec![job],
            tokens: serde_json::json!([]),
            ..Default::default()
        })
        .await;
        let set = InflightSet::default();
        let _held = set.hold_subject(alloy::primitives::B256::repeat_byte(9), false);
        let held = Racy {
            subject: Some(alloy::primitives::B256::repeat_byte(9)),
            ..a
        };
        assert!(matches!(
            step_once(&held, &external_pull, 0, "n#0", None, &set)
                .await
                .unwrap(),
            Step::Retry(_)
        ));
    }

    /// R80 (§8.4 `step_once`): mô phỏng revert vì op đã bị tiêu thụ ⇒ `consumed`, không `dead`.
    #[tokio::test]
    async fn simulation_revert_of_a_consumed_op_reports_consumed() {
        assert_eq!(
            race(
                &racy(true, Some(true), &[], &[TxStatus::Unknown]),
                &InflightSet::default()
            )
            .await
            .0,
            ["consumed"]
        );
        assert_eq!(
            race(
                &racy(true, Some(false), &[], &[TxStatus::Unknown]),
                &InflightSet::default()
            )
            .await
            .0,
            ["dead"]
        );
    }

    /// Review N2: digest đang bay ở đường khác ⇒ job bị bỏ qua TRƯỚC `relay_claim` (không claim, không báo).
    #[tokio::test]
    async fn a_job_whose_digest_is_in_flight_is_skipped_before_claim() {
        let set = InflightSet::default();
        let _held = set.try_acquire(DIGEST.parse().unwrap()).unwrap();
        let a = racy(
            false,
            None,
            &[true],
            &[TxStatus::Mined {
                height: 1,
                tx_hash: None,
            }],
        );
        let (states, o) = race(&a, &set).await;
        assert!(states.is_empty(), "{states:?}");
        assert_eq!(o.lock().unwrap().claims, 0);
    }
}
