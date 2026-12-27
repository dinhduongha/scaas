//! `/json/2` — đường duy nhất vào ExternalPull (ruling R6). Một client cho mỗi API key.
use alloy::primitives::Address;
use anyhow::{anyhow, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::Ordering::Relaxed;

use crate::adapter::{Cause, Unused};
use crate::config::ExternalPullCfg;

#[derive(Clone)]
pub struct ExternalPull {
    http: reqwest::Client,
    base: String,
    db: String,
    key: String,
    /// Plan T28: the node's own queue beside the pull path, on one chain's lanes (`with_queue`).
    queue: Option<std::sync::Arc<OwnQueue>>,
    /// Queued jobs only time can end (NODE-LANE-0009), by id, and the second each is looked at again: the poll skips them and
    /// asks for as many rows more. ponytail: in memory, so a restart looks at each once; the pull path hands at most 50 rows, so
    /// 50 held jobs still hide the ones behind them there (the node's own queue has no such cap). By lane as well: empty for every
    /// lane, or the worker of the one lane that passes over it ([`ExternalPull::pass_over`]).
    held: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<(i64, String), u64>>>,
    /// The transactions of jobs not ended that this process sent, or may have, by job id ([`ExternalPull::sent`]). ponytail: in
    /// memory, so after a restart only the row tells; a job another sender ended leaves its entry.
    sent: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<i64, Sends>>>,
    /// The last `node_config` declared `relay_poll_sent`.
    pub says_sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// The lane that signed a transaction, and its sequence there.
pub(crate) type Slot = (usize, u64);

/// The sends of one job ([`ExternalPull::sent_before`]).
#[derive(Debug, Clone, Default)]
struct Sends {
    /// One went out that this process does not know: the row said so when it first sent one itself.
    earlier: bool,
    /// Found again at a start by a row that does not say whether an earlier one went out.
    unsaid: bool,
    /// Hash and slot of each that may have run; one shown not to have run is taken out.
    known: Vec<(String, Slot)>,
    /// How many of them ran, reverted and were billed while another's outcome was unknown.
    billed: u32,
    /// Those that failed with their slot unused (NODE-LANE-0026): hash, slot and failure.
    failed: Vec<(String, Slot, Unused)>,
}

/// The most transactions of one job kept: the oldest is then sent `earlier`.
const SENDS_MAX: usize = 16;

/// Whether a transaction of a claimed job went out before, and may have run ([`ExternalPull::sent`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sent {
    No,
    /// The source does not say, and this process sent none.
    Unsaid,
    /// The hashes this process knows, with their slots: none of a transaction an earlier one sent.
    Yes(Vec<(String, Slot)>),
}

impl Sent {
    /// By the row alone.
    pub(crate) fn row(job: &Job) -> Self {
        match job.sent {
            Some(true) => Self::Yes(vec![]),
            Some(false) => Self::No,
            None => Self::Unsaid,
        }
    }

    /// The error of a job that ends `consumed` because `what` leaves open whether it ran.
    pub(crate) fn unknown(&self, what: &str) -> String {
        match self {
            Self::No => format!("unknown: {what}; not sent by this node"),
            Self::Unsaid => {
                format!("unknown: not known whether a transaction was sent; {what}")
            }
            Self::Yes(all) if all.is_empty() => format!("unknown: {what}; sent before"),
            Self::Yes(all) => {
                let all: Vec<_> = all.iter().map(|t| t.0.as_str()).collect();
                format!("unknown: {what}; sent {}", all.join(", "))
            }
        }
    }
}

/// The most rows `relay_poll` hands (job-api.md).
const PULL_MAX: u32 = 50;

/// Plan T28 (gateway.md `POST /v1/ops`): the namespace of the jobs the gateway accepts (door A, G2 durable).
pub const GATEWAY_NAMESPACE: &str = "~gateway";

/// Plan T28, NODE-GW-0011: a chain's own queue, the `~gateway` rows of the node store, read and moved by the same lane calls as the
/// pull path (`relay_poll_ref`, `relay_claim`, `relay_report`, `node_config_ref`'s `inflight`). A row's job id on the lane is
/// `-uid`: the pull path's ids are positive, so one id names one source. ponytail: one id space split by sign; the node's
/// queue alone (NODE-JOB-0021) drops the split when the pull path goes.
pub struct OwnQueue {
    pub store: crate::store::Store,
    pub chain_key: String,
    /// a lane's worker name (`node#lane`) → its store label (the lane row a lease names)
    pub labels: std::collections::HashMap<String, String>,
    pub mem: QueueMem,
}

/// A report on row `uid` that is not in the store yet, and the row's `last_seq` when it was first tried.
struct Owed {
    uid: i64,
    report: Report,
    seen: Option<i64>,
}

/// What the queue keeps in memory only.
#[derive(Default)]
pub struct QueueMem {
    /// a lane's worker name → the last expired row it read, where its next round goes on
    after: std::sync::Mutex<std::collections::HashMap<String, i64>>,
    /// how rows ended, or went back to `queued`, that the store did not take yet: written again each round
    owed: std::sync::Mutex<Vec<Owed>>,
    /// the chain is not `active` (NODE-STO-0002): no new lease, no new item
    paused: std::sync::atomic::AtomicBool,
}

/// An expired row of the own queue: its job id, whether one of its transactions was journaled, and its job.
type Expired = (i64, Sent, Result<Job>);

impl OwnQueue {
    /// The lane's `Job` of a stored row: `{"id": -uid, "kind", "digest", "op": <the stored op>}`, or the fields of a
    /// `ua_metatx` struct job as they are (`/v1/ua-metatx`), which name no `entry`. A row claimed
    /// before may have been sent, by its count of journaled transactions.
    fn job(r: &crate::store::JobRow) -> Result<Job> {
        let p: Value = serde_json::from_slice(r.payload.as_deref().unwrap_or_default())
            .with_context(|| format!("~gateway job {}: payload", r.uid))?;
        let mut job = match r.kind == "ua_metatx" && p.get("entry").is_none() {
            true => p,
            false => json!({"op": p}),
        };
        job["id"] = json!(-r.uid);
        job["kind"] = json!(r.kind);
        job["digest"] = json!(r
            .digest
            .as_ref()
            .map(|d| format!("0x{}", alloy::hex::encode(d))));
        let sent = r.attempt_count > 0;
        job["sent"] = json!(sent);
        Ok(serde_json::from_value(job)?)
    }

    /// By its key; the EVM lanes name their chain by its number.
    fn serves(&self, chain: &Value) -> bool {
        chain.as_str() == Some(self.chain_key.as_str())
            || chain
                .as_u64()
                .is_some_and(|n| self.chain_key == format!("evm:{n}"))
    }

    /// The EVM lanes keep every hash of a row's outer nonce (NODE-STO-0011).
    fn evm(&self) -> bool {
        self.chain_key.starts_with("evm:")
    }

    pub fn paused(&self) -> bool {
        self.mem.paused.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn now() -> i64 {
        i64::try_from(crate::submit::now()).unwrap_or(i64::MAX)
    }

    async fn poll(&self, worker: &str, limit: u32) -> Result<Vec<Job>> {
        let Some(label) = self.labels.get(worker) else {
            return Ok(vec![]);
        };
        let (key, now) = (&self.chain_key, Self::now());
        let rows = self
            .store
            .queued_jobs(GATEWAY_NAMESPACE, key, label, now, limit.into())
            .await?;
        // a payload that is no job ends at its deadline (`expired`), and holds no other row
        Ok(rows.iter().filter_map(|r| Self::job(r).ok()).collect())
    }

    /// The next `limit` expired rows of the lane (NODE-GW-0011 "A row never leased still ends"), after those of the round before.
    async fn expired(&self, worker: &str, limit: u32) -> Result<Vec<Expired>> {
        self.pay_owed().await;
        let Some(label) = self.labels.get(worker) else {
            return Ok(vec![]);
        };
        let after = |v: Option<i64>| {
            let mut m = self.mem.after.lock().expect("after");
            match v {
                Some(v) => m.insert(worker.into(), v).unwrap_or(0),
                None => m.get(worker).copied().unwrap_or(0),
            }
        };
        let (key, now) = (&self.chain_key, Self::now());
        let rows = self
            .store
            .expired_jobs(
                GATEWAY_NAMESPACE,
                key,
                label,
                now,
                after(None),
                limit.into(),
            )
            .await?;
        // the last window: the next round starts over
        let last = rows.last().filter(|_| rows.len() == limit as usize);
        after(Some(last.map_or(0, |r| r.uid)));
        let sent = |r: &crate::store::JobRow| match r.attempt_count {
            0 => Sent::No,
            _ => Sent::Yes(vec![]),
        };
        let rows = rows.iter().map(|r| (-r.uid, sent(r), Self::job(r)));
        Ok(rows.collect())
    }

    /// Reports the store did not take, once more: a row whose end is known neither holds its place nor its digest.
    async fn pay_owed(&self) {
        let owed = std::mem::take(&mut *self.mem.owed.lock().expect("owed"));
        for o in owed {
            if let Err(e) = self.report_ending(o.uid, &o.report, o.seen).await {
                tracing::warn!(uid = o.uid, state = %o.report.chain_state, "~gateway job: {e:#}");
            }
        }
    }

    /// [`Self::report`], kept for the next round when the store did not take it: a lost end would keep the row live until a restart.
    /// `signed` and `broadcast` are the lane's own to try again.
    async fn report_ending(&self, uid: i64, r: &Report, mut seen: Option<i64>) -> Result<()> {
        let done = self.report(uid, r, &mut seen).await;
        let lost = |e: &anyhow::Error| {
            use crate::store::StoreError;
            matches!(e.downcast_ref(), Some(StoreError::Db(_)))
        };
        if done.as_ref().is_err_and(lost)
            && !matches!(r.chain_state.as_str(), "signed" | "broadcast")
        {
            let report = r.clone();
            let mut owed = self.mem.owed.lock().expect("owed");
            owed.push(Owed { uid, report, seen });
        }
        done
    }

    /// `hash` kept as one the lane's `nonce` can settle row `uid` by, before it is sent; `filler`: the lane's own transfer takes
    /// the nonce from here on, for this reason.
    async fn keep(
        &self,
        uid: i64,
        worker: &str,
        nonce: u64,
        hash: &str,
        filler: Option<&str>,
    ) -> Result<()> {
        let label = self.labels.get(worker).context("no lane of this queue")?;
        let kind = filler.map_or("operation", |_| "gap_filler");
        let (key, nonce) = (&self.chain_key, i64::try_from(nonce)?);
        let kept = self
            .store
            .keep_nonce_tx(key, label, nonce, hash, kind, uid, filler);
        Ok(kept.await?)
    }

    /// `queued → leased` by the lane `worker` names; a row another lane took (`Moved`) or an unread outcome is not ours.
    async fn claim(&self, uid: i64, worker: &str) -> Result<bool> {
        use crate::store::{Fields, State, Transition};
        let Some(label) = self.labels.get(worker) else {
            return Ok(false);
        };
        let f = Fields {
            lane_label: Some(label.clone()),
            ..Fields::default()
        };
        let t = self
            .store
            .transition(
                uid,
                State::Queued,
                State::Leased,
                &f,
                crate::store::now_ms(),
            )
            .await?;
        Ok(matches!(t, Transition::Ok { .. }))
    }

    /// A lane's report on row `uid`: the move from the row's state to `chain_state`, the store's table deciding (a report it
    /// refuses is an error the caller logs, never a silent change). `seen`: the row's `last_seq` at the first try, where a later
    /// one means that try was written, and the row may be another lane's by now.
    async fn report(&self, uid: i64, r: &Report, seen: &mut Option<i64>) -> Result<()> {
        use crate::store::{Fields, State, StoreError, Transition};
        let row = self
            .store
            .job(uid)
            .await?
            .ok_or_else(|| anyhow!("~gateway job {uid}: no row"))?;
        if seen.is_some() && *seen != row.last_seq {
            return Ok(());
        }
        *seen = row.last_seq;
        let to = State::try_from(r.chain_state.clone()).map_err(|e| anyhow!(e))?;
        let mut from = row.state;
        if (from, to) == (State::Signed, State::Signed) {
            // journaled before, the store's answer lost, so nothing was sent: journaled again with the transaction now in hand
            let lease = Fields {
                lane_label: row.lane_label.clone(),
                ..Fields::default()
            };
            for (a, b, f) in [
                (State::Signed, State::Queued, &Fields::default()),
                (State::Queued, State::Leased, &lease),
            ] {
                let t = self
                    .store
                    .transition(uid, a, b, f, crate::store::now_ms())
                    .await?;
                if !matches!(t, Transition::Ok { .. }) {
                    anyhow::bail!("~gateway job {uid}: journaled again: {t:?}");
                }
            }
            from = State::Leased;
        }
        let f = Fields {
            outer_nonce: match to {
                State::Signed => r.outer_nonce.map(i64::try_from).transpose()?,
                _ => None,
            },
            tx_hash: r
                .tx_hash
                .clone()
                .filter(|_| matches!(to, State::Signed | State::Broadcast)),
            error: r.error.as_deref().map(crate::chain::redact_urls),
            nonce_tx: to == State::Signed && self.evm(),
            ..Fields::default()
        };
        match self
            .store
            .transition(uid, from, to, &f, crate::store::now_ms())
            .await?
        {
            Transition::Ok { .. } => Ok(()),
            Transition::Unknown(e) => Err(StoreError::Db(sqlx::Error::Protocol(e)).into()),
            t => Err(anyhow!(
                "~gateway job {uid}: {} -> {}: {t:?}",
                from.as_str(),
                to.as_str()
            )),
        }
    }

    /// The rows lane `worker` holds (`leased`, `signed`, `broadcast`), as the pull path's `inflight`.
    async fn inflight(&self, worker: &str) -> Result<Vec<InflightJob>> {
        let Some(label) = self.labels.get(worker) else {
            return Ok(vec![]);
        };
        let rows = self
            .store
            .lane_live(GATEWAY_NAMESPACE, &self.chain_key, label)
            .await?;
        let mut out = vec![];
        for r in &rows {
            let mut j = InflightJob {
                job_id: -r.uid,
                nonce: r.outer_nonce.and_then(|n| u64::try_from(n).ok()),
                state: r.state.as_str().into(),
                tx_hash: r.tx_hash.clone(),
                // the lease that sent `tx_hash` is one of them
                payload: Job {
                    sent: Some(r.attempt_count > 1),
                    ..Self::job(r)?
                },
                sent: vec![],
                fillers: vec![],
                gap_only: None,
            };
            if let (true, Some(n)) = (self.evm(), r.outer_nonce) {
                let kept = self.store.nonce_txs(&self.chain_key, label, n).await?;
                let epoch = self.store.identity().restore_epoch;
                // a backup may predate the decision that only gap-fillers follow (NODE-STO-0011)
                let old = kept.iter().any(|t| t.restore_epoch < epoch);
                let (own, fill): (Vec<_>, Vec<_>) =
                    kept.into_iter().partition(|t| t.kind == "operation");
                if old || !fill.is_empty() {
                    let why = r.last_error.clone();
                    j.gap_only = Some(why.unwrap_or_else(|| "nonce gap-filled".into()));
                }
                j.sent = own.into_iter().map(|t| t.tx_hash).collect();
                j.fillers = fill.into_iter().map(|t| t.tx_hash).collect();
            }
            out.push(j);
        }
        Ok(out)
    }
}

pub use crate::config::TokenCfg;

#[derive(Debug, Clone, Deserialize)]
pub struct InflightJob {
    pub job_id: i64,
    pub nonce: Option<u64>,
    pub state: String,
    pub tx_hash: Option<String>,
    pub payload: Job,
    /// An EVM door row: every hash of its own at `nonce`, oldest first, then the gap-fillers' (NODE-STO-0011), and why only
    /// gap-fillers are sent there, if so.
    #[serde(skip)]
    pub sent: Vec<String>,
    #[serde(skip)]
    pub fillers: Vec<String>,
    #[serde(skip)]
    pub gap_only: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    /// Số EIP-155 (EVM/Hedera) hoặc khoá `family:network` — không ai đọc, chỉ để log.
    #[serde(default)]
    pub evm_chain_number: Value,
    /// `active` | `paused` (R53: paused = indexing continues, nothing new is submitted).
    #[serde(default)]
    pub state: Option<String>,
    pub finality_mode: String,
    pub finality_depth: u64,
    pub finality_quorum: usize,
    pub indexed_block: u64,
    pub tokens: Vec<TokenCfg>,
    pub journal_max_nonce: Option<u64>,
    #[serde(default)]
    pub inflight: Vec<InflightJob>,
    /// Ví nhận đã duyệt (drift R56). Chuỗi theo dạng chuẩn của họ mạng — EVM tự parse.
    #[serde(default)]
    pub receiving_addresses: Vec<Receiving>,
    /// The source's `relay_poll` rows carry `sent` (job-api.md#unreadable-in-flight): without this, a row that does not say it
    /// is one nothing is known of.
    #[serde(default)]
    pub relay_poll_sent: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Receiving {
    pub token: String,
    pub address: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BalanceReport {
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub mismatch: u64,
}

impl NodeConfig {
    /// Token list the open gateway may accept: none while the chain is paused (R53).
    pub fn submittable_tokens(&self) -> Vec<Address> {
        if self.state.as_deref().unwrap_or("active") == "active" {
            self.tokens.iter().filter_map(TokenCfg::evm).collect()
        } else {
            Vec::new()
        }
    }
}

/// One outbox job. EVM (job-api.md): `op`, one named entry as explicit JSON; `kind` = `metatx`, `ua_metatx` (a `ua*` entry)
/// or `call` (a plain entry: the registry, the account factory, the DEX). A plain transfer or payment keeps its explicit
/// struct: `kind = "metatx"` with `token`, `signature`, `metatx` (`MetaTransfer`), `kind = "ua_metatx"` with `token`, `auth`,
/// `m` (`UAMetaTransfer`). Hex `data` / `calldata` is refused on every kind (`submit::work_from_job`).
#[derive(Debug, Clone, Deserialize)]
pub struct Job {
    pub id: i64,
    #[serde(default)]
    pub token: Option<Address>,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default, rename = "struct")]
    pub struct_: Option<String>,
    #[serde(default)]
    pub metatx: Option<Value>,
    /// The refused hex fields (typed-signing N1), read only to name the refusal: `call: {target, calldata, validUntil}`, a
    /// top-level `calldata` or `data`.
    #[serde(default)]
    pub call: Option<Value>,
    #[serde(default)]
    pub calldata: Option<Value>,
    #[serde(default)]
    pub data: Option<Value>,
    /// The contract kind of a `metatx` / `ua_metatx` struct job (`token`, `zether`, `pqz`; absent = `token`): its typed digest's
    /// domain name. An `op` names its own.
    #[serde(default)]
    pub contract: Option<String>,
    /// Payee fee (job-api.md): not built in the node, so a job carrying it is refused (`work_from_job`), never
    /// relayed as a plain transfer that drops the payee's fee authorization (review T2 m5).
    #[serde(default)]
    pub payee_fee: Option<Value>,
    /// The name of `payee_fee` before the payee-fee rename (owner 2026-11-12, CTR-MTX-0086), read only to refuse it by name
    /// (`RECEIVER_FEE_REFUSED`), never relayed and never silently `dead`.
    #[serde(default)]
    pub receiver_fee: Option<Value>,
    /// A pay-meta `metatx` job (CTR-MTX-0026, `struct = transfer`): `salt` (bytes32) and `meta` (hex) the payment id
    /// commits to; relayed as `mtxPayMeta`, or as the plain `mtxExecuteTransfer` with `meta_offchain = true`.
    #[serde(default)]
    pub salt: Option<String>,
    #[serde(default)]
    pub meta: Option<String>,
    #[serde(default)]
    pub meta_offchain: Option<bool>,
    /// A `ua_metatx` struct job (job-api.md): `m` = `WireUAMetaTransfer`, `auth` the `UASig` object; never `metatx` / `signature`.
    #[serde(default)]
    pub m: Option<Value>,
    #[serde(default)]
    pub auth: Option<Value>,
    /// `metatx` | `call` | `signed_op` (họ không phải EVM: payload ký + chữ ký + khoá công khai, adapter tự đọc).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub op: Option<Value>,
    /// Whether a transaction of this job was recorded before this claim. Absent = none, from a source that declares the field
    /// ([`NodeConfig::relay_poll_sent`]; `relay_poll_ref` writes it); `None` = the source does not say.
    #[serde(default)]
    pub sent: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub job_id: i64,
    pub chain_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer_nonce: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IngestResult {
    pub indexed_block: u64,
    pub created: u64,
}

impl ExternalPull {
    pub fn new(cfg: &ExternalPullCfg, key_env: &str) -> Result<Self> {
        let key = std::env::var(key_env).with_context(|| format!("env {key_env} not set"))?;
        Self::with_key(cfg, key)
    }

    pub fn with_key(cfg: &ExternalPullCfg, key: String) -> Result<Self> {
        Ok(Self {
            http: scaas_rpc::tls::client_builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()?,
            base: cfg.url.trim_end_matches('/').to_string(),
            db: cfg.database.clone(),
            key,
            queue: None,
            held: Default::default(),
            sent: Default::default(),
            says_sent: Default::default(),
        })
    }

    /// Plan T28, NODE-GW-0011: this client's lanes also take the jobs of `queue` (their chain's `~gateway` rows).
    pub fn with_queue(mut self, queue: impl Into<std::sync::Arc<OwnQueue>>) -> Self {
        self.queue = Some(queue.into());
        self
    }

    pub async fn call<T: DeserializeOwned>(
        &self,
        model: &str,
        method: &str,
        body: Value,
    ) -> Result<T> {
        let res = self
            .http
            .post(format!("{}/json/2/{model}/{method}", self.base))
            .bearer_auth(&self.key)
            .header("X-Odoo-Database", &self.db)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("{model}.{method}: transport"))?;
        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            // Cắt ngắn: lỗi ExternalPull có thể kèm traceback dài.
            let head: String = text.chars().take(300).collect();
            return Err(anyhow!("{model}.{method}: HTTP {status}: {head}"));
        }
        serde_json::from_str(&text).with_context(|| format!("{model}.{method}: decode"))
    }

    pub async fn node_config(&self, chain: u64, relayer: Option<Address>) -> Result<NodeConfig> {
        self.node_config_ref(json!(chain), relayer.map(|r| format!("{r:#x}")), None)
            .await
    }

    /// `chain` = số EIP-155 (EVM) hoặc khoá `family:network` (R61). `worker` lọc job đã claim mà
    /// chưa ký về đúng lane đã claim (nhiều lane cùng chain).
    pub async fn node_config_ref(
        &self,
        chain: Value,
        relayer: Option<String>,
        worker: Option<String>,
    ) -> Result<NodeConfig> {
        let mut body = json!({"evm_chain_number": chain});
        if let Some(r) = relayer {
            body["relayer_address"] = json!(r);
        }
        if let Some(w) = &worker {
            body["worker"] = json!(w);
        }
        let mut nc: NodeConfig = self.call("blockchain.chain", "node_config", body).await?;
        self.says_sent.store(nc.relay_poll_sent, Relaxed);
        if let Some(q) = self.queue.as_ref().filter(|q| q.serves(&chain)) {
            let paused = nc.state.as_deref().unwrap_or("active") != "active";
            q.mem
                .paused
                .store(paused, std::sync::atomic::Ordering::Relaxed);
            if let Some(w) = &worker {
                nc.inflight.extend(q.inflight(w).await?);
            }
        }
        Ok(nc)
    }

    pub async fn relay_poll(
        &self,
        chain: u64,
        worker: &str,
        busy: usize,
        limit: u32,
    ) -> Result<Vec<Job>> {
        self.relay_poll_ref(json!(chain), worker, busy, limit).await
    }

    /// The jobs to claim: the own queue's first (plan T28), then the pull path's; a pull path that fails while the own queue has
    /// work still hands that work out.
    /// A held job ([`ExternalPull::hold`]) is not among them, nor does it take the place of one behind it. `busy`: how many digests
    /// are in flight; the lane skips a row of one, so the own queue hands out as many more (NODE-GW-0011 "Offered").
    pub async fn relay_poll_ref(
        &self,
        chain: Value,
        worker: &str,
        busy: usize,
        limit: u32,
    ) -> Result<Vec<Job>> {
        let busy = u32::try_from(busy).unwrap_or(0);
        let held = self.held_now(worker);
        let skip = |own: bool| held.iter().filter(|&&id| (id < 0) == own).count() as u32;
        let free = |jobs: Vec<Job>, limit: u32| {
            let jobs = jobs.into_iter().filter(|j| !held.contains(&j.id));
            jobs.take(limit as usize).collect::<Vec<_>>()
        };
        let mut own = match &self.queue {
            Some(q) if q.serves(&chain) && !q.paused() => {
                let rows = q.poll(worker, limit + busy + skip(true)).await?;
                free(rows, limit + busy)
            }
            _ => vec![],
        };
        let pulled: Result<Vec<Job>> = self
            .call(
                "blockchain.relay.job",
                "relay_poll",
                json!({"evm_chain_number": chain, "limit": (limit + skip(false)).min(PULL_MAX.max(limit))}),
            )
            .await;
        match pulled {
            Ok(mut p) => {
                if self.says_sent.load(Relaxed) {
                    p.iter_mut().for_each(|j| {
                        j.sent.get_or_insert(false);
                    });
                }
                own.extend(free(p, limit))
            }
            Err(e) if own.is_empty() => return Err(e),
            Err(e) => tracing::warn!("relay_poll: {e:#}; the own queue's jobs go on"),
        }
        Ok(own)
    }

    /// Skip job `id` in the polls until second `next`.
    pub fn hold(&self, id: i64, next: u64) {
        if let Ok(mut h) = self.held.lock() {
            h.insert((id, String::new()), next);
        }
    }

    /// Skip job `id`, another lane's to send, in `worker`'s polls alone until second `next`.
    pub fn pass_over(&self, id: i64, worker: &str, next: u64) {
        if let Ok(mut h) = self.held.lock() {
            h.insert((id, worker.into()), next);
        }
    }

    /// The expired rows of the own queue `worker`'s lane ends this round (NODE-GW-0011), at most `limit`, held ones left out; `Err`: a
    /// payload that is no job.
    pub(crate) async fn expired(
        &self,
        chain: Value,
        worker: &str,
        limit: u32,
    ) -> Result<Vec<Expired>> {
        let Some(q) = self.queue.as_ref().filter(|q| q.serves(&chain)) else {
            return Ok(vec![]);
        };
        let held = self.held_now("");
        let mut rows = q.expired(worker, limit).await?;
        rows.retain(|r| !held.contains(&r.0));
        Ok(rows)
    }

    /// NODE-STO-0011: `hash` of own-queue job `id` kept before it is sent at `nonce` ([`OwnQueue::keep`]); a pulled job's hashes
    /// are its client's journal: nothing to keep.
    pub async fn keep_hash(
        &self,
        id: i64,
        worker: &str,
        nonce: u64,
        hash: &str,
        filler: Option<&str>,
    ) -> Result<()> {
        match &self.queue {
            Some(q) if id < 0 => q.keep(-id, worker, nonce, hash, filler).await,
            _ => Ok(()),
        }
    }

    /// Every nonce of `worker`'s lane below `below` is settled: the hashes still kept there go.
    pub async fn settled(&self, worker: &str, below: u64) -> Result<()> {
        let Some(q) = self.queue.as_ref().filter(|q| q.evm()) else {
            return Ok(());
        };
        let Some(label) = q.labels.get(worker) else {
            return Ok(());
        };
        let below = i64::try_from(below)?;
        Ok(q.store.drop_nonce_txs(&q.chain_key, label, below).await?)
    }

    /// Transaction `tx` of `job` goes out at `slot`, or may have.
    pub(crate) fn sent_before(&self, job: &Job, tx: &str, slot: Slot) {
        if let Ok(mut m) = self.sent.lock() {
            let earlier = job.sent == Some(true);
            let s = m.entry(job.id).or_insert(Sends {
                earlier,
                ..Default::default()
            });
            if !s.known.iter().any(|t| t.0 == tx) {
                if s.known.len() == SENDS_MAX {
                    s.known.remove(0);
                    s.earlier = true;
                }
                s.known.push((tx.into(), slot));
            }
        }
    }

    /// [`Self::sent_before`] of the one transaction that a row in flight names at a start.
    pub(crate) fn found(&self, job: &Job, tx: &str, slot: Slot) {
        self.sent_before(job, tx, slot);
        if let Some(s) = self
            .sent
            .lock()
            .ok()
            .as_mut()
            .and_then(|m| m.get_mut(&job.id))
        {
            s.unsaid = job.sent.is_none();
        }
    }

    /// Transaction `tx` of job `id` did not run and never will.
    pub(crate) fn never_ran(&self, id: i64, tx: &str) {
        if let Some(s) = self.sent.lock().ok().as_mut().and_then(|m| m.get_mut(&id)) {
            s.known.retain(|t| t.0 != tx);
        }
    }

    /// One more transaction of job `id` reverted and was billed: whether it is not the first (NODE-LANE-0014).
    // ponytail: in memory, so a restart allows one more; the store's `billed_retry` (SPECIFIED) keeps it
    pub(crate) fn billed_again(&self, id: i64) -> bool {
        let mut m = self.sent.lock().ok();
        let s = m.as_mut().and_then(|m| m.get_mut(&id));
        s.is_some_and(|s| {
            s.billed += 1;
            s.billed > 1
        })
    }

    /// Transaction `sent.0` of job `id` failed at slot `sent.1`, which it left unused: whether the job is built no more (NODE-LANE-0026,
    /// 2). A second failure that counts as the job's ends it; one of the chain's only where another transaction of the lane used a slot
    /// since the first, so that the chain and the lane worked; one of the slot's own or of the lane's balance never.
    // ponytail: in memory, so a restart allows one more build, which the mark and the slot keep from paying twice
    pub(crate) fn failed_again(&self, id: i64, sent: (&str, Slot), failed: &Unused) -> bool {
        let mut m = self.sent.lock().ok();
        let Some(s) = m.as_mut().and_then(|m| m.get_mut(&id)) else {
            return false;
        };
        let (tx, slot) = sent;
        // the very failure counted already is no second one
        let other = |f: &&(String, Slot, Unused)| f.0 != tx || f.2.height != failed.height;
        let same = s.failed.iter().filter(other);
        let mut same = same.filter(|f| f.2.cause == failed.cause);
        let again = match failed.cause {
            Cause::Job => same.next().is_some(),
            Cause::Chain => same.any(|f| f.1 .0 == slot.0 && f.1 != slot),
            Cause::Slot | Cause::Balance(_) => false,
        };
        if s.failed.len() == SENDS_MAX {
            // the first stays: its slot tells whether the lane went on
            s.failed.remove(1);
        }
        s.failed.retain(|f| f.0 != tx || f.2.cause != failed.cause);
        s.failed.push((tx.into(), slot, failed.clone()));
        again
    }

    /// The height of the last counted failure of transaction `tx` of job `id`, or 0.
    pub(crate) fn failed_at(&self, id: i64, tx: &str) -> u64 {
        let m = self.sent.lock().ok();
        let s = m.as_ref().and_then(|m| m.get(&id));
        let mine = s.into_iter().flat_map(|s| &s.failed).filter(|f| f.0 == tx);
        mine.map(|f| f.2.height).max().unwrap_or(0)
    }

    /// The transaction of job `id` that went out last, its slot and its failure, where that left the slot unused.
    pub(crate) fn unsettled(&self, id: i64) -> Option<(String, Slot, Unused)> {
        let m = self.sent.lock().ok()?;
        let s = m.get(&id)?;
        let (tx, _) = s.known.last()?;
        s.failed.iter().rfind(|f| f.0 == *tx).cloned()
    }

    /// Whether a transaction of job `id` other than `tx` may have run.
    pub(crate) fn sent_beside(&self, id: i64, tx: &str) -> bool {
        let m = self.sent.lock().ok();
        let s = m.as_ref().and_then(|m| m.get(&id));
        s.is_some_and(|s| s.earlier || s.known.iter().any(|t| t.0 != tx))
    }

    /// Whether a transaction of job `id` went out, or may have, whose hash this process does not know.
    pub(crate) fn forgot(&self, id: i64) -> bool {
        let m = self.sent.lock().ok();
        m.as_ref()
            .and_then(|m| m.get(&id))
            .is_none_or(|s| s.earlier || s.unsaid)
    }

    /// Job `id` has ended.
    pub(crate) fn ended(&self, id: i64) {
        if let Ok(mut m) = self.sent.lock() {
            m.remove(&id);
        }
    }

    /// What is known of the transactions of a claimed job.
    pub(crate) fn sent(&self, job: &Job) -> Sent {
        let ours = self.sent.lock().ok().and_then(|m| m.get(&job.id).cloned());
        match ours {
            Some(s) if s.earlier || !s.known.is_empty() => Sent::Yes(s.known),
            // all that went out is shown not to have run
            Some(_) if job.sent.is_some() => Sent::No,
            _ => Sent::row(job),
        }
    }

    #[cfg(test)]
    pub fn held_until(&self, id: i64) -> Option<u64> {
        let held = self.held.lock().unwrap();
        held.get(&(id, String::new())).copied()
    }

    /// Held for every lane, or passed over by `worker`'s.
    fn held_now(&self, worker: &str) -> std::collections::HashSet<i64> {
        let Ok(mut h) = self.held.lock() else {
            return Default::default();
        };
        h.retain(|_, next| *next > crate::submit::now());
        let mine = h.keys().filter(|(_, w)| w.is_empty() || w == worker);
        mine.map(|(id, _)| *id).collect()
    }

    pub async fn relay_claim(&self, ids: &[i64], worker: &str) -> Result<Vec<i64>> {
        let (own, pulled): (Vec<i64>, Vec<i64>) = ids.iter().partition(|&&i| i < 0);
        let mut won = vec![];
        if let Some(q) = &self.queue {
            for id in own {
                if q.claim(-id, worker).await? {
                    won.push(id);
                }
            }
        }
        if !pulled.is_empty() {
            let p: Vec<i64> = self
                .call(
                    "blockchain.relay.job",
                    "relay_claim",
                    json!({"job_ids": pulled, "worker": worker}),
                )
                .await?;
            won.extend(p);
        }
        Ok(won)
    }

    pub async fn relay_report(&self, r: &Report) -> Result<()> {
        if r.job_id < 0 {
            let q = self
                .queue
                .as_ref()
                .ok_or_else(|| anyhow!("job {}: no own queue", r.job_id))?;
            return q.report_ending(-r.job_id, r, None).await;
        }
        let mut v = serde_json::to_value(r)?;
        // Fable E N-8: no endpoint URL in a job's error (the one sink of every runner's report)
        if let Some(e) = r.error.as_deref() {
            v["error"] = json!(crate::chain::redact_urls(e));
        }
        let _: Value = self.call("blockchain.relay.job", "relay_report", v).await?;
        Ok(())
    }

    /// Drift C (R56): số dư ví nhận tại `height` (= cursor đã index). `stale` = cursor đã đi tiếp, đọc lại.
    pub async fn balance_report(
        &self,
        chain_key: &str,
        height: u64,
        balances: &[Value],
    ) -> Result<BalanceReport> {
        self.call(
            "blockchain.chain",
            "balance_report",
            json!({"chain_key": chain_key, "height": height, "balances": balances}),
        )
        .await
    }

    pub async fn ingest(
        &self,
        chain: u64,
        from: u64,
        to: u64,
        hash: &str,
        events: &[Value],
    ) -> Result<IngestResult> {
        self.ingest_ref(json!(chain), from, to, hash, events).await
    }

    pub async fn ingest_ref(
        &self,
        chain: Value,
        from: u64,
        to: u64,
        hash: &str,
        events: &[Value],
    ) -> Result<IngestResult> {
        self.call(
            "blockchain.chain.event",
            "chain_event_ingest",
            json!({
                "evm_chain_number": chain, "from_block": from, "to_block": to,
                "to_block_hash": hash, "events": events,
            }),
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy::sol_types::SolCall;

    /// Plan T28: a node store of its own (a temp file) knowing one family chain `key` and its lane `label`.
    pub(crate) async fn own_store(key: &str, family: &str, label: &str) -> crate::store::Store {
        own_store_at(key, family, label).await.0
    }

    /// [`own_store`] and its URL.
    pub(crate) async fn own_store_at(
        key: &str,
        family: &str,
        label: &str,
    ) -> (crate::store::Store, String) {
        let dir = std::env::temp_dir().join(format!(
            "scaas-own-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite://{}", dir.join("node.db").display());
        let st = crate::store::create(&url, "test").await.unwrap();
        let chain = crate::store::ChainRow {
            chain_key: key.into(),
            family: family.into(),
            state: "active".into(),
            profile: "private".into(),
            finality_mode: "instant".into(),
            finality_depth: 0,
            finality_quorum: 1,
            fee_recipient: None,
            poll_ms: 1000,
            stuck_after_secs: 60,
            max_gas_per_tx: 3_000_000,
            max_fee_cap_gwei: 500,
            max_index_lag: 100,
            breaker: "{}".into(),
            dex: None,
            gossip: false,
            exclusive_ms: 7000,
            pool_max_valid_for_secs: 2_592_000,
        };
        let set = crate::store::ConfigSet {
            chains: vec![chain],
            lanes: vec![crate::store::LaneRow {
                chain_key: key.into(),
                label: label.into(),
                account_index: 0,
                journal_max: None,
            }],
            ..Default::default()
        };
        crate::store::bootstrap(st.as_ref(), &set, 1).await.unwrap();
        (st, url)
    }

    pub(crate) fn pause(p: &ExternalPull, on: bool) {
        let q = p.queue.as_ref().unwrap();
        q.mem.paused.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// One statement on the store's file, beside the node.
    pub(crate) async fn sql(url: &str, q: &'static str) {
        use sqlx::Connection;
        let mut c = sqlx::SqliteConnection::connect(url).await.unwrap();
        sqlx::raw_sql(q).execute(&mut c).await.unwrap();
    }

    /// The queue of chain `key` on a store of its own at `url`, and what a lane would take from it, one row a call.
    pub(crate) struct Rows {
        pub queue: std::sync::Arc<OwnQueue>,
        pub url: String,
        /// The typed digest of the last row taken.
        pub digest: Option<alloy::primitives::B256>,
    }

    impl Rows {
        pub(crate) const LANE: &'static str = "0x00000000000000000000000000000000000000aa";

        pub(crate) async fn new(key: &str) -> Self {
            let (store, url) = own_store_at(key, "evm", Self::LANE).await;
            let queue = std::sync::Arc::new(OwnQueue {
                store,
                chain_key: key.into(),
                labels: [("n#0".to_string(), Self::LANE.to_string())].into(),
                mem: Default::default(),
            });
            Self {
                queue,
                url,
                digest: None,
            }
        }

        /// The row of `intent`, by the origin key the doors write.
        pub(crate) async fn row(&self, intent: &str) -> Option<crate::store::JobRow> {
            let o = crate::store::Origin {
                scope: "gateway".into(),
                producer: "gateway".into(),
                key: intent.into(),
                generation: 0,
            };
            let st = &self.queue.store;
            st.job_by_origin(GATEWAY_NAMESPACE, &o).await.unwrap()
        }

        pub(crate) async fn try_recv(&mut self) -> Result<crate::submit::Work, &'static str> {
            let jobs = self.queue.poll("n#0", 1).await.unwrap();
            let job = jobs.first().ok_or("no row")?;
            assert!(self.queue.claim(-job.id, "n#0").await.unwrap());
            self.digest = crate::submit::job_digest(job);
            Ok(crate::submit::work_from_job(job, None).unwrap())
        }
    }

    /// Plan T28: a `~gateway` `signed_op` row as the gateway writes it (origin key = digest).
    pub(crate) async fn own_job(st: &crate::store::Store, key: &str, digest: u8, op: Value) -> i64 {
        own_job_until(st, key, digest, op, 4_000_000_000).await
    }

    pub(crate) async fn own_job_until(
        st: &crate::store::Store,
        key: &str,
        digest: u8,
        op: Value,
        valid_until: i64,
    ) -> i64 {
        let payload = serde_json::to_vec(&op).unwrap();
        let j = crate::store::NewJob {
            namespace: GATEWAY_NAMESPACE.into(),
            origin: crate::store::Origin {
                scope: "gateway".into(),
                producer: "gateway".into(),
                key: format!("0x{}", alloy::hex::encode([digest; 32])),
                generation: 0,
            },
            client_ref: None,
            chain_key: key.into(),
            kind: "signed_op".into(),
            digest: Some([digest; 32]),
            payload_hash: alloy::primitives::keccak256(&payload).0,
            payload,
            valid_until,
            valid_until_block: None,
            lane_hint: None,
            bus_scope: "restricted".into(),
            private_window_secs: 0,
        };
        match st.accept(&j, crate::store::now_ms()).await.unwrap() {
            crate::store::Accept::Created(r) => r.uid,
            a => panic!("{a:?}"),
        }
    }

    /// Row N7: the transactions of a job are counted: past [`SENDS_MAX`] the oldest is one sent `earlier`, and one shown not to have run
    /// is none.
    #[test]
    fn the_sends_of_a_job_are_bounded() {
        let cfg = crate::config::ExternalPullCfg {
            url: "http://r".into(),
            database: "t".into(),
            relay_api_key_env: String::new(),
            indexer_api_key_env: String::new(),
        };
        let pull = ExternalPull::with_key(&cfg, "k".into()).unwrap();
        let job: Job = serde_json::from_value(json!({"id": 5, "sent": false})).unwrap();
        let tx = |n: usize| format!("0x{n:02x}");
        for n in 0..SENDS_MAX {
            pull.sent_before(&job, &tx(n), (0, 0));
            pull.sent_before(&job, &tx(n), (0, 0));
        }
        let known = |s| match s {
            Sent::Yes(all) => all.len(),
            s => panic!("{s:?}"),
        };
        assert_eq!(known(pull.sent(&job)), SENDS_MAX);
        for n in 1..SENDS_MAX {
            pull.never_ran(5, &tx(n));
        }
        assert!(!pull.sent_beside(5, &tx(0)) && pull.sent_beside(5, &tx(1)));
        pull.never_ran(5, &tx(0));
        assert_eq!(pull.sent(&job), Sent::No);
        for n in 0..=SENDS_MAX {
            pull.sent_before(&job, &tx(n), (0, 0));
        }
        assert_eq!(known(pull.sent(&job)), SENDS_MAX);
        for n in 0..=SENDS_MAX {
            pull.never_ran(5, &tx(n));
        }
        assert_eq!(known(pull.sent(&job)), 0, "one more went out");
        assert!(pull.sent_beside(5, &tx(1)));
    }

    /// Plan T28: the own queue's rows go out as `-uid`, a lease names the worker's lane (a worker without a lane claims
    /// nothing: the control), a report moves the row by the store's table and one it refuses is an error, and the lane's rows
    /// come back as `inflight`.
    #[tokio::test]
    async fn the_own_queue_hands_out_claims_and_moves_gateway_rows() {
        use crate::store::State;
        let st = own_store("cosmos:t", "cosmos", "pk:aa").await;
        let uid = own_job(
            &st,
            "cosmos:t",
            7,
            json!({"family": "cosmos", "valid_until": 4_000_000_000u64}),
        )
        .await;
        let q = OwnQueue {
            store: st.clone(),
            chain_key: "cosmos:t".into(),
            labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
            mem: Default::default(),
        };
        assert!(
            !q.serves(&json!("cosmos:other")),
            "another chain's lanes never see it"
        );
        let jobs = q.poll("n#0", 5).await.unwrap();
        assert_eq!(
            (jobs.len(), jobs[0].id, jobs[0].kind.as_deref()),
            (1, -uid, Some("signed_op"))
        );
        assert!(
            !q.claim(uid, "n#9").await.unwrap(),
            "a worker without a lane leases nothing"
        );
        assert!(q.claim(uid, "n#0").await.unwrap());
        assert!(!q.claim(uid, "n#0").await.unwrap(), "leased once");
        assert!(
            q.poll("n#0", 5).await.unwrap().is_empty(),
            "a leased row is not handed out"
        );
        let inflight = q.inflight("n#0").await.unwrap();
        assert_eq!(
            (inflight[0].job_id, inflight[0].tx_hash.as_deref()),
            (-uid, None)
        );
        let rep = |state: &str| Report {
            job_id: -uid,
            chain_state: state.into(),
            tx_hash: Some("0x01".into()),
            outer_nonce: Some(3),
            ..Default::default()
        };
        q.report(uid, &rep("signed"), &mut None).await.unwrap();
        let row = st.job(uid).await.unwrap().unwrap();
        assert_eq!(
            (row.state, row.outer_nonce, row.tx_hash.as_deref()),
            (State::Signed, Some(3), Some("0x01"))
        );
        assert!(
            q.report(uid, &rep("leased"), &mut None).await.is_err(),
            "signed -> leased is no move of the table"
        );
        q.report(uid, &rep("mined"), &mut None).await.unwrap();
        assert_eq!(st.job(uid).await.unwrap().unwrap().state, State::Mined);
        assert!(
            q.inflight("n#0").await.unwrap().is_empty(),
            "a mined row is no longer the lane's"
        );
    }

    /// NODE-LANE-0014: an attempt is a lease that journaled a transaction: five put-backs with zero sends count none, whatever their
    /// reason, and `signed` counts one.
    #[tokio::test]
    async fn attempt_is_counted_at_signed_only() {
        let st = own_store("cosmos:t", "cosmos", "pk:aa").await;
        let uid = own_job(&st, "cosmos:t", 8, json!({"valid_until": 4_000_000_000u64})).await;
        let q = OwnQueue {
            store: st.clone(),
            chain_key: "cosmos:t".into(),
            labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
            mem: Default::default(),
        };
        let rep = |state: &str, why: &str| Report {
            chain_state: state.into(),
            tx_hash: Some("0x01".into()),
            outer_nonce: Some(3),
            error: Some(why.into()),
            ..Default::default()
        };
        let attempts = || async { st.job(uid).await.unwrap().unwrap().attempt_count };
        for why in [
            crate::submit::PUBLIC_WRAPS_PENDING,
            crate::guard::EXPIRY_UNREAD,
            crate::guard::EXPIRY_NOT_PAST,
            crate::guard::LANE_JOURNAL_FULL,
            crate::guard::SEND_PENDING,
            "in flight on another path",
            "simulate: upstream timeout",
        ] {
            assert!(q.claim(uid, "n#0").await.unwrap());
            q.report(uid, &rep("queued", why), &mut None).await.unwrap();
        }
        assert_eq!(attempts().await, 0);
        // what the lane is told of an earlier send
        assert_eq!(q.poll("n#0", 1).await.unwrap()[0].sent, Some(false));
        assert!(q.claim(uid, "n#0").await.unwrap());
        q.report(uid, &rep("signed", ""), &mut None).await.unwrap();
        assert_eq!(attempts().await, 1);
        let back = crate::guard::EXPIRY_UNREAD;
        q.report(uid, &rep("queued", back), &mut None)
            .await
            .unwrap();
        assert_eq!(q.poll("n#0", 1).await.unwrap()[0].sent, Some(true));
    }

    /// NODE-GW-0011: the end of a row that the store did not take is written by a later round; a first try that was written after
    /// all is not repeated on a row another lane has leased since.
    #[tokio::test]
    async fn an_end_the_store_did_not_take_is_written_again() {
        use crate::store::State;
        let st = own_store("cosmos:t", "cosmos", "pk:aa").await;
        let uid = own_job(&st, "cosmos:t", 8, json!({"valid_until": 4_000_000_000u64})).await;
        let q = OwnQueue {
            store: st.clone(),
            chain_key: "cosmos:t".into(),
            labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
            mem: Default::default(),
        };
        let state = || async { st.job(uid).await.unwrap().unwrap().state };
        let back = Report {
            chain_state: "queued".into(),
            ..Default::default()
        };
        let lost = |seen| {
            q.mem.owed.lock().unwrap().push(Owed {
                uid,
                report: back.clone(),
                seen,
            })
        };
        assert!(q.claim(uid, "n#0").await.unwrap());
        let seq = st.job(uid).await.unwrap().unwrap().last_seq;
        lost(seq);
        q.expired("n#0", 5).await.unwrap();
        assert_eq!(
            state().await,
            State::Queued,
            "not written before: written now"
        );
        assert!(q.claim(uid, "n#0").await.unwrap());
        lost(seq);
        q.expired("n#0", 5).await.unwrap();
        assert_eq!(
            state().await,
            State::Leased,
            "written before: the new lease stands"
        );
        assert!(q.mem.owed.lock().unwrap().is_empty());
    }

    /// submit-lanes.md#expiry-hold: a job held after its send goes back in the queue from `broadcast` (and `signed`), so it is claimed
    /// again: the lease that sent it counts, the holds after it do not.
    #[tokio::test]
    async fn a_hold_from_broadcast_puts_the_own_row_back() {
        use crate::store::State;
        for sent_as in [&["signed", "broadcast"][..], &["signed"]] {
            let st = own_store("cosmos:t", "cosmos", "pk:aa").await;
            let uid = own_job(&st, "cosmos:t", 8, json!({"valid_until": 4_000_000_000u64})).await;
            let q = OwnQueue {
                store: st.clone(),
                chain_key: "cosmos:t".into(),
                labels: [("n#0".to_string(), "pk:aa".to_string())].into(),
                mem: Default::default(),
            };
            let to = |state: &str, error: Option<&str>| Report {
                job_id: -uid,
                chain_state: state.into(),
                tx_hash: Some("0x01".into()),
                outer_nonce: Some(3),
                error: error.map(Into::into),
                ..Default::default()
            };
            assert!(q.claim(uid, "n#0").await.unwrap());
            for state in sent_as {
                q.report(uid, &to(state, None), &mut None).await.unwrap();
            }
            for why in [crate::guard::EXPIRY_UNREAD, crate::guard::EXPIRY_NOT_PAST] {
                q.report(uid, &to("queued", Some(why)), &mut None)
                    .await
                    .unwrap();
                let row = st.job(uid).await.unwrap().unwrap();
                assert_eq!((row.state, row.attempt_count), (State::Queued, 1), "{why}");
                assert_eq!(q.poll("n#0", 1).await.unwrap()[0].sent, Some(true));
                assert!(q.claim(uid, "n#0").await.unwrap());
            }
        }
    }

    #[test]
    fn job_payload_from_external_pull_decodes() {
        let raw = r#"{"id": 3, "token": "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "digest": "0x33", "signature": "0x44", "struct": "transfer",
            "metatx": {"from": "0xabababababababababababababababababababab",
                       "to": "0x0101010101010101010101010101010101010101", "value": "100",
                       "entryRef": "0x0000000000000000000000000000000000000000000000000000000000000042",
                       "batch": "7", "nonce": "0", "validUntil": "1800000300",
                       "mode": 1, "relayer": "0x0202020202020202020202020202020202020202",
                       "fee": "0", "feeRecipient": "0x0000000000000000000000000000000000000000"}}"#;
        let job: Job = serde_json::from_str(raw).unwrap();
        assert_eq!(job.id, 3);
        let m = crate::metatx::Mtx::from_wire(job.struct_.as_deref(), job.metatx.as_ref().unwrap())
            .unwrap();
        assert_eq!(m.batch(), alloy::primitives::U256::from(7));
    }

    /// The plain entry that replaced the hex `call` job: named JSON in, the row's bytes out.
    #[test]
    fn call_job_payload_decodes() {
        let raw = r#"{"id": 9, "kind": "call", "op": {"entry": "storePqzPop", "token": "0xbabababababababababababababababababababa",
            "validUntil": "1800000300", "args": {"pqzPop": "0xdeadbeef", "version": "1",
            "ua": "0x0000000000000000000000000000000000000000000000000000000000000042"}}}"#;
        let job: Job = serde_json::from_str(raw).unwrap();
        assert!(job.metatx.is_none());
        let w = crate::submit::work_from_job(&job, None).unwrap();
        assert_eq!(
            w.data[..4],
            crate::abi::IUARegistry::storePqzPopCall::SELECTOR
        );
        // group 3g: the version a named field, word 2 of the rebuilt call
        let c =
            <crate::abi::IUARegistry::storePqzPopCall as alloy::sol_types::SolCall>::abi_decode(
                &w.data,
            )
            .unwrap();
        assert_eq!(
            (c.version, c.pqzPop.to_vec()),
            (1, vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(w.valid_until, 1_800_000_300);
    }

    /// CTR-UA-0037: a member's acceptance as a job, the member's own signature in named fields: a relayer carries it, the member
    /// holds no gas.
    #[test]
    fn accept_membership_job_decodes() {
        let raw = r#"{"id": 9, "kind": "call", "op": {"entry": "acceptMembership", "token": "0xbabababababababababababababababababababa",
            "validUntil": "1800000300", "args": {"memberSig": {"index": 3, "members": [], "sig": "0xdeadbeef"},
            "ua": "0x0000000000000000000000000000000000000000000000000000000000000042"}}}"#;
        let job: Job = serde_json::from_str(raw).unwrap();
        let w = crate::submit::work_from_job(&job, None).unwrap();
        use alloy::sol_types::SolCall;
        let call = crate::abi::IUARegistry::acceptMembershipCall::abi_decode(&w.data).unwrap();
        assert_eq!(
            (call.memberSig.index, call.memberSig.sig.to_vec()),
            (3, vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(call.ua, alloy::primitives::B256::with_last_byte(0x42));
        assert!(call.memberSig.members.is_empty());
    }

    #[test]
    fn paused_chain_serves_no_tokens_to_the_gateway() {
        let mk = |state: &str| -> NodeConfig {
            serde_json::from_value(json!({"evm_chain_number": 1, "state": state, "finality_mode": "depth",
                "finality_depth": 1, "finality_quorum": 1, "indexed_block": 0, "journal_max_nonce": null,
                "tokens": [{"address": "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "decimals": 6}]}))
            .unwrap()
        };
        assert_eq!(mk("active").submittable_tokens().len(), 1);
        assert!(mk("paused").submittable_tokens().is_empty());
    }

    /// Review H1: ExternalPull gửi địa chỉ token dạng chuẩn của HỌ (`wasm1…`, `0.0.x`, …); chỉ đường EVM đọc thành `Address`.
    #[test]
    fn non_evm_token_addresses_decode() {
        let nc: NodeConfig = serde_json::from_value(json!({"evm_chain_number": "cosmos:scaas-1", "finality_mode": "instant",
            "finality_depth": 0, "finality_quorum": 1, "indexed_block": 0, "journal_max_nonce": null,
            "tokens": [{"address": "wasm1g3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqn0lflt", "decimals": 6}]}))
        .unwrap();
        assert_eq!(
            nc.tokens[0].address,
            "wasm1g3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqn0lflt"
        );
        assert!(nc.submittable_tokens().is_empty(), "never an EVM address");
    }

    #[test]
    fn report_omits_absent_fields() {
        let r = Report {
            job_id: 1,
            chain_state: "dead".into(),
            error: Some("x".into()),
            ..Default::default()
        };
        let v = serde_json::to_value(r).unwrap();
        assert!(v.get("tx_hash").is_none());
        assert_eq!(v["error"], "x");
    }
}
