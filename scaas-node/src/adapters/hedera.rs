//! Hedera HSCS qua Hedera JSON-RPC Relay (R63). Contract là Solidity (the token kinds with `IS_HEDERA`), tx là tx Ethereum
//! ký ECDSA từ lane (alias EVM, `m/44'/3030'/0'/0/i`), nên phần lớn đi nhờ `EvmAdapter`. Riêng Hedera:
//!
//! - **R6-1**: không mempool — tx vào đồng thuận trong vài giây hoặc bị từ chối; nonce tương lai có thể tới
//!   đồng thuận trước nonce trước nó (qua node khác) ⇒ `WRONG_NONCE`. Vì vậy Hedera chạy dưới `lane_runner`
//!   (một tx bay mỗi lane, nonce đã commit đọc trước mỗi job), không qua `submit.rs` (pipeline + thay thế).
//! - Receipt đọc thô: receipt của Relay mang `revertReason` (mã Hedera như `WRONG_NONCE`, hoặc dữ liệu revert
//!   ABI); chưa có ở mirror node ⇒ `Unknown` (runner chờ tới hạn payload). Mã Hedera khác
//!   `CONTRACT_REVERT_EXECUTED` = mạng từ chối mà meta-tx KHÔNG chạy ⇒ `Rejected` (job về hàng đợi, review M2);
//!   precheck của Relay từ chối `eth_sendRawTransaction` cũng vậy.
//! - Phí: type-2, `maxFee = eth_gasPrice × 1.2`, priority 0 (giá gas Hedera cố định theo biểu phí — spec §4).
//! - Lane phải là tài khoản Hedera đã tồn tại và có HBAR (review S22): lane số dư 0 ⇒ job về hàng đợi; payload
//!   đã hết hạn thì `dead` trước cả bước kiểm số dư (không xoay vòng mãi trên lane chưa nạp tiền).
//! - Danh sách token lọc event: token ExternalPull đăng ký, lấy từ `node_config` mỗi vòng `index_step` (review H2;
//!   không danh sách tĩnh trong cấu hình node — event của contract lạ không bao giờ gửi ExternalPull).
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::Provider;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

use super::evm::EvmAdapter;
use crate::abi::decode_revert;
use crate::adapter::{
    Built, ChainAdapter, Expiry, Family, Head, Lane, NoOperation, NoReading, Rejected, Signed,
    TxStatus,
};
use crate::chain::{Chain, SimError};
use crate::config::ChainCfg;
use crate::external_pull::Job;
use crate::signer::LocalSigner;
use crate::submit::{now, work_from_job, PolicyRefused, GAP_FILL_GAS};
use crate::typed::Bound;

/// 295 mainnet, 296 testnet, 297 previewnet, 298 localnet (hedera-local-node / solo).
pub const CHAIN_IDS: [u64; 4] = [295, 296, 297, 298];

pub struct HederaAdapter {
    inner: EvmAdapter,
    lane_addrs: Vec<Address>,
    /// `max_gas_per_tx`, the cap of every send of a lane.
    max_gas: u64,
}

impl HederaAdapter {
    pub fn new(cfg: &ChainCfg, chains: Vec<Chain>) -> Result<Self> {
        if cfg.family != "hedera" || !CHAIN_IDS.contains(&cfg.evm_chain_number) {
            bail!(
                "chain {}: Hedera needs family=hedera and evm_chain_number 295..298",
                cfg.chain_key()
            );
        }
        // scaas-rpc T14: the Relay is read through the chain's EvmPool (bounded, its timeout), no provider of its own
        let lane_addrs = chains.iter().map(Chain::address).collect();
        Ok(Self {
            inner: EvmAdapter::new(cfg, chains, Default::default())?,
            lane_addrs,
            max_gas: cfg.max_gas_per_tx,
        })
    }

    /// Từ config: một `Chain` mỗi lane (khoá secp256k1 coin 3030).
    pub fn from_cfg(cfg: &ChainCfg, signers: &[LocalSigner]) -> Result<Self> {
        Self::new(cfg, Chain::connect_lanes(cfg, signers)?)
    }

    /// Lane phải là tài khoản Hedera đã có HBAR (review S22), before any send of the lane.
    async fn funded(&self, lane: usize) -> std::result::Result<(), SimError> {
        let (addr, bal) = self.balance(lane).await?;
        if bal == U256::ZERO {
            return Err(SimError::Transport(format!(
                "lane {addr:#x} is not a funded Hedera account"
            )));
        }
        Ok(())
    }

    /// The lane's address and its balance in weibar.
    async fn balance(&self, lane: usize) -> std::result::Result<(Address, U256), SimError> {
        let addr = *self
            .lane_addrs
            .get(lane)
            .ok_or_else(|| SimError::Transport(format!("no lane {lane}")))?;
        // scaas-rpc T14b (ARCH-POS-0015): the balance fails over like the build's other reads; a balance 0 is transport either way
        let chain = self
            .inner
            .lane(lane)
            .map_err(|e| SimError::Transport(e.to_string()))?;
        let bal = chain
            .read(|p| async move {
                p.get_balance(addr)
                    .await
                    .map_err(|e| SimError::Transport(e.to_string()))
            })
            .await?;
        Ok((addr, bal))
    }
}

/// Receipt thô của Relay → trạng thái. `None` = chưa có (mirror node chưa nhập). Không panic với dữ liệu lạ.
pub fn decode_receipt(rc: &Value) -> Option<TxStatus> {
    if rc.is_null() {
        return None;
    }
    let height = rc
        .get("blockNumber")
        .and_then(Value::as_str)
        .and_then(hex_u64);
    match (
        rc.get("status").and_then(Value::as_str).and_then(hex_u64),
        height,
    ) {
        (Some(1), Some(height)) => Some(TxStatus::Mined {
            height,
            tx_hash: None,
        }),
        (Some(0), _) => Some(TxStatus::Reverted {
            reason: revert_reason(rc.get("revertReason")),
        }),
        _ => None, // receipt dở dang: coi như chưa có
    }
}

/// Mã `ResponseCodeEnum` của Hedera có thể về trong receipt/precheck của một tx Ethereum. Chỉ các chuỗi này được
/// đọc là mã Hedera; dữ liệu revert ABI tình cờ toàn byte `[A-Z0-9_]` vẫn giải như lỗi contract.
pub const HEDERA_STATUS: &[&str] = &[
    "CONTRACT_REVERT_EXECUTED",
    "WRONG_NONCE",
    "INSUFFICIENT_PAYER_BALANCE",
    "INSUFFICIENT_ACCOUNT_BALANCE",
    "INSUFFICIENT_TX_FEE",
    "INSUFFICIENT_GAS",
    "MAX_GAS_LIMIT_EXCEEDED",
    "CONSENSUS_GAS_EXHAUSTED",
    "DUPLICATE_TRANSACTION",
    "TRANSACTION_EXPIRED",
    "INVALID_TRANSACTION_START",
    "INVALID_ETHEREUM_TRANSACTION",
    "INVALID_SIGNATURE",
    "INVALID_ACCOUNT_ID",
    "PAYER_ACCOUNT_NOT_FOUND",
    "BUSY",
    "PLATFORM_TRANSACTION_NOT_CREATED",
    "THROTTLED_AT_CONSENSUS",
    "MAX_CHILD_RECORDS_EXCEEDED",
];

/// Mã Hedera mà meta-tx KHÔNG chạy (lỗi phía relayer: nonce, phí, trùng, nghẽn…) ⇒ dựng lại, không chết job.
/// Chỉ `CONTRACT_REVERT_EXECUTED` là contract đã chạy và từ chối (review M2).
pub fn requeues(reason: &str) -> bool {
    reason != "CONTRACT_REVERT_EXECUTED" && HEDERA_STATUS.contains(&reason)
}

/// `revertReason` của Relay: dữ liệu revert ABI (lỗi của contract) hoặc mã Hedera ASCII hex (`WRONG_NONCE`…).
pub fn revert_reason(v: Option<&Value>) -> String {
    let Some(s) = v.and_then(Value::as_str) else {
        return "execution reverted".into();
    };
    let Ok(bytes) = alloy::hex::decode(s.strip_prefix("0x").unwrap_or(s)) else {
        return s.chars().take(200).collect();
    };
    if bytes.is_empty() {
        return "execution reverted".into();
    }
    match std::str::from_utf8(&bytes) {
        Ok(code) if HEDERA_STATUS.contains(&code) => code.to_string(),
        _ => decode_revert(&bytes),
    }
}

/// Precheck của Relay/consensus node từ chối `eth_sendRawTransaction` (lỗi JSON-RPC có nội dung): tx không vào
/// đồng thuận, gửi lại cùng bytes vô ích ⇒ `Rejected`. Trùng (`DUPLICATE_TRANSACTION`, already known) = chính tx này
/// đã vào ⇒ coi như đã gửi. Lỗi đường truyền ⇒ giữ nguyên (runner gửi lại cùng bytes).
pub fn submit_outcome(r: Result<()>) -> Result<()> {
    let Err(e) = r else { return Ok(()) };
    let Some(resp) = e
        .downcast_ref::<alloy::transports::TransportError>()
        .and_then(|t| t.as_error_resp())
    else {
        return Err(e);
    };
    // the relay's own names for "outcome unknown": its request timed out, or the consensus node's connection dropped, after the
    // bytes went out (`handleSubmissionError`, `rpcMethodDispatcher.ts` of its public source): the same bytes again, as after
    // a transport error. -32603 is also a failure before the send (the relay's own pool): the same bytes again cost nothing
    let msg = resp.message.to_string();
    if [-32010, -32603].contains(&resp.code) || msg.contains("Consensus node error") {
        return Err(e);
    }
    if msg.contains("DUPLICATE_TRANSACTION") || msg.to_ascii_lowercase().contains("already known") {
        return Ok(());
    }
    Err(Rejected(msg).into())
}

/// Spec §4: giá gas Hedera cố định ⇒ `maxFee = gasPrice × 1.2`, priority 0 (số dư lane cần ≈ gasLimit × 1.2 × giá).
pub fn fees(gas_price: u128) -> (u128, u128) {
    (gas_price + gas_price / 5, 0)
}

fn hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

#[async_trait]
impl ChainAdapter for HederaAdapter {
    fn family(&self) -> Family {
        Family::Hedera
    }

    fn chain_key(&self) -> &str {
        self.inner.chain_key()
    }

    fn lanes(&self) -> &[Lane] {
        self.inner.lanes()
    }

    /// R80: meta-tx ⇒ `mtxNonce(from, batch)` (both structs share the lane); job `call` ⇒ không biết.
    async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
        let w = match work_from_job(job, self.inner.fee_recipient) {
            Ok(w) => w,
            Err(e) if e.is::<NoReading>() => return Err(e),
            Err(e) => *e.downcast::<PolicyRefused>().map_err(|_| NoOperation)?.work,
        };
        let many = crate::mark::of_many(&w.data);
        if w.marks().is_empty() {
            return match many {
                true => Ok(None),
                false => Err(NoOperation.into()),
            };
        }
        // scaas-rpc T14b (F3): a verdict rests on endpoint 0 only; any failover answer behind it is unread
        let chain = self.inner.lane(0)?;
        let mark = chain.failover_answers();
        let spent = crate::guard::consumed(chain, &w).await?.is_some();
        if chain.failover_answers() != mark {
            bail!("FAILOVER_ANSWER: mtxNonce read on a failover endpoint (the first endpoint did not answer); read again");
        }
        // a relay fee's nonce unused says nothing of the many orders behind it
        Ok(Some(spent).filter(|spent| *spent || !many))
    }

    /// RC-2: to the lane's own address, no value. The JSON-RPC relay takes it from value 0 and 21,000 gas on (its public source,
    /// v0.80.0 `precheck.ts`; not tested live).
    async fn filler(&self, lane: usize) -> std::result::Result<Option<Built>, SimError> {
        self.funded(lane).await?;
        if self.max_gas < GAP_FILL_GAS {
            return Err(SimError::Transport(format!(
                "max_gas_per_tx {} is under a transfer's {GAP_FILL_GAS}",
                self.max_gas
            )));
        }
        let to = self.lane_addrs[lane];
        Ok(Some(Built {
            job_id: 0,
            body: vec![],
            valid_until: u64::MAX,
            meta: json!({"to": format!("{to:#x}"), "gas": GAP_FILL_GAS}),
        }))
    }

    async fn unread_clock(&self) -> Result<(u64, u64)> {
        let t = self.inner.lane(0)?.head_time().await?;
        Ok((t, crate::adapter::UNREAD_S))
    }

    /// The EVM's pinned read (NODE-LANE-0009, submit-lanes.md#expiry-read). A job without a one-shot mark, or whose bytes sign no
    /// deadline: no record tells how a transaction of ours ended.
    async fn expiry(&self, job: &Job, _lane: usize) -> Result<Expiry> {
        let w = work_from_job(job, self.inner.fee_recipient)?;
        let chain = self.inner.lane(0)?;
        let (spent, past) = crate::guard::spent_past(chain, &w, w.enforced_until).await?;
        let marked = !w.marks().is_empty() && !crate::mark::of_many(&w.data);
        Ok(match (spent, marked, w.enforced_until) {
            (Some(_), ..) => Expiry::Spent,
            (_, true, Some(until)) => Expiry::Unspent(until, past),
            (_, _, until) => Expiry::NoRead(
                until.unwrap_or(Bound::Time(w.valid_until)),
                past,
                None,
                None,
            ),
        })
    }

    fn says_expired(&self, reason: &str) -> bool {
        reason.contains("MetaTxExpired")
    }

    fn unreadable(&self, job: &Job, _lane: usize) -> Option<String> {
        let w = work_from_job(job, self.inner.fee_recipient);
        w.err().map(|e| format!("bad payload: {e:#}"))
    }

    /// A job names its deadline in its envelope, not in `op.valid_until`; 0 for a payload this build cannot read, which is no
    /// deadline: its slot settles it (RC-1).
    fn job_valid_until(&self, job: &Job) -> u64 {
        work_from_job(job, self.inner.fee_recipient).map_or(0, |w| w.envelope_until)
    }

    fn call_key(&self, job: &Job) -> Option<B256> {
        self.inner.call_key(job)
    }

    async fn digest(&self, job: &Job) -> std::result::Result<Option<B256>, SimError> {
        self.inner.digest(job).await
    }

    fn subject(&self, job: &Job) -> Option<(B256, bool)> {
        self.inner.subject(job)
    }

    async fn start_check(&self) -> Result<()> {
        self.inner.start_check().await
    }

    fn refresh_tokens(&self, nc: &crate::external_pull::NodeConfig) {
        self.inner.refresh_tokens(nc)
    }

    fn already_done(&self, job: &Job, reason: &str) -> bool {
        self.inner.already_done(job, reason)
    }

    /// Fable E N-1: the EVM contracts' one classifier, as the `Submitter` (one rule on every chain).
    async fn revert_verdict(&self, job: &Job, reason: String) -> crate::guard::Verdict {
        self.inner.revert_verdict(job, reason).await
    }

    async fn build(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let w = work_from_job(job, self.inner.fee_recipient)
            .map_err(|e| SimError::Revert(format!("bad payload: {e:#}")))?;
        if now() > w.valid_until {
            // judged by `revert_verdict`
            return Err(SimError::Revert(crate::adapter::EXPIRED.into()));
        }
        self.funded(lane).await?;
        self.inner.build(job, lane).await
    }

    async fn sign(&self, built: Built, lane: usize, sequence: u64) -> Result<Signed> {
        let chain = self.inner.lane(lane)?;
        let to: Address = built.meta["to"].as_str().unwrap_or_default().parse()?;
        let gas = built.meta["gas"]
            .as_u64()
            .ok_or_else(|| anyhow!("built tx without gas"))?;
        let fees = fees(self.inner.lane(0)?.pool().first_gas_price().await?);
        let (raw, hash) = chain
            .sign(sequence, to, Bytes::from(built.body), gas, fees)
            .await?;
        Ok(Signed {
            job_id: built.job_id,
            tx_id: format!("{hash:#x}"),
            raw: raw.to_vec(),
            valid_until: built.valid_until,
            sequence,
        })
    }

    async fn submit(&self, signed: &Signed) -> Result<()> {
        submit_outcome(self.inner.submit(signed).await)
    }

    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus> {
        let st: Result<TxStatus> = async {
            // F3: endpoint 0 only (scaas-rpc T14)
            let (pool, id) = (self.inner.lane(0)?.pool(), tx_id.parse()?);
            if let Some(st) = decode_receipt(&pool.first_relay_receipt(id).await?) {
                if let TxStatus::Reverted { reason } = &st {
                    if requeues(reason) {
                        return Err(Rejected(reason.clone()).into());
                    }
                }
                return Ok(st);
            }
            Ok(if pool.first_tx_known(id).await? {
                TxStatus::Pending
            } else {
                TxStatus::Unknown
            })
        }
        .await;
        // scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed raises the failover reads' floor
        if let Ok(TxStatus::Mined { height, .. }) = &st {
            if let Ok(c) = self.inner.lane(0) {
                c.saw_block(*height);
            }
        }
        st
    }

    async fn sequence(&self, lane: usize) -> Result<u64> {
        self.inner.sequence(lane).await
    }

    /// Weibar, as every amount of the relay (NET-HED-0012).
    async fn lane_balance(&self, lane: usize) -> Result<Option<u128>> {
        let read = self.balance(lane).await;
        let (_, bal) = read.map_err(|e| anyhow!("lane balance: {e}"))?;
        Ok(Some(bal.saturating_to()))
    }

    /// A receipt of status `0x0` was billed too, whatever its reason. No receipt is an error: each status this is asked after came
    /// from one, so the endpoint is behind.
    async fn tx_fee(&self, tx_id: &str) -> Result<Option<u128>> {
        let pool = self.inner.lane(0)?.pool();
        let rc = pool.first_relay_receipt(tx_id.parse()?).await?;
        let hex = |k: &str| {
            let v = rc[k].as_str().map(|s| s.trim_start_matches("0x"));
            v.and_then(|s| u128::from_str_radix(s, 16).ok())
                .ok_or_else(|| anyhow!("receipt of {tx_id}: no {k}"))
        };
        let (gas, price) = (hex("gasUsed")?, hex("effectiveGasPrice")?);
        Ok(Some(gas.saturating_mul(price)))
    }

    async fn final_head(&self) -> Result<Option<Head>> {
        self.inner.final_head().await
    }

    async fn block_hash(&self, height: u64) -> Result<String> {
        self.inner.block_hash(height).await
    }

    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>> {
        self.inner.events(from, to, contracts).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy::primitives::B256;
    use alloy::rpc::types::{Block, Log, TransactionReceipt};
    use proptest::prelude::*;

    const RELAY: &str = include_str!("../../tests/vectors/hedera_testnet.json");
    const KAT: &str = include_str!("../../../smartcontracts/evm/test/vectors/hedera_kat.json");

    fn relay() -> Value {
        serde_json::from_str(RELAY).unwrap()
    }

    /// Dữ liệu THẬT của Relay testnet (ghi 2026-10-03) phải đi qua đúng các kiểu alloy mà `EvmAdapter` dùng —
    /// nếu không, `final_head`/`events` im lặng không bao giờ báo gì.
    #[test]
    fn recorded_relay_responses_parse_with_alloy_types() {
        let v = relay();
        let b: Block = serde_json::from_value(v["block"].clone()).expect("block");
        assert_eq!(
            format!("{:#x}", b.header.hash),
            v["block"]["hash"].as_str().unwrap()
        );
        assert_eq!(
            b.header.number,
            hex_u64(v["block"]["number"].as_str().unwrap()).unwrap()
        );
        let rc: TransactionReceipt = serde_json::from_value(v["receipt"].clone()).expect("receipt");
        assert!(rc.status());
        let logs: Vec<Log> = serde_json::from_value(v["logs"].clone()).expect("logs");
        assert!(!logs.is_empty());
        assert!(logs
            .iter()
            .all(|l| l.block_hash.is_some() && l.log_index.is_some()));
    }

    #[test]
    fn recorded_receipt_decodes() {
        let v = relay();
        let h = hex_u64(v["receipt"]["blockNumber"].as_str().unwrap()).unwrap();
        assert_eq!(
            decode_receipt(&v["receipt"]),
            Some(TxStatus::Mined {
                height: h,
                tx_hash: None
            })
        );
        assert_eq!(decode_receipt(&v["receipt_unknown"]["result"]), None);
    }

    #[test]
    fn hedera_revert_reasons() {
        let mut rc = relay()["receipt"].clone();
        rc["status"] = json!("0x0");
        rc["revertReason"] = json!("0x57524f4e475f4e4f4e4345"); // "WRONG_NONCE"
        assert_eq!(
            decode_receipt(&rc),
            Some(TxStatus::Reverted {
                reason: "WRONG_NONCE".into()
            })
        );
        rc["revertReason"] = json!("0x0bdf5a6b"); // MetaTxBadSignature()
        assert_eq!(
            decode_receipt(&rc),
            Some(TxStatus::Reverted {
                reason: "MetaTxBadSignature(MetaTxBadSignature)".into()
            })
        );
        rc.as_object_mut().unwrap().remove("revertReason");
        assert_eq!(
            decode_receipt(&rc),
            Some(TxStatus::Reverted {
                reason: "execution reverted".into()
            })
        );
    }

    /// Low: dữ liệu revert ABI toàn byte `[A-Z0-9_]` (selector `ABCD`) không phải mã Hedera.
    #[test]
    fn only_known_hedera_codes_read_as_status() {
        assert_ne!(revert_reason(Some(&json!("0x41424344"))), "ABCD");
        assert_eq!(
            revert_reason(Some(&json!(format!("0x{}", alloy::hex::encode("BUSY"))))),
            "BUSY"
        );
        assert!(
            requeues("WRONG_NONCE")
                && requeues("INSUFFICIENT_PAYER_BALANCE")
                && requeues("DUPLICATE_TRANSACTION")
        );
        assert!(
            !requeues("CONTRACT_REVERT_EXECUTED")
                && !requeues("MetaTxBadSignature(MetaTxBadSignature)")
        );
    }

    // ---- lane_step over a fake JSON-RPC Relay + fake ExternalPull (Hedera outcomes anvil cannot produce) ----

    use crate::abi::IToken;
    use crate::guard;
    use crate::submit::InflightSet;
    use alloy::sol_types::SolError;
    use axum::extract::{Path, State};
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Net {
        balance: &'static str,
        receipt: Value,
        send_error: Option<Value>,
        /// `eth_call` trả về word này (mô phỏng bỏ qua nó; `mtxNonce` đọc nó).
        mtx_nonce: u64,
        /// The head's own timestamp (0: the clock's), and the lane's jobs in flight at a restart (NODE-LANE-0009).
        head_time: u64,
        inflight: Value,
        /// The source does not declare `relay_poll_sent`.
        undeclared: bool,
        sent: Vec<String>,
        jobs: Vec<Value>,
        reports: Vec<Value>,
        /// `relay_claim` calls.
        claims: u32,
        /// `eth_getBlockByNumber` (Null: block 0 hashed [`genesis`], which derives the pinned word [`uid`]).
        block0: Value,
        /// `eth_getBlockByNumber` answers this JSON-RPC error instead; `block0_reads` counts the asks.
        block0_err: Option<Value>,
        block0_reads: u32,
        /// `eth_getTransactionReceipt` asks (scaas-rpc T14b).
        receipt_reads: u32,
        /// Revert data of an `mtxInvalidateNonces` simulation.
        invalidate_revert: Option<Vec<u8>>,
        /// The lane's committed nonce (`None`: 7).
        count: Option<u64>,
        /// A 0-value self-transfer reaches consensus at once: its receipt is this status, the nonce moves by one (RC-2).
        fill_lands: Option<&'static str>,
        filled: Option<String>,
        /// This many receipt reads answer none first (a receipt behind the nonce).
        receipt_late: u32,
        /// The relay refuses this many transfers with no calldata first.
        fill_refused: u32,
        /// The relay takes a first transfer, which lands just before its resend: "nonce too low", its receipt later still (F-1).
        fill_races: bool,
        /// The gas price above `GAS_PRICE`, by this much after a refused transfer.
        dearer: u128,
        /// The head's time from its second read on is later by this much.
        head_moves: u64,
        head_reads: u32,
        /// `receipt` is there only once a transfer with no calldata was sent: the job's own, seen late.
        receipt_after_fill: bool,
        /// A relay before EIP-1898's `requireCanonical` (v0.79 and older): a state read by block hash is refused.
        no_pinned_reads: bool,
        /// `mtxNonce` answers nothing: an address without code.
        no_nonce: bool,
        /// The answers to the first sends, before `send_error`'s.
        send_errors: std::collections::VecDeque<Value>,
        /// The chain's DEX is [`DEX`].
        dex: bool,
        /// A receipt that is none is this JSON-RPC error, not `null`.
        no_receipt: Option<i64>,
    }
    const DEX: Address = Address::repeat_byte(0xd0);
    type Shared = Arc<Mutex<Net>>;

    /// The fake relay's block 0 hash.
    fn genesis() -> B256 {
        B256::repeat_byte(0x48)
    }

    /// The fake chain's word: derived from [`genesis`] and chain id 296 (NET-ALL-0022).
    fn uid() -> B256 {
        B256::from(scaas_ua::chain_uid(&genesis().0, 296))
    }
    const GAS_PRICE: u128 = 0xca900a7c00; // testnet eth_gasPrice (spec §4)

    async fn fake_relay(
        State(s): State<Shared>,
        axum::Json(b): axum::Json<Value>,
    ) -> axum::Json<Value> {
        let mut n = s.lock().unwrap();
        let id = b["id"].clone();
        let ok = |r: Value| json!({"jsonrpc": "2.0", "id": id, "result": r});
        axum::Json(match b["method"].as_str().unwrap_or_default() {
            // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: chain 296's `eth_chainId`
            "eth_chainId" => ok(json!("0x128")),
            "eth_getBalance" => ok(json!(n.balance)),
            // scaas-rpc T14b: a failover endpoint's head (the pool checks it against the highest seen)
            "eth_blockNumber" => ok(json!("0x10")),
            // the recorded testnet block's gasLimit (tests/vectors/hedera_testnet.json): the gas cap reads `latest`
            "eth_getBlockByNumber" if b["params"][0] == "latest" => {
                ok(json!({"gasLimit": "0x8f0d180"}))
            }
            // a pinned read's head, by number and by its hash
            "eth_getBlockByHash" | "eth_getBlockByNumber" if b["params"][0] != "0x0" => {
                let mut h = serde_json::from_str::<Value>(include_str!(
                    "../../tests/vectors/hedera_testnet.json"
                ))
                .unwrap()["block"]
                    .clone();
                let t = if n.head_time == 0 { now() } else { n.head_time };
                let t = t + if n.head_reads > 0 { n.head_moves } else { 0 };
                n.head_reads += u32::from(b["method"] == "eth_getBlockByHash");
                (h["number"], h["timestamp"]) = (json!("0x10"), json!(format!("{t:#x}")));
                ok(h)
            }
            "eth_getBlockByNumber" => {
                n.block0_reads += 1;
                match n.block0_err.clone() {
                    Some(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
                    // scaas-rpc T13 S16: unset, block 0 derives the pinned word (a fixture correction: a node that serves no
                    // block 0 is refused now, never trusted on the pin alone; NET-ALL-0022)
                    None if n.block0.is_null() => {
                        let mut b = serde_json::from_str::<Value>(include_str!(
                            "../../tests/vectors/hedera_testnet.json"
                        ))
                        .unwrap()["block"]
                            .clone();
                        b["hash"] = json!(format!("{:#x}", genesis()));
                        ok(b)
                    }
                    None => ok(n.block0.clone()),
                }
            }
            "eth_getCode" => ok(json!("0x")),
            "eth_call" if n.no_pinned_reads && b["params"][1].is_object() => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602,
                    "message": "Invalid parameter 'requireCanonical' for BlockHashObject: Unknown parameter"}})
            }
            "eth_call" => {
                let input = b["params"][0]["input"]
                    .as_str()
                    .or(b["params"][0]["data"].as_str())
                    .unwrap_or_default()
                    .to_string();
                if let Some(d) = crate::typed::testkit::domain_answer(
                    &input,
                    b["params"][0]["to"]
                        .as_str()
                        .unwrap_or_default()
                        .parse()
                        .unwrap_or_default(),
                ) {
                    return axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": d}));
                }
                match &n.invalidate_revert {
                    Some(d)
                        if input.starts_with(&format!(
                            "0x{}",
                            alloy::hex::encode(guard::SEL_TOKEN_INVALIDATE_NONCES)
                        )) =>
                    {
                        json!(
                        {"jsonrpc": "2.0", "id": id, "error": {"code": 3, "message": "execution reverted", "data": format!("0x{}", alloy::hex::encode(d))}})
                    }
                    // `chainUid()` answers the chain's word (NET-ALL-0022)
                    _ if input.starts_with(&format!(
                        "0x{}",
                        alloy::hex::encode(
                            <IToken::chainUidCall as alloy::sol_types::SolCall>::SELECTOR
                        )
                    )) =>
                    {
                        ok(json!(format!("{:#x}", uid())))
                    }
                    // `mtxSettle`: every settlement settles
                    _ if input.starts_with(&format!(
                        "0x{}",
                        alloy::hex::encode(guard::SEL_MTX_SETTLE)
                    )) =>
                    {
                        let settled = alloy::sol_types::SolValue::abi_encode(&vec![true]);
                        ok(json!(format!("0x{}", alloy::hex::encode(settled))))
                    }
                    _ if n.no_nonce
                        && input.starts_with(&format!(
                            "0x{}",
                            alloy::hex::encode(<crate::abi::IMtxIds::mtxNonceCall as alloy::sol_types::SolCall>::SELECTOR)
                        )) =>
                    {
                        ok(json!("0x"))
                    }
                    _ => ok(json!(format!("0x{:064x}", n.mtx_nonce))),
                }
            }
            "eth_estimateGas" => ok(json!("0x186a0")),
            "eth_gasPrice" => ok(json!(format!("{:#x}", GAS_PRICE + n.dearer))),
            "eth_getTransactionCount" => ok(json!(format!("{:#x}", n.count.unwrap_or(7)))),
            "eth_sendRawTransaction" => {
                use alloy::consensus::Transaction;
                n.sent.push(b["params"][0].as_str().unwrap().to_string());
                let tx = sent_tx(n.sent.last().unwrap());
                if tx.input().is_empty() {
                    if n.fill_refused > 0 {
                        n.fill_refused -= 1;
                        n.dearer += GAS_PRICE;
                        return axum::Json(json!({"jsonrpc": "2.0", "id": id, "error":
                            {"code": -32009, "message": format!("[Request ID: {}] Gas price below configured minimum", n.dearer)}}));
                    }
                    if n.fill_races && n.filled.is_none() {
                        n.filled = Some(format!("{:#x}", tx.tx_hash()));
                        n.receipt_late = u32::MAX;
                    } else if n.fill_races {
                        (n.count, n.receipt_late) = (Some(tx.nonce() + 1), n.receipt_reads + 12);
                        return axum::Json(json!({"jsonrpc": "2.0", "id": id, "error":
                            {"code": -32000, "message": "nonce too low"}}));
                    } else if n.fill_lands.is_some() {
                        n.filled = Some(format!("{:#x}", tx.tx_hash()));
                        n.count = Some(tx.nonce() + 1);
                    }
                }
                match n.send_errors.pop_front().or(n.send_error.clone()) {
                    Some(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
                    None => ok(json!(format!("0x{}", "11".repeat(32)))),
                }
            }
            "eth_getTransactionReceipt" => {
                n.receipt_reads += 1;
                let found = match (n.fill_lands, &n.filled) {
                    (Some(status), Some(h))
                        if b["params"][0] == h.as_str() && n.receipt_reads > n.receipt_late =>
                    {
                        receipt(status, "")
                    }
                    _ if n.receipt_reads <= n.receipt_late => Value::Null,
                    _ if n.receipt_after_fill && n.sent.is_empty() => Value::Null,
                    _ => n.receipt.clone(),
                };
                match n.no_receipt.filter(|_| found.is_null()) {
                    Some(code) => json!({"jsonrpc": "2.0", "id": id, "error":
                        {"code": code, "message": "Transaction rejected", "data": "WRONG_NONCE"}}),
                    None => ok(found),
                }
            }
            "eth_getTransactionByHash" => ok(Value::Null),
            m => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("unexpected {m}")}})
            }
        })
    }

    async fn external_pull(
        State(s): State<Shared>,
        Path((_m, method)): Path<(String, String)>,
        axum::Json(b): axum::Json<Value>,
    ) -> axum::Json<Value> {
        let mut n = s.lock().unwrap();
        axum::Json(match method.as_str() {
            "relay_poll" => Value::Array(std::mem::take(&mut n.jobs)),
            "relay_claim" => {
                n.claims += 1;
                b["job_ids"].clone()
            }
            "relay_report" => {
                n.reports.push(b);
                json!({"ok": true})
            }
            "node_config" => {
                json!({"evm_chain_number": 296, "finality_mode": "instant", "finality_depth": 0,
                "finality_quorum": 1, "indexed_block": 0, "journal_max_nonce": null, "relay_poll_sent": !n.undeclared,
                "inflight": if n.inflight.is_null() { json!([]) } else { n.inflight.clone() },
                "tokens": [{"address": format!("{:#x}", Address::repeat_byte(0x70)), "decimals": 6}]})
            }
            _ => json!({"error": "unexpected"}),
        })
    }

    /// Một job meta-tx tối thiểu (mô phỏng của Relay giả luôn qua). ua-mtx-merge T14: the transfer is a `ua_metatx` job (an EOA's
    /// `UAMetaTransfer`, ids padded, its 64-byte HIP-632 signature in `auth`), the Hedera `MetaOp` v1 (T18: `hedera_kat_is_ua_meta_transfer`).
    fn job(valid_until: u64) -> Value {
        let z = format!("{:#x}", Address::ZERO);
        json!({"id": 7, "kind": "ua_metatx", "token": format!("{:#x}", Address::repeat_byte(0x70)),
               "auth": {"keyData": "0x", "signature": format!("0x{}", "ab".repeat(64)), "members": []},
               "struct": "transfer",
               "m": {"from": format!("{:#x}", Address::repeat_byte(1).into_word()), "to": format!("{:#x}", Address::repeat_byte(2).into_word()),
                     "value": "1", "entryRef": format!("{:#x}", B256::ZERO), "batch": "1", "nonce": "0",
                     "validUntil": valid_until.to_string(), "mode": 0, "relayer": z, "fee": "0", "feeRecipient": z}})
    }

    /// Chạy MỘT `lane_step` của `HederaAdapter` thật; trả các `chain_state` đã báo và trạng thái mạng giả.
    async fn step(net: Net, valid_until: u64) -> (Vec<String>, Shared) {
        step_with(net, job(valid_until)).await
    }

    /// The adapter on the fake Relay/client: `(adapter, client, network)`. The job's token 0x70… is registered.
    async fn adapter(net: Net) -> (HederaAdapter, crate::external_pull::ExternalPull, Shared) {
        adapter_after(net, &[]).await
    }

    /// [`adapter`] with `first` endpoints before the fake Relay in `rpc_urls` (scaas-rpc T14b: the failover tests).
    async fn adapter_after(
        net: Net,
        first: &[&str],
    ) -> (HederaAdapter, crate::external_pull::ExternalPull, Shared) {
        let (declared, dex) = (!net.undeclared, net.dex);
        let s: Shared = Arc::new(Mutex::new(net));
        let app = axum::Router::new()
            .route("/", post(fake_relay))
            .route("/json/2/{m}/{method}", post(external_pull))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let mut cfg: ChainCfg = toml::from_str(
            "family = \"hedera\"\nevm_chain_number = 296\nrpc_urls = [\"http://x\"]\n",
        )
        .unwrap();
        cfg.rpc_urls = first
            .iter()
            .map(|u| u.to_string())
            .chain([url.clone()])
            .collect();
        // the fake's `chainUid()` answers the word derived from its block 0 (NET-ALL-0022), the pinned chain_uid
        cfg.chain_uid = Some(uid());
        cfg.dex = dex.then_some(DEX);
        let signer = LocalSigner::new(crate::signer::Curve::Secp256k1, &[7u8; 32]).unwrap();
        let a = HederaAdapter::from_cfg(&cfg, &[signer]).unwrap();
        let nc: crate::external_pull::NodeConfig = serde_json::from_value(json!({"evm_chain_number": 296, "finality_mode": "instant",
            "finality_depth": 0, "finality_quorum": 1, "indexed_block": 0, "journal_max_nonce": null,
            "tokens": [{"address": format!("{:#x}", Address::repeat_byte(0x70)), "decimals": 6}]})).unwrap();
        a.refresh_tokens(&nc);
        let oc = crate::config::ExternalPullCfg {
            url,
            database: "t".into(),
            relay_api_key_env: String::new(),
            indexer_api_key_env: String::new(),
        };
        let pull = crate::external_pull::ExternalPull::with_key(&oc, "k".into()).unwrap();
        pull.says_sent
            .store(declared, std::sync::atomic::Ordering::Relaxed);
        (a, pull, s)
    }

    async fn step_with(mut net: Net, job: Value) -> (Vec<String>, Shared) {
        net.jobs = vec![job];
        let (a, o, s) = adapter(net).await;
        let fut = crate::adapter::lane_step(&a, &o, 0, "t#0");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(10), fut)
                .await
                .expect("lane held")
                .unwrap()
        );
        let states = s
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| r["chain_state"].as_str().unwrap().to_string())
            .collect();
        (states, s)
    }

    fn receipt(status: &str, reason: &str) -> Value {
        json!({"status": status, "blockNumber": "0x5", "revertReason": format!("0x{}", alloy::hex::encode(reason))})
    }

    fn sent_tx(raw: &str) -> alloy::consensus::TxEnvelope {
        use alloy::eips::eip2718::Decodable2718;
        let raw = alloy::hex::decode(raw).unwrap();
        alloy::consensus::TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap()
    }

    /// A job in flight at slot 7 when the lane restarts, followed for at most `ms`: whether it ended, the states and reasons
    /// reported, the raw transactions sent.
    async fn recovered(
        payload: Value,
        net: Net,
        ms: u64,
    ) -> (bool, Vec<(String, String)>, Vec<String>) {
        let (a, o, s) = adapter(Net {
            inflight: json!([{"job_id": 7, "nonce": 7, "state": "broadcast",
                "tx_hash": format!("{:#x}", B256::repeat_byte(0x11)), "payload": payload}]),
            ..net
        })
        .await;
        let run = crate::adapter::recover_lane(&a, &o, 0, "t#0");
        let ended = tokio::time::timeout(std::time::Duration::from_millis(ms), run)
            .await
            .is_ok();
        let n = s.lock().unwrap();
        let of = |r: &Value, k: &str| r[k].as_str().unwrap_or_default().to_string();
        let got = n.reports.iter();
        let got = got
            .map(|r| (of(r, "chain_state"), of(r, "error")))
            .collect();
        (ended, got, n.sent.clone())
    }

    /// A payment write: bytes that sign no deadline and whose consumption the node cannot read.
    fn open_job(until: u64) -> Value {
        crate::submit::tests::payment_job(
            Address::repeat_byte(0x5e),
            crate::submit::tests::payment_writes()[0].1.clone(),
            until,
        )
    }

    fn last_error(s: &Shared) -> String {
        s.lock().unwrap().reports.last().unwrap()["error"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    /// [`receipt`] with what it was billed: 16 gas at 10 weibar.
    fn billed(reason: &str) -> Value {
        let mut rc = receipt("0x0", reason);
        (rc["gasUsed"], rc["effectiveGasPrice"]) = (json!("0x10"), json!("0xa"));
        rc
    }

    fn budget(of: u128) -> Mutex<crate::breaker::Breaker> {
        Mutex::new(crate::breaker::Breaker::new(crate::config::BreakerCfg {
            gas_budget_per_hour: Some(of),
            ..Default::default()
        }))
    }

    /// NODE-LANE-0013: a job whose transaction lands, is billed and goes back to the queue is claimed again and again: each of its
    /// transactions reaches the budget, which stops the loop. The job's own outcome is as before. The same transaction is spent once,
    /// and one with no bill in its receipt is counted as unread.
    #[tokio::test]
    async fn hedera_the_requeue_loop_of_a_billed_failure_trips_the_budget() {
        let k = budget(480);
        let (a, o, s) = adapter(Net {
            balance: "0x1",
            receipt: billed("INSUFFICIENT_GAS"),
            ..Default::default()
        })
        .await;
        async fn step(
            (a, o, s): (&HederaAdapter, &crate::external_pull::ExternalPull, &Shared),
            k: &Mutex<crate::breaker::Breaker>,
            (slot, until): (u64, u64),
        ) {
            {
                let mut n = s.lock().unwrap();
                (n.count, n.jobs) = (Some(slot), vec![job(until)]);
            }
            let run = crate::adapter::lane_step_metered(a, o, 0, "t#0", Some(k));
            run.await.unwrap();
        }
        let on = (&a, &o, &s);
        // one deadline for all: the clock may tick between two steps, and the deadline is in the transaction's bytes
        let until = now() + 600;
        let mut steps = 0;
        while k.lock().unwrap().open(now()).is_none() {
            assert!(
                steps < 5,
                "the loop goes on: {} spent",
                k.lock().unwrap().spent()
            );
            step(on, &k, (7 + steps, until)).await;
            steps += 1;
        }
        assert_eq!(
            (steps, k.lock().unwrap().open(now())),
            (3, Some("gas_budget"))
        );
        let states: Vec<String> = s
            .lock()
            .unwrap()
            .reports
            .iter()
            .map(|r| r["chain_state"].to_string())
            .collect();
        assert_eq!(
            states,
            ["\"signed\"", "\"broadcast\"", "\"queued\""].repeat(3)
        );
        // a budget that stays open. The same slot again: the same bytes, so the same transaction
        let k = budget(10_000);
        for _ in 0..2 {
            step(on, &k, (9, until)).await;
            assert_eq!(k.lock().unwrap().spent(), 160, "spent once");
        }
        step(on, &k, (9, until + 1)).await;
        assert_eq!(k.lock().unwrap().spent(), 320, "another transaction");
        // an earlier send of the claimed job, seen failed only now: billed beside the new one
        let k = budget(10_000);
        let earlier: Job = serde_json::from_value(job(until)).unwrap();
        o.sent_before(&earlier, &format!("{:#x}", B256::repeat_byte(0x22)), 3);
        step(on, &k, (9, until)).await;
        assert_eq!(k.lock().unwrap().spent(), 320, "both");
        let k = budget(10_000);
        s.lock().unwrap().receipt = receipt("0x0", "INSUFFICIENT_GAS");
        step(on, &k, (10, until)).await;
        let k = k.lock().unwrap();
        assert_eq!(
            (k.spent(), k.fees_unread()),
            (0, 1),
            "no bill in the receipt"
        );
    }

    /// The same over a restart: the lane's budget starts empty and takes the transaction that landed meanwhile, once.
    #[tokio::test]
    async fn hedera_a_billed_failure_across_a_restart_is_spent_once() {
        let k = budget(1_000);
        let (a, o, s) = adapter(Net {
            receipt: billed("INSUFFICIENT_GAS"),
            inflight: json!([{"job_id": 7, "nonce": 7, "state": "broadcast",
                "tx_hash": format!("{:#x}", B256::repeat_byte(0x11)), "payload": job(now() + 600)}]),
            ..Default::default()
        })
        .await;
        for _ in 0..2 {
            let run = crate::adapter::recover_lane_metered(&a, &o, 0, "t#0", Some(&k));
            run.await.unwrap();
            assert_eq!(k.lock().unwrap().spent(), 160);
        }
        assert_eq!(s.lock().unwrap().reports[0]["chain_state"], "queued");
    }

    /// NET-HED-0012: the fee is `gasUsed` × `effectiveGasPrice`, of a failed receipt too; no receipt or no figure is unread, never 0.
    #[tokio::test]
    async fn hedera_tx_fee_is_the_receipts_or_unread() {
        let id = format!("{:#x}", B256::repeat_byte(0x11));
        let mut unpriced = billed("INSUFFICIENT_GAS");
        unpriced
            .as_object_mut()
            .unwrap()
            .remove("effectiveGasPrice");
        for (rc, fee) in [
            (relay()["receipt"].clone(), Some(0x96e1 * 0xc393e6d000)),
            (billed("INSUFFICIENT_GAS"), Some(160)),
            (unpriced, None),
            (Value::Null, None),
        ] {
            let (a, _, _) = adapter(Net {
                receipt: rc,
                ..Default::default()
            })
            .await;
            assert_eq!(a.tx_fee(&id).await.ok(), fee.map(Some));
        }
    }

    /// ARCH-POS-0015: the lane's balance fails over; with no endpoint left it is an error, so the last balance stands.
    #[tokio::test]
    async fn hedera_lane_balance_is_read_through_the_list() {
        let net = Net {
            balance: "0x64",
            ..Default::default()
        };
        let (a, _, _) = adapter_after(net, &[DOWN]).await;
        assert_eq!(a.lane_balance(0).await.unwrap(), Some(100));
        assert!(a.lane_balance(1).await.is_err(), "no such lane");
        let net = Net {
            balance: "none",
            ..Default::default()
        };
        assert!(adapter(net).await.0.lane_balance(0).await.is_err());
    }

    /// Review M2: WRONG_NONCE (và mọi mã Hedera mà meta-tx không chạy) ⇒ `queued`, không `reverted` vĩnh viễn.
    /// Low (phí): tx gửi đi là type-2 với `maxFee = gasPrice × 1.2`, priority 0.
    #[tokio::test]
    async fn hedera_refusal_without_execution_requeues() {
        let net = Net {
            balance: "0x1",
            receipt: receipt("0x0", "WRONG_NONCE"),
            ..Default::default()
        };
        let (states, s) = step(net, now() + 600).await;
        assert_eq!(states, ["signed", "broadcast", "queued"]);
        assert!(last_error(&s).contains("WRONG_NONCE"));
        use alloy::consensus::{Transaction, TxEnvelope};
        use alloy::eips::eip2718::Decodable2718;
        let raw = alloy::hex::decode(&s.lock().unwrap().sent[0]).unwrap();
        let tx = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        assert_eq!(
            (tx.max_fee_per_gas(), tx.max_priority_fee_per_gas()),
            (GAS_PRICE * 12 / 10, Some(0))
        );
        assert_eq!((tx.nonce(), tx.chain_id()), (7, Some(296)));
    }

    #[tokio::test]
    async fn contract_revert_stays_terminal() {
        let net = Net {
            balance: "0x1",
            receipt: receipt("0x0", "CONTRACT_REVERT_EXECUTED"),
            ..Default::default()
        };
        assert_eq!(
            step(net, now() + 600).await.0,
            ["signed", "broadcast", "reverted"]
        );
    }

    /// R80/H3: revert vì relayer khác đã dùng nonce chủ thể (`mtxNonce` đã qua) ⇒ `consumed`, không `reverted`.
    #[tokio::test]
    async fn revert_after_a_lost_race_is_consumed() {
        let net = Net {
            balance: "0x1",
            receipt: receipt("0x0", "CONTRACT_REVERT_EXECUTED"),
            mtx_nonce: 1,
            ..Default::default()
        };
        assert_eq!(
            step(net, now() + 600).await.0,
            ["signed", "broadcast", "consumed"]
        );
    }

    /// Precheck từ chối khi gửi ⇒ lane nhả ngay, job về hàng đợi; trùng = tx đã vào ⇒ theo dõi tới mined.
    #[tokio::test]
    async fn relay_precheck_rejection_requeues_and_duplicate_counts_as_sent() {
        let err = json!({"code": -32000, "message": "transaction precheck failed: INSUFFICIENT_PAYER_BALANCE"});
        let net = Net {
            balance: "0x1",
            send_error: Some(err),
            ..Default::default()
        };
        let (states, s) = step(net, now() + 600).await;
        assert_eq!(states, ["signed", "queued"]);
        assert!(last_error(&s).contains("INSUFFICIENT_PAYER_BALANCE"));
        let dup = json!({"code": -32000, "message": "DUPLICATE_TRANSACTION"});
        let net = Net {
            balance: "0x1",
            send_error: Some(dup),
            receipt: receipt("0x1", ""),
            ..Default::default()
        };
        assert_eq!(
            step(net, now() + 600).await.0,
            ["signed", "broadcast", "mined"]
        );
    }

    /// Low: lane chưa nạp tiền + payload đã hết hạn ⇒ `dead`, không quay lại hàng đợi mãi.
    #[tokio::test]
    async fn expired_job_on_unfunded_lane_is_dead() {
        let (states, s) = step(
            Net {
                balance: "0x0",
                ..Default::default()
            },
            now() - 10,
        )
        .await;
        assert_eq!(states, ["dead"]);
        assert!(last_error(&s).contains("expired"));
        let (states, _) = step(
            Net {
                balance: "0x0",
                ..Default::default()
            },
            now() + 600,
        )
        .await;
        assert_eq!(states, ["queued"]);
    }

    /// NODE-LANE-0009 on the Hedera lane: a claimed job past its own deadline ends at once: `consumed` on a spent nonce, else
    /// "expired" when the block read is past the deadline its bytes sign and `SEND_WINDOW_CLOSED` when it is not. Nothing is sent.
    #[tokio::test]
    async fn a_hedera_job_expires_on_a_block_past_its_deadline() {
        let t = now() - 600;
        for (head, nonce, state, why) in [
            (t, 0, "dead", guard::SEND_WINDOW_CLOSED),
            (t, 1, "consumed", ""),
            (t + 1, 0, "dead", crate::adapter::EXPIRED),
            (t + 1, 1, "consumed", ""),
        ] {
            let net = Net {
                balance: "0x1",
                mtx_nonce: nonce,
                head_time: head,
                ..Default::default()
            };
            let (states, s) = step(net, t).await;
            assert_eq!(states, [state], "claimed: {}", last_error(&s));
            assert!(last_error(&s).starts_with(why), "{}", last_error(&s));
            assert!(s.lock().unwrap().sent.is_empty());
        }
    }

    /// RC-2 (NODE-LANE-0009): a transaction in flight that never reached consensus. Inside the job's deadline it is only waited for.
    /// Past it the lane sends the 0-value self-transfer at that slot, at the lane's own fee rule, whatever the bytes sign and also on
    /// a relay that refuses a state read by block hash; its receipt, landed or reverted, puts the job back in `queued`, where its
    /// next look ends it, and the lane goes on. A nonce spent by another sender ends it `consumed` with no transfer. Row M3: the same
    /// where the relay answers the receipt of a transaction consensus rejected with -32003; another error is no answer.
    #[tokio::test]
    async fn an_unseen_hedera_transaction_gives_its_slot_to_a_filler() {
        use alloy::consensus::Transaction;
        let t = now() - 600;
        for (name, payload, nonce, lands, no_pinned_reads, want) in [
            ("signed", job(t), 0, "0x1", false, Some("queued")),
            ("filler reverted", job(t), 0, "0x0", false, Some("queued")),
            (
                "no deadline signed",
                open_job(t),
                0,
                "0x1",
                false,
                Some("queued"),
            ),
            ("old relay", job(t), 0, "0x1", true, Some("queued")),
            (
                "receipt behind",
                open_job(t),
                0,
                "0x1",
                false,
                Some("queued"),
            ),
            ("rejected record", job(t), 0, "0x1", false, Some("queued")),
            ("another error", job(t), 0, "0x1", false, None),
            ("spent elsewhere", job(t), 1, "0x1", false, Some("consumed")),
            ("in time", job(now() + 600), 0, "0x1", false, None),
        ] {
            let net = Net {
                balance: "0xde0b6b3a7640000",
                mtx_nonce: nonce,
                fill_lands: Some(lands),
                receipt_late: if name == "receipt behind" { 12 } else { 0 },
                no_receipt: match name {
                    "rejected record" => Some(-32003),
                    "another error" => Some(-32000),
                    _ => None,
                },
                no_pinned_reads,
                ..Default::default()
            };
            let (ended, got, sent) = recovered(payload, net, 5_000).await;
            assert_eq!(ended, want.is_some(), "{name}: {got:?}");
            let states: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
            assert_eq!(states, want.into_iter().collect::<Vec<_>>(), "{name}");
            if want != Some("queued") {
                assert!(sent.is_empty(), "{name}: no transfer");
                continue;
            }
            assert!(got[0].1.contains("gap-filled"), "{name}: {got:?}");
            assert_eq!(sent.len(), 1, "{name}: one transfer");
            let tx = sent_tx(&sent[0]);
            let lane = alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(7));
            let lane = lane.unwrap().address();
            assert_eq!(
                (tx.nonce(), tx.to(), tx.value(), tx.gas_limit()),
                (7, Some(lane), U256::ZERO, 21_000),
                "{name}"
            );
            assert_eq!(tx.max_fee_per_gas(), GAS_PRICE * 12 / 10);
        }
    }

    /// RC-2: a transfer the relay refuses, or a lane without HBAR (the build's own rule), leaves the job `broadcast` under
    /// `GAP_FILL_WAITS`, said once whatever the relay's text (F-2: it names each request), and is tried again; once the relay takes it the job is back in the queue.
    #[tokio::test]
    async fn a_refused_hedera_filler_leaves_the_job_broadcast_by_name() {
        let t = now() - 600;
        for (balance, refused, sends, states) in [
            ("0x1", 2, 3, &["broadcast", "queued"][..]),
            ("0x0", 0, 0, &["broadcast"][..]),
        ] {
            let net = Net {
                balance,
                fill_refused: refused,
                fill_lands: Some("0x1"),
                ..Default::default()
            };
            let (_, got, sent) = recovered(job(t), net, 5_000).await;
            let of: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
            assert_eq!(of, states, "{got:?}");
            assert!(got[0].1.starts_with("GAP_FILL_WAITS"), "{got:?}");
            assert_eq!(sent.len(), sends, "{got:?}");
            if let [first, second, _] = &sent[..] {
                use alloy::consensus::Transaction;
                let fee = |raw: &str| sent_tx(raw).max_fee_per_gas();
                assert_eq!(
                    fee(second),
                    2 * fee(first),
                    "signed anew at the current price"
                );
            }
        }
    }

    /// F-1: a transfer the relay took is not sent again at once. The relay then refuses its resend, since it landed in between. The hash it took is still asked for its
    /// receipt, so a job with no consumption read is back in the queue, never `consumed` "unknown". Row M3: the same where the relay
    /// answers -32003 in place of a receipt.
    #[tokio::test]
    async fn a_refused_resend_keeps_the_hedera_filler_sent_before() {
        let net = |no_receipt| Net {
            balance: "0x1",
            fill_lands: Some("0x1"),
            fill_races: true,
            no_receipt,
            ..Default::default()
        };
        let (_, _, sent) = recovered(open_job(now() - 600), net(None), 2_500).await;
        assert_eq!(sent.len(), 1, "not each round");
        for none in [None, Some(-32003)] {
            let (ended, got, sent) = recovered(open_job(now() - 600), net(none), 15_000).await;
            let last = got.last().expect("a report");
            assert!(ended && last.0 == "queued", "{got:?}");
            assert!(last.1.contains("gap-filled"), "{got:?}");
            assert_eq!(sent.len(), 2, "one resend");
        }
    }

    /// RC-1: a job in flight at a restart whose payload this build cannot read (an upgrade that changed a job shape) has no deadline
    /// the lane knows. Its slot is filled only after its transaction was unseen for ten minutes of the chain's own time (the head
    /// here is an hour behind the node's clock) and while the slot is free; its own receipt settles it at any time, after the fill
    /// too. It is never `dead` and never back in the queue: another relayer may have landed the same call.
    #[tokio::test]
    async fn an_unreadable_hedera_job_in_flight_waits_for_its_slot() {
        let payload = undecodable();
        // the state, then what its reason says
        let unknown = |why| Some(("consumed", why));
        for (name, moves, count, lands, own, want, fills) in [
            ("unseen 9 minutes", 540, 7, Some("0x1"), None, None, 0),
            (
                "unseen 11 minutes",
                660,
                7,
                Some("0x1"),
                None,
                unknown("gap-filled"),
                1,
            ),
            ("the fill unseen", 660, 7, None, None, None, 1),
            (
                "seen after the fill",
                660,
                7,
                None,
                Some(receipt("0x1", "")),
                Some(("mined", "")),
                1,
            ),
            (
                "its slot used",
                660,
                8,
                None,
                None,
                unknown("was not seen"),
                0,
            ),
            (
                "seen at once",
                0,
                7,
                None,
                Some(receipt("0x1", "")),
                Some(("mined", "")),
                0,
            ),
            (
                "ours reverted",
                0,
                7,
                None,
                Some(receipt("0x0", "")),
                unknown("ours reverted"),
                0,
            ),
            (
                "not run",
                0,
                7,
                None,
                Some(receipt("0x0", "WRONG_NONCE")),
                unknown("WRONG_NONCE"),
                0,
            ),
        ] {
            let net = Net {
                balance: "0x1",
                count: Some(count),
                head_time: now() - 3600,
                head_moves: moves,
                fill_lands: lands,
                receipt_after_fill: fills > 0,
                receipt: own.unwrap_or(Value::Null),
                ..Default::default()
            };
            let (ended, got, sent) = recovered(payload.clone(), net, 2_500).await;
            assert_eq!(sent.len(), fills, "{name}: {got:?}");
            match want {
                None => assert!(!ended && got.is_empty(), "{name}: {got:?}"),
                Some((state, why)) => {
                    assert!(
                        ended && got.len() == 1 && got[0].0 == state && got[0].1.contains(why),
                        "{name}: {got:?}"
                    );
                    assert_eq!(
                        state == "consumed",
                        got[0].1.starts_with("unknown"),
                        "{name}: {got:?}"
                    );
                }
            }
        }
    }

    /// A claimed job whose payload cannot be read: `dead` when no transaction of it was recorded; one put back after a send ends
    /// `consumed` as unknown, and so does one of a source that does not declare that its rows say it. Nothing is sent.
    #[tokio::test]
    async fn an_unreadable_hedera_job_sent_before_is_never_dead() {
        for (undeclared, sent, state, why) in [
            (false, Some(true), "consumed", "unknown: its payload"),
            (false, None, "dead", ""),
            (true, Some(false), "dead", ""),
            (true, None, "consumed", "unknown: not known whether"),
        ] {
            let mut j = undecodable();
            if let Some(sent) = sent {
                j["sent"] = json!(sent);
            }
            let net = Net {
                balance: "0x1",
                undeclared,
                ..Default::default()
            };
            let (states, s) = step_with(net, j).await;
            let e = last_error(&s);
            assert_eq!(states, [state], "{undeclared} {sent:?}: {e}");
            assert!(e.starts_with(why) && e.contains("bad payload"), "{e}");
            assert!(s.lock().unwrap().sent.is_empty());
        }
    }

    /// A struct job whose nonce is no number.
    fn undecodable() -> Value {
        json!({"id": 7, "kind": "ua_metatx"})
    }

    /// This family's row of `every_family_ends_a_refused_job_by_what_was_read`. A job says no network: its token has no code here.
    pub(crate) async fn refused_ends() -> Vec<crate::adapter::tests::Ends> {
        let mut later = job(now() + 600);
        later["kind"] = json!("of a later release");
        let mut unread = job(now() + 600);
        unread["m"]["batch"] = json!("of a later release");
        let mut ends = vec![];
        for (j, no_nonce) in [
            (later.clone(), false),
            (undecodable(), false),
            (later.clone(), true),
            (unread, false),
        ] {
            let net = Net {
                balance: "0x1",
                no_nonce,
                ..Default::default()
            };
            let (states, s) = step_with(net, j).await;
            ends.push((states, last_error(&s)));
        }
        ends
    }

    /// NODE-LANE-0009: a payee-fee field, or a kind of a later release, refuses the job, whose subject's nonce is read first.
    #[tokio::test]
    async fn a_refused_hedera_job_ends_by_its_nonce() {
        let refused = [
            ("payee_fee", "1", "PAYEE_FEE_REFUSED"),
            ("kind", "of a later release", "unknown job kind"),
        ];
        let rows = refused.iter().flat_map(|r| {
            [
                (r, false, 1, "consumed", "unknown"),
                (r, false, 0, "dead", ""),
                (r, true, 0, "consumed", "unknown: not known whether"),
            ]
        });
        for ((field, value, refusal), undeclared, nonce, state, why) in rows {
            let mut j = job(now() + 600);
            j[*field] = json!(value);
            let net = Net {
                balance: "0x1",
                mtx_nonce: nonce,
                undeclared,
                ..Default::default()
            };
            let (states, s) = step_with(net, j).await;
            let e = last_error(&s);
            assert_eq!(states, [state], "{undeclared} {nonce}: {e}");
            assert!(e.starts_with(why), "{e}");
            assert_eq!(e.contains(refusal), nonce == 0, "{e}");
            assert!(s.lock().unwrap().sent.is_empty());
        }
    }

    /// submit-lanes.md#sent-before-refused-build on the Hedera lane: a job sent before, past its deadline, is `dead` only on a block
    /// past the deadline its bytes sign, and held until then; one with no subject nonce to read is `consumed` as unknown. Control:
    /// never sent, `a_hedera_job_expires_on_a_block_past_its_deadline` and `an_expired_hedera_job_waits_on_a_relay_without_pinned_reads`.
    #[tokio::test]
    async fn a_sent_hedera_job_ends_only_on_a_block_past_its_deadline() {
        let t = now() - 600;
        for (payload, head, nonce, state, why) in [
            (job(t), t, 0, "queued", guard::EXPIRY_NOT_PAST),
            (job(t), t, 1, "consumed", ""),
            (job(t), t + 1, 0, "dead", crate::adapter::EXPIRED),
            (open_job(t), t + 1, 0, "consumed", "unknown: "),
        ] {
            for undeclared in [false, true] {
                let mut j = payload.clone();
                if !undeclared {
                    j["sent"] = json!(true);
                }
                let net = Net {
                    balance: "0x1",
                    mtx_nonce: nonce,
                    head_time: head,
                    undeclared,
                    ..Default::default()
                };
                let (states, s) = step_with(net, j).await;
                let e = last_error(&s);
                assert_eq!(states, [state], "{undeclared}: {e}");
                let why = match undeclared && why.starts_with("unknown") {
                    true => "unknown: not known whether",
                    false => why,
                };
                assert!(e.starts_with(why), "{undeclared}: {e}");
                assert!(s.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// Row N3, submit-lanes.md#expiry-hold: a token without code answers no reading of a nonce, before and past the deadline: the
    /// job is `consumed` as unknown, never sent or not, and never held. Controls: a nonce read unused is `dead`; a relay that does not
    /// serve the read holds it (`an_expired_hedera_job_waits_on_a_relay_without_pinned_reads`).
    #[tokio::test]
    async fn a_hedera_token_without_code_holds_no_lane() {
        for (until, refusal) in [
            (now() + 600, "TOKEN_NOT_SERVED"),
            (now() - 600, crate::adapter::EXPIRED),
        ] {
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
            ] {
                let mut j = job(until);
                j["token"] = json!(format!("{:#x}", Address::repeat_byte(0x71)));
                if let Some(sent) = sent {
                    j["sent"] = json!(sent);
                }
                let net = Net {
                    balance: "0x1",
                    no_nonce,
                    undeclared,
                    ..Default::default()
                };
                let (states, s) = step_with(net, j).await;
                let e = last_error(&s);
                assert_eq!(states, [state], "{refusal} {undeclared} {sent:?}: {e}");
                assert!(e.starts_with(why) && e.ends_with(ends), "{refusal}: {e}");
                assert!(s.lock().unwrap().sent.is_empty());
            }
        }
    }

    /// Row N1 on the Hedera lane: a fill (`mtxSettle`: the orders sign no nonce) whose send the relay timed out on may have run, and its
    /// resend's refusal proves nothing: one transaction is signed for it, and it ends `consumed` with that hash. Control: a first
    /// send refused at the relay's precheck never went out, so the fill is sent again.
    #[tokio::test]
    async fn a_hedera_fill_is_sent_once() {
        let settle = crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] };
        let settle =
            crate::submit::tests::call_job(7, DEX, alloy::sol_types::SolCall::abi_encode(&settle));
        let answer = |code: i64, m: &str| json!({"code": code, "message": m});
        let late = answer(-32000, "nonce too low");
        for (name, answers, first, last) in [
            (
                "timed out",
                vec![
                    answer(-32010, "Request timeout. Please try again."),
                    late.clone(),
                ],
                2,
                "consumed",
            ),
            (
                "unknown to the relay",
                vec![
                    answer(-32603, "Error invoking RPC: connection dropped"),
                    late.clone(),
                ],
                2,
                "consumed",
            ),
            (
                "unknown to the consensus node",
                vec![
                    answer(-32000, "Consensus node error: UNKNOWN (21): dropped"),
                    late,
                ],
                2,
                "consumed",
            ),
            (
                "refused",
                vec![answer(-32000, "INSUFFICIENT_PAYER_BALANCE")],
                1,
                "mined",
            ),
        ] {
            let net = Net {
                balance: "0x1",
                dex: true,
                jobs: vec![settle.clone()],
                receipt: match last {
                    "mined" => receipt("0x1", ""),
                    _ => Value::Null,
                },
                // the refused transaction has none
                receipt_late: u32::from(last == "mined"),
                send_errors: answers.into(),
                ..Default::default()
            };
            let (a, o, s) = adapter(net).await;
            for _ in 0..2 {
                let step = crate::adapter::lane_step(&a, &o, 0, "t#0");
                let step = tokio::time::timeout(std::time::Duration::from_secs(15), step).await;
                step.expect("lane held").unwrap();
                s.lock().unwrap().jobs = vec![settle.clone()];
            }
            let n = s.lock().unwrap();
            let state = |r: &Value| r["chain_state"].as_str().unwrap().to_string();
            let states: Vec<_> = n.reports.iter().map(state).collect();
            assert_eq!(states[..2], ["signed", "queued"], "{name}: {states:?}");
            let end = n.reports.last().unwrap();
            assert_eq!(end["chain_state"], last, "{name}: {end}");
            let again = usize::from(last == "mined");
            assert_eq!(n.sent.len(), first + again, "{name}: {states:?}");
            if last == "consumed" {
                assert_eq!(n.sent[0], n.sent[1], "{name}: the same bytes");
                let hash = format!("{:#x}", sent_tx(&n.sent[0]).tx_hash());
                let e = end["error"].as_str().unwrap();
                assert!(
                    e.starts_with("unknown: ") && e.contains(&hash),
                    "{name}: {e}"
                );
            }
        }
    }

    /// RC-5 and RC-3 on the Hedera lane: a slot is used only when the committed nonce is above it (an endpoint that answers a lower
    /// one is behind: nothing is concluded and nothing is sent), and only when seen on two rounds with the transaction still not
    /// seen. Then the subject's nonce decides: spent `consumed`, unspent back in the queue; a job with no such read, or a
    /// payload the node cannot read, may have landed: `consumed` "unknown", never `dead`.
    #[tokio::test]
    async fn a_used_hedera_slot_is_judged_by_the_subject_nonce() {
        let unreadable = undecodable();
        for until in [now() - 600, now() + 600] {
            for (name, payload, count, nonce, want) in [
                ("behind", job(until), 6, 0, None),
                ("unspent", job(until), 8, 0, Some("queued")),
                ("spent", job(until), 8, 1, Some("consumed")),
                ("no read", open_job(until), 8, 0, Some("consumed")),
                ("unreadable", unreadable.clone(), 8, 0, Some("consumed")),
                ("late receipt", job(until), 8, 0, Some("mined")),
            ] {
                let net = Net {
                    balance: "0x1",
                    mtx_nonce: nonce,
                    count: Some(count),
                    receipt: match name {
                        "late receipt" => receipt("0x1", ""),
                        _ => Value::Null,
                    },
                    receipt_late: 2,
                    ..Default::default()
                };
                let (_, got, sent) = recovered(payload, net, 1_500).await;
                let states: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
                assert_eq!(
                    states,
                    want.into_iter().collect::<Vec<_>>(),
                    "{name}: {got:?}"
                );
                assert!(sent.is_empty(), "{name}: the slot is not free");
                if want == Some("consumed") {
                    assert!(got[0].1.starts_with("unknown"), "{name}: {got:?}");
                }
            }
        }
    }

    /// A relay that refuses a state read by block hash (hiero-json-rpc-relay v0.79 and older): a claimed job past its deadline waits
    /// as `EXPIRY_UNREAD`, never `dead`; one whose bytes sign no deadline needs no such read and ends.
    #[tokio::test]
    async fn an_expired_hedera_job_waits_on_a_relay_without_pinned_reads() {
        let t = now() - 600;
        for (j, state, why) in [
            (job(t), "queued", guard::EXPIRY_UNREAD),
            (open_job(t), "dead", guard::SEND_WINDOW_CLOSED),
        ] {
            let net = Net {
                balance: "0x1",
                head_time: t + 1,
                no_pinned_reads: true,
                ..Default::default()
            };
            let (states, s) = step_with(net, j).await;
            assert_eq!(states, [state]);
            assert!(last_error(&s).starts_with(why), "{}", last_error(&s));
        }
    }

    /// Review round 3 fix check R3-1 / R3-2 (NODE-LANE-0023's payment writes, one rule on every runner): on the Hedera lane
    /// a refusal the node writes itself keeps its verdict. Each payment write past its deadline is `dead`
    /// `SEND_WINDOW_CLOSED`; one the guard refuses (no `ua_registries` here: `CALL_TARGET_REFUSED`) is `dead`; nothing is sent.
    #[tokio::test]
    async fn the_hedera_lane_ends_payment_writes_the_node_refuses() {
        let reg = Address::repeat_byte(0x5e);
        for (name, data) in crate::submit::tests::payment_writes() {
            for (until, why) in [
                (now() - 10, "SEND_WINDOW_CLOSED"),
                (now() + 600, "CALL_TARGET_REFUSED"),
            ] {
                let j = crate::submit::tests::payment_job(reg, data.clone(), until);
                let (states, s) = step_with(
                    Net {
                        balance: "0x1",
                        ..Default::default()
                    },
                    j,
                )
                .await;
                assert_eq!(states, ["dead"], "{name} {why}: {}", last_error(&s));
                assert!(last_error(&s).contains(why), "{name}: {}", last_error(&s));
                assert!(
                    s.lock().unwrap().sent.is_empty(),
                    "{name} {why}: zero sends"
                );
            }
        }
    }

    /// T17: the Hedera lane runs the EVM job rules (`work_from_job` + the guard): one job-kind rule, and a job of
    /// another kind is dead before any chain read.
    #[tokio::test]
    async fn the_hedera_lane_keeps_the_job_kind_rule() {
        let mut j = job(now() + 300);
        j["kind"] = json!("signed_op");
        let (states, s) = step_with(
            Net {
                balance: "0x1",
                ..Default::default()
            },
            j,
        )
        .await;
        assert_eq!(states, ["dead"]);
        assert!(
            last_error(&s).contains("unknown job kind"),
            "{}",
            last_error(&s)
        );
    }

    /// G2 on the one EVM-style family of the generic runner: an op whose bytes fly under another claimed `contract` has another
    /// digest and the same `call_key`, so the Hedera adapter skips it before the claim. With the set free it is claimed (the
    /// control). Bounded: past the claim the job would follow a transaction the fake never finishes.
    #[tokio::test]
    async fn the_hedera_lane_skips_bytes_already_in_flight() {
        let bound = std::time::Duration::from_secs(2);
        let z = format!("{:#x}", Address::ZERO);
        let ua = |contract: &str| {
            json!({"id": 9, "kind": "ua_metatx", "op": {"entry": "mtxBurn", "contract": contract,
            "token": format!("{:#x}", Address::repeat_byte(0x70)), "args": {"amount": "5"},
            "envelope": {"from": format!("{:#x}", B256::repeat_byte(0xaa)), "batch": "9", "nonce": "0", "validUntil": "4000000000",
                "mode": 0, "relayer": z, "fee": "0", "feeRecipient": z},
            "auth": {"keyData": "0x", "signature": format!("0x{}", "22".repeat(96)), "members": []}}})
        };
        let net = |j: Value| Net {
            balance: "0x1",
            jobs: vec![j],
            ..Default::default()
        };
        let (a, o, s) = adapter(net(ua("pqz"))).await;
        let job: Job = serde_json::from_value(ua("pqz")).unwrap();
        let key = work_from_job(&serde_json::from_value(ua("token")).unwrap(), None)
            .unwrap()
            .call_key();
        assert_eq!(
            a.call_key(&job),
            Some(key),
            "the claim moves the digest, not the bytes"
        );
        let held = InflightSet::default();
        let _flying = held.try_acquire_op(B256::repeat_byte(0x71), key).unwrap();
        tokio::time::timeout(
            bound,
            crate::adapter::step_once(&a, &o, 0, "n#0", None, &held),
        )
        .await
        .expect("nothing to wait on")
        .unwrap();
        {
            let n = s.lock().unwrap();
            assert_eq!(
                (n.claims, n.reports.len()),
                (0, 0),
                "skipped before the claim"
            );
        }
        let (a, o, s) = adapter(net(ua("pqz"))).await;
        let _ = tokio::time::timeout(
            bound,
            crate::adapter::step_once(&a, &o, 0, "n#0", None, &InflightSet::default()),
        )
        .await;
        assert_eq!(s.lock().unwrap().claims, 1, "the control");
    }

    /// Review T4 I2: the Hedera lane path keeps N6 (an invalidation already in force is done, never dead), N2 (a lane
    /// whose RPC block 0 does not derive the pinned chain_uid never starts) and I1 (only registered tokens).
    #[tokio::test]
    async fn the_hedera_lane_keeps_n6_n2_and_registration() {
        let inv = |token: Address| {
            json!({"id": 8, "kind": "ua_metatx", "op": {"entry": "mtxInvalidateNonces", "contract": "token",
            "token": format!("{token:#x}"), "args": {"from": format!("{:#x}", Address::repeat_byte(1).into_word()), "batch": "1", "minNonce": "9"},
            "auth": {"keyData": "0x", "signature": format!("0x{}", "ab".repeat(64)), "members": []}, "validUntil": (now() + 300).to_string()}})
        };
        let already = IToken::MinNonceNotIncreasing {
            current: U256::from(9),
            requested: U256::from(9),
        }
        .abi_encode();
        let net = || Net {
            balance: "0x1",
            invalidate_revert: Some(already.clone()),
            ..Default::default()
        };
        let (states, s) = step_with(net(), inv(Address::repeat_byte(0x70))).await;
        assert_eq!(
            (states, last_error(&s)),
            (
                vec!["consumed".to_string()],
                "already_invalidated".to_string()
            )
        );
        let (states, s) = step_with(net(), inv(Address::repeat_byte(0x71))).await;
        assert_eq!(states, ["dead"]);
        assert!(
            last_error(&s).contains("TOKEN_NOT_SERVED"),
            "{}",
            last_error(&s)
        );
        // N2: the recorded testnet block 0 does not derive the pinned word: the lane never takes a job (and its task, so the
        // node, keeps running: review P5 m1)
        let block: Value =
            serde_json::from_str::<Value>(include_str!("../../tests/vectors/hedera_testnet.json"))
                .unwrap()["block"]
                .clone();
        let (a, o, s) = adapter(Net {
            balance: "0x1",
            block0: block,
            jobs: vec![job(now() + 300)],
            ..Default::default()
        })
        .await;
        assert!(a.start_check().await.is_err());
        let run = crate::adapter::lane_runner(
            Arc::new(a),
            o,
            0,
            "t#0".into(),
            std::time::Duration::from_millis(10),
            Arc::new(Mutex::new(crate::breaker::Breaker::new(Default::default()))),
            Default::default(),
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1500), run)
                .await
                .is_err(),
            "the lane task keeps running"
        );
        assert_eq!(
            s.lock().unwrap().jobs.len(),
            1,
            "a lane on the wrong chain takes no job"
        );
        let (a, _, _) = adapter(Net {
            balance: "0x1",
            ..Default::default()
        })
        .await;
        a.start_check().await.expect("block 0 derives the pin");
    }

    /// Review P5 m1: with a pinned chain_uid, an RPC that errors on block 0 keeps the lane stopped, never the node: the
    /// lane asks again with backoff and starts once block 0 reads (here block 0 derives the pin).
    #[tokio::test]
    async fn a_block_zero_rpc_error_keeps_the_lane_stopped_and_retries() {
        let err = json!({"code": -32603, "message": "block 0 unavailable"});
        let (a, o, s) = adapter(Net {
            balance: "0x1",
            block0_err: Some(err),
            jobs: vec![job(now() + 300)],
            ..Default::default()
        })
        .await;
        let run = tokio::spawn(crate::adapter::lane_runner(
            Arc::new(a),
            o,
            0,
            "t#0".into(),
            std::time::Duration::from_millis(10),
            Arc::new(Mutex::new(crate::breaker::Breaker::new(Default::default()))),
            Default::default(),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        {
            let mut n = s.lock().unwrap();
            assert_eq!(
                (n.jobs.len(), n.block0_reads),
                (1, 2),
                "stopped, asked again after 1 s"
            );
            n.block0_err = None;
        }
        for _ in 0..50 {
            if s.lock().unwrap().jobs.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            s.lock().unwrap().jobs.is_empty(),
            "the lane started once block 0 read"
        );
        assert!(!run.is_finished());
        run.abort();
    }

    /// The Hedera vector (`HederaKat.t.sol` + `gen_hedera_kat.py`, regenerated by T8): `MetaOp` v1 is the token's
    /// `UAMetaTransfer` (R42), its type hash, struct hash and salted digest of an `IS_HEDERA` token, a real ed25519 signature of
    /// the account 0.0.1234567 over those 32 bytes (what HIP-632 checks), `from` its long-zero address zero-padded to 32 bytes.
    #[test]
    fn hedera_kat_is_ua_meta_transfer() {
        use crate::abi::UAMetaTransfer;
        use crate::metatx::{Domain, UaMtx};
        use alloy::sol_types::SolStruct;
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let k: Value = serde_json::from_str(KAT).unwrap();
        let s = |f: &str| k[f].as_str().unwrap().to_string();
        let wire = json!({"from": s("from"), "to": s("to"), "value": s("value"), "entryRef": s("entry_ref"),
            "batch": s("batch"), "nonce": s("nonce"), "validUntil": s("valid_until"), "mode": s("mode").parse::<u32>().unwrap(),
            "relayer": s("relayer"), "fee": s("fee"), "feeRecipient": s("fee_recipient")});
        let m = UaMtx::from_wire(Some("transfer"), &wire).unwrap();
        assert_eq!(
            s("type_hash").parse::<B256>().unwrap(),
            alloy::primitives::keccak256(UAMetaTransfer::eip712_encode_type().as_bytes())
        );
        assert_eq!(
            m.struct_hash(),
            s("struct_hash").parse::<B256>().unwrap(),
            "the unbound 0xFEE fee recipient hashed as 0"
        );
        let d = Domain {
            name: "SCaaS MetaToken".into(),
            version: "1".into(),
            chain_id: s("chain_id").parse().unwrap(),
            verifying_contract: s("verifying_contract").parse().unwrap(),
            salt: s("salt").parse().unwrap(),
        };
        let dg = m.digest(&d);
        assert_eq!(dg, s("digest").parse::<B256>().unwrap());
        let pk: [u8; 32] = alloy::hex::decode(&s("ed25519_public_key")[2..])
            .unwrap()
            .try_into()
            .unwrap();
        let sig: [u8; 64] = alloy::hex::decode(&s("ed25519_signature")[2..])
            .unwrap()
            .try_into()
            .unwrap();
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        vk.verify(dg.as_slice(), &Signature::from_bytes(&sig))
            .expect("ed25519 over the digest");
        // Hedera account 0.0.1234567 (ED25519) ⇒ its long-zero address, zero-padded: a native id (R42)
        assert_eq!(
            m.from(),
            Address::left_padding_from(&1_234_567u64.to_be_bytes()).into_word()
        );
        assert_eq!(
            crate::metatx::native(&m.from()),
            crate::addresses::canonical("hedera", &s("hedera_account"), None, None)
                .unwrap()
                .parse()
                .ok()
        );
    }

    /// Review H1/M1: a Hedera chain from `node.toml` (EVM-style: `evm_chain_number`, no `network`, finality
    /// `instant`) starts, keys as ExternalPull does (`hedera:<chainId>`) and runs on `HederaAdapter` under the lane
    /// runner — never the pipelined EVM submitter.
    #[test]
    fn config_routes_hedera_through_the_adapter() {
        let raw = "[external_pull]\nurl = \"http://o\"\ndatabase = \"d\"\nrelay_api_key_env = \"R\"\nindexer_api_key_env = \"I\"\n\
            [store]\nurl = \"sqlite:///var/lib/scaas/node.db\"\n\
            [[chains]]\nfamily = \"hedera\"\nevm_chain_number = 296\nrpc_urls = [\"http://127.0.0.1:1\"]\n\
            signer_key_env = \"SCAAS_TEST_HEDERA_KEY\"\n\
            finality = { mode = \"instant\" }\n";
        std::env::set_var("SCAAS_TEST_HEDERA_KEY", format!("0x{}", "07".repeat(32)));
        let c: crate::config::Config = toml::from_str(raw).unwrap();
        c.validate().unwrap();
        let cc = &c.chains[0];
        assert!(
            cc.uses_adapter(),
            "hedera must not take the EVM submit.rs path"
        );
        assert_eq!(cc.chain_key(), "hedera:296");
        let mut with_net = cc.clone();
        with_net.network = Some("testnet".into());
        assert_eq!(
            with_net.chain_key(),
            "hedera:296",
            "ExternalPull keys Hedera by chain id"
        );
        let a = crate::adapters::build(cc, &c.lane_signers(cc).unwrap()).unwrap();
        assert_eq!((a.family(), a.chain_key()), (Family::Hedera, "hedera:296"));
        let evm: crate::config::ChainCfg = toml::from_str(
            "evm_chain_number = 1\nrpc_urls = [\"http://a\"]\nfinality = { mode = \"instant\" }\n",
        )
        .unwrap();
        assert!(!evm.uses_adapter());
        let mut bad = c.clone();
        bad.chains[0] = evm;
        bad.chains[0].signer_key_env = cc.signer_key_env.clone();
        assert!(bad.validate().is_err(), "instant is Hedera-only");
    }

    #[test]
    fn refuses_non_hedera_chain_ids() {
        let cfg: ChainCfg = toml::from_str(
            "family = \"hedera\"\nevm_chain_number = 1\nrpc_urls = [\"http://127.0.0.1:7546\"]\n",
        )
        .unwrap();
        let s =
            crate::signer::LocalSigner::new(crate::signer::Curve::Secp256k1, &[7u8; 32]).unwrap();
        assert!(HederaAdapter::from_cfg(&cfg, &[s]).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

        #[test]
        fn receipt_decoder_never_panics(status in ".{0,12}", block in ".{0,20}", reason in ".{0,90}",
                                         hexreason in "0x[0-9a-fA-F]{0,200}") {
            let _ = decode_receipt(&json!({"status": status, "blockNumber": block, "revertReason": reason}));
            let _ = decode_receipt(&json!({"status": "0x0", "revertReason": hexreason}));
            let _ = decode_receipt(&json!({"status": 1, "blockNumber": null}));
            let _ = decode_receipt(&json!([status]));
        }

        #[test]
        fn mined_only_with_status_one_and_a_height(n in any::<u64>()) {
            let rc = json!({"status": "0x1", "blockNumber": format!("0x{n:x}")});
            prop_assert_eq!(decode_receipt(&rc), Some(TxStatus::Mined { height: n, tx_hash: None }));
            let rc = json!({"status": "0x2", "blockNumber": format!("0x{n:x}")});
            prop_assert_eq!(decode_receipt(&rc), None);
        }
    }

    // ---- scaas-rpc T14b: ARCH-POS-0015 failover, the first-endpoint carve-out first (F3) ----

    const DOWN: &str = "http://127.0.0.1:9";

    /// F3: a status is endpoint 0's only: with it down, an unread status (asked again), and the Relay behind it counts zero
    /// receipt asks; a lagging endpoint 1's "unknown" is never read, so the job is never `dead` on it. Control: endpoint 0 up.
    #[tokio::test]
    async fn hedera_tx_status_never_fails_over() {
        let tx = format!("{:#x}", B256::repeat_byte(0x11));
        let (a, _, s) = adapter_after(
            Net {
                balance: "0x1",
                ..Default::default()
            },
            &[DOWN],
        )
        .await;
        assert!(
            a.tx_status(&tx).await.is_err(),
            "unread, never Unknown from endpoint 1"
        );
        assert_eq!(
            s.lock().unwrap().receipt_reads,
            0,
            "endpoint 1 is never asked"
        );
        let (a, _, s) = adapter(Net {
            balance: "0x1",
            ..Default::default()
        })
        .await;
        assert_eq!(
            a.tx_status(&tx).await.unwrap(),
            TxStatus::Unknown,
            "control"
        );
        assert_eq!(s.lock().unwrap().receipt_reads, 1);
    }

    /// F3: `op_consumed` rests on endpoint 0 only: a "spent" answered by a failover endpoint is no verdict (unread). Control:
    /// the same answer from endpoint 0 is `Some(true)`.
    #[tokio::test]
    async fn hedera_op_consumed_never_rests_on_a_failover_answer() {
        let job: Job = serde_json::from_value(job(now() + 600)).unwrap();
        let (a, _, _) = adapter_after(
            Net {
                balance: "0x1",
                mtx_nonce: 1,
                ..Default::default()
            },
            &[DOWN],
        )
        .await;
        let e = a.op_consumed(&job).await.unwrap_err().to_string();
        assert!(e.contains("FAILOVER_ANSWER"), "{e}");
        let (a, _, _) = adapter(Net {
            balance: "0x1",
            mtx_nonce: 1,
            ..Default::default()
        })
        .await;
        assert_eq!(a.op_consumed(&job).await.unwrap(), Some(true), "control");
    }

    /// A job without an envelope answers by its own mark, here the account's owner nonce, at both reads; a call that names none is no
    /// operation, and an operator's job of many orders has no reading.
    #[tokio::test]
    async fn a_hedera_job_answers_by_its_own_mark() {
        let until = (now() + 600).to_string();
        let at = format!("{:#x}", Address::repeat_byte(0x70));
        let z = format!("{:#x}", B256::ZERO);
        let owner = json!({"id": 7, "kind": "call", "op": {"entry": "mtxExecuteAsOwner", "contract": "account", "token": at,
            "validUntil": until, "args": {"data": "0x", "nonce": "0", "validUntil": until, "sig": format!("0x{}", "11".repeat(65))}}});
        let deploy = json!({"id": 7, "kind": "call", "op": {"entry": "deploy", "token": at, "validUntil": until,
            "args": {"firstKey": {"kind": 0, "x": z, "y": z, "rpIdHash": z, "originHash": z},
                "guardian": format!("{:#x}", Address::ZERO)}}});
        let settle = crate::abi::ISCaaSDex::mtxSettleCall { s: vec![] };
        let settle = alloy::sol_types::SolCall::abi_encode(&settle);
        let many = crate::submit::tests::call_job(7, DEX, settle);
        let mut behind_fee = crate::submit::tests::relay_job();
        behind_fee["op"]["call"] = many["op"].clone();
        for (j, nonce, want) in [
            (&behind_fee, 1, Some(true)),
            (&behind_fee, 0, None),
            (&owner, 1, Some(true)),
            (&owner, 0, Some(false)),
            (&deploy, 1, None),
            (&many, 1, None),
        ] {
            let (a, _, _) = adapter(Net {
                balance: "0x1",
                mtx_nonce: nonce,
                ..Default::default()
            })
            .await;
            let harmless = j == &deploy;
            let j: Job = serde_json::from_value(j.clone()).unwrap();
            let read = a.op_consumed(&j).await;
            let none = read.as_ref().is_err_and(|e| e.is::<NoOperation>());
            assert_eq!(none, harmless);
            assert_eq!(read.ok().flatten(), want);
            let read = a.expiry(&j, 0).await.unwrap();
            assert_eq!(matches!(read, Expiry::Spent), want == Some(true));
            assert_eq!(matches!(read, Expiry::Unspent(..)), want == Some(false));
        }
    }

    /// An entry of another release is an operation whose nonce this build cannot find: no reading, so `consumed` as unknown.
    #[tokio::test]
    async fn a_hedera_entry_of_another_release_is_no_reading() {
        let mut j = open_job(now() + 600);
        j["op"]["entry"] = json!("ofALaterRelease");
        let net = Net {
            balance: "0x1",
            ..Default::default()
        };
        let (states, s) = step_with(net, j).await;
        let e = last_error(&s);
        assert_eq!(states, ["consumed"], "{e}");
        assert!(
            e.starts_with("unknown: ") && e.contains("UNKNOWN_ENTRY"),
            "{e}"
        );
        assert!(e.ends_with("; not sent by this node"), "{e}");
    }

    /// F3: the lane sequence is endpoint 0's only. Control: endpoint 0 up answers 7.
    #[tokio::test]
    async fn hedera_the_lane_sequence_never_fails_over() {
        let (a, _, _) = adapter_after(
            Net {
                balance: "0x1",
                ..Default::default()
            },
            &[DOWN],
        )
        .await;
        assert!(a.sequence(0).await.is_err());
        let (a, _, _) = adapter(Net {
            balance: "0x1",
            ..Default::default()
        })
        .await;
        assert_eq!(a.sequence(0).await.unwrap(), 7, "control");
    }

    /// ARCH-POS-0015: `build`'s reads (the lane balance, the simulation and views) fail over: endpoint 0 down, the Relay behind it
    /// answers and the job is built. Control: a lane of balance 0 there is still refused as unfunded (transport, requeued).
    #[tokio::test]
    async fn hedera_build_reads_fail_over_when_the_first_endpoint_is_down() {
        let job: Job = serde_json::from_value(job(now() + 600)).unwrap();
        let (a, _, _) = adapter_after(
            Net {
                balance: "0x1",
                ..Default::default()
            },
            &[DOWN],
        )
        .await;
        assert!(a.build(&job, 0).await.is_ok());
        let (a, _, _) = adapter_after(
            Net {
                balance: "0x0",
                ..Default::default()
            },
            &[DOWN],
        )
        .await;
        assert!(
            matches!(a.build(&job, 0).await, Err(SimError::Transport(e)) if e.contains("not a funded")),
            "control"
        );
    }

    /// scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed is the failover reads' floor: once it reported a transaction mined
    /// at block 0x20 (or its head there), endpoint 1, at block 0x10, is skipped by `build`. Control: before that, endpoint 1 builds.
    #[tokio::test]
    async fn hedera_a_mined_status_raises_the_floor() {
        let job: Job = serde_json::from_value(job(now() + 600)).unwrap();
        let first = || {
            crate::adapters::testkit::scripted(true, |m, p| match m {
                "eth_chainId" => Some(json!("0x128")),
                "eth_getBlockByNumber" if p["params"][0] == "0x0" => {
                    let mut b = serde_json::from_str::<Value>(include_str!(
                        "../../tests/vectors/hedera_testnet.json"
                    ))
                    .unwrap()["block"]
                        .clone();
                    b["hash"] = json!(format!("{:#x}", genesis())); // the chain's block 0 (NET-ALL-0022)
                    Some(b)
                }
                "eth_getTransactionReceipt" => Some(
                    json!({"status": "0x1", "blockNumber": "0x20", "transactionHash": format!("{:#x}", B256::repeat_byte(0x11))}),
                ),
                _ => None,
            })
        };
        let tx = format!("{:#x}", B256::repeat_byte(0x11));
        let (a, _, _) = adapter_after(
            Net {
                balance: "0x1",
                ..Default::default()
            },
            &[&first().await],
        )
        .await;
        assert!(a.build(&job, 0).await.is_ok());
        assert!(matches!(
            a.tx_status(&tx).await.unwrap(),
            TxStatus::Mined { height: 0x20, .. }
        ));
        assert!(
            matches!(a.build(&job, 0).await, Err(SimError::Transport(_))),
            "endpoint 1 below block 0x20: skipped"
        );
    }
}
