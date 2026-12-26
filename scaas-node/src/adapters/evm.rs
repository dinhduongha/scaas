//! EVM (và Hedera HSCS) dưới dạng `ChainAdapter`. Runner chính của EVM vẫn là `submit.rs` (pipeline
//! nonce + thay thế + gap-fill, không đổi hành vi); adapter này phục vụ `lane_runner`/`index_runner`
//! dùng chung và là mẫu cho các họ khác.
use std::sync::{Arc, RwLock};

use alloy::primitives::{Address, Bytes, B256};
use alloy::providers::Provider;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

use crate::adapter::{Built, ChainAdapter, Family, Head, Lane, Signed, TxStatus};
use crate::chain::{Chain, SimError};
use crate::config::ChainCfg;
use crate::external_pull::Job;
use crate::finality::{quorum_ok, safe_head, Mode};
use crate::guard::{self, Guard};
use crate::indexer::{pay_events, pay_filter};
use crate::submit::job_digest;

pub struct EvmAdapter {
    key: String,
    family: Family,
    chains: Vec<Chain>,
    lanes: Vec<Lane>,
    mode: Mode,
    quorum: usize,
    max_gas: u64,
    /// Token đã đăng ký (làm mới từ `node_config`); event của contract lạ không bao giờ gửi ExternalPull.
    pub tokens: Arc<RwLock<Vec<Address>>>,
    /// PAY-FIX2, NODE-GW-0007, NODE-JOB-0020: checked before every simulation.
    guard: Guard,
    /// `[[chains]] fee_recipient`: NODE-LANE-0010 normalizes every job with it (`work_from_job`).
    pub(crate) fee_recipient: Option<Address>,
}

impl EvmAdapter {
    pub fn new(
        cfg: &ChainCfg,
        chains: Vec<Chain>,
        tokens: Arc<RwLock<Vec<Address>>>,
    ) -> Result<Self> {
        if chains.is_empty() {
            return Err(anyhow!("chain {}: no lane", cfg.chain_key()));
        }
        let lanes = chains
            .iter()
            .zip(&cfg.lanes)
            .map(|(c, &i)| Lane {
                index: i,
                address: format!("{:#x}", c.address()),
            })
            .collect();
        let mode = if cfg.finality.mode == "tag" {
            Mode::Tag
        } else {
            Mode::Depth(cfg.finality.depth)
        };
        Ok(Self {
            guard: Guard::new(cfg, tokens.clone())?,
            key: cfg.chain_key(),
            family: if cfg.family == "hedera" {
                Family::Hedera
            } else {
                Family::Evm
            },
            chains,
            lanes,
            mode,
            quorum: cfg.finality.quorum,
            max_gas: cfg.max_gas_per_tx,
            tokens,
            fee_recipient: cfg.fee_recipient,
        })
    }

    pub(crate) fn lane(&self, i: usize) -> Result<&Chain> {
        self.chains.get(i).ok_or_else(|| anyhow!("no lane {i}"))
    }
    /// [`ChainAdapter::build`] on `chain`: the guard, the fill, the simulation, the relay fee's price.
    async fn build_on(&self, job: &Job, chain: &Chain) -> std::result::Result<Built, SimError> {
        let mut w = self
            .guard
            .work(job, self.fee_recipient)
            .map_err(|e| SimError::Revert(format!("bad payload: {e:#}")))?;
        self.guard.check(chain, &w).await?;
        self.guard.pqz_fill(chain, &mut w).await?; // group 3f: a PQZ debit's verdict, before the simulation
        let gas = guard::gas(chain, &w, self.max_gas).await?;
        let mut meta = json!({"to": format!("{:#x}", w.to), "gas": gas});
        if let Some(p) = self.guard.priced(chain, &w).await? {
            // this runner signs once and never replaces, so the quote at the fee ceiling covers the one send; the
            // build-time fees are frozen in `meta` for `sign` (a runner that replaces must clamp at `fee_ceiling`)
            if self.guard.op_stack() {
                return Err(SimError::Revert("RELAY_FEE_REFUSED: the generic lane runner does not price an OP-stack L1 data fee \
                                             (the EVM submitter does)".into()));
            }
            let fees = chain
                .fees()
                .await
                .map_err(|e| SimError::Transport(format!("fees: {e:#}")))?;
            p.covers(gas, guard::fee_ceiling(fees.0), 0)?;
            meta["fees"] = json!([fees.0.to_string(), fees.1.to_string()]);
        }
        Ok(Built {
            job_id: job.id,
            body: w.data.to_vec(),
            valid_until: w.valid_until,
            meta,
        })
    }
}

/// Fable recheck 4 R4-1, recheck 5 R5-1: the queue reason of a refusal read while a failover endpoint answered.
pub fn failover_answer(reason: &str) -> String {
    format!("FAILOVER_ANSWER: refused on a failover endpoint's answer (the first endpoint did not answer); retried: {reason}")
}

tokio::task_local! {
    /// scaas-rpc T18b / T19b: set while a family adapter's `build` runs (ARCH-POS-0015: its reads fail over); every other read
    /// of that adapter is endpoint 0's (F3).
    pub(crate) static BUILDING: ();
}

/// scaas-rpc T24.1: every endpoint failed a family read. The error names the read and the crate's code only: no endpoint's
/// text (a later endpoint's refusal, or its body quoted by a failed identity read) reaches a classifier that reads text; the
/// detail goes to the log (redacted by the crate, CLI-RPC-0011).
pub(crate) fn all_failed(what: &str, e: &scaas_rpc::RpcError) -> anyhow::Error {
    tracing::warn!(read = what, "no endpoint answered: {e}");
    anyhow::anyhow!(
        "{what}: no endpoint answered ({}); a failover endpoint's answer decides nothing",
        e.code()
    )
}

/// Whether this read is a family adapter's `build`'s.
pub(crate) fn building() -> bool {
    BUILDING.try_with(|_| ()).is_ok()
}

#[async_trait]
impl ChainAdapter for EvmAdapter {
    fn family(&self) -> Family {
        self.family
    }

    fn chain_key(&self) -> &str {
        &self.key
    }

    fn lanes(&self) -> &[Lane] {
        &self.lanes
    }

    async fn start_check(&self) -> Result<()> {
        for c in &self.chains {
            // NET-ALL-0025 over the pair the RPC resolves (review P2-4): a profile without chain_uid is checked too
            crate::config::check_resolved_pair(&self.key, c.number, c.uid().await?)?;
        }
        // proposed NODE-JOB-0025: the configured services equal the contracts' entries, both directions, or the chain stops
        self.guard.load_services(&self.chains[0]).await
    }

    fn unreadable(&self, job: &Job, _lane: usize) -> Option<String> {
        let w = self.guard.work(job, self.fee_recipient);
        w.err().map(|e| format!("bad payload: {e:#}"))
    }

    fn refresh_tokens(&self, nc: &crate::external_pull::NodeConfig) {
        if let Ok(mut t) = self.tokens.write() {
            *t = nc
                .tokens
                .iter()
                .filter_map(crate::external_pull::TokenCfg::evm)
                .collect();
        }
    }

    fn already_done(&self, job: &Job, reason: &str) -> bool {
        self.guard
            .work(job, self.fee_recipient)
            .is_ok_and(|w| guard::already_invalidated(&w.data, reason))
    }

    /// Fable E N-1: the `Submitter`'s classifier ([`guard::revert_verdict`]); a job that does not parse is `dead` as built.
    /// Whether the job was sent is the runner's to know (`claim_end`): `dead` here is the refusal alone, and a nonce the contract does
    /// not answer is left to it.
    /// Fable recheck 5 R5-1: a `dead` read while a failover endpoint answered is back in the queue (`FAILOVER_ANSWER`).
    async fn revert_verdict(&self, job: &Job, reason: String) -> guard::Verdict {
        let (Ok(w), Ok(chain)) = (self.guard.work(job, self.fee_recipient), self.lane(0)) else {
            return guard::Verdict::Dead(format!("simulation: {reason}"));
        };
        let mark = chain.failover_answers();
        match guard::revert_verdict(chain, &w, reason, None).await {
            guard::Verdict::Dead(r) if chain.failover_answers() != mark => {
                guard::Verdict::Requeue(failover_answer(&r))
            }
            v => v,
        }
    }

    fn call_key(&self, job: &Job) -> Option<B256> {
        let w = self.guard.work(job, self.fee_recipient).ok()?;
        w.typed.as_ref()?.struct_hash.map(|_| w.call_key())
    }

    async fn digest(&self, job: &Job) -> std::result::Result<Option<B256>, SimError> {
        let Ok(mut w) = self.guard.work(job, self.fee_recipient) else {
            return Ok(None);
        };
        let chain = self
            .lane(0)
            .map_err(|e| SimError::Transport(e.to_string()))?;
        guard::fill_digest(chain, &mut w).await?;
        Ok(w.digest().or_else(|| job_digest(job)))
    }

    /// Fable recheck 5 R5-1 (the rule of the pipelined lane, R4-1, on this runner): a refusal read while a failover endpoint
    /// answered is a transport error (`FAILOVER_ANSWER`, back in the queue), never `dead`.
    async fn build(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let chain = self
            .lane(lane)
            .map_err(|e| SimError::Transport(e.to_string()))?;
        let mark = chain.failover_answers();
        match self.build_on(job, chain).await {
            Err(SimError::Revert(r)) if chain.failover_answers() != mark => {
                Err(SimError::Transport(failover_answer(&r)))
            }
            r => r,
        }
    }

    async fn sign(&self, built: Built, lane: usize, sequence: u64) -> Result<Signed> {
        let chain = self.lane(lane)?;
        let to: Address = built.meta["to"].as_str().unwrap_or_default().parse()?;
        let gas = built.meta["gas"].as_u64().unwrap_or(self.max_gas);
        let fee = |i: usize| {
            built.meta["fees"][i]
                .as_str()
                .and_then(|f| f.parse::<u128>().ok())
        };
        let fees = match (fee(0), fee(1)) {
            (Some(max), Some(tip)) => (max, tip),
            _ => chain.fees().await?,
        };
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
        self.chains[0]
            .send_raw(&Bytes::from(signed.raw.clone()))
            .await
    }

    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus> {
        let hash: B256 = tx_id.parse()?;
        let rc = self.chains[0]
            .primary()
            .get_transaction_receipt(hash)
            .await?;
        if let Some(n) = rc.as_ref().and_then(|r| r.block_number) {
            self.chains[0].saw_block(n); // Fable recheck 2 P2-1
        }
        Ok(match rc {
            Some(rc) if rc.status() => TxStatus::Mined {
                height: rc.block_number.unwrap_or_default(),
                tx_hash: None,
            },
            Some(_) => TxStatus::Reverted {
                height: None,
                reason: "execution reverted".into(),
            },
            None => match self.chains[0]
                .primary()
                .get_transaction_by_hash(hash)
                .await?
            {
                Some(_) => TxStatus::Pending,
                None => TxStatus::Unknown,
            },
        })
    }

    fn subject(&self, job: &Job) -> Option<(B256, bool)> {
        self.guard
            .subject(&self.guard.work(job, self.fee_recipient).ok()?)
    }

    async fn sequence(&self, lane: usize) -> Result<u64> {
        // F3: endpoint 0 only, its identity checked (scaas-rpc `first_nonce_at`, T14b)
        self.lane(lane)?.nonce_at().await
    }

    async fn final_head(&self) -> Result<Option<Head>> {
        let c = &self.chains[0];
        let latest = c.primary().get_block_number().await?;
        c.saw_block(latest); // Fable recheck 3 R3-1: the health probe's first-endpoint head feeds the shared head
        let finalized = if self.mode == Mode::Tag {
            c.finalized_number().await?
        } else {
            None
        };
        let Some(safe) = safe_head(&self.mode, latest, finalized) else {
            return Ok(None);
        };
        let Some(hash) = Chain::block_hash(c.primary(), safe).await else {
            return Ok(None);
        };
        let mut others = Vec::new();
        for p in c.others() {
            others.push(Chain::block_hash(p, safe).await);
        }
        if !quorum_ok(hash, &others, self.quorum) {
            return Ok(None);
        }
        Ok(Some(Head {
            height: safe,
            hash: format!("{hash:#x}"),
        }))
    }

    async fn block_hash(&self, height: u64) -> Result<String> {
        Chain::block_hash(self.chains[0].primary(), height)
            .await
            .map(|h| format!("{h:#x}"))
            .ok_or_else(|| anyhow!("no block {height}"))
    }

    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>> {
        let addrs: Vec<Address> = contracts.iter().filter_map(|c| c.parse().ok()).collect();
        if addrs.is_empty() {
            return Ok(vec![]);
        }
        let router = self.guard.router();
        Ok(pay_events(
            &self.chains[0]
                .primary()
                .get_logs(&pay_filter(from, to, addrs, router))
                .await?,
            router,
        ))
    }

    async fn lane_balance(&self, lane: usize) -> Result<Option<u128>> {
        let c = self.lane(lane)?;
        Ok(Some(
            c.primary().get_balance(c.address()).await?.saturating_to(),
        ))
    }

    async fn tx_fee(&self, tx_id: &str) -> Result<Option<u128>> {
        let hash: B256 = tx_id.parse()?;
        Ok(self.chains[0]
            .primary()
            .get_transaction_receipt(hash)
            .await?
            .map(|rc| u128::from(rc.gas_used).saturating_mul(rc.effective_gas_price)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review P2-4: NET-ALL-0025 at lane start over the word the RPC resolves (derived from block 0 and the chain id,
    /// NET-ALL-0022), so a profile without `chain_uid` is checked: the private chain's genesis served under another chain id is
    /// `CHAIN_UID_PRIVATE`, the lane does not start; the same genesis under its own chain id (22779) starts, and so does a
    /// genesis of its own.
    #[tokio::test]
    async fn an_unpinned_profile_is_checked_at_lane_start() {
        let scaas: B256 = "0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d"
            .parse()
            .unwrap();
        for (id, zero, ok) in [
            (7623, scaas, false),
            (22779, scaas, true),
            (7624, B256::repeat_byte(0xa9), true),
        ] {
            let (url, _) = crate::chain::tests::fake_rpc_on(
                |_| json!({"error": {"code": -32000, "message": "busy"}}),
                id,
                zero,
            )
            .await;
            let cfg = ChainCfg {
                evm_chain_number: id,
                rpc_urls: vec![url],
                chain_uid: None,
                ..Default::default()
            };
            let lane = Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random())
                .unwrap();
            let a = EvmAdapter::new(&cfg, vec![lane], Default::default()).unwrap();
            let r = a.start_check().await;
            if ok {
                r.unwrap();
            } else {
                let e = r.unwrap_err().to_string();
                assert!(e.contains(crate::config::CHAIN_UID_PRIVATE), "{e}");
            }
        }
    }

    /// Fable recheck 3 R3-1: the health probe's first-endpoint head feeds the shared head of the chain's table (the lanes, the
    /// indexer and the venue check a failover endpoint against it). Control: before the probe it is 0.
    #[tokio::test]
    async fn the_probe_head_feeds_the_shared_head() {
        let (url, _) = crate::chain::tests::fake_rpc(|r| match r["method"].as_str() {
            Some("eth_blockNumber") => json!({"result": "0x64"}),
            _ => json!({"error": {"code": -32000, "message": "busy"}}),
        })
        .await;
        let cfg = ChainCfg {
            evm_chain_number: 296,
            rpc_urls: vec![url],
            ..Default::default()
        };
        let lane =
            Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap();
        let probe =
            Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap();
        let a = EvmAdapter::new(&cfg, vec![probe], Default::default()).unwrap();
        assert_eq!(lane.seen_head(), 0, "control");
        let _ = a.final_head().await;
        assert_eq!(lane.seen_head(), 0x64);
    }
}
