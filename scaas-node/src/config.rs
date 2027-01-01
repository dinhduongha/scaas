use std::path::Path;

use crate::keys::{self, SecretSource, Seed};
use crate::signer::LocalSigner;

use alloy::primitives::{Address, B256};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::store;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    // legacy(R104): đường pull qua ExternalPull, xoá ở P9. Bắt buộc khi một mô-đun còn chạy trên đường đó.
    #[serde(default)]
    pub external_pull: Option<ExternalPullCfg>,
    /// Store v2, luôn mở (R88, R111). `url` chỉ ở toml/env (R95).
    pub store: StoreCfg,
    #[serde(default)]
    pub api: ApiCfg,
    /// Bootstrap (R95): import vào store khi vắng mặt, không ghi đè.
    #[serde(default)]
    pub namespaces: Vec<NamespaceCfg>,
    #[serde(default)]
    pub mesh: Option<MeshCfg>,
    /// Khoá Ed25519 của node (gossip §3.1, R116). Chỉ toml.
    #[serde(default)]
    pub identity: Option<IdentityCfg>,
    #[serde(default)]
    pub transport: TransportCfg,
    #[serde(default)]
    pub gossip: GossipCfg,
    /// Mnemonic BIP-39 24 từ cho mọi lane không có `private_key` riêng (R60).
    #[serde(default)]
    pub keys: Option<KeysCfg>,
    #[serde(default)]
    pub modules: Modules,
    /// Group 3f (spec 2026-11-06-attested-verify §11.1): the PQZ verifier (off-chain) endpoints and the shield switch, one section
    /// for every chain (copied into each [`ChainCfg::pqz_verifier`] at load). No secret: endpoint URLs only.
    #[serde(default)]
    pub pqz_verifier: PqzVerifierCfg,
    /// NODE-JOB-0037: the fee file (`node.fee.example.toml`), a path relative to this file's directory; it holds every
    /// chain's fee tokens (`["<chain key>".relay_fee."<token>"]`). Unset: every token has [`FeeRule::NONE`].
    #[serde(default)]
    pub fee_file: Option<String>,
    pub chains: Vec<ChainCfg>,
}

/// `[pqz_verifier]` (group 3f, NODE-JOB-0022 draft): where the node asks for a `PqzVerdict` signature an `OFFCHAIN` PQZ job does not
/// carry (`POST {endpoint}/v1/pqz-verdict`, in order), the bounds of that answer, and the opt-in refusal of shields into a token
/// nobody serves. The node holds no verifier key and signs nothing.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PqzVerifierCfg {
    /// Base URLs of PQZ verifiers (off-chain), asked in order; empty: a job without `pqz_verdict` waits, `queued`
    /// `PQZ_VERDICT_MISSING` with zero sends, to its deadline (NODE-JOB-0022).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Refuse shield and wrap-shield jobs into an `OFFCHAIN` token whose verifier is revoked or that no endpoint serves
    /// (`PQZ_VERIFIER_UNREACHABLE`; a probe transport error requeues). Off by default.
    #[serde(default)]
    pub refuse_shield_when_unserved: bool,
    /// One endpoint's whole request (connect, send, answer).
    #[serde(default = "default_pqz_timeout_ms")]
    pub timeout_ms: u64,
    /// An answer above this is no answer (read in chunks, never buffered past it).
    #[serde(default = "default_pqz_max_response")]
    pub max_response_bytes: usize,
    /// A verdict whose `validUntil` is within this many seconds of now is not sent (the expected inclusion plus the margin).
    #[serde(default = "default_pqz_margin")]
    pub valid_margin_secs: u64,
    /// `stores` (NODE-JOB-0022, SPECIFIED, not built): read only to refuse it at load (Fable B-3), never ignored.
    #[serde(default)]
    pub stores: Option<toml::Value>,
}

impl Default for PqzVerifierCfg {
    fn default() -> Self {
        Self {
            endpoints: vec![],
            refuse_shield_when_unserved: false,
            timeout_ms: default_pqz_timeout_ms(),
            max_response_bytes: default_pqz_max_response(),
            valid_margin_secs: default_pqz_margin(),
            stores: None,
        }
    }
}

fn default_pqz_timeout_ms() -> u64 {
    5_000
}
fn default_pqz_max_response() -> usize {
    256 * 1024
}
fn default_pqz_margin() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeysCfg {
    pub mnemonic: SecretSource,
    #[serde(default)]
    pub bip39_passphrase_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StoreCfg {
    /// `sqlite:///var/lib/scaas/node.db` (PostgreSQL/MySQL: P1b).
    pub url: String,
    #[serde(default = "default_job_retention")]
    pub job_retention_secs: u64,
    #[serde(default = "default_feed_retention")]
    pub feed_retention_secs: u64,
}

/// `[api]` (NI §7.1). Job API và đăng nhập admin chạy từ P2; P1 chỉ đọc và kiểm.
#[derive(Debug, Clone, Deserialize)]
pub struct ApiCfg {
    /// Cổng riêng: không trùng `gateway_bind` (8547) hay `admin_bind` (9108) mặc định (review F12).
    #[serde(default = "default_api_bind")]
    pub bind: String,
    #[serde(default)]
    pub master_key: Option<SecretSource>,
    #[serde(default)]
    pub admin_cors_origins: Vec<String>,
    #[serde(default = "default_lease_hold")]
    pub lease_hold_after_start_secs: u64,
    #[serde(default)]
    pub admin_auth: AdminAuthCfg,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminAuthCfg {
    #[serde(default = "default_modes")]
    pub modes: Vec<String>,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: u64,
    #[serde(default = "default_session_max_age")]
    pub session_max_age_secs: u64,
    #[serde(default = "default_login_failures")]
    pub login_max_failures: u32,
    #[serde(default = "default_login_lock")]
    pub login_lock_secs: u64,
}

/// Mọi trường đều có default riêng: một bảng rỗng là cấu hình mặc định.
macro_rules! default_from_empty_table {
    ($($t:ty),*) => {$(
        impl Default for $t {
            fn default() -> Self {
                toml::from_str("").expect("every field has a default")
            }
        }
    )*};
}
default_from_empty_table!(ApiCfg, AdminAuthCfg, TransportCfg, GossipCfg);

#[derive(Debug, Clone, Deserialize)]
pub struct NamespaceCfg {
    /// `[a-z0-9-]{3,40}`; tên bắt đầu `~` dành riêng cho node (R90).
    pub name: String,
    /// Chain được cấp (chain key của `[[chains]]`).
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub allow_call: bool,
    #[serde(default = "default_max_live_jobs")]
    pub max_live_jobs: u32,
    /// Proof work on the namespace's unsigned pool jobs, a minute (NODE-JOB-0030).
    #[serde(default = "default_pool_work_per_minute")]
    pub pool_work_per_minute: u32,
}

/// `[mesh]`: P1 chỉ đọc danh sách bootstrap; các tham số bus (bind, cert…) đến cùng S5.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MeshCfg {
    #[serde(default)]
    pub peers: Vec<PeerCfg>,
    #[serde(default)]
    pub policy: Vec<PolicyCfg>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PeerCfg {
    pub name: String,
    pub url: String,
    pub spki_sha256: String,
    /// `open` | `private`.
    pub class: String,
    #[serde(default)]
    pub chains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyCfg {
    pub chain: String,
    pub contract: String,
    pub selector: String,
    /// `none` | `forward_only` | `full`.
    pub support: String,
    #[serde(default)]
    pub submit: bool,
    /// `open` | `private` | `none`.
    pub pool_visibility: String,
    #[serde(default = "zero")]
    pub min_fee: String,
    /// `any` | `self_or_zero`.
    #[serde(default = "any")]
    pub fee_recipient_allow: String,
    #[serde(default)]
    pub gossip: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IdentityCfg {
    pub key: SecretSource,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TransportCfg {
    #[serde(default = "yes")]
    pub quic: bool,
    #[serde(default = "yes")]
    pub tcp: bool,
    #[serde(default = "yes")]
    pub https: bool,
}

/// `[gossip]` (gossip §3.1). P1: chỉ đọc và kiểm, không mạng (G1).
#[derive(Debug, Clone, Deserialize)]
pub struct GossipCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub listen: Vec<String>,
    #[serde(default)]
    pub external: Vec<String>,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub direct: Vec<String>,
    #[serde(default)]
    pub allow_private_addrs: bool,
    #[serde(default = "default_max_established")]
    pub max_established: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalPullCfg {
    pub url: String,
    pub database: String,
    pub relay_api_key_env: String,
    pub indexer_api_key_env: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Modules {
    #[serde(default = "yes")]
    pub submit: bool,
    #[serde(default = "yes")]
    pub indexer: bool,
    #[serde(default)]
    pub gateway: bool,
    #[serde(default = "default_bind")]
    pub gateway_bind: String,
    /// `none` (chỉ khi bind loopback) | `bearer` | `hmac` (R54).
    #[serde(default = "auth_none")]
    pub gateway_auth: String,
    #[serde(default)]
    pub gateway_secret_env: Option<String>,
    /// Cổng quản trị `/healthz` `/readyz` `/metrics`, tách khỏi gateway (R51). Chuỗi rỗng = tắt.
    #[serde(default = "default_admin_bind")]
    pub admin_bind: String,
}

impl Default for Modules {
    fn default() -> Self {
        Self {
            submit: true,
            indexer: true,
            gateway: false,
            gateway_bind: default_bind(),
            gateway_auth: auth_none(),
            gateway_secret_env: None,
            admin_bind: default_admin_bind(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FinalityCfg {
    pub mode: String,
    #[serde(default)]
    pub depth: u64,
    #[serde(default = "one")]
    pub quorum: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChainCfg {
    /// `evm` (mặc định) | `hedera` | `sui` | `soroban` | `cosmos` | `ton` | `solana` | `aptos` | `near` | `algorand`.
    #[serde(default = "evm")]
    pub family: String,
    /// Mạng ngoài EVM: `localnet`, `testnet`, chain-id Cosmos, genesis hash Solana (base58), chain id Aptos (`1`, `2`,
    /// `4`)… (khoá `family:network`).
    #[serde(default)]
    pub network: Option<String>,
    /// EIP-155 chain id (EVM/Hedera); 0 cho họ khác.
    #[serde(default)]
    pub evm_chain_number: u64,
    pub rpc_urls: Vec<String>,
    /// Cũ: tên biến môi trường giữ khoá thô của MỘT lane EVM.
    #[serde(default)]
    pub signer_key_env: String,
    /// Khoá thô của MỘT lane (thay cho mnemonic).
    #[serde(default)]
    pub private_key: Option<SecretSource>,
    /// Account index của các lane dẫn xuất từ `[keys].mnemonic` (R62: nhiều lane, không khoá toàn cục).
    #[serde(default = "lane0")]
    pub lanes: Vec<u32>,
    /// Coin type SLIP-44 thay mặc định của họ mạng cho các lane mnemonic (Pi Network: `soroban` + 314159).
    #[serde(default)]
    pub coin_type: Option<u32>,
    /// Tham số riêng của adapter (package id Sui, passphrase mạng Stellar, prefix bech32…).
    #[serde(default)]
    pub params: toml::Table,
    #[serde(default = "default_finality")]
    pub finality: FinalityCfg,
    #[serde(default)]
    pub dex: Option<Address>,
    /// `chain_uid` (`chainUid` of `smartcontracts/evm/chain-uids.json`): the word derived from the chain's block 0 hash and
    /// its chain id (NET-ALL-0022), the salt of every SCaaS domain on this chain (NODE-GW-0007). Set ⇒ the word the RPC's block 0
    /// derives must equal it (an RPC that has no block 0 only by its endpoint's checkpoint); unset ⇒ the word the RPC's
    /// block 0 derives. A table row's raw `genesisHash` is refused at start (`CHAIN_UID_RAW`).
    #[serde(default)]
    pub chain_uid: Option<B256>,
    /// The chain's `SmartKeyAccountFactory`: the target of the call-table row `deploy` (NODE-JOB-0019).
    #[serde(default)]
    pub account_factory: Option<Address>,
    /// The token factory (`OpenFactory`): never a `call` target (NODE-JOB-0001).
    #[serde(default)]
    pub token_factory: Option<Address>,
    /// CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12): the chain's registry line, every generation of `UARegistry`
    /// (generation 1 and each later one), in any order: the targets of the call-table rows `register*` / `setKemKey` /
    /// `storePqzPop` / `setPqzKey` / … (UA-8, ruling R-node; empty: refused). Checked on chain at start ([`read_ua_line`]), which
    /// puts them in generation order.
    #[serde(default)]
    pub ua_registries: Vec<Address>,
    /// The one-registry key `ua_registry` (replaced by `ua_registries`): refused by name at load, never ignored.
    #[serde(default, rename = "ua_registry")]
    pub retired_ua_registry: Option<toml::Value>,
    /// Read at start ([`read_ua_line`]), never configured: the generations of the line that enable `0x0142` (the PQZ homes the
    /// indexer reads) and the newest generation's `txGasCap()` (the gas a registry-checked job may take, Review Focus 5).
    #[serde(skip)]
    pub ua_pqz_registries: Vec<Address>,
    #[serde(skip)]
    pub ua_tx_gas_cap: Option<u64>,
    /// The chain's `GovernanceRouter`s (NODE-JOB-0019; spec 2026-11-02-governance §12.7): the only targets of a `gov_router` row, on
    /// the direct path and as the inner target of a relay fee. A list: a second router (another child of `GovernanceRouterBase`) is a
    /// config row. Empty: every router job is refused.
    #[serde(default)]
    pub governance_routers: Vec<Address>,
    /// The chain's canonical `ComplianceRegistry` (regulated-kinds spec §5, §7; the deployments JSON's `compliance_registry`): the
    /// registry the venue's pre-check reads for a regulated leg (NODE-DEX-0011). An address, no secret. Set with
    /// `compliance_registry_codehash`, or neither.
    #[serde(default)]
    pub compliance_registry: Option<Address>,
    /// The registry's runtime code hash (the deployments JSON's `compliance_registry_codehash`, the releases' `COMPLIANCE_REGISTRY_CODEHASH`):
    /// checked against the chain's `eth_getCode` when the venue loads; another code or none stops it (fail closed).
    #[serde(default)]
    pub compliance_registry_codehash: Option<B256>,
    /// Proposed NODE-JOB-0025 (spec 2026-11-09-service-pull §8): the chain's services, `[[chains.services]] address, entries =
    /// [{entry, op_type}]`, at most 32 entries each and 1,024 bytes per `op_type`; equal to the contract's
    /// `servicePullEntries()` both directions at startup; one kind per address. EVM only.
    #[serde(default)]
    pub services: Vec<crate::service::ServiceCfg>,
    /// Ví lạnh nhận phí của meta-tx không ràng buộc `feeRecipient` (R84, EVM/Hedera); không phải khoá lane.
    /// Không đặt ⇒ ghi 0: contract trả phí cho `msg.sender` (lane gửi).
    #[serde(default)]
    pub fee_recipient: Option<Address>,
    #[serde(default = "default_poll")]
    pub poll_ms: u64,
    #[serde(default = "default_stuck")]
    pub stuck_after_secs: u64,
    /// NODE-LANE-0024: the transactions one lane keeps in flight at most (default 16, an execution client's per-sender pool
    /// slots; Avalanche's pool keeps 16 executable per account); a job beyond it stays queued. At least 1.
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    #[serde(default = "default_max_gas")]
    pub max_gas_per_tx: u64,
    #[serde(default = "default_fee_cap")]
    pub max_fee_cap_gwei: u64,
    /// Cầu dao gas (R55).
    #[serde(default)]
    pub breaker: BreakerCfg,
    /// `/readyz` đỏ khi `đỉnh final − indexed_block` vượt ngưỡng này (R51).
    #[serde(default = "default_max_lag")]
    pub max_index_lag: u64,
    /// Token đăng ký của chain (R95 bootstrap; MESH R86). Dạng chuẩn của họ mạng.
    #[serde(default)]
    pub tokens: Vec<TokenCfg>,
    /// `public` | `private` (MESH R76).
    #[serde(default = "private")]
    pub profile: String,
    /// Gossip mở (gossip §8.4); `private` ⇒ phải tắt.
    #[serde(default)]
    pub gossip: bool,
    #[serde(default = "default_exclusive_ms")]
    pub exclusive_ms: u64,
    /// How far ahead a pool job's deadline may lie (NODE-JOB-0030).
    #[serde(default = "default_pool_max_valid_for_secs")]
    pub pool_max_valid_for_secs: u32,
    /// The top-level `[pqz_verifier]`, set by [`Config::load`] (never read from a `[[chains]]` table).
    #[serde(skip)]
    pub pqz_verifier: PqzVerifierCfg,
    /// Fable recheck 3 R3-4, recheck 4 R4-3: one request's time (a read's, each span of a log window, the lane's nonce, fee,
    /// send and receipt requests); past it a read fails over. Above 0.
    #[serde(default = "default_rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    /// The same for each request of a simulation (`eth_call`, `eth_estimateGas`, which runs the call several times): a PQZ or
    /// Zether proof check is the slowest call the node makes. Unmeasured default, generous. Above 0.
    #[serde(default = "default_rpc_simulate_timeout_ms")]
    pub rpc_simulate_timeout_ms: u64,
    /// Fable recheck 3 R3-1: the highest block of this chain the node has seen from its first endpoint (the lanes' receipts, the
    /// heads the indexer, the venue and the health probe poll), shared by every `Chain` built from this table (clones share it);
    /// a runtime value, never read from the file, cleared by a restart.
    #[serde(skip)]
    pub head: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Fable recheck 5 R5-5: the chain reads a failover endpoint answered, over every `Chain` of this table (health:
    /// `scaas_rpc_failover_answers_total`); a runtime value, never read from the file.
    #[serde(skip)]
    pub failover: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

fn default_rpc_timeout_ms() -> u64 {
    30_000
}
fn default_rpc_simulate_timeout_ms() -> u64 {
    120_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCfg {
    /// Dạng chuẩn của họ mạng (`addresses.canonical`): `0x…` EVM, `wasm1…` Cosmos, … (review H1).
    pub address: String,
    pub decimals: u8,
}

impl TokenCfg {
    /// Chỉ đường EVM: địa chỉ không phải `0x` 20 byte thì không phải token EVM.
    pub fn evm(&self) -> Option<Address> {
        self.address.parse().ok()
    }
}

/// R55. Số tiền theo đơn vị nhỏ nhất của coin gas: số nguyên TOML hoặc chuỗi (vượt i64). Lưu store dạng JSON,
/// số tiền là chuỗi thập phân.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerCfg {
    /// Base fee hiện tại > `spike_ratio` × trung bình 1 h ⇒ ngưng nhận job mới (EVM). 0 = tắt.
    #[serde(default = "default_spike")]
    pub spike_ratio: f64,
    /// Dưới mức này (gwei) base fee không bao giờ là "spike": L2 phí gần 0 dao động ×3 là chuyện thường.
    #[serde(default = "one_u64")]
    pub spike_min_base_fee_gwei: u64,
    #[serde(default, deserialize_with = "amount")]
    #[serde(
        serialize_with = "amount_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub gas_budget_per_hour: Option<u128>,
    #[serde(default, deserialize_with = "amount")]
    #[serde(
        serialize_with = "amount_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_relayer_balance: Option<u128>,
    /// Soroban: `call` jobs stop at this share (%) of `gas_budget_per_hour`, every other kind runs to 100 %, so free registry
    /// writes cannot spend the whole hour's budget and stop payments. EVM: the ML-DSA cache parts the lane sends for a `register`
    /// (NODE-JOB-0029, owner O7 2026-11-16) stop at it.
    #[serde(default = "default_call_pct")]
    pub call_budget_pct: u8,
}

impl Default for BreakerCfg {
    fn default() -> Self {
        Self {
            spike_ratio: default_spike(),
            spike_min_base_fee_gwei: 1,
            gas_budget_per_hour: None,
            min_relayer_balance: None,
            call_budget_pct: default_call_pct(),
        }
    }
}

fn default_call_pct() -> u8 {
    50
}

fn amount<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u128>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum A {
        N(u64),
        S(String),
    }
    match A::deserialize(d)? {
        A::N(n) => Ok(Some(n.into())),
        A::S(s) => s.trim().parse().map(Some).map_err(serde::de::Error::custom),
    }
}

fn amount_text<S: serde::Serializer>(
    v: &Option<u128>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&v.unwrap_or_default().to_string()) // None is skipped
}

impl Default for ChainCfg {
    fn default() -> Self {
        Self {
            family: evm(),
            network: None,
            evm_chain_number: 0,
            rpc_urls: vec![],
            signer_key_env: String::new(),
            private_key: None,
            lanes: lane0(),
            coin_type: None,
            params: Default::default(),
            finality: default_finality(),
            dex: None,
            chain_uid: None,
            account_factory: None,
            token_factory: None,
            ua_registries: vec![],
            retired_ua_registry: None,
            ua_pqz_registries: vec![],
            ua_tx_gas_cap: None,
            governance_routers: vec![],
            compliance_registry: None,
            compliance_registry_codehash: None,
            services: vec![],
            fee_recipient: None,
            poll_ms: default_poll(),
            stuck_after_secs: default_stuck(),
            max_inflight: default_max_inflight(),
            max_gas_per_tx: default_max_gas(),
            max_fee_cap_gwei: default_fee_cap(),
            breaker: BreakerCfg::default(),
            max_index_lag: default_max_lag(),
            tokens: vec![],
            profile: private(),
            gossip: false,
            exclusive_ms: default_exclusive_ms(),
            pool_max_valid_for_secs: default_pool_max_valid_for_secs(),
            pqz_verifier: PqzVerifierCfg::default(),
            rpc_timeout_ms: default_rpc_timeout_ms(),
            rpc_simulate_timeout_ms: default_rpc_simulate_timeout_ms(),
            head: Default::default(),
            failover: Default::default(),
        }
    }
}

fn yes() -> bool {
    true
}
fn auth_none() -> String {
    "none".into()
}
fn evm() -> String {
    "evm".into()
}
fn lane0() -> Vec<u32> {
    vec![0]
}
fn default_finality() -> FinalityCfg {
    FinalityCfg {
        mode: "instant".into(),
        depth: 0,
        quorum: 1,
    }
}
fn one() -> usize {
    1
}
fn default_bind() -> String {
    "127.0.0.1:8547".into()
}
fn default_api_bind() -> String {
    "127.0.0.1:8548".into()
}
fn default_poll() -> u64 {
    1000
}
fn default_stuck() -> u64 {
    60
}
fn default_max_inflight() -> usize {
    16
}
fn default_max_gas() -> u64 {
    3_000_000
}
fn default_fee_cap() -> u64 {
    500
}
fn one_u64() -> u64 {
    1
}
fn default_spike() -> f64 {
    3.0
}
fn default_max_lag() -> u64 {
    100
}
fn default_admin_bind() -> String {
    "127.0.0.1:9108".into()
}
fn default_job_retention() -> u64 {
    30 * 86_400
}
fn default_feed_retention() -> u64 {
    7 * 86_400
}
fn default_lease_hold() -> u64 {
    15
}
fn default_modes() -> Vec<String> {
    vec!["builtin".into()]
}
fn default_session_ttl() -> u64 {
    900
}
fn default_session_max_age() -> u64 {
    43_200
}
fn default_login_failures() -> u32 {
    10
}
fn default_login_lock() -> u64 {
    900
}
fn default_max_live_jobs() -> u32 {
    10_000
}
fn default_max_established() -> u32 {
    50
}
fn default_exclusive_ms() -> u64 {
    7000
}
fn default_pool_max_valid_for_secs() -> u32 {
    2_592_000
}
fn default_pool_work_per_minute() -> u32 {
    6
}
fn private() -> String {
    "private".into()
}
fn zero() -> String {
    "0".into()
}
fn any() -> String {
    "any".into()
}

impl Config {
    /// The directory of the sqlite store (`sqlite:///var/lib/scaas/node.db` ⇒ `/var/lib/scaas`): where the node keeps its
    /// other small state files (the TON `PaymentMeta` wait, T17 fix 1).
    pub fn store_dir(&self) -> std::path::PathBuf {
        let path = self
            .store
            .url
            .strip_prefix("sqlite://")
            .or_else(|| self.store.url.strip_prefix("sqlite:"))
            .unwrap_or("");
        let path = path.split('?').next().unwrap_or("");
        std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."))
            .to_path_buf()
    }

    /// The config an adapter is built from: the TON `params.meta_journal` defaults to a file under `store_dir`.
    pub fn adapter_cfg(&self, c: &ChainCfg) -> ChainCfg {
        let mut c = c.clone();
        if c.family == "ton" && !c.params.contains_key("meta_journal") {
            let f = self.store_dir().join(format!(
                "ton-meta-{}.json",
                c.chain_key().replace([':', '/'], "_")
            ));
            c.params.insert(
                "meta_journal".into(),
                f.to_string_lossy().into_owned().into(),
            );
        }
        c
    }
    pub fn load(path: &Path) -> Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw).context("parse config")?;
        for c in &mut cfg.chains {
            c.pqz_verifier = cfg.pqz_verifier.clone();
        }
        cfg.load_fee_file(path.parent().unwrap_or(Path::new(".")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// NODE-JOB-0037: no fee token in this file (`FEE_KEY_IN_NODE_TOML`), then the fee file's tables into each chain's
    /// `params.relay_fee`: a named file that cannot be read is `FEE_FILE_MISSING`, a chain key this file does not define
    /// `FEE_FILE_UNKNOWN_CHAIN`, anything but `relay_fee` tables of `default` or of a token id `FEE_FILE_CONFIG` (review
    /// N-1: never a node.toml key such as `targets`; review V-4: on a family with a static token list, only a token the
    /// chain serves). A file that is no TOML is reported by its path and the error kind, never a line of it (review N-9).
    pub fn load_fee_file(&mut self, dir: &Path) -> Result<()> {
        for c in &self.chains {
            let key = c.chain_key();
            let p = c.relay_params().with_context(|| format!("chain {key}"))?;
            if !p.tokens.is_empty() || p.default.is_some() {
                bail!("FEE_KEY_IN_NODE_TOML: chain {key}: fee token tables live in the fee file (fee_file), not in node.toml");
            }
        }
        let Some(f) = &self.fee_file else {
            return Ok(());
        };
        let path = dir.join(f);
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("FEE_FILE_MISSING: fee_file {}", path.display()))?;
        let file: toml::Table = toml::from_str(&raw).map_err(|e| {
            anyhow::anyhow!(
                "FEE_FILE_CONFIG: {} is not a TOML fee file: {}",
                path.display(),
                e.message()
            )
        })?;
        for (key, v) in file {
            let c = self
                .chains
                .iter_mut()
                .find(|c| c.chain_key() == key)
                .with_context(|| {
                    format!(
                        "FEE_FILE_UNKNOWN_CHAIN: {key} in {} is no chain of node.toml",
                        path.display()
                    )
                })?;
            let fees = match v.as_table().map(|t| (t.len(), t.get("relay_fee"))) {
                Some((1, Some(toml::Value::Table(t)))) => t.clone(),
                _ => bail!("FEE_FILE_CONFIG: {key} holds only relay_fee.\"<token>\" tables"),
            };
            // EVM and Hedera register tokens at run time (the client's list): no static list to check against
            let served: Option<Vec<String>> = (!matches!(c.family.as_str(), "evm" | "hedera"))
                .then(|| {
                    c.tokens
                        .iter()
                        .filter_map(|t| c.canonical(&t.address).ok())
                        .collect()
                });
            // node.toml's relay_fee holds only these keys here (the check above refused the rest)
            for (tok, t) in &fees {
                let why = if matches!(
                    tok.as_str(),
                    "router" | "relay_bound_payee" | "executor" | "targets"
                ) {
                    Some("is a node.toml key (router, relay_bound_payee, executor, targets stay there)".to_string())
                } else if !t.is_table() {
                    Some("is not a table".to_string())
                } else if tok == "default" {
                    None
                } else {
                    match (c.canonical(tok), &served) {
                        (Err(_), _) => Some(format!(
                            "is no token id of the {} family nor default",
                            c.family
                        )),
                        (Ok(id), Some(s)) if !s.contains(&id) => {
                            Some("is no token this chain serves (its tokens)".to_string())
                        }
                        _ => None,
                    }
                };
                if let Some(why) = why {
                    bail!(
                        "FEE_FILE_CONFIG: {key}.relay_fee.{tok} in {} {why}",
                        path.display()
                    );
                }
            }
            let rf = c
                .params
                .entry("relay_fee")
                .or_insert_with(|| toml::Value::Table(Default::default()));
            rf.as_table_mut()
                .context("params.relay_fee must be a table")?
                .extend(fees);
            c.relay_params()
                .with_context(|| format!("fee file {}: chain {key}", path.display()))?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.chains.is_empty() {
            bail!("no [[chains]]");
        }
        if self.modules.gateway && self.modules.gateway_auth == "none" {
            let host = self
                .modules
                .gateway_bind
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or("");
            let loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
            if !loopback {
                bail!(
                    "gateway on {} without authentication: set gateway_auth = bearer|hmac",
                    self.modules.gateway_bind
                );
            }
        }
        if self.modules.gateway_auth != "none" && self.modules.gateway_secret_env.is_none() {
            bail!(
                "gateway_auth {} needs gateway_secret_env",
                self.modules.gateway_auth
            );
        }
        let mut seen = std::collections::HashSet::new();
        for c in &self.chains {
            let key = c.chain_key();
            if !seen.insert(key.clone()) {
                bail!("chain {key} configured twice");
            }
            keys::lane_path_coin(&c.family, 0, c.coin_type)
                .with_context(|| format!("chain {key}"))?;
            if c.rpc_urls.is_empty() || c.rpc_urls.len() < c.finality.quorum {
                bail!(
                    "chain {key}: {} rpc_urls < quorum {}",
                    c.rpc_urls.len(),
                    c.finality.quorum
                );
            }
            if c.compliance_registry.is_some() != c.compliance_registry_codehash.is_some() {
                bail!("chain {key}: compliance_registry and compliance_registry_codehash are set together");
            }
            // Fable recheck 4 R4-3: a 0 timeout fails every read at once (nothing dies, nothing lands): refused at start
            if c.rpc_timeout_ms == 0 || c.rpc_simulate_timeout_ms == 0 {
                bail!("chain {key}: rpc_timeout_ms and rpc_simulate_timeout_ms must be above 0");
            }
            if c.is_evm() {
                if c.evm_chain_number == 0 {
                    bail!("chain {key}: evm_chain_number is required for {}", c.family);
                }
                // Hedera: aBFT, a record file is final (`instant` = depth 0).
                let instant = c.family == "hedera" && c.finality.mode == "instant";
                if c.finality.mode != "depth" && c.finality.mode != "tag" && !instant {
                    bail!("chain {key}: finality.mode must be depth|tag (hedera: also instant)");
                }
            } else if c.network.is_none() {
                bail!("chain {key}: network is required for {}", c.family);
            }
            if c.lanes.is_empty() {
                bail!("chain {key}: at least one lane");
            }
            if c.max_inflight == 0 {
                bail!("chain {key}: max_inflight is at least 1 (NODE-LANE-24)");
            }
            let raw = c.private_key.is_some() || !c.signer_key_env.is_empty();
            if raw && c.lanes.len() > 1 {
                bail!(
                    "chain {key}: a raw private key is one lane; use [keys].mnemonic for several"
                );
            }
            if raw && c.coin_type.is_some() {
                bail!("chain {key}: coin_type applies to [keys].mnemonic lanes, not to a raw private key");
            }
            if !raw && self.keys.is_none() {
                bail!("chain {key}: no key (private_key, signer_key_env or [keys].mnemonic)");
            }
            if c.profile != "public" && c.profile != "private" {
                bail!("chain {key}: profile must be public|private");
            }
            if c.gossip && c.profile == "private" {
                bail!("chain {key}: a private chain never gossips (MESH §9 rule 3)");
            }
            for t in &c.tokens {
                c.canonical(&t.address)
                    .with_context(|| format!("chain {key}: token {}", t.address))?;
            }
            c.relay_params().with_context(|| format!("chain {key}"))?;
            c.check_services().with_context(|| format!("chain {key}"))?;
            c.check_ua_registries()
                .with_context(|| format!("chain {key}"))?;
            if !(1..=100).contains(&c.breaker.call_budget_pct) {
                bail!("chain {key}: breaker.call_budget_pct is a share of the budget, 1 to 100");
            }
            // NET-SOR-0014: a Soroban job is free to the client and its fee is the lane's, so the limits are the operator's to name.
            // NET-TON-0014: a GRAM job makes the lane attach its own coin and send part of it on.
            let set = |v: Option<u128>| v.is_some_and(|v| v > 0);
            if matches!(c.family.as_str(), "soroban" | "ton")
                && self.modules.submit
                && !(set(c.breaker.gas_budget_per_hour) && set(c.breaker.min_relayer_balance))
            {
                let unit = if c.family == "ton" {
                    "nanoton"
                } else {
                    "stroops"
                };
                bail!("chain {key}: a {} lane needs breaker.gas_budget_per_hour and breaker.min_relayer_balance, both above 0 ({unit}; node.example.toml)", c.family);
            }
            if c.family == "soroban"
                && self.modules.submit
                && !c
                    .params
                    .get("max_resource_fee_per_job")
                    .and_then(|v| v.as_integer())
                    .is_some_and(|n| n > 0)
            {
                bail!("chain {key}: a soroban lane needs params.max_resource_fee_per_job above 0 (stroops; node.example.toml)");
            }
        }
        let v = &self.pqz_verifier;
        if let Some(e) = v
            .endpoints
            .iter()
            .find(|e| !(e.starts_with("https://") || e.starts_with("http://")))
        {
            bail!("pqz_verifier.endpoints: {e:?} is not an http(s) URL");
        }
        if v.timeout_ms == 0 || v.max_response_bytes == 0 {
            bail!("pqz_verifier: timeout_ms and max_response_bytes above 0");
        }
        if v.stores.is_some() {
            bail!("pqz_verifier.stores: SPECIFIED, not built: this node asks `endpoints` only; remove the key");
        }
        check_chain_pairs(&self.chains, CHAIN_UIDS)?;
        self.validate_store_sections(&seen)
    }

    /// `[store]`, `[api]`, danh sách bootstrap và `[gossip]` (P1: chỉ cấu hình, chưa có listener).
    fn validate_store_sections(&self, chains: &std::collections::HashSet<String>) -> Result<()> {
        // legacy(R104): submit, indexer and the admin refresh still run on the external pull path.
        let legacy =
            self.modules.submit || self.modules.indexer || !self.modules.admin_bind.is_empty();
        if legacy && self.external_pull.is_none() {
            bail!("[external_pull] is required while submit/indexer/admin run on the legacy path (R104)");
        }
        if !self.store.url.starts_with("sqlite:") {
            bail!("[store] url: only sqlite: is built (PostgreSQL/MySQL arrive in P1b)");
        }
        const TEN_YEARS: u64 = 10 * 365 * 86_400;
        for (name, v) in [
            ("job_retention_secs", self.store.job_retention_secs),
            ("feed_retention_secs", self.store.feed_retention_secs),
        ] {
            if v > TEN_YEARS {
                bail!("[store] {name} = {v}: at most 10 years ({TEN_YEARS})");
            }
        }
        // P2 serves [api]; refuse a clash now rather than at the first bind.
        let mut binds = vec![("[api] bind", self.api.bind.as_str())];
        if self.modules.gateway {
            binds.push(("[modules] gateway_bind", self.modules.gateway_bind.as_str()));
        }
        if !self.modules.admin_bind.is_empty() {
            binds.push(("[modules] admin_bind", self.modules.admin_bind.as_str()));
        }
        for (i, (an, a)) in binds.iter().enumerate() {
            if let Some((bn, b)) = binds[i + 1..].iter().find(|(_, b)| same_port(a, b)) {
                bail!("{an} {a} collides with {bn} {b}");
            }
        }
        let a = &self.api.admin_auth;
        if a.modes.is_empty() {
            bail!("[api.admin_auth] modes = [] would lock every admin out");
        }
        for m in &a.modes {
            match m.as_str() {
                "builtin" => {}
                "oidc" => bail!("[api.admin_auth] oidc needs [[api.oidc.issuers]] (P2b)"),
                other => bail!("[api.admin_auth] unknown mode {other}"),
            }
        }
        if self.api.admin_cors_origins.iter().any(|o| o == "*") {
            bail!("[api] admin_cors_origins: exact origins only, never *");
        }
        let mut names = std::collections::HashSet::new();
        for n in &self.namespaces {
            let ok = (3..=40).contains(&n.name.len())
                && n.name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !ok {
                bail!(
                    "namespace {:?}: [a-z0-9-]{{3,40}} (names starting with ~ are reserved)",
                    n.name
                );
            }
            if !names.insert(&n.name) {
                bail!("namespace {} configured twice", n.name);
            }
            if let Some(c) = n.chains.iter().find(|c| !chains.contains(*c)) {
                bail!("namespace {}: chain {c} is not in [[chains]]", n.name);
            }
        }
        let public = |k: &str| {
            self.chains
                .iter()
                .any(|c| c.chain_key() == k && c.profile == "public")
        };
        for p in self.mesh.iter().flat_map(|m| &m.peers) {
            if !p.url.starts_with("https://") {
                bail!("mesh peer {}: url must be https://", p.name);
            }
            if p.spki_sha256.len() != 64
                || !p
                    .spki_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                bail!("mesh peer {}: spki_sha256 is 64 lowercase hex", p.name);
            }
            match p.class.as_str() {
                "open" => {}
                "private" if !p.chains.is_empty() => {}
                "private" => bail!(
                    "mesh peer {}: a private peer lists the chains it may receive",
                    p.name
                ),
                other => bail!("mesh peer {}: class {other} is not open|private", p.name),
            }
            if let Some(c) = p.chains.iter().find(|c| !chains.contains(*c)) {
                bail!("mesh peer {}: chain {c} is not in [[chains]]", p.name);
            }
        }
        for p in self.mesh.iter().flat_map(|m| &m.policy) {
            let at = format!("mesh policy {}/{}/{}", p.chain, p.contract, p.selector);
            if !chains.contains(&p.chain) {
                bail!("{at}: chain is not in [[chains]]");
            }
            if !matches!(p.support.as_str(), "none" | "forward_only" | "full") {
                bail!("{at}: support must be none|forward_only|full");
            }
            if !matches!(p.pool_visibility.as_str(), "open" | "private" | "none") {
                bail!("{at}: pool_visibility must be open|private|none");
            }
            if !matches!(p.fee_recipient_allow.as_str(), "any" | "self_or_zero") {
                bail!("{at}: fee_recipient_allow must be any|self_or_zero");
            }
            if p.contract == "*" && p.submit {
                bail!("{at}: never contract = \"*\" with submit = true (MESH R86)");
            }
            // The mesh compares the family's canonical form byte-exact: a checksummed or short spelling would be
            // a row that never matches, and a deny would fall through to `(*, *)` (review F2).
            if let Some(c) = self
                .chains
                .iter()
                .find(|c| c.chain_key() == p.chain)
                .filter(|_| p.contract != "*")
            {
                c.canonical(&p.contract)
                    .with_context(|| format!("{at}: contract"))?;
            }
            let sel = p.selector.as_str();
            let hex8 = sel.len() == 10
                && sel.starts_with("0x")
                && sel[2..].bytes().all(|b| b.is_ascii_hexdigit());
            if !(hex8 || matches!(sel, "*" | "0x" | "pay")) {
                bail!("{at}: selector is 0x + 8 hex, 0x, pay or *");
            }
            if p.min_fee.is_empty() || !p.min_fee.bytes().all(|b| b.is_ascii_digit()) {
                bail!("{at}: min_fee is a decimal integer");
            }
            if p.gossip && !public(&p.chain) {
                bail!("{at}: gossip needs a public chain");
            }
        }
        if self.gossip.enabled {
            if self.identity.is_none() {
                bail!("[gossip] enabled needs [identity] key");
            }
            if !self.transport.quic && !self.transport.tcp {
                bail!("[gossip] enabled needs [transport] quic or tcp");
            }
            if self.gossip.listen.is_empty() {
                bail!("[gossip] enabled needs listen addresses");
            }
        }
        Ok(())
    }

    /// Cấu hình không bí mật của toml dưới dạng dòng store, cho bootstrap R95. `lane_labels[i]` = nhãn lane
    /// (địa chỉ EVM hoặc `pk:<hex>`) của `chains[i]`, theo thứ tự `lanes`.
    pub fn boot_set(&self, lane_labels: &[Vec<String>]) -> store::ConfigSet {
        let mut set = store::ConfigSet::default();
        for (c, labels) in self.chains.iter().zip(lane_labels) {
            let key = c.chain_key();
            set.chains.push(c.chain_row());
            for t in &c.tokens {
                // One spelling per family (ExternalPull `addresses.canonical`), so byte-exact keys never split one token
                // in two and R95 client token subsets match. `validate` refused anything that does not parse.
                let address = c
                    .canonical(&t.address)
                    .unwrap_or_else(|_| t.address.clone());
                set.tokens.push(store::TokenRow {
                    chain_key: key.clone(),
                    address,
                    decimals: t.decimals.into(),
                    active: true,
                });
            }
            for (label, &i) in labels.iter().zip(&c.lanes) {
                set.lanes.push(store::LaneRow {
                    chain_key: key.clone(),
                    label: label.clone(),
                    account_index: i.into(),
                    journal_max: None,
                });
            }
        }
        for n in &self.namespaces {
            let mut chains = n.chains.clone();
            chains.sort();
            chains.dedup();
            set.namespaces.push(store::NamespaceRow {
                name: n.name.clone(),
                state: "active".into(),
                allow_call: n.allow_call,
                max_live_jobs: n.max_live_jobs.into(),
                pool_work_per_minute: n.pool_work_per_minute.into(),
                chains,
            });
        }
        for p in self.mesh.iter().flat_map(|m| &m.peers) {
            set.peers.push(store::PeerRow {
                name: p.name.clone(),
                url: p.url.clone(),
                spki_sha256: p.spki_sha256.clone(),
                class: p.class.clone(),
                chains: p.chains.join(" "),
            });
        }
        for p in self.mesh.iter().flat_map(|m| &m.policy) {
            // `as i64` above: TOML integers are i64, so a u64 read from toml never exceeds i64::MAX.
            let chain = self.chains.iter().find(|c| c.chain_key() == p.chain);
            let contract = match (p.contract.as_str(), chain) {
                ("*", _) | (_, None) => p.contract.clone(),
                (v, Some(c)) => c.canonical(v).unwrap_or_else(|_| p.contract.clone()),
            };
            set.policy.push(store::PolicyRow {
                chain_key: p.chain.clone(),
                contract,
                selector: p.selector.to_ascii_lowercase(), // hex as `hex0x` writes it; `*`, `0x`, `pay` unchanged
                support: p.support.clone(),
                submit: p.submit,
                pool_visibility: p.pool_visibility.clone(),
                min_fee: p.min_fee.clone(),
                fee_recipient_allow: p.fee_recipient_allow.clone(),
                gossip: p.gossip,
            });
        }
        set
    }

    /// Signer của từng lane (thứ tự `lanes`). Chỉ địa chỉ được log, không bao giờ bí mật.
    pub fn lane_signers(&self, c: &ChainCfg) -> Result<Vec<LocalSigner>> {
        if let Some(src) = &c.private_key {
            let key = keys::parse_raw_key(&src.read()?)?;
            let (curve, _) = keys::lane_path(&c.family, 0)?;
            return Ok(vec![LocalSigner::new(curve, &key)?]);
        }
        if !c.signer_key_env.is_empty() {
            let src = SecretSource {
                env: Some(c.signer_key_env.clone()),
                ..Default::default()
            };
            let key = keys::parse_raw_key(&src.read()?)?;
            let (curve, _) = keys::lane_path(&c.family, 0)?;
            return Ok(vec![LocalSigner::new(curve, &key)?]);
        }
        let k = self
            .keys
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no [keys] section"))?;
        let phrase = k.mnemonic.read()?;
        let pass = match &k.bip39_passphrase_env {
            Some(v) => Some(
                std::env::var(v).with_context(|| format!("environment variable {v} is not set"))?,
            ),
            None => None,
        };
        let seed = Seed::from_phrase(&phrase, pass.as_deref())?;
        c.lanes
            .iter()
            .map(|&i| {
                let (curve, key) = keys::lane_secret_coin(&seed, &c.family, i, c.coin_type)?;
                LocalSigner::new(curve, &key)
            })
            .collect()
    }
}

/// Two listeners on one port: same host, or either on the wildcard address.
fn same_port(a: &str, b: &str) -> bool {
    match (
        a.parse::<std::net::SocketAddr>(),
        b.parse::<std::net::SocketAddr>(),
    ) {
        (Ok(x), Ok(y)) => {
            x.port() == y.port()
                && (x.ip() == y.ip() || x.ip().is_unspecified() || y.ip().is_unspecified())
        }
        _ => a == b,
    }
}

/// CTR-MTX-0026 / -0027 node keys, one shape on every family (NODE-JOB-0037, owner ruling 2026-12-04): `params.relay_fee = {
/// router, relay_bound_payee, <family keys>, "<token>" | default = { enabled, charge, convert, rate, min_amount, amount,
/// functions } }` (the token tables from the fee file, [`Config::load_fee_file`]) and
/// `params.max_pay_meta_bytes`. A key that is set but invalid is a startup error (`Config::validate`), never a silent
/// default; the old global keys (`min_amount`, `min_wei_value`, `min_yocto_value`, …) are refused `RELAY_FEE_OLD_KEY`.
/// Each family parses `router` and the token keys in its own address form (unparsable = startup error there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayParams {
    /// `relay_fee.router` as written; `None` = no relay-fee jobs on this chain.
    pub router: Option<String>,
    /// `relay_fee.relay_bound_payee` (default false): relay a job whose fee goes to a bound payee other than the lane,
    /// as a sponsored job (no `min_amount`, no conversion).
    pub relay_bound_payee: bool,
    /// `relay_fee."<token>"` (from the fee file): the fee tokens, keyed as written (a family keys them by its own token
    /// type with [`RelayParams::fee_tokens`]). A token without one has [`FeeRule::NONE`].
    pub tokens: std::collections::BTreeMap<String, TokenFee>,
    /// `relay_fee.default` (from the fee file): the rule of every token without a table of its own; unset =
    /// [`FeeRule::NONE`]. On NEAR an account literally named `default` cannot have a table of its own.
    pub default: Option<TokenFee>,
    /// `max_pay_meta_bytes` (default 2,048, spec §9): the cap on a pay-meta `meta`.
    pub max_pay_meta_bytes: usize,
    /// `max_service_op_bytes` (default 2,048; proposed NODE-JOB-0025): the cap on one `bytes` / `string` field of a service
    /// job's `<Op>`.
    pub max_service_op_bytes: usize,
}

/// The operator's rate of a fee token (NODE-JOB-0037): `units` native base units (wei, yoctoNEAR, nanoton, lamports,
/// µALGO) per `per` token base units, `per` a power of ten. Never a market price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub units: u128,
    pub per: u128,
}

impl Rate {
    /// `floor(amount × units / per) >= quote`, exact (`amount × units >= quote × per` in 256 bits).
    pub fn covers(&self, amount: u128, quote: u128) -> bool {
        self.covers_u256(alloy::primitives::U256::from(amount), quote)
    }

    /// [`Rate::covers`] of a 256-bit amount, never cut to 128 bits (the products in 512).
    pub fn covers_u256(&self, amount: alloy::primitives::U256, quote: u128) -> bool {
        use alloy::primitives::U512;
        U512::from(amount) * U512::from(self.units) >= U512::from(quote) * U512::from(self.per)
    }
}

/// The fee settings of a token or of one function with it (NODE-JOB-0037). A missing entry (no fee file, no token table,
/// no function entry) is [`FeeRule::NONE`]: no fee, no conversion. Only the conversion is enforced today
/// ([`conversion`]); `enabled`, `charge`, `min_amount`, `amount` and the per-function rules are parsed and
/// validated, their enforcement PLANNED.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRule {
    /// `enabled` (default true): false = the token (or the function with it) is no fee token (PLANNED).
    pub enabled: bool,
    /// `charge` (default false): true = a fee is required (PLANNED); false = any fee, 0 too.
    pub charge: bool,
    /// `convert` (default false): true = the fee × `rate` must reach the family's gas quote (BUILT on the token's rule);
    /// needs `rate` and `charge = true`.
    pub convert: bool,
    /// `rate`: native base units per token base unit.
    pub rate: Option<Rate>,
    /// `min_amount` (default 0): the smallest fee in the token's base units (PLANNED).
    pub min_amount: u128,
    /// `amount`: the fixed fee of a call, a minimum like `min_amount` (PLANNED).
    pub amount: Option<u128>,
    /// `hidden_fee_ua` (EVM and Hedera, PTX-0040, ZPX-0015): the operator's UA a taxed payment's hidden fee and a header's
    /// `txFee` are counted for; unset: neither is counted.
    pub hidden_fee_ua: Option<alloy::primitives::B256>,
}

impl FeeRule {
    /// No fee, no conversion: the rule of a missing entry.
    pub const NONE: Self = Self {
        enabled: true,
        charge: false,
        convert: false,
        rate: None,
        min_amount: 0,
        amount: None,
        hidden_fee_ua: None,
    };

    /// A charging rule with conversion at `units` per base unit.
    pub const fn at(units: u128) -> Self {
        Self {
            charge: true,
            convert: true,
            rate: Some(Rate { units, per: 1 }),
            ..Self::NONE
        }
    }
}

/// One fee token: its own rule and the per-function rules over it (`functions."<function>"`, each the token's rule with
/// the function's own fields set over it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFee {
    pub rule: FeeRule,
    /// Keyed as written: an EVM canonical signature (`name(type,…)`), a method name elsewhere (Algorand: its ARC-4
    /// signature `name(args)ret`).
    pub functions: std::collections::BTreeMap<String, FeeRule>,
}

impl TokenFee {
    /// A token with `rule` and no function of its own.
    pub fn of(rule: FeeRule) -> Self {
        Self {
            rule,
            functions: Default::default(),
        }
    }
}

impl RelayParams {
    /// The fee tokens keyed by the family's own token type (`key` parses one; an error or two spellings of one token is
    /// a startup error).
    pub fn fee_tokens<K: std::hash::Hash + Eq>(
        &self,
        key: impl Fn(&str) -> Result<K>,
    ) -> Result<std::collections::HashMap<K, TokenFee>> {
        let mut out = std::collections::HashMap::new();
        for (k, f) in &self.tokens {
            let t = key(k)
                .with_context(|| format!("RELAY_FEE_CONFIG: relay_fee.\"{k}\" of the fee file"))?;
            if out.insert(t, f.clone()).is_some() {
                bail!("RELAY_FEE_CONFIG: params.relay_fee names token {k} twice");
            }
        }
        Ok(out)
    }
}

/// The rule of a job on `token` calling `function` (NODE-JOB-0037): the function's entry under the token, the token's table,
/// the function's entry under `default`, `default`, then [`FeeRule::NONE`]. A token with a table never falls back to
/// `default`.
pub fn fee_rule<K: std::hash::Hash + Eq>(
    fees: &std::collections::HashMap<K, TokenFee>,
    default: Option<&TokenFee>,
    token: &K,
    function: Option<&str>,
) -> FeeRule {
    fees.get(token).or(default).map_or(FeeRule::NONE, |t| {
        function
            .and_then(|f| t.functions.get(f))
            .copied()
            .unwrap_or(t.rule)
    })
}

/// The rate a relay fee on `token` must reach the gas quote at (NODE-JOB-0037, the one rule enforced today): `Some` only
/// when the token's rule ([`fee_rule`], no function) sets `convert = true`.
pub fn conversion<K: std::hash::Hash + Eq>(
    fees: &std::collections::HashMap<K, TokenFee>,
    default: Option<&TokenFee>,
    token: &K,
) -> Option<Rate> {
    let r = fee_rule(fees, default, token, None);
    r.rate.filter(|_| r.convert)
}

/// The old global keys of `params.relay_fee` (before NODE-JOB-0037), refused `RELAY_FEE_OLD_KEY`.
const OLD_RELAY_FEE_KEYS: [&str; 6] = [
    "min_amount",
    "min_wei_value",
    "min_ton_value",
    "min_lamports_value",
    "min_yocto_value",
    "min_microalgo_value",
];

/// The families that compute a gas quote for `convert = true` (NODE-JOB-0037; Hedera runs the EVM guard, review V-3);
/// elsewhere `convert = true` is refused `RELAY_FEE_CONVERT_UNSUPPORTED`.
const CONVERT_FAMILIES: [&str; 6] = ["evm", "hedera", "ton", "solana", "near", "algorand"];

/// A non-negative integer or decimal string as a `u128`.
fn dec_u128(v: &toml::Value) -> Option<u128> {
    match v {
        toml::Value::Integer(i) => u128::try_from(*i).ok(),
        toml::Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()
        }
        _ => None,
    }
}

/// `rate`: an integer or decimal string (native base units per token base unit), or `"<units>/<10^k>"` (per 10^k base
/// units).
fn parse_rate(n: &toml::Value) -> Option<Rate> {
    match n {
        toml::Value::String(s) if s.contains('/') => {
            let (u, p) = s.split_once('/')?;
            let (units, per) = (dec_u128(&u.into())?, dec_u128(&p.into())?);
            let t = per.to_string();
            (t.starts_with('1') && t[1..].bytes().all(|b| b == b'0')).then_some(Rate { units, per })
        }
        _ => Some(Rate {
            units: dec_u128(n)?,
            per: 1,
        }),
    }
}

pub const DEFAULT_MAX_PAY_META_BYTES: usize = 2048;

impl Default for RelayParams {
    /// The defaults of an unset key set: no router, no fee table, no bound-payee relays, 2,048 B of meta.
    fn default() -> Self {
        Self {
            router: None,
            relay_bound_payee: false,
            tokens: Default::default(),
            default: None,
            max_pay_meta_bytes: DEFAULT_MAX_PAY_META_BYTES,
            max_service_op_bytes: crate::service::DEFAULT_MAX_OP_BYTES,
        }
    }
}

/// The fields of a token's or a function's table over `base` (a function's base is its token's rule; a token's
/// [`FeeRule::NONE`]).
fn fee_rule_of(t: &toml::Table, base: &FeeRule, at: &str, functions_ok: bool) -> Result<FeeRule> {
    for k in t.keys() {
        if !matches!(
            k.as_str(),
            "enabled" | "charge" | "convert" | "rate" | "min_amount" | "amount" | "hidden_fee_ua"
        ) && !(functions_ok && k == "functions")
        {
            bail!("RELAY_FEE_CONFIG: {at}.{k} is not a fee setting (enabled, charge, convert, rate, min_amount, amount, hidden_fee_ua{})",
                if functions_ok { ", functions" } else { "" });
        }
    }
    let flag = |k: &str, d: bool| -> Result<bool> {
        t.get(k).map_or(Ok(d), |v| {
            v.as_bool().with_context(|| {
                format!("RELAY_FEE_CONFIG: {at}.{k} must be true or false, not {v}")
            })
        })
    };
    let amount = |k: &str| -> Result<Option<u128>> {
        t.get(k)
            .map(|v| {
                dec_u128(v).with_context(|| {
                    format!("RELAY_FEE_CONFIG: {at}.{k} must be a non-negative integer or decimal string, not {v}")
                })
            })
            .transpose()
    };
    let rate = match t.get("rate") {
        None => base.rate,
        Some(v) => Some(parse_rate(v).with_context(|| format!("RELAY_FEE_CONFIG: {at}.rate must be a non-negative integer \
            or decimal string (native base units per token base unit) or \"<units>/<10^k>\", not {v}"))?),
    };
    let r = FeeRule {
        enabled: flag("enabled", base.enabled)?,
        charge: flag("charge", base.charge)?,
        convert: flag("convert", base.convert)?,
        rate,
        min_amount: amount("min_amount")?.unwrap_or(base.min_amount),
        amount: amount("amount")?.or(base.amount),
        hidden_fee_ua: match t.get("hidden_fee_ua") {
            None => base.hidden_fee_ua,
            Some(v) => Some(
                v.as_str()
                    .and_then(|s| crate::metatx::b32(s).ok())
                    .filter(|u| !u.is_zero())
                    .with_context(|| {
                        format!("RELAY_FEE_CONFIG: {at}.hidden_fee_ua must be the operator's UA, 0x and 64 hex digits, not zero, not {v}")
                    })?,
            ),
        },
    };
    if r.convert && r.rate.is_none() {
        bail!("RELAY_FEE_NO_RATE: {at} has convert = true without a rate");
    }
    if r.convert && !r.charge {
        bail!("RELAY_FEE_CONFIG: {at} has convert = true with charge = false (a conversion checks a charged fee)");
    }
    Ok(r)
}

impl ChainCfg {
    /// [`RelayParams`] from `params`.
    pub fn relay_params(&self) -> Result<RelayParams> {
        let uint = |v: &toml::Value, k: &str| {
            v.as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .with_context(|| format!("params.{k} must be a non-negative integer, not {v}"))
        };
        let max_pay_meta_bytes = match self.params.get("max_pay_meta_bytes") {
            None => DEFAULT_MAX_PAY_META_BYTES,
            Some(v) => uint(v, "max_pay_meta_bytes")? as usize,
        };
        let max_service_op_bytes = match self.params.get("max_service_op_bytes") {
            None => crate::service::DEFAULT_MAX_OP_BYTES,
            Some(v) => uint(v, "max_service_op_bytes")? as usize,
        };
        let t = match self.params.get("relay_fee") {
            None => None,
            Some(toml::Value::Table(t)) => Some(t),
            Some(v) => bail!("params.relay_fee must be a table, not {v}"),
        };
        let named = |k: &str| match k {
            "router" | "relay_bound_payee" => true,
            "executor" => self.family == "near",
            "targets" => self.family == "near" || self.family == "algorand",
            _ => false,
        };
        let named_list = match self.family.as_str() {
            "near" => "router, relay_bound_payee, executor, targets",
            "algorand" => "router, relay_bound_payee, targets",
            _ => "router, relay_bound_payee",
        };
        let mut tokens = std::collections::BTreeMap::new();
        let mut default = None;
        let mut seen = std::collections::BTreeMap::new();
        for (k, v) in t.into_iter().flatten() {
            if named(k) {
                continue;
            }
            let canon = if k == "default" {
                None
            } else {
                self.canonical(k).ok()
            };
            if OLD_RELAY_FEE_KEYS.contains(&k.as_str()) {
                bail!("RELAY_FEE_OLD_KEY: params.relay_fee.{k} is the shape before NODE-JOB-37 (owner 2026-12-04); give each \
                    fee token its own table in the fee file (fee_file in node.toml, see node.fee.example.toml): \
                    [\"<chain key>\".relay_fee.\"<token>\"] = {{ enabled, charge, convert, rate, min_amount, amount, hidden_fee_ua, \
                    functions }}; only the conversion (rate, convert = true) is enforced today, min_amount and amount are \
                    PLANNED");
            }
            // T17 fix 1: a misspelt key (`min_ammount`) is an error, never ignored
            let (Some(table), true) = (v.as_table(), k == "default" || canon.is_some()) else {
                bail!("RELAY_FEE_CONFIG: params.relay_fee.{k} is not a key of the {} family ({named_list}) nor a token's \
                    table (\"<token>\" or default = {{ enabled, charge, convert, rate, min_amount, amount, hidden_fee_ua, functions }}, \
                    in the fee file)", self.family);
            };
            if let Some(other) = canon.and_then(|c| seen.insert(c, k.clone())) {
                bail!("RELAY_FEE_CONFIG: params.relay_fee names one token twice ({other}, {k})");
            }
            let at = format!("params.relay_fee.\"{k}\"");
            let rule = fee_rule_of(table, &FeeRule::NONE, &at, true)?;
            let mut functions = std::collections::BTreeMap::new();
            if let Some(f) = table.get("functions") {
                let f = f.as_table().with_context(|| {
                    format!(
                        "RELAY_FEE_CONFIG: {at}.functions must be a table of function = {{ … }}"
                    )
                })?;
                for (name, ft) in f {
                    self.fee_function_ok(name)
                        .with_context(|| format!("{at}.functions.\"{name}\""))?;
                    let ft = ft.as_table().with_context(|| {
                        format!("RELAY_FEE_CONFIG: {at}.functions.\"{name}\" must be a table")
                    })?;
                    let r = fee_rule_of(ft, &rule, &format!("{at}.functions.\"{name}\""), false)?;
                    functions.insert(name.clone(), r);
                }
            }
            for r in std::iter::once(&rule).chain(functions.values()) {
                if r.hidden_fee_ua.is_some() && !matches!(self.family.as_str(), "evm" | "hedera") {
                    bail!(
                        "RELAY_FEE_CONFIG: {at}: hidden_fee_ua is for the evm and hedera families"
                    );
                }
                if r.convert && !CONVERT_FAMILIES.contains(&self.family.as_str()) {
                    bail!("RELAY_FEE_CONVERT_UNSUPPORTED: {at}: the {} lane computes no gas quote; set convert = false",
                        self.family);
                }
            }
            let fee = TokenFee { rule, functions };
            if k == "default" {
                default = Some(fee);
            } else {
                tokens.insert(k.clone(), fee);
            }
        }
        let get = |k: &str| t.and_then(|t| t.get(k));
        let router = match get("router") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .with_context(|| format!("params.relay_fee.router must be a string, not {v}"))?
                    .to_string(),
            ),
        };
        let relay_bound_payee = match get("relay_bound_payee") {
            None => false,
            Some(v) => v.as_bool().with_context(|| {
                format!("params.relay_fee.relay_bound_payee must be true or false, not {v}")
            })?,
        };
        Ok(RelayParams {
            router,
            relay_bound_payee,
            tokens,
            default,
            max_pay_meta_bytes,
            max_service_op_bytes,
        })
    }

    /// A `functions` key (NODE-JOB-0037): on EVM the canonical signature of a function of the node's ABI (`typed::rows`:
    /// a bare name is `FEE_FUNCTION_NOT_SIGNATURE`, a well-formed signature that is no entry's `FEE_FUNCTION_UNKNOWN`,
    /// naming its selector); on Algorand an ARC-4 signature `name(args)ret`; elsewhere a method name. Only EVM knows the
    /// ABI at load: on the other families a name that is no function is not detected (it would match no job).
    fn fee_function_ok(&self, f: &str) -> Result<()> {
        let ident = |s: &str| {
            !s.is_empty()
                && !s.starts_with(|c: char| c.is_ascii_digit())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        };
        let sig = |f: &str| {
            f.split_once('(')
                .is_some_and(|(n, rest)| ident(n) && rest.contains(')') && !rest.contains(' '))
        };
        match self.family.as_str() {
            "evm" | "hedera" => {
                if !(sig(f) && f.ends_with(')')) {
                    bail!("FEE_FUNCTION_NOT_SIGNATURE: {f:?} is not a canonical signature name(type,…)");
                }
                if !crate::typed::rows()
                    .iter()
                    .any(|r| !r.entry.is_empty() && r.signature() == f)
                {
                    let sel = &alloy::primitives::keccak256(f.as_bytes())[..4];
                    bail!("FEE_FUNCTION_UNKNOWN: {f} (selector 0x{}) is no function of the node's ABI (typed::rows)",
                        alloy::hex::encode(sel));
                }
            }
            "algorand" if !sig(f) => {
                bail!("FEE_FUNCTION_NOT_SIGNATURE: {f:?} is not an ARC-4 signature name(args)ret")
            }
            "algorand" => {}
            _ if f.split("::").all(ident) => {}
            _ => bail!("FEE_FUNCTION_NOT_SIGNATURE: {f:?} is not a method name"),
        }
        Ok(())
    }

    /// Dạng chuẩn của một địa chỉ trên chain này (`addresses::canonical`, như ExternalPull `canonical_for_chain`).
    pub fn canonical(&self, value: &str) -> Result<String> {
        let prefix = self.params.get("prefix").and_then(|v| v.as_str());
        let ton_testnet = (self.family == "ton")
            .then_some(())
            .and(self.network.as_deref())
            .map(|n| n == "-3");
        crate::addresses::canonical(&self.family, value, prefix, ton_testnet)
    }

    /// Proposed NODE-JOB-0025 at startup: EVM only, each service under its bounds ([`crate::service::entries_of`]), no address
    /// twice, and one kind per address: a service is no other configured kind (the DEX, a `GovernanceRouter`, the UA registry,
    /// the account or token factory, the relay-fee router or its executor). A registered token is refused at run time (the
    /// list is the client's).
    pub fn check_services(&self) -> Result<()> {
        if self.services.is_empty() {
            return Ok(());
        }
        if !self.is_evm() {
            bail!("[[chains.services]] is EVM only (spec §9: each family's form in its own round)");
        }
        let router = self
            .relay_params()?
            .router
            .map(|r| crate::metatx::addr(&r))
            .transpose()?;
        let mut others: Vec<(Address, &str)> = vec![];
        others.extend(self.dex.map(|a| (a, "dex")));
        others.extend(
            self.governance_routers
                .iter()
                .map(|a| (*a, "governance_routers")),
        );
        others.extend(self.ua_registries.iter().map(|a| (*a, "ua_registries")));
        others.extend(self.account_factory.map(|a| (a, "account_factory")));
        others.extend(self.token_factory.map(|a| (a, "token_factory")));
        others.extend(router.map(|r| (r, "relay_fee.router")));
        others.extend(router.map(|r| (r.create(1), "the relay-fee executor")));
        crate::service::Types::from_cfg(&self.services, crate::service::DEFAULT_MAX_OP_BYTES)?;
        for s in &self.services {
            if let Some((_, k)) = others.iter().find(|(a, _)| *a == s.address) {
                bail!(
                    "service {:#x} is also {k} (one kind per address)",
                    s.address
                );
            }
        }
        Ok(())
    }

    /// CTR-UA-0065 at load: the old key refused by name; no entry twice; at most `MAX_GENERATION` entries. The rest is the chain's
    /// ([`order_ua_line`]).
    pub fn check_ua_registries(&self) -> Result<()> {
        if self.retired_ua_registry.is_some() {
            bail!("ua_registry is replaced by ua_registries = [\"0x…\", …]: every generation of the registry line \
                (CTR-UA-65; config shape change)");
        }
        if !self.ua_registries.is_empty() && self.uses_adapter() {
            bail!(
                "ua_registries is the EVM lane's, not family {}'s (CTR-UA-65)",
                self.family
            );
        }
        if self.ua_registries.len() > MAX_GENERATION as usize {
            bail!(
                "{UA_LINE_DEPTH}: {} entries in ua_registries, above MAX_GENERATION {MAX_GENERATION}",
                self.ua_registries.len()
            );
        }
        for (i, a) in self.ua_registries.iter().enumerate() {
            if self.ua_registries[..i].contains(a) {
                bail!("{UA_LINE_FORK}: {a:#x} twice in ua_registries");
            }
        }
        Ok(())
    }

    pub fn is_evm(&self) -> bool {
        self.family == "evm" || self.family == "hedera"
    }

    /// Chạy `adapters::build` + `lane_runner`/`index_runner` thay vì runner EVM pipeline (`submit.rs`).
    /// Hedera thuộc nhóm này (R6-1: không mempool, một tx bay mỗi lane) dù cấu hình kiểu EVM (`is_evm`).
    pub fn uses_adapter(&self) -> bool {
        self.family != "evm"
    }

    /// `evm:22779`, `hedera:296`, `sui:localnet`… — khoá chung với ExternalPull `blockchain.chain.chain_key`
    /// (EVM/Hedera: luôn theo `evm_chain_number`, `network` bị bỏ qua như ở ExternalPull).
    /// The store's `chain` row of this chain (R95 bootstrap), `state` `active`.
    pub fn chain_row(&self) -> store::ChainRow {
        store::ChainRow {
            chain_key: self.chain_key(),
            family: self.family.clone(),
            state: "active".into(),
            profile: self.profile.clone(),
            finality_mode: self.finality.mode.clone(),
            finality_depth: self.finality.depth as i64,
            finality_quorum: self.finality.quorum as i64,
            fee_recipient: self.fee_recipient.map(|a| format!("{a:#x}")),
            poll_ms: self.poll_ms as i64,
            stuck_after_secs: self.stuck_after_secs as i64,
            max_gas_per_tx: self.max_gas_per_tx as i64,
            max_fee_cap_gwei: self.max_fee_cap_gwei as i64,
            max_index_lag: self.max_index_lag as i64,
            breaker: serde_json::to_string(&self.breaker).unwrap_or_default(),
            dex: self.dex.map(|a| format!("{a:#x}")),
            gossip: self.gossip,
            exclusive_ms: self.exclusive_ms as i64,
            pool_max_valid_for_secs: self.pool_max_valid_for_secs.into(),
        }
    }

    pub fn chain_key(&self) -> String {
        match &self.network {
            Some(n) if !self.is_evm() => format!("{}:{n}", self.family),
            _ => format!("{}:{}", self.family, self.evm_chain_number),
        }
    }
}

/// NET-ALL-0022 / NET-ALL-0025's refusals at start, by name: two EVM profiles of one `chain_uid`; a profile with the genesis of a
/// private chain of `chain-uids.json` (a chain SCaaS runs) under another chain id; a `chain_uid` that is a table row's raw
/// `genesisHash` (the word is derived from it and the chain id).
pub const CHAIN_PAIR_TAKEN: &str = "CHAIN_PAIR_TAKEN";
pub const CHAIN_UID_PRIVATE: &str = "CHAIN_UID_PRIVATE";
pub const CHAIN_UID_RAW: &str = "CHAIN_UID_RAW";
/// `smartcontracts/evm/chain-uids.json`: the listed chains, the private ones marked (NET-ALL-0025), the deploy gate's table too.
const CHAIN_UIDS: &str = include_str!("../../smartcontracts/evm/chain-uids.json");

/// NET-ALL-0022 / NET-ALL-0025 at start, over the profiles that set `chain_uid` (an unset one is derived from the RPC's block 0,
/// NODE-GW-0007): no `chain_uid` is a table row's raw `genesisHash` (`CHAIN_UID_RAW`), no two EVM profiles share one
/// `chain_uid`, and none has a private chain's genesis under another chain id.
fn check_chain_pairs(chains: &[ChainCfg], table: &str) -> Result<()> {
    let private = private_rows(table)?;
    let raw = genesis_rows(table)?;
    let mut words = std::collections::HashMap::new();
    for c in chains.iter().filter(|c| c.is_evm()) {
        let Some(uid) = c.chain_uid else { continue };
        let key = c.chain_key();
        if let Some((g, k)) = raw.iter().find(|(g, _)| *g == uid) {
            let w = B256::from(scaas_ua::chain_uid(&g.0, c.evm_chain_number));
            bail!("{CHAIN_UID_RAW}: chain {key}'s chain_uid is the raw genesis hash of {k}; chain_uid is the derived word, {w:#x} for chain id {} (NET-ALL-22)", c.evm_chain_number);
        }
        if let Some(k) = words.insert(uid, key.clone()) {
            bail!("{CHAIN_PAIR_TAKEN}: chain {key} repeats the chain_uid of {k} (NET-ALL-25)");
        }
        check_private(&private, &key, c.evm_chain_number, uid)?;
    }
    Ok(())
}

/// (genesisHash, key) of every `chain-uids.json` row.
fn genesis_rows(table: &str) -> Result<Vec<(B256, String)>> {
    let t: serde_json::Value = serde_json::from_str(table).context("chain-uids.json")?;
    t["chains"]
        .as_array()
        .context("chain-uids.json: no chains")?
        .iter()
        .map(|r| {
            let g: B256 = r["genesisHash"]
                .as_str()
                .unwrap_or_default()
                .parse()
                .context("chain-uids.json: a genesisHash")?;
            Ok((g, r["key"].as_str().unwrap_or_default().to_string()))
        })
        .collect()
}

/// (chain id, genesisHash, key) of the `chain-uids.json` rows marked private.
fn private_rows(table: &str) -> Result<Vec<(u64, B256, String)>> {
    let t: serde_json::Value = serde_json::from_str(table).context("chain-uids.json")?;
    let mut private = Vec::new();
    for r in t["chains"]
        .as_array()
        .context("chain-uids.json: no chains")?
    {
        if r["private"].as_bool() == Some(true) {
            let id = r["chainId"]
                .as_u64()
                .context("chain-uids.json: a chainId")?;
            let g: B256 = r["genesisHash"]
                .as_str()
                .unwrap_or_default()
                .parse()
                .context("chain-uids.json: a genesisHash")?;
            private.push((id, g, r["key"].as_str().unwrap_or_default().to_string()));
        }
    }
    Ok(private)
}

/// A profile whose `chain_uid` is the word of a private row's `genesisHash` under its own chain id, which is not that row's
/// chain id (by chain id, never by key: the node's key is `evm:22779`, the table's `scaas-testnet`).
fn check_private(private: &[(u64, B256, String)], key: &str, id: u64, uid: B256) -> Result<()> {
    if let Some((_, _, p)) = private
        .iter()
        .find(|(i, g, _)| *i != id && B256::from(scaas_ua::chain_uid(&g.0, id)) == uid)
    {
        bail!("{CHAIN_UID_PRIVATE}: chain {key} has the genesis of the private chain {p}; a chain we run that forks is a new chain with its own genesis (NET-ALL-25)");
    }
    Ok(())
}

/// The words the lanes resolved at start (process-wide: every adapter's), by chain key.
static RESOLVED_PAIRS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<B256, String>>,
> = std::sync::LazyLock::new(Default::default);

/// NET-ALL-0025 at lane start (review P2-4), over the word the RPC resolved (derived from block 0 and the chain id, NODE-GW-0007),
/// so a profile without `chain_uid` is checked too: a private chain's genesis under another chain id is `CHAIN_UID_PRIVATE`; a
/// word another chain key resolved first is `CHAIN_PAIR_TAKEN`. Fail closed: the lane does not start.
pub fn check_resolved_pair(key: &str, id: u64, uid: B256) -> Result<()> {
    check_private(&private_rows(CHAIN_UIDS)?, key, id, uid)?;
    let mut m = RESOLVED_PAIRS
        .lock()
        .map_err(|_| anyhow::anyhow!("{CHAIN_PAIR_TAKEN}: the resolved words are unreadable"))?;
    match m.get(&uid) {
        Some(k) if k != key => {
            bail!("{CHAIN_PAIR_TAKEN}: chain {key} resolves the chain_uid of {k} (NET-ALL-25)")
        }
        _ => {
            m.insert(uid, key.to_string());
        }
    }
    Ok(())
}

/// `UARegistry.MAX_GENERATION`: the deepest generation of a line (spec 2026-11-19-registry-verify-only-kinds §11.1).
pub const MAX_GENERATION: u8 = 16;
/// CTR-UA-0065's refusals of `ua_registries` at start, by name: an entry of another chain (`chainUid()`), not exactly one generation
/// 1 with predecessor 0, an entry whose predecessor is no entry or whose generation is not its predecessor's + 1, two entries on
/// one predecessor (or one entry twice), more than `MAX_GENERATION` entries or a generation outside 1 … 16.
pub const UA_LINE_CHAIN_UID: &str = "UA_LINE_CHAIN_UID";
pub const UA_LINE_ROOT: &str = "UA_LINE_ROOT";
pub const UA_LINE_GAP: &str = "UA_LINE_GAP";
pub const UA_LINE_FORK: &str = "UA_LINE_FORK";
pub const UA_LINE_DEPTH: &str = "UA_LINE_DEPTH";

/// One generation of the registry line as the chain answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UaGen {
    pub registry: Address,
    pub chain_uid: B256,
    pub generation: u8,
    pub predecessor: Address,
    /// `kindEnabled(0x0142)`: a PQZ home (spec §11.2).
    pub pqz: bool,
    pub tx_gas_cap: u64,
}

/// CTR-UA-0065: `gens` (the config's entries, in any order) as one line in generation order, or the refusal by name. The order
/// comes from the links (`predecessor()`), never from the config.
pub fn order_ua_line(chain_uid: B256, gens: &[UaGen]) -> Result<Vec<UaGen>> {
    if gens.len() > MAX_GENERATION as usize {
        bail!(
            "{UA_LINE_DEPTH}: {} entries, above MAX_GENERATION {MAX_GENERATION}",
            gens.len()
        );
    }
    for g in gens {
        let r = g.registry;
        if g.chain_uid != chain_uid {
            bail!("{UA_LINE_CHAIN_UID}: {r:#x} answers chainUid() {:#x}, this chain's is {chain_uid:#x}", g.chain_uid);
        }
        if !(1..=MAX_GENERATION).contains(&g.generation) {
            bail!(
                "{UA_LINE_DEPTH}: {r:#x} answers generation() {}, outside 1 … {MAX_GENERATION}",
                g.generation
            );
        }
        if (g.generation == 1) != (g.predecessor == Address::ZERO) {
            bail!("{UA_LINE_ROOT}: {r:#x} is generation {} with predecessor {:#x}: generation 1, and only it, has none",
                g.generation, g.predecessor);
        }
    }
    let roots: Vec<UaGen> = gens.iter().filter(|g| g.generation == 1).copied().collect();
    if gens.is_empty() {
        return Ok(roots);
    }
    if roots.len() != 1 {
        bail!(
            "{UA_LINE_ROOT}: {} entries of generation 1, exactly one is",
            roots.len()
        );
    }
    let mut line = roots;
    while let Some(last) = line.last().copied() {
        let next: Vec<UaGen> = gens
            .iter()
            .filter(|g| g.predecessor == last.registry)
            .copied()
            .collect();
        match next[..] {
            [] => break,
            [n] if n.generation == last.generation + 1 => line.push(n),
            [n] => bail!(
                "{UA_LINE_GAP}: {:#x} is generation {} over {:#x} of generation {}",
                n.registry,
                n.generation,
                last.registry,
                last.generation
            ),
            _ => bail!(
                "{UA_LINE_FORK}: {} entries name {:#x} as predecessor",
                next.len(),
                last.registry
            ),
        }
    }
    if let Some(g) = gens.iter().find(|g| !line.contains(g)) {
        bail!("{UA_LINE_GAP}: {:#x} (generation {}) names predecessor {:#x}, which is no entry of the line",
            g.registry, g.generation, g.predecessor);
    }
    Ok(line)
}

/// CTR-UA-0065 at start: each entry's identity read on chain, then [`order_ua_line`] against the chain's `chain_uid`. A read that
/// fails stops the start (fail closed).
pub async fn read_ua_line(chain: &crate::chain::Chain, regs: &[Address]) -> Result<Vec<UaGen>> {
    use crate::abi::IUARegistry as R;
    if regs.is_empty() {
        return Ok(vec![]);
    }
    let uid = chain.uid().await?;
    let mut gens = Vec::with_capacity(regs.len());
    for &r in regs {
        let e = |what: &'static str| {
            move |e: crate::chain::SimError| anyhow::anyhow!("ua_registries {r:#x}: {what}: {e}")
        };
        gens.push(UaGen {
            registry: r,
            chain_uid: chain
                .call_view(r, R::chainUidCall {})
                .await
                .map_err(e("chainUid()"))?,
            generation: chain
                .call_view(r, R::generationCall {})
                .await
                .map_err(e("generation()"))?,
            predecessor: chain
                .call_view(r, R::predecessorCall {})
                .await
                .map_err(e("predecessor()"))?,
            pqz: chain
                .call_view(r, R::kindEnabledCall { kind: 0x0142 })
                .await
                .map_err(e("kindEnabled(0x0142)"))?,
            tx_gas_cap: chain
                .call_view(r, R::txGasCapCall {})
                .await
                .map_err(e("txGasCap()"))?,
        });
    }
    order_ua_line(uid, &gens)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
[external_pull]
url = "http://external-pull:8069"
database = "pulldb"
relay_api_key_env = "R"
indexer_api_key_env = "I"
[store]
url = "sqlite:///var/lib/scaas/node.db"
[[chains]]
evm_chain_number = 22779
rpc_urls = ["http://a"]
signer_key_env = "K"
finality = { mode = "depth", depth = 1, quorum = 1 }
"#;

    /// NET-ALL-0022 / NET-ALL-0025 at start, on derived words: no two EVM profiles share one `chain_uid` (whatever their chain
    /// ids), a profile with a private chain's genesis (`chain-uids.json` `private`) under another chain id is refused, the
    /// SCaaS testnet's own profile and the two Avalanche profiles (one genesis, 43114 and 43113, two words) are accepted, and a
    /// table row's raw `genesisHash` as `chain_uid` is `CHAIN_UID_RAW`, naming the derived word. Each refusal beside its twin.
    #[test]
    fn chain_pair_and_private_genesis_at_start() {
        const AVAX: &str = "0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b";
        const SCAAS: &str = "0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d";
        let w = |g: &str, id: u64| {
            format!(
                "{:#x}",
                B256::from(scaas_ua::chain_uid(&g.parse::<B256>().unwrap().0, id))
            )
        };
        let (u, v) = (
            format!("{:#x}", B256::repeat_byte(0x77)),
            format!("{:#x}", B256::repeat_byte(0x78)),
        );
        let two = |a: (&str, u64, &str), b: (&str, u64, &str)| -> Result<Config> {
            let chain = |(fam, id, uid): (&str, u64, &str)| {
                format!("[[chains]]\nfamily = \"{fam}\"\nevm_chain_number = {id}\nchain_uid = \"{uid}\"\nrpc_urls = [\"http://a\"]\nsigner_key_env = \"K\"\nfinality = {{ mode = \"depth\", depth = 1, quorum = 1 }}\n")
            };
            let head = OK.split("[[chains]]").next().unwrap();
            let c: Config = toml::from_str(&format!("{head}{}{}", chain(a), chain(b)))?;
            c.validate().map(|_| c)
        };
        let err = |r: Result<Config>| r.map(|_| ()).unwrap_err().to_string();
        let (avax, fuji) = (w(AVAX, 43114), w(AVAX, 43113));
        two(("evm", 43114, &avax), ("evm", 43113, &fuji)).unwrap();
        // one word in two profiles: within a family one chain key (held before NET-ALL-0025), else CHAIN_PAIR_TAKEN, across
        // families and across chain ids alike
        assert!(err(two(("evm", 43114, &avax), ("evm", 43114, &avax))).contains("configured twice"));
        let e = err(two(("evm", 296, &u), ("hedera", 296, &u)));
        assert!(e.contains(CHAIN_PAIR_TAKEN), "{e}");
        let e = err(two(("evm", 296, &u), ("evm", 297, &u)));
        assert!(e.contains(CHAIN_PAIR_TAKEN), "{e}");
        two(("evm", 296, &u), ("hedera", 296, &v)).unwrap(); // twin: another word
                                                             // the private chain's genesis under another chain id, with or without its own profile beside it
        let e = err(two(("evm", 7623, &w(SCAAS, 7623)), ("evm", 43114, &avax)));
        assert!(e.contains(CHAIN_UID_PRIVATE), "{e}");
        let e = err(two(
            ("evm", 22779, &w(SCAAS, 22779)),
            ("evm", 7623, &w(SCAAS, 7623)),
        ));
        assert!(e.contains(CHAIN_UID_PRIVATE), "{e}");
        two(("evm", 22779, &w(SCAAS, 22779)), ("evm", 7623, &u)).unwrap(); // twin: the private chain's own profile
                                                                           // a table row's raw genesis as chain_uid: refused by name, the derived word named
        let e = err(two(("evm", 43114, AVAX), ("evm", 7623, &u)));
        assert!(e.contains(CHAIN_UID_RAW) && e.contains(&avax), "{e}");
        let e = err(two(("evm", 22779, SCAAS), ("evm", 7623, &u)));
        assert!(e.contains(CHAIN_UID_RAW), "{e}");
    }

    /// KP-11 (spec 2026-12-21-pq-kind-path, plan Task 9): over a fixture table (never the committed one) whose
    /// `ethereum-hoodi` row declares `pqPaths`, the start check's rows equal the committed table's and the start check
    /// passes; the node reads no field of it.
    #[test]
    fn table_with_pq_paths_reads_as_committed() {
        let at = "\"key\": \"ethereum-hoodi\",";
        assert_eq!(CHAIN_UIDS.matches(at).count(), 1);
        let pq = r#""pqPaths": {"mldsa44": {"path": "cache"}, "mldsa65": {"path": "precompile", "address": "0x0000000000000000000000000000000000000b0b", "source": "the chain's precompile spec"}, "mldsa87": {"path": "cache"}, "fndsa512": {"path": "solidity"}, "fndsa1024": {"path": "solidity"}},"#;
        let fixture = CHAIN_UIDS.replacen(at, &format!("{at} {pq}"), 1);
        assert_eq!(
            genesis_rows(&fixture).unwrap(),
            genesis_rows(CHAIN_UIDS).unwrap()
        );
        assert_eq!(
            private_rows(&fixture).unwrap(),
            private_rows(CHAIN_UIDS).unwrap()
        );
        let c: Config = toml::from_str(OK).unwrap();
        check_chain_pairs(&c.chains, &fixture).unwrap();
    }

    /// Review P2-4: the word as resolved at lane start: a second chain key on a word another resolved is refused, the same key
    /// again is not (every lane of a chain resolves it), the private chain's genesis under another chain id is refused, under
    /// its own accepted.
    #[test]
    fn resolved_pairs_at_lane_start() {
        let u = B256::repeat_byte(0xa7);
        check_resolved_pair("evm:4242", 4242, u).unwrap();
        check_resolved_pair("evm:4242", 4242, u).unwrap();
        let e = check_resolved_pair("hedera:4242", 4242, u)
            .unwrap_err()
            .to_string();
        assert!(e.contains(CHAIN_PAIR_TAKEN), "{e}");
        check_resolved_pair("hedera:4242", 4242, B256::repeat_byte(0xa8)).unwrap(); // twin: another word
        let scaas: B256 = "0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d"
            .parse()
            .unwrap();
        let w = |id: u64| B256::from(scaas_ua::chain_uid(&scaas.0, id));
        let e = check_resolved_pair("evm:7623", 7623, w(7623))
            .unwrap_err()
            .to_string();
        assert!(e.contains(CHAIN_UID_PRIVATE), "{e}");
        check_resolved_pair("evm:22779", 22779, w(22779)).unwrap();
    }

    #[test]
    fn parses_with_defaults() {
        let c: Config = toml::from_str(OK).unwrap();
        c.validate().unwrap();
        assert!(c.modules.submit && c.modules.indexer && !c.modules.gateway);
        assert_eq!(c.chains[0].stuck_after_secs, 60);
        // NODE-LANE-0024: 16 in flight per lane unless set; 0 is refused
        assert_eq!(c.chains[0].max_inflight, 16);
        let mut z = c.clone();
        z.chains[0].max_inflight = 0;
        let e = z.validate().unwrap_err().to_string();
        assert!(e.contains("max_inflight is at least 1"), "{e}");
    }

    /// Group 3f (spec §11.1): the top-level `[pqz_verifier]` reaches every chain at load (off and empty by default, no secret: URLs
    /// only); an endpoint that is no http(s) URL, or a zero bound, is a startup error.
    #[test]
    fn pqz_verifier_section_reaches_every_chain() {
        let load = |extra: &str| -> Result<Config> {
            let p = std::env::temp_dir().join(format!(
                "pqz-verifier-{}-{}.toml",
                std::process::id(),
                extra.len()
            ));
            std::fs::write(&p, format!("{OK}{extra}"))?;
            let c = Config::load(&p);
            let _ = std::fs::remove_file(&p);
            c
        };
        let c = load("").unwrap();
        assert_eq!(c.chains[0].pqz_verifier, PqzVerifierCfg::default());
        assert!(!c.pqz_verifier.refuse_shield_when_unserved && c.pqz_verifier.endpoints.is_empty());
        let c = load("[pqz_verifier]\nendpoints = [\"https://v.example\", \"http://127.0.0.1:7\"]\nrefuse_shield_when_unserved = true\n").unwrap();
        assert_eq!(
            (
                c.chains[0].pqz_verifier.endpoints.len(),
                c.chains[0].pqz_verifier.refuse_shield_when_unserved
            ),
            (2, true)
        );
        assert_eq!(c.chains[0].pqz_verifier.timeout_ms, 5_000);
        for bad in [
            "[pqz_verifier]\nendpoints = [\"v.example\"]\n",
            "[pqz_verifier]\ntimeout_ms = 0\n",
        ] {
            assert!(
                load(bad).unwrap_err().to_string().contains("pqz_verifier"),
                "{bad}"
            );
        }
        // Fable B-3: `stores` is SPECIFIED, not built: the key is refused by name at load, never ignored
        for stores in [
            "[pqz_verifier]\nstores = [{ adapter = \"http\", url = \"https://s.example\" }]\n",
            "[pqz_verifier]\nstores = []\n",
        ] {
            let e = load(stores).unwrap_err().to_string();
            assert!(
                e.contains("pqz_verifier.stores") && e.contains("SPECIFIED, not built"),
                "{stores}: {e}"
            );
        }
    }

    /// Regulated-kinds spec §7: `compliance_registry` and its code hash are set together, or neither (no secret: an address and a
    /// hash; `chain::compliance_registry_code_hash_fails_closed` checks the code).
    #[test]
    fn compliance_registry_and_its_code_hash_together() {
        let with = |extra: &str| -> Result<Config> {
            let c: Config = toml::from_str(&OK.replace(
                "signer_key_env = \"K\"",
                &format!("signer_key_env = \"K\"\n{extra}"),
            ))?;
            c.validate().map(|_| c)
        };
        let (a, h) = (
            format!("{:#x}", Address::repeat_byte(0xc0)),
            format!("{:#x}", B256::repeat_byte(1)),
        );
        assert!(with(&format!("compliance_registry = \"{a}\""))
            .unwrap_err()
            .to_string()
            .contains("set together"));
        assert!(with(&format!("compliance_registry_codehash = \"{h}\""))
            .unwrap_err()
            .to_string()
            .contains("set together"));
        let c = with(&format!(
            "compliance_registry = \"{a}\"\ncompliance_registry_codehash = \"{h}\""
        ))
        .unwrap();
        assert_eq!(
            (
                c.chains[0].compliance_registry,
                c.chains[0].compliance_registry_codehash
            ),
            (Some(Address::repeat_byte(0xc0)), Some(B256::repeat_byte(1)))
        );
        assert_eq!(with("").unwrap().chains[0].compliance_registry, None);
    }

    /// Fable recheck 4 R4-3: the chain read timeouts default to 30 s and 120 s, are read from the table, and 0 is refused at start.
    #[test]
    fn rpc_timeouts_default_and_refuse_zero() {
        let with = |extra: &str| -> Result<Config> {
            let c: Config = toml::from_str(&OK.replace(
                "signer_key_env = \"K\"",
                &format!("signer_key_env = \"K\"\n{extra}"),
            ))?;
            c.validate().map(|_| c)
        };
        let c = with("").unwrap();
        assert_eq!(
            (
                c.chains[0].rpc_timeout_ms,
                c.chains[0].rpc_simulate_timeout_ms
            ),
            (30_000, 120_000)
        );
        assert_eq!(
            with("rpc_timeout_ms = 5000").unwrap().chains[0].rpc_timeout_ms,
            5000
        );
        for zero in ["rpc_timeout_ms = 0", "rpc_simulate_timeout_ms = 0"] {
            assert!(
                with(zero)
                    .unwrap_err()
                    .to_string()
                    .contains("must be above 0"),
                "{zero}"
            );
        }
    }

    /// T17: the relay-fee / pay-meta keys of every family: defaults, and a set-but-invalid value is a startup error.
    #[test]
    fn relay_params_default_and_refuse_invalid_values() {
        let c: Config = toml::from_str(OK).unwrap();
        assert_eq!(c.chains[0].relay_params().unwrap(), RelayParams::default());
        let with = |p: &str| -> Result<RelayParams> {
            let c: Config = toml::from_str(&OK.replace(
                "signer_key_env = \"K\"",
                &format!("signer_key_env = \"K\"\nparams = {{ {p} }}"),
            ))?;
            c.validate()?;
            c.chains[0].relay_params()
        };
        let p = with(r#"max_pay_meta_bytes = 4096, max_service_op_bytes = 512, relay_fee = { router = "0x7f", relay_bound_payee = true }"#).unwrap();
        assert_eq!(
            p,
            RelayParams {
                router: Some("0x7f".into()),
                relay_bound_payee: true,
                max_pay_meta_bytes: 4096,
                max_service_op_bytes: 512,
                ..Default::default()
            }
        );
        for bad in [
            "max_pay_meta_bytes = -1",
            "max_service_op_bytes = -1",
            r#"max_service_op_bytes = "2048""#,
            r#"max_pay_meta_bytes = "2048""#,
            "relay_fee = 7",
            "relay_fee = { router = 7 }",
            r#"relay_fee = { relay_bound_payee = "yes" }"#,
            "relay_fee = { min_ammount = 5 }",
            "relay_fee = { executor = \"x.near\" }",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        let e = format!("{:#}", with("relay_fee = { min_ammount = 5 }").unwrap_err());
        assert!(e.contains("params.relay_fee.min_ammount"), "{e}");
    }

    const FEE_TOKEN: &str = "0x00000000000000000000000000000000000000aa";

    fn fee_chain(family: &str, relay_fee: &str) -> Result<RelayParams> {
        ChainCfg {
            family: family.into(),
            params: toml::from_str(&format!("[relay_fee]\n{relay_fee}"))?,
            ..Default::default()
        }
        .relay_params()
    }

    /// NODE-JOB-0037: every old global key is refused by name, on every family, so an operator learns the change.
    #[test]
    fn relay_fee_old_keys_are_refused_by_name() {
        for fam in [
            "evm", "ton", "solana", "near", "algorand", "soroban", "cosmos", "sui", "aptos",
        ] {
            for k in OLD_RELAY_FEE_KEYS {
                for v in ["1", "{}"] {
                    let e = format!("{:#}", fee_chain(fam, &format!("{k} = {v}")).unwrap_err());
                    assert!(
                        e.starts_with("RELAY_FEE_OLD_KEY") && e.contains(k),
                        "{fam} {k}: {e}"
                    );
                    // review N-4: the new place is the fee file, never node.toml
                    assert!(
                        e.contains("fee_file")
                            && e.contains("[\"<chain key>\".relay_fee.\"<token>\"]"),
                        "{fam} {k}: {e}"
                    );
                }
            }
        }
    }

    /// PTX-0040, ZPX-0015: `hidden_fee_ua` in a token's table, `default` or a function's entry; an entry without it takes its
    /// token's; any other shape, 32 zero bytes, and another family are `RELAY_FEE_CONFIG` at load.
    #[test]
    fn tax_hidden_fee_ua_config() {
        let (a, b) = ("5f".repeat(32), "60".repeat(32));
        // the taxed entries of both families, from the balance and from the pool, each with and without a second auditor
        let taxed = || {
            crate::typed::rows()
                .iter()
                .filter(|r| crate::typed::taxed(r))
        };
        assert_eq!(taxed().count(), 8);
        let inherits = crate::typed::testkit::row_of("UAPqzTransferSingle", "pqz").signature();
        for (t, own) in [FEE_TOKEN, "default"]
            .iter()
            .flat_map(|t| taxed().map(move |r| (*t, r.signature())))
        {
            let p = fee_chain(
                "evm",
                &format!(
                    "[relay_fee.\"{t}\"]\nhidden_fee_ua = \"0x{a}\"\n\
                     [relay_fee.\"{t}\".functions.\"{own}\"]\nhidden_fee_ua = \"0x{b}\"\n\
                     [relay_fee.\"{t}\".functions.\"{inherits}\"]\nmin_amount = 1"
                ),
            )
            .unwrap();
            let f = p.tokens.get(t).or(p.default.as_ref()).unwrap();
            let ua = |s: &str| Some(s.parse::<alloy::primitives::B256>().unwrap());
            assert_eq!(f.rule.hidden_fee_ua, ua(&a), "{t}");
            assert_eq!(f.functions[&own].hidden_fee_ua, ua(&b), "{t}: overridden");
            assert_eq!(
                f.functions[&inherits].hidden_fee_ua,
                ua(&a),
                "{t}: inherited"
            );
        }
        assert_eq!(FeeRule::NONE.hidden_fee_ua, None);
        for bad in [
            format!("\"0x{}\"", &a[1..]),
            format!("\"{a}\""),
            format!("\"0x{}\"", "00".repeat(32)),
            format!("\"0x{a}00\""),
            "7".into(),
        ] {
            let t = format!("\"{FEE_TOKEN}\" = {{ hidden_fee_ua = {bad} }}");
            let e = format!("{:#}", fee_chain("evm", &t).unwrap_err());
            assert!(
                e.starts_with("RELAY_FEE_CONFIG") && e.contains("hidden_fee_ua"),
                "{bad}: {e}"
            );
        }
        let t = format!("default = {{ hidden_fee_ua = \"0x{a}\" }}");
        assert!(fee_chain("evm", &t).is_ok() && fee_chain("hedera", &t).is_ok());
        let e = format!("{:#}", fee_chain("ton", &t).unwrap_err());
        assert!(e.starts_with("RELAY_FEE_CONFIG"), "{e}");
    }

    /// NODE-JOB-0037: a token table, its fields, the built-in values of unset fields, and each refusal by name.
    #[test]
    fn relay_fee_token_tables_parse_or_refuse() {
        let p = fee_chain(
            "evm",
            &format!("[relay_fee.\"{FEE_TOKEN}\"]\ncharge = true\nconvert = true\nrate = \"3/1000\"\nmin_amount = \"1000\"\namount = 7"),
        )
        .unwrap();
        assert_eq!(
            p.tokens[FEE_TOKEN].rule,
            FeeRule {
                enabled: true,
                charge: true,
                convert: true,
                rate: Some(Rate {
                    units: 3,
                    per: 1000
                }),
                min_amount: 1000,
                amount: Some(7),
                hidden_fee_ua: None,
            }
        );
        let empty = fee_chain("evm", &format!("\"{FEE_TOKEN}\" = {{}}")).unwrap();
        assert_eq!(
            empty.tokens[FEE_TOKEN].rule,
            FeeRule::NONE,
            "unset fields: no fee, no conversion"
        );
        let err = |fam: &str, t: &str| format!("{:#}", fee_chain(fam, t).unwrap_err());
        let tok = |body: &str| format!("\"{FEE_TOKEN}\" = {{ {body} }}");
        for (body, name) in [
            ("charge = true, convert = true", "RELAY_FEE_NO_RATE"),
            ("convert = true, rate = 5", "RELAY_FEE_CONFIG"),
            (
                "charge = true, convert = true, rate = \"5/3\"",
                "RELAY_FEE_CONFIG",
            ),
            ("rate = -1", "RELAY_FEE_CONFIG"),
            ("min_amount = 1.5", "RELAY_FEE_CONFIG"),
            ("enabled = \"yes\"", "RELAY_FEE_CONFIG"),
            ("fee = 1", "RELAY_FEE_CONFIG"),
        ] {
            let e = err("evm", &tok(body));
            assert!(e.contains(name), "{body}: {e}");
        }
        let fn_no_rate = format!("\"{FEE_TOKEN}\" = {{ functions = {{ \"{}\" = {{ charge = true, convert = true }} }} }}", inv());
        assert!(err("evm", &fn_no_rate).contains("RELAY_FEE_NO_RATE"));
        let e = err("evm", "\"0xnope\" = {}");
        assert!(
            e.starts_with("RELAY_FEE_CONFIG") && e.contains("nor a token's table"),
            "review N-5: {e}"
        );
        let twice = format!(
            "\"{FEE_TOKEN}\" = {{}}\n\"{}\" = {{}}",
            FEE_TOKEN.to_uppercase().replace("0X", "0x")
        );
        assert!(
            err("evm", &twice).contains("twice"),
            "one token under two spellings"
        );
        for fam in ["soroban", "cosmos", "sui", "aptos"] {
            let t = "default = { charge = true, convert = true, rate = 1 }";
            assert!(
                err(fam, t).starts_with("RELAY_FEE_CONVERT_UNSUPPORTED"),
                "{fam}"
            );
            assert!(
                fee_chain(fam, "default = { charge = true, min_amount = 1 }").is_ok(),
                "{fam}"
            );
        }
        for fam in ["near", "hedera"] {
            assert!(
                fee_chain(fam, "default = { charge = true, convert = true, rate = 1 }").is_ok(),
                "{fam} computes a quote (review V-3: hedera runs the EVM guard)"
            );
        }
        // review N-6: a function entry inherits its token's rule; `charge = false` alone under a converting token is
        // the convert-without-charge refusal, so a free function writes `convert = false` too
        let t = |f: &str| {
            format!("\"token.test.near\" = {{ charge = true, convert = true, rate = 5, functions = {{ m = {{ {f} }} }} }}")
        };
        let p = fee_chain("near", &t("min_amount = 1")).unwrap();
        let m = p.tokens["token.test.near"].functions["m"];
        assert!(
            m.charge && m.convert && m.rate == Some(Rate { units: 5, per: 1 }) && m.min_amount == 1,
            "{m:?}"
        );
        assert!(err("near", &t("charge = false")).starts_with("RELAY_FEE_CONFIG"));
        assert!(fee_chain("near", &t("charge = false, convert = false")).is_ok());
    }

    /// The canonical signature of `mtxInvalidateNonces` (a UA entry of every token) as the node's ABI writes it.
    fn inv() -> String {
        crate::typed::rows()
            .iter()
            .find(|r| r.entry == "mtxInvalidateNonces" && r.name == "UAInvalidateNonces")
            .unwrap()
            .signature()
    }

    /// NODE-JOB-0037: an EVM function key is a canonical signature of the node's ABI, checked at load; elsewhere a method
    /// name (Algorand an ARC-4 signature).
    #[test]
    fn relay_fee_function_keys_are_checked() {
        let f = |fam: &str, tok: &str, name: &str| {
            fee_chain(
                fam,
                &format!("\"{tok}\" = {{ functions = {{ \"{name}\" = {{ min_amount = 0 }} }} }}"),
            )
        };
        assert_eq!(
            inv(),
            "mtxInvalidateNonces(bytes32,uint256,uint256,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))",
            "node.fee.example.toml names it"
        );
        let p = f("evm", FEE_TOKEN, &inv()).unwrap();
        assert_eq!(p.tokens[FEE_TOKEN].functions[&inv()], FeeRule::NONE);
        let e = format!(
            "{:#}",
            f("evm", FEE_TOKEN, "mtxInvalidateNonces").unwrap_err()
        );
        assert!(e.contains("FEE_FUNCTION_NOT_SIGNATURE"), "a bare name: {e}");
        let e = format!(
            "{:#}",
            f(
                "evm",
                FEE_TOKEN,
                "mtxInvalidateNonces(bytes32,uint256,uint256)"
            )
            .unwrap_err()
        );
        assert!(
            e.contains("FEE_FUNCTION_UNKNOWN") && e.contains("selector 0x"),
            "{e}"
        );
        assert!(f("near", "token.test.near", "mtx_add_key").is_ok());
        assert!(f("near", "token.test.near", "mtx add key").is_err());
        assert!(f("algorand", "1001", "relay(uint64,byte[])void").is_ok());
        assert!(
            f("algorand", "1001", "relay").is_err(),
            "an ARC-4 signature"
        );
        assert!(f("sui", "0x5", "meta::manage").is_ok());
    }

    /// NODE-JOB-0037 resolution: the function's entry under the token, the token's table, the function's entry under
    /// `default`, `default`, then the built-in values (no fee, no conversion).
    #[test]
    fn relay_fee_rule_resolution_order() {
        let other = "0x00000000000000000000000000000000000000bb";
        let p = fee_chain(
            "evm",
            &format!(
                "default = {{ charge = true, min_amount = 5, functions = {{ \"{i}\" = {{ min_amount = 6 }} }} }}\n\
                 \"{FEE_TOKEN}\" = {{ charge = true, min_amount = 1, functions = {{ \"{i}\" = {{ min_amount = 2 }} }} }}",
                i = inv()
            ),
        )
        .unwrap();
        let fees = p.fee_tokens(|k| Ok(k.to_string())).unwrap();
        let d = p.default.as_ref();
        let min = |t: &str, f: Option<&str>| fee_rule(&fees, d, &t.to_string(), f).min_amount;
        let i = inv();
        assert_eq!(min(FEE_TOKEN, Some(&i)), 2, "the token's function entry");
        assert_eq!(min(FEE_TOKEN, None), 1, "the token's table");
        assert_eq!(
            min(FEE_TOKEN, Some("x()")),
            1,
            "a declared token never falls back to default"
        );
        assert_eq!(min(other, Some(&i)), 6, "default's function entry");
        assert_eq!(min(other, None), 5, "default");
        assert_eq!(
            fee_rule(&fees, None, &other.to_string(), Some(&i)),
            FeeRule::NONE,
            "no default: built-in"
        );
        let no_default = fee_chain("evm", "").unwrap();
        assert_eq!(no_default.default, None);
        assert_eq!(
            conversion(&fees, None, &other.to_string()),
            None,
            "no default: no conversion"
        );
        let conv = fee_chain(
            "evm",
            "default = { charge = true, convert = true, rate = 9 }",
        )
        .unwrap();
        assert_eq!(
            conversion(&fees, conv.default.as_ref(), &other.to_string()),
            Some(Rate { units: 9, per: 1 }),
            "an undeclared token converts at default's rate"
        );
        assert_eq!(
            conversion(&fees, conv.default.as_ref(), &FEE_TOKEN.to_string()),
            None,
            "a declared token overrides default"
        );
    }

    /// NODE-JOB-0037 load path: fee tables in node.toml are refused, the named file is read relative to node.toml's directory
    /// and merged, a missing file and an unknown chain key are refused by name; no fee file = no table.
    #[test]
    fn fee_file_load_and_refusals() {
        let dir = std::env::temp_dir().join(format!(
            "scaas-fee-file-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let node = |extra: &str| format!("fee_file = \"fees/node.fee.toml\"\n{OK}{extra}");
        let load = |node_toml: &str, fee: Option<&str>| {
            std::fs::write(dir.join("node.toml"), node_toml).unwrap();
            let fp = dir.join("fees/node.fee.toml");
            let _ = std::fs::remove_file(&fp);
            if let Some(f) = fee {
                std::fs::create_dir_all(fp.parent().unwrap()).unwrap();
                std::fs::write(&fp, f).unwrap();
            }
            Config::load(&dir.join("node.toml")).map_err(|e| format!("{e:#}"))
        };
        let fee = format!(
            "[\"evm:22779\".relay_fee.\"{FEE_TOKEN}\"]\ncharge = true\nconvert = true\nrate = 4\n"
        );
        let c = load(&node(""), Some(&fee)).unwrap();
        let p = c.chains[0].relay_params().unwrap();
        assert_eq!(
            p.tokens[FEE_TOKEN].rule.rate,
            Some(Rate { units: 4, per: 1 }),
            "merged from the fee file"
        );
        let e = load(&node(""), None).unwrap_err();
        assert!(e.starts_with("FEE_FILE_MISSING"), "{e}");
        let e = load(&node(""), Some(&fee.replace("evm:22779", "evm:1"))).unwrap_err();
        assert!(e.starts_with("FEE_FILE_UNKNOWN_CHAIN"), "{e}");
        let e = load(
            &node(""),
            Some("[\"evm:22779\".relay_fee]\nrouter = \"0x7f\"\n"),
        )
        .unwrap_err();
        assert!(
            e.starts_with("FEE_FILE_CONFIG"),
            "router stays in node.toml: {e}"
        );
        let in_node =
            format!("params = {{ relay_fee = {{ \"{FEE_TOKEN}\" = {{ charge = true }} }} }}\n");
        let e = load(
            &OK.replace(
                "signer_key_env = \"K\"\n",
                &format!("signer_key_env = \"K\"\n{in_node}"),
            ),
            None,
        )
        .unwrap_err();
        assert!(e.contains("FEE_KEY_IN_NODE_TOML"), "{e}");
        let c = load(OK, None).unwrap();
        assert_eq!(
            c.chains[0].relay_params().unwrap(),
            RelayParams::default(),
            "no fee file: no table"
        );
        // review N-1: a key that is no token id or default is FEE_FILE_CONFIG, also as a table
        for k in ["router", "targets", "executor", "relay_bound_payee", "nope"] {
            let e = load(
                &node(""),
                Some(&format!("[\"evm:22779\".relay_fee.{k}]\nx = 1\n")),
            )
            .unwrap_err();
            assert!(
                e.starts_with("FEE_FILE_CONFIG") && e.contains(k),
                "{k}: {e}"
            );
        }
        // review N-8: a value that is no table, and a key beside relay_fee
        for (fee, what) in [
            (format!("[\"evm:22779\".relay_fee]\n\"{FEE_TOKEN}\" = 5\n"), "not a table"),
            (format!("[\"evm:22779\"]\nl1_fee = \"op-stack\"\n[\"evm:22779\".relay_fee.\"{FEE_TOKEN}\"]\n"), "holds only"),
        ] {
            let e = load(&node(""), Some(&fee)).unwrap_err();
            assert!(e.starts_with("FEE_FILE_CONFIG") && e.contains(what), "{what}: {e}");
        }
        // review N-5: an error in a merged table names the fee file
        let e = load(
            &node(""),
            Some(&format!(
                "[\"evm:22779\".relay_fee.\"{FEE_TOKEN}\"]\nfee = 1\n"
            )),
        )
        .unwrap_err();
        assert!(
            e.contains("fee file") && e.contains("RELAY_FEE_CONFIG"),
            "{e}"
        );
        // review N-9: a file that is no TOML: the path and the error kind, never a line of it
        let e = load(&node(""), Some("secret-line-xyz = = =\n")).unwrap_err();
        assert!(
            e.starts_with("FEE_FILE_CONFIG") && !e.contains("secret-line-xyz"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review N-1 and V-4 on a NEAR chain: the fee file cannot set `targets` (or any node.toml key) and names only tokens
    /// the chain serves (`tokens`), or `default`. EVM has no static list (refreshed from the client): not checked there.
    #[test]
    fn fee_file_keys_are_served_tokens_or_default() {
        let dir = std::env::temp_dir().join(format!(
            "scaas-fee-keys-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let load = |fee: &str| {
            let mut cfg: Config = toml::from_str(OK).unwrap();
            cfg.chains.push(ChainCfg {
                family: "near".into(),
                network: Some("n1".into()),
                // `executor` served as a token too: a reserved word is refused even then (review V-6)
                tokens: ["token.test.near", "executor"]
                    .map(|a| TokenCfg {
                        address: a.into(),
                        decimals: 6,
                    })
                    .to_vec(),
                params: toml::from_str("[relay_fee]\nrouter = \"r.test.near\"\ntargets = { \"app.test.near\" = [\"go\"] }").unwrap(),
                ..Default::default()
            });
            cfg.fee_file = Some("f.toml".into());
            std::fs::write(dir.join("f.toml"), fee).unwrap();
            cfg.load_fee_file(&dir)
                .map(|_| cfg)
                .map_err(|e| format!("{e:#}"))
        };
        let c = load("[\"near:n1\".relay_fee.\"token.test.near\"]\ncharge = true\n[\"near:n1\".relay_fee.default]\n").unwrap();
        let p = c.chains[1].relay_params().unwrap();
        assert!(p.tokens.contains_key("token.test.near") && p.default.is_some());
        for (fee, what) in [
            (
                "[\"near:n1\".relay_fee.targets]\n\"evil.near\" = [\"drain\"]\n",
                "targets",
            ),
            ("[\"near:n1\".relay_fee.router]\ncharge = true\n", "router"),
            (
                "[\"near:n1\".relay_fee.executor]\ncharge = true\n",
                "executor",
            ),
            (
                "[\"near:n1\".relay_fee.\"other.test.near\"]\ncharge = true\n",
                "other.test.near",
            ),
        ] {
            let e = load(fee).unwrap_err();
            assert!(
                e.starts_with("FEE_FILE_CONFIG") && e.contains(what),
                "{what}: {e}"
            );
        }
        let unserved = "[\"evm:22779\".relay_fee.\"0x00000000000000000000000000000000000000bb\"]\ncharge = true\n";
        assert!(load(unserved).is_ok(), "EVM: no static token list");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_ton_meta_journal_lives_in_the_store_dir() {
        let mut c: Config = toml::from_str(OK).unwrap();
        assert_eq!(c.store_dir(), std::path::PathBuf::from("/var/lib/scaas"));
        let ton = ChainCfg {
            family: "ton".into(),
            network: Some("-239".into()),
            ..Default::default()
        };
        let a = c.adapter_cfg(&ton);
        assert_eq!(
            a.params["meta_journal"].as_str(),
            Some("/var/lib/scaas/ton-meta-ton_-239.json")
        );
        assert!(
            !c.adapter_cfg(&c.chains[0].clone())
                .params
                .contains_key("meta_journal"),
            "TON only"
        );
        c.store.url = "sqlite:node.db".into();
        assert_eq!(c.store_dir(), std::path::PathBuf::from("."));
    }

    #[test]
    fn quorum_above_endpoints_is_refused() {
        let c: Config = toml::from_str(&OK.replace("quorum = 1", "quorum = 2")).unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn non_evm_chain_with_mnemonic_lanes() {
        let raw = format!("{OK}\n[keys]\nmnemonic = {{ env = \"SCAAS_TEST_MNEMONIC\" }}\n\
            [[chains]]\nfamily = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"http://s\"]\nlanes = [0, 1]\n\
            params = {{ package = \"0x2\" }}\n");
        let c: Config = toml::from_str(&raw).unwrap();
        c.validate().unwrap();
        assert_eq!(c.chains[1].chain_key(), "sui:localnet");
        assert_eq!(c.chains[0].chain_key(), "evm:22779");
        assert_eq!(c.chains[1].params["package"].as_str(), Some("0x2"));
        std::env::set_var("SCAAS_TEST_MNEMONIC", "abandon abandon abandon abandon abandon abandon abandon abandon \
            abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
            abandon abandon art");
        let signers = c.lane_signers(&c.chains[1]).unwrap();
        assert_eq!(signers.len(), 2);
        assert_eq!(
            crate::signer::Signer::curve(&signers[0]),
            crate::signer::Curve::Ed25519
        );
    }

    #[test]
    fn raw_key_is_one_lane_and_keys_are_required() {
        let c: Config = toml::from_str(&OK.replace(
            "signer_key_env = \"K\"",
            "signer_key_env = \"K\"\nlanes = [0, 1]",
        ))
        .unwrap();
        assert!(c.validate().is_err());
        let c: Config = toml::from_str(&OK.replace("signer_key_env = \"K\"\n", "")).unwrap();
        assert!(c.validate().is_err(), "no key at all");
        let c: Config = toml::from_str(&OK.replace("evm_chain_number = 22779\n", "")).unwrap();
        assert!(c.validate().is_err(), "evm needs a chain id");
    }

    #[test]
    fn open_gateway_must_be_authenticated() {
        let raw = OK.replace(
            "[[chains]]",
            "[modules]\ngateway = true\ngateway_bind = \"0.0.0.0:8547\"\n[[chains]]",
        );
        let c: Config = toml::from_str(&raw).unwrap();
        assert!(c.validate().is_err());
        let c: Config = toml::from_str(&raw.replace(
            "gateway = true",
            "gateway = true\ngateway_auth = \"hmac\"\ngateway_secret_env = \"S\"",
        ))
        .unwrap();
        c.validate().unwrap();
        let c: Config =
            toml::from_str(&OK.replace("[[chains]]", "[modules]\ngateway = true\n[[chains]]"))
                .unwrap();
        c.validate().unwrap(); // loopback default bind may stay open
    }

    #[test]
    fn breaker_amounts_accept_integers_and_big_strings() {
        let raw = OK.replace("finality =", "breaker = { gas_budget_per_hour = 5000, min_relayer_balance = \"100000000000000000000\" }\nfinality =");
        let c: Config = toml::from_str(&raw).unwrap();
        let b = &c.chains[0].breaker;
        assert_eq!(b.gas_budget_per_hour, Some(5000));
        assert_eq!(b.min_relayer_balance, Some(100_000_000_000_000_000_000));
        assert_eq!(b.spike_ratio, 3.0);
        let c: Config = toml::from_str(OK).unwrap();
        assert_eq!(c.chains[0].breaker.min_relayer_balance, None);
        assert_eq!(c.chains[0].max_index_lag, 100);
        assert_eq!(c.modules.admin_bind, "127.0.0.1:9108");
        assert!(toml::from_str::<Config>(&OK.replace(
            "finality =",
            "breaker = { gas_budget_per_hour = \"x\" }\nfinality ="
        ))
        .is_err());
    }

    /// NET-TON-0014: nor does a GRAM lane, whose jobs make it attach its own coin. The other families start without; the example names
    /// both for each that has a unit to say.
    #[test]
    fn gram_lanes_need_both_spend_limits() {
        let check = |family: &str, breaker: &str| {
            let raw = format!("{OK}\n[keys]\nmnemonic = {{ env = \"SCAAS_TEST_MNEMONIC\" }}\n\
                [[chains]]\nfamily = \"{family}\"\nnetwork = \"testnet\"\nrpc_urls = [\"http://p\"]\nlanes = [0]\n{breaker}\n");
            toml::from_str::<Config>(&raw).unwrap().validate()
        };
        let both = "breaker = { gas_budget_per_hour = 1, min_relayer_balance = 1 }";
        check("ton", both).unwrap();
        for bad in [
            "",
            "breaker = { gas_budget_per_hour = 1 }",
            "breaker = { min_relayer_balance = 1 }",
        ] {
            let e = check("ton", bad).unwrap_err().to_string();
            assert!(
                e.contains("a ton lane needs breaker.gas_budget_per_hour"),
                "{bad}: {e}"
            );
            check("sui", bad).unwrap();
        }
        let example = include_str!("../node.example.toml");
        let example: Config = toml::from_str(example).unwrap();
        for f in ["hedera", "cosmos", "sui", "ton"] {
            let c = example.chains.iter().find(|c| c.family == f).unwrap();
            assert!(c.breaker.gas_budget_per_hour.is_some(), "{f}");
            assert!(c.breaker.min_relayer_balance.is_some(), "{f}");
        }
    }

    /// NET-SOR-0014: a Soroban lane does not start without both spend limits, a job being free to the client. One key differs per
    /// case; an indexer-only node has no lane to limit.
    #[test]
    fn soroban_lanes_need_both_spend_limits() {
        let raw = |modules: &str, params: &str, breaker: &str| {
            format!("{modules}{OK}\n[keys]\nmnemonic = {{ env = \"SCAAS_TEST_MNEMONIC\" }}\n\
            [[chains]]\nfamily = \"soroban\"\nnetwork = \"local\"\nrpc_urls = [\"http://p\"]\nlanes = [0]\n\
            params = {{ network_passphrase = \"x\"{params} }}\n{breaker}\n")
        };
        let fee_cap = ", max_resource_fee_per_job = 1";
        let with_cap = |modules: &str, params: &str, breaker: &str| {
            toml::from_str::<Config>(&raw(modules, params, breaker))
                .unwrap()
                .validate()
        };
        let check = |modules: &str, breaker: &str| with_cap(modules, fee_cap, breaker);
        check(
            "",
            "breaker = { gas_budget_per_hour = 1, min_relayer_balance = 1 }",
        )
        .unwrap();
        for bad in [
            "",
            "breaker = { gas_budget_per_hour = 1 }",
            "breaker = { min_relayer_balance = 1 }",
            "breaker = { gas_budget_per_hour = 1, min_relayer_balance = 0 }",
            "breaker = { gas_budget_per_hour = 0, min_relayer_balance = 1 }",
        ] {
            let e = check("", bad).unwrap_err().to_string();
            assert!(
                e.contains("gas_budget_per_hour") && e.contains("min_relayer_balance"),
                "{bad}: {e}"
            );
        }
        // the third limit, the per-job cap: as the budget, the amount is the operator's, so no default
        let limits = "breaker = { gas_budget_per_hour = 1, min_relayer_balance = 1 }";
        for bad in [
            "",
            ", max_resource_fee_per_job = 0",
            ", max_resource_fee_per_job = \"x\"",
        ] {
            let e = with_cap("", bad, limits).unwrap_err().to_string();
            assert!(e.contains("max_resource_fee_per_job"), "{bad}: {e}");
        }
        with_cap("[modules]\nsubmit = false\n", "", "").unwrap();
        for ok in [1, 100] {
            check("", &format!("breaker = {{ gas_budget_per_hour = 1, min_relayer_balance = 1, call_budget_pct = {ok} }}")).unwrap();
        }
        for bad in [0, 101] {
            let e = check("", &format!("breaker = {{ gas_budget_per_hour = 1, min_relayer_balance = 1, call_budget_pct = {bad} }}")).unwrap_err();
            assert!(e.to_string().contains("call_budget_pct"), "{bad}: {e}");
        }
    }

    #[test]
    fn pi_chain_lanes_use_the_chain_coin_type() {
        use crate::signer::Signer;
        // Soroban family, Pi Network passphrase, SLIP-44 314159 (bip_utils 2.9.3, the 24-word "abandon … art").
        let raw = format!("{OK}\n[keys]\nmnemonic = {{ env = \"SCAAS_TEST_MNEMONIC\" }}\n\
            [[chains]]\nfamily = \"soroban\"\nnetwork = \"pi-testnet\"\nrpc_urls = [\"http://p\"]\nlanes = [0, 1]\n\
            coin_type = 314159\nparams = {{ network_passphrase = \"Pi Testnet\", max_resource_fee_per_job = 1 }}\n\
            breaker = {{ gas_budget_per_hour = 1, min_relayer_balance = 1 }}\n");
        let c: Config = toml::from_str(&raw).unwrap();
        c.validate().unwrap();
        std::env::set_var("SCAAS_TEST_MNEMONIC", "abandon abandon abandon abandon abandon abandon abandon abandon \
            abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
            abandon abandon art");
        let strkeys: Vec<String> = c
            .lane_signers(&c.chains[1])
            .unwrap()
            .iter()
            .map(|s| crate::signer::stellar_account_strkey(&s.public_key()))
            .collect();
        assert_eq!(
            strkeys,
            [
                "GC34MI42VEGPVUDNHHM3FCVAQ2P6I2B4D3NANHXNDPFCWXQRX73S4DOB",
                "GAUCCGUGT4FQU2USKSZWZXGGRGIWVA6LTDZLNSIXVR4RZTB6LS7VTI4E"
            ]
        );
        let stellar: Config = toml::from_str(&raw.replace("coin_type = 314159\n", "")).unwrap();
        let s0 = crate::signer::stellar_account_strkey(
            &stellar.lane_signers(&stellar.chains[1]).unwrap()[0].public_key(),
        );
        assert_eq!(
            s0, "GB3TCCIC6KLYKM72PX7KA6RNYC2BHC7DQYDMEAAN7PDMUZQD7UKJGSSY",
            "no coin_type: Stellar 148"
        );
        let bad: Config = toml::from_str(&raw.replace("314159", "2147483648")).unwrap();
        assert!(
            bad.validate().is_err(),
            "coin type must be a hardened SLIP-44 index"
        );
        let raw_key: Config =
            toml::from_str(&OK.replace("signer_key_env", "coin_type = 1\nsigner_key_env")).unwrap();
        assert!(
            raw_key.validate().is_err(),
            "coin_type only applies to mnemonic lanes"
        );
    }

    #[test]
    fn unknown_finality_mode_is_refused() {
        let c: Config = toml::from_str(&OK.replace("\"depth\"", "\"soft\"")).unwrap();
        assert!(c.validate().is_err());
    }

    const EXTERNAL_PULL: &str = "[external_pull]\nurl = \"http://external-pull:8069\"\ndatabase = \"pulldb\"\nrelay_api_key_env = \"R\"\n\
                        indexer_api_key_env = \"I\"\n";
    const NO_LEGACY: &str =
        "[modules]\nsubmit = false\nindexer = false\nadmin_bind = \"\"\n[[chains]]";

    fn bad(raw: &str) -> bool {
        toml::from_str::<Config>(raw)
            .map(|c| c.validate().is_err())
            .unwrap_or(true)
    }

    #[test]
    fn store_is_required_and_external_pull_is_legacy() {
        assert!(OK.starts_with(&format!("\n{EXTERNAL_PULL}")));
        assert!(
            toml::from_str::<Config>(
                &OK.replace("[store]\nurl = \"sqlite:///var/lib/scaas/node.db\"\n", "")
            )
            .is_err(),
            "[store] is required"
        );
        let no_external_pull = OK.replace(EXTERNAL_PULL, "");
        assert!(
            bad(&no_external_pull),
            "submit/indexer/admin still need [external_pull] (R104)"
        );
        let c: Config = toml::from_str(&no_external_pull.replace("[[chains]]", NO_LEGACY)).unwrap();
        c.validate().unwrap();
        assert!(c.external_pull.is_none());
        assert!(
            bad(&OK.replace("sqlite:///var/lib/scaas/node.db", "postgres://u@h/db")),
            "P1b"
        );
        let c: Config = toml::from_str(OK).unwrap();
        assert_eq!(
            (c.store.job_retention_secs, c.store.feed_retention_secs),
            (30 * 86_400, 7 * 86_400)
        );
        assert_eq!(
            (c.api.bind.as_str(), c.api.lease_hold_after_start_secs),
            ("127.0.0.1:8548", 15)
        );
        assert_eq!(c.api.admin_auth.modes, ["builtin"]);
        assert_eq!(
            (
                c.api.admin_auth.session_ttl_secs,
                c.api.admin_auth.login_max_failures
            ),
            (900, 10)
        );
        assert!(!c.gossip.enabled && c.transport.quic && c.identity.is_none());
        assert_eq!(
            (
                c.chains[0].profile.as_str(),
                c.chains[0].gossip,
                c.chains[0].exclusive_ms
            ),
            ("private", false, 7000)
        );
        assert_eq!(c.chains[0].pool_max_valid_for_secs, 2_592_000);
    }

    #[test]
    fn admin_auth_modes_are_validated() {
        let with = |t: &str| OK.replace("[[chains]]", &format!("{t}\n[[chains]]"));
        assert!(bad(&with("[api.admin_auth]\nmodes = []")));
        assert!(
            bad(&with("[api.admin_auth]\nmodes = [\"oidc\"]")),
            "no issuers before P2b"
        );
        assert!(bad(&with("[api.admin_auth]\nmodes = [\"password\"]")));
        assert!(bad(&with("[api]\nadmin_cors_origins = [\"*\"]")));
        let c: Config = toml::from_str(&with(
            "[api]\nbind = \"127.0.0.1:8600\"\nmaster_key = { env = \"M\" }\n\
                                              admin_cors_origins = [\"https://app.example.com\"]",
        ))
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.api.bind, "127.0.0.1:8600");
    }

    const C0: &str = "0x00000000000000000000000000000000000000c0";

    #[test]
    fn bootstrap_lists_are_validated() {
        let ns = |t: &str| format!("{OK}\n[[namespaces]]\n{t}\n");
        toml::from_str::<Config>(&ns(
            "name = \"external-pull-prod\"\nchains = [\"evm:22779\"]\nallow_call = true",
        ))
        .unwrap()
        .validate()
        .unwrap();
        assert!(bad(&ns("name = \"~gateway\"")), "reserved");
        assert!(bad(&ns("name = \"External-Pull\"")));
        assert!(bad(&ns("name = \"ab\"")));
        assert!(
            bad(&ns("name = \"external-pull\"\nchains = [\"evm:1\"]")),
            "chain not configured"
        );
        assert!(
            bad(&format!(
                "{}\n[[namespaces]]\nname = \"external-pull\"\n",
                ns("name = \"external-pull\"")
            )),
            "twice"
        );
        let peer = |t: &str| {
            format!(
                "{OK}\n[[mesh.peers]]\nname = \"a\"\nurl = \"https://a.example.net:8550\"\n\
                                      spki_sha256 = \"{}\"\n{t}\n",
                "9f".repeat(32)
            )
        };
        toml::from_str::<Config>(&peer("class = \"open\""))
            .unwrap()
            .validate()
            .unwrap();
        toml::from_str::<Config>(&peer("class = \"private\"\nchains = [\"evm:22779\"]"))
            .unwrap()
            .validate()
            .unwrap();
        assert!(
            bad(&peer("class = \"private\"")),
            "private peer without chains"
        );
        assert!(bad(&peer("class = \"open\"").replace("https://", "http://")));
        assert!(bad(
            &peer("class = \"open\"").replace(&"9f".repeat(32), &"9F".repeat(32))
        ));
        let pol = |t: &str| {
            format!(
                "{OK}\n[[mesh.policy]]\nchain = \"evm:22779\"\nsupport = \"full\"\n\
                                     pool_visibility = \"open\"\n{t}\n"
            )
        };
        toml::from_str::<Config>(&pol(&format!(
            "contract = \"{C0}\"\nselector = \"0x12345678\"\nsubmit = true"
        )))
        .unwrap()
        .validate()
        .unwrap();
        toml::from_str::<Config>(&pol("contract = \"*\"\nselector = \"*\""))
            .unwrap()
            .validate()
            .unwrap();
        assert!(
            bad(&pol("contract = \"*\"\nselector = \"*\"\nsubmit = true")),
            "MESH R86"
        );
        assert!(bad(&pol(&format!(
            "contract = \"{C0}\"\nselector = \"0x1234\""
        ))));
        assert!(bad(&pol(&format!(
            "contract = \"{C0}\"\nselector = \"*\"\nmin_fee = \"1e3\""
        ))));
        assert!(
            bad(&pol(&format!(
                "contract = \"{C0}\"\nselector = \"*\"\ngossip = true"
            ))),
            "private chain"
        );
        assert!(
            bad(&pol("contract = \"0xC0\"\nselector = \"*\"")),
            "not an address of the chain's family"
        );
    }

    #[test]
    fn gossip_sections_parse_without_networking() {
        let g = format!(
            "{OK}\n[gossip]\nenabled = true\nlisten = [\"/ip4/0.0.0.0/udp/4001/quic-v1\"]\n"
        );
        assert!(bad(&g), "needs [identity]");
        let c: Config = toml::from_str(&format!(
            "{g}[identity]\nkey = {{ file = \"/etc/scaas/node.key\" }}\n\
                                                [transport]\ntcp = false\n"
        ))
        .unwrap();
        c.validate().unwrap();
        assert!(c.transport.quic && !c.transport.tcp && c.gossip.max_established == 50);
        assert!(
            bad(&OK.replace("finality =", "gossip = true\nfinality =")),
            "a private chain never gossips"
        );
        toml::from_str::<Config>(&OK.replace(
            "finality =",
            "profile = \"public\"\ngossip = true\nfinality =",
        ))
        .unwrap()
        .validate()
        .unwrap();
        assert!(bad(
            &OK.replace("finality =", "profile = \"open\"\nfinality =")
        ));
    }

    #[test]
    fn boot_set_maps_toml_to_store_rows() {
        let raw = OK.replace("finality =", "tokens = [{ address = \"0xCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD\", decimals = 6 }]\n\
            breaker = { gas_budget_per_hour = \"100000000000000000000\" }\nfinality =")
            + "\n[[namespaces]]\nname = \"external-pull\"\nchains = [\"evm:22779\", \"evm:22779\"]\n";
        let c: Config = toml::from_str(&raw).unwrap();
        c.validate().unwrap();
        let set = c.boot_set(&[vec!["0xAA".into()]]);
        assert_eq!(set.chains[0].chain_key, "evm:22779");
        assert_eq!(set.chains[0].state, "active");
        assert_eq!(
            set.tokens[0].address, "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "one spelling per EVM token"
        );
        assert_eq!(
            set.lanes,
            [store::LaneRow {
                chain_key: "evm:22779".into(),
                label: "0xAA".into(),
                account_index: 0,
                journal_max: None
            }]
        );
        assert_eq!(set.namespaces[0].chains, ["evm:22779"]);
        let b: serde_json::Value = serde_json::from_str(&set.chains[0].breaker).unwrap();
        assert_eq!(
            b["gas_budget_per_hour"], "100000000000000000000",
            "u128 amounts as decimal text"
        );
        let back: BreakerCfg = serde_json::from_value(b).unwrap();
        assert_eq!(back.gas_budget_per_hour, Some(100_000_000_000_000_000_000));
    }

    #[test]
    fn addresses_and_selectors_take_one_spelling() {
        let ck = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"; // EIP-55, pasted from an explorer
        let low = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let hedera =
            "[[chains]]\nfamily = \"hedera\"\nevm_chain_number = 296\nrpc_urls = [\"http://h\"]\n\
                      signer_key_env = \"K\"\nfinality = { mode = \"instant\" }\n\
                      tokens = [{ address = \"0.0.1234\", decimals = 6 }]\n";
        let raw = OK.replace("finality =", &format!("tokens = [{{ address = \"{ck}\", decimals = 6 }}]\nfinality ="))
            + hedera
            + &format!("[[mesh.policy]]\nchain = \"evm:22779\"\ncontract = \"{ck}\"\nselector = \"0xA9059CBB\"\n\
                        support = \"none\"\npool_visibility = \"none\"\n\
                        [[mesh.policy]]\nchain = \"evm:22779\"\ncontract = \"*\"\nselector = \"*\"\n\
                        support = \"full\"\npool_visibility = \"open\"\n");
        let c: Config = toml::from_str(&raw).unwrap();
        c.validate().unwrap();
        let set = c.boot_set(&[vec!["0xaa".into()], vec!["0xbb".into()]]);
        assert_eq!(set.tokens[0].address, low);
        assert_eq!(
            set.tokens[1].address, "0x00000000000000000000000000000000000004d2",
            "Hedera 0.0.N = long-zero"
        );
        assert_eq!(
            (
                set.policy[0].contract.as_str(),
                set.policy[0].selector.as_str()
            ),
            (low, "0xa9059cbb")
        );
        let rows: Vec<crate::mesh::accept::PolicyRow> =
            serde_json::from_value(serde_json::to_value(&set.policy).unwrap()).unwrap();
        let hit = crate::mesh::accept::lookup(&rows, "evm:22779", low, "0xa9059cbb");
        assert_eq!(
            hit.map(|r| r.support),
            Some(crate::mesh::accept::Support::None),
            "the deny row matches; no fall-through to (*, *)"
        );
        assert!(
            bad(&raw.replace(ck, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")),
            "bad EIP-55 checksum (ExternalPull refuses it)"
        );
        assert!(bad(&raw.replace("0.0.1234", "0.1.1234")));
    }

    #[test]
    fn listener_binds_never_collide() {
        let with = |t: &str| OK.replace("[[chains]]", &format!("{t}\n[[chains]]"));
        toml::from_str::<Config>(&with("[modules]\ngateway = true"))
            .unwrap()
            .validate()
            .unwrap(); // distinct defaults
        assert!(bad(&with("[api]\nbind = \"127.0.0.1:9108\"")), "admin_bind");
        assert!(
            bad(&with(
                "[api]\nbind = \"127.0.0.1:8547\"\n[modules]\ngateway = true"
            )),
            "gateway_bind"
        );
        assert!(
            bad(&with(
                "[api]\nbind = \"0.0.0.0:8547\"\n[modules]\ngateway = true"
            )),
            "the wildcard takes the port"
        );
        assert!(
            bad(&with(
                "[modules]\ngateway = true\ngateway_bind = \"127.0.0.1:9108\""
            )),
            "gateway vs admin"
        );
        toml::from_str::<Config>(&with("[api]\nbind = \"127.0.0.1:8547\""))
            .unwrap()
            .validate()
            .unwrap(); // gateway off
        toml::from_str::<Config>(&with("[api]\nbind = \"127.0.0.2:9108\""))
            .unwrap()
            .validate()
            .unwrap(); // other host
    }

    #[test]
    fn retention_is_bounded() {
        assert!(bad(&OK.replace(
            "[store]\n",
            "[store]\njob_retention_secs = 999999999999\n"
        )));
        assert!(bad(&OK.replace(
            "[store]\n",
            "[store]\nfeed_retention_secs = 999999999999\n"
        )));
        toml::from_str::<Config>(
            &OK.replace("[store]\n", "[store]\njob_retention_secs = 315360000\n"),
        )
        .unwrap()
        .validate()
        .unwrap();
    }

    /// A line of `n` generations: generation `i` at `0x0i…0i`, its predecessor generation `i − 1`'s, bound to `uid`.
    fn line(n: u8, uid: B256) -> Vec<UaGen> {
        (1..=n)
            .map(|i| UaGen {
                registry: Address::repeat_byte(i),
                chain_uid: uid,
                generation: i,
                predecessor: if i == 1 {
                    Address::ZERO
                } else {
                    Address::repeat_byte(i - 1)
                },
                pqz: i == 1,
                tx_gas_cap: 1 << 24,
            })
            .collect()
    }

    /// CTR-UA-0065: the start check of `ua_registries`, one change at a time from a valid line of three (the positive control): an
    /// entry of another chain, two of generation 1, a gap (generation 2 missing; a generation skipped), a fork, a generation 1 with
    /// a predecessor, 17 entries (and a generation above 16): each refused by its name. The old one-registry key is refused by name.
    #[test]
    fn config_ua_registries_validated() {
        let uid = B256::repeat_byte(0x24);
        let ok = line(3, uid);
        assert_eq!(order_ua_line(uid, &ok).unwrap(), ok, "positive control");
        assert_eq!(order_ua_line(uid, &[]).unwrap(), vec![], "no registry");
        let refused = |gens: &[UaGen], name: &str| {
            let e = order_ua_line(uid, gens).unwrap_err().to_string();
            assert!(e.starts_with(&format!("{name}: ")), "{name}: {e}");
        };
        let mut g = ok.clone();
        g[1].chain_uid = B256::repeat_byte(0x25);
        refused(&g, UA_LINE_CHAIN_UID);
        let mut g = ok.clone();
        g.push(UaGen {
            registry: Address::repeat_byte(9),
            ..ok[0]
        });
        refused(&g, UA_LINE_ROOT);
        let mut g = ok.clone();
        g[0].predecessor = Address::repeat_byte(9);
        refused(&g, UA_LINE_ROOT);
        refused(&[ok[0], ok[2]], UA_LINE_GAP);
        let mut g = ok.clone();
        g[2].generation = 4;
        refused(&g, UA_LINE_GAP);
        let mut g = ok.clone();
        g[2].predecessor = ok[0].registry;
        refused(&g, UA_LINE_FORK);
        refused(&line(17, uid), UA_LINE_DEPTH);
        let mut g = ok.clone();
        g[2].generation = 17;
        refused(&g, UA_LINE_DEPTH);
        assert_eq!(
            order_ua_line(uid, &line(16, uid)).unwrap().len(),
            16,
            "16 generations fit"
        );
        // at load: the old key by name, 17 entries, one entry twice
        let load = |extra: &str| -> Result<Config> {
            let c: Config = toml::from_str(&format!("{OK}{extra}\n"))?;
            c.validate().map(|_| c)
        };
        let one = format!("{:#x}", Address::repeat_byte(1));
        let e = format!(
            "{:#}",
            load(&format!("ua_registry = \"{one}\"")).unwrap_err()
        );
        assert!(
            e.contains("ua_registry is replaced by ua_registries"),
            "{e}"
        );
        let list = |n: u8| {
            (1..=n)
                .map(|i| format!("\"{:#x}\"", Address::repeat_byte(i)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let c = load(&format!("ua_registries = [{}]", list(2))).unwrap();
        assert_eq!(
            c.chains[0].ua_registries,
            [Address::repeat_byte(1), Address::repeat_byte(2)]
        );
        let e = format!(
            "{:#}",
            load(&format!("ua_registries = [{}]", list(17))).unwrap_err()
        );
        assert!(e.contains(UA_LINE_DEPTH), "{e}");
        let e = format!(
            "{:#}",
            load(&format!("ua_registries = [\"{one}\", \"{one}\"]")).unwrap_err()
        );
        assert!(e.contains(UA_LINE_FORK), "{e}");
    }

    /// CTR-UA-0065: the order written in the config carries no meaning: every permutation of a line of four orders the same.
    #[test]
    fn config_order_free() {
        let uid = B256::repeat_byte(0x24);
        let ok = line(4, uid);
        for p in [[3, 1, 0, 2], [3, 2, 1, 0], [1, 0, 3, 2], [0, 1, 2, 3]] {
            let shuffled: Vec<UaGen> = p.iter().map(|i| ok[*i]).collect();
            assert_eq!(order_ua_line(uid, &shuffled).unwrap(), ok, "{p:?}");
        }
    }
}
