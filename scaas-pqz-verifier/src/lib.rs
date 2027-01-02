// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas-pqz-verifier`: the reference PQZ verifier (off-chain) of the PQZ verifier mode (3f spec §11.2). **UNAUDITED.**
//!
//! A separately operated trust role: a token in `OFFCHAIN` mode names this verifier's UA, and the verifier signs a
//! `PqzVerdict` (spec §5) for a proof only when pqz-ffi, byte for byte the precompile, answers `…01` on the statement the
//! token's own view rebuilds from state, and every key that statement names passes spec §6 (3g KV-12). It verifies
//! public bytes only and decrypts nothing (ARCH-POS-0013). A refusal is a named error, never a signature.

pub mod abi;
pub mod auth;
pub mod chain;
mod checks;
mod held;
pub mod http;
mod kept;
mod key;
pub mod lean;
pub mod mailbox;
pub mod msig;
pub mod records;
#[cfg(test)]
mod wire;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy::primitives::hex;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::sol_types::{Eip712Domain, SolCall, SolInterface, SolStruct, SolValue};
use anyhow::Context;
use pqz_ffi::stmt::{self, Form};
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::verify_store::{Dir, StoreLimits};
use scaas_rpc::RpcError;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use abi::ISecondAuditorRefusal::ISecondAuditorRefusalErrors as SecondRefusal;
use abi::{
    IPqzPool, IPqzSecondAuditor, IPqzTaxedPayment, IPqzToken, IUARegistry, PqzBurnArgs,
    PqzMultiArgs, PqzPayWithTaxArgs, PqzPoolDelivery, PqzPoolDigest, PqzPoolLink, PqzPoolLinkOpen,
    PqzPoolNoteIn, PqzPoolOutput, PqzPoolPayWithTax, PqzPoolPayWithTaxSecondAuditor,
    PqzPoolRagequit, PqzPoolTaxOutput, PqzPoolTaxSecondAuditorOutput, PqzPoolWithdraw,
    PqzPoolWithdrawHidden, PqzPoolWithdrawHiddenSecondAuditorArgs, PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepASecondAuditorArgs, PqzPoolWithdrawStepB,
    PqzPoolWithdrawStepBSecondAuditorArgs, PqzSecondAuditorArgs, PqzTaxSecondAuditorArgs,
    PqzTransferArgs, PqzVerdict, TaxedBlobView, UAAuth, Unwrap,
};
use chain::{Block, Chain, ChainError};

pub use held::ShareUse;
pub use key::{
    load_keystore, load_mnemonic, load_mnemonic_file, password_from_env, read_secret_file,
    PqVerdictKey, VerdictKey, VerdictSigner, MLDSA44, MLDSA65, SECP256K1, SECRET_FILE_MAX,
};
pub use pqz_ffi::{Word, INVALID, VALID};

/// pqz-ffi's verdict on a precompile input `u8(op) ‖ be32(len) ‖ statement ‖ proof`; in production [`offchain`].
pub type Pqz = Arc<dyn Fn(&[u8]) -> Result<Word, pqz_ffi::Error> + Send + Sync>;

/// The production [`Pqz`] (three-key spec K3-0004): `pqz_offchain::verify_offchain`, the precompile's verifiers plus
/// `PQZL_SPLIT_ID` and `PQZL_TAX_SPLIT_ID` (an opening token's split transfer and taxed payment, which the precompile never
/// serves), with the precompile's answers:
/// `…01` / `…00`, a revert over `MAX_INPUT`, a fault of this node as `NodeFault`. Op 6 (self-test) is `…00` here.
pub fn offchain(input: &[u8]) -> Result<Word, pqz_ffi::Error> {
    if input.len() > pqz_ffi::MAX_INPUT {
        return Err(pqz_ffi::Error::Revert);
    }
    match pqz_offchain::verify_offchain(input) {
        Ok(true) => Ok(VALID),
        Ok(false) => Ok(INVALID),
        Err(_) => Err(pqz_ffi::Error::NodeFault),
    }
}

/// The probe's statement (spec §4.2, the typo guard before a verifier transfer). No token builds these bytes, so its
/// verdict fits no operation: every statement a token builds and hashes into `statementHash` is one of the set's
/// `STMT_*` lengths, every one at least 640 bytes (a debit's header alone is 640, a disclosure's 9-word head is followed
/// by a key); these 27 bytes are shorter than one word. Two different preimages of keccak256, so the probe's `statementHash` equals a real one only
/// by a collision, and a real debit's `_check` refuses the probe verdict `PqzVerdictMismatch(3)` (`tests/anvil.rs`).
pub const PROBE_STATEMENT: &[u8] = b"SCAAS-PQZ-VERIFIER-PROBE-V1";
/// JSON nesting allowed below the request object: `op` → `args` → `legs` → a leg.
pub const MAX_DEPTH: usize = 4;
const PQZ_MLWE: u16 = 0x0142;
const OFFCHAIN: u8 = 1;
const HEADER: usize = stmt::HEADER_BYTES;
const PK: usize = stmt::PK_BYTES;
/// `UARegistry.MAX_GENERATION` (CTR-UA-0070): a registry line holds up to 16 generations.
pub const MAX_GENERATION: u8 = 16;
/// One sealed opening in an op blob, `mlkemCt(1568) ‖ x25519Eph(32) ‖ sealedSeed(48)` (`PqzCore.OPEN`; pqz-ffi's
/// `opening::OPENING`, which is built with its `prove` feature only).
const OPENING: usize = 1568 + 32 + 48;
/// The verified-key cache's bound; full, it starts over (the ownership record is kept).
const CACHE_MAX: usize = 1 << 16;
/// The ownership record's bound (`pqzKeyHash` → `(ua, version)`, about 100 B an entry); full, a new key is refused.
const OWNER_MAX: usize = 1 << 18;
/// The 45-byte EIP-1167 proxy around the release address that heads every factory instance's code (`ChainEnvCode`).
const PROXY_HEAD: [u8; 10] = hex!("363d3d373d3d3d363d73");
const PROXY_TAIL: [u8; 15] = hex!("5af43d82803e903d91602b57fd5bf3");

/// `PURPOSE_PQZ_VERDICT` (`UAKinds`).
pub fn purpose_pqz_verdict() -> B256 {
    keccak256("scaas.ua.purpose.pqz-verdict.v1")
}

/// `keyHashOf(0x0142, key)` (`UAKinds`): `keccak256(groupTag("pqz-mlwe") ‖ key)`.
pub fn pqz_key_hash(key: &[u8]) -> B256 {
    keccak256([keccak256("scaas.ua.group.pqz-mlwe.v1").as_slice(), key].concat())
}

/// Every statement length of this build's set that a token builds (its `STMT_*`: op 1 with and without the auditor,
/// burn / refresh, the disclosures, op 7 at every built `(M, auditorOn)`) but the taxed payment's eight, which are its entry's
/// alone (`stmt::tax::TAX_FORMS`, VS-0003; each under op 7's largest); `R_REG`'s is no token's.
pub fn statement_lengths() -> Vec<usize> {
    let mut v = vec![
        Form::Transfer.stmt_len(),
        Form::Transfer0.stmt_len(),
        Form::Burn.stmt_len(),
        Form::DiscloseSender.stmt_len(),
        // the three-key model (K3-0004): an opening token's split transfer, `u_f` appended (`PQZL_SPLIT_ID`)
        Form::TransferSplit.stmt_len(),
        Form::TransferSplit0.stmt_len(),
    ];
    for &m in stmt::built_legs(&stmt::PQZL_ID) {
        v.extend([stmt::multi_len(m, false), stmt::multi_len(m, true)]);
    }
    v
}

/// The request body limit (spec §11.2), set from this build's set: the largest statement and `MAX_PROOF` (PQZL), doubled
/// for hex, plus 4 KiB; `op.args` carries the operation's ciphertext parts once more (at most a statement's bytes), so
/// the statement counts twice.
pub fn body_limit() -> usize {
    2 * (2 * statement_lengths().into_iter().max().unwrap_or(0) + stmt::MAX_PROOF_PQZL) + 4096
}

/// The service's own configuration (`pqz-verifier.example.toml`); no secret in it. One process serves one chain, pinned
/// here: its chain id, its `chainUid` and the UA registry (with its generation) every served token must name. The digest
/// signed is built from these values only (Fable C-1).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    /// the chain's JSON-RPC endpoints, one or more, asked in order (ARCH-POS-0015: failover; one request's reads from one
    /// node at one block)
    pub rpc_urls: Vec<String>,
    /// the chain served; every RPC endpoint must answer it at start, every request must name it
    pub chain_id: u64,
    /// the chain's `chainUid`: the word derived from its block 0 hash and `chain_id` (NET-ALL-0022), the salt of the token's and
    /// the registry's EIP-712 domains
    pub chain_uid: B256,
    /// the UA registry every served token names in its code
    pub registry: Address,
    /// that registry's generation (1 to 16, CTR-UA-0070): its domain's version
    pub registry_generation: u8,
    /// key source (a) (VS-0014): the keystore's path; exactly one of this and the seed file `<mnemonic_env>_FILE`
    #[serde(default)]
    pub keystore: Option<PathBuf>,
    /// the name of the environment variable that holds the keystore's password (or `<name>_FILE`, a file holding it)
    #[serde(default = "default_password_env")]
    pub keystore_password_env: String,
    /// key source (b) (VS-0014): `<mnemonic_env>_FILE` names a secret file holding a BIP-39 seed of 24 words; the plain
    /// variable `<mnemonic_env>` is refused
    #[serde(default = "default_mnemonic_env")]
    pub mnemonic_env: String,
    /// the seed's derivation path (VS-0014, owner ruling 2): account and index, 0 and 0 by default
    #[serde(default)]
    pub account: u32,
    #[serde(default)]
    pub index: u32,
    /// normal mode (VS-0014): a key that is not post-quantum (`secp256k1`, the control) starts only with this on
    #[serde(default)]
    pub allow_non_post_quantum_key: bool,
    /// local tests only (VS-0014): a seed in the plain variable `<mnemonic_env>` is read only with this on; a setting of
    /// its own, never implied by the other
    #[serde(default)]
    pub allow_seed_in_variable: bool,
    /// the verdict key's kind (VS-0014): `mldsa65` (the default) or `mldsa44`; `secp256k1`, today's native key, the
    /// control. The keystore's 32 bytes do not say their kind: this names it (CTR-PQZ-0028's Change of 2026-12-16).
    #[serde(default = "default_key_kind")]
    pub key_kind: String,
    pub valid_minutes: u64,
    pub concurrency: usize,
    pub queue: usize,
    pub rate_per_minute: u32,
    /// the entries of VS-0003's map this service answers; any other is `OP_NOT_SERVED`
    pub entries: Vec<String>,
    /// `expiresAt` is at most this far ahead (VS-0004)
    #[serde(default = "default_request_max_secs")]
    pub request_max_secs: u64,
    /// `verdictValidUntil` is at most this far ahead, 60 to 3,600 (VS-0004)
    pub valid_max_secs: u64,
    /// the longest leaf signature of a request's `UASig` (VS-0005)
    pub sig_max: u32,
    /// how long a request's answer waits for its final record (VS-0020)
    #[serde(default = "default_sync_wait_ms")]
    pub sync_wait_ms: u64,
    /// how long a record is kept past the later of its two expiries (VS-0023)
    #[serde(default = "default_result_keep_secs")]
    pub result_keep_secs: u64,
    /// the signer's durable record store (VS-0011): a SQLite file, one for all endpoints of the signer
    pub record_store: PathBuf,
    /// how many PQZ keys that store holds (VS-0011); at the bound a new key is `KEY_RECORD_FULL`
    pub key_claims_max: u64,
    /// how many rows of one listing of a store are read (VS-0036); the ones over it wait
    pub list_max: u32,
    /// the pause between two passes over one store, and between two passes of the records (VS-0019)
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    /// what the signer keeps (VS-0027), each on by default: the public signing key of each UA it served
    #[serde(default = "default_keep")]
    pub keep_signing_keys: bool,
    /// the public PQZ keys that passed its check
    #[serde(default = "default_keep")]
    pub keep_pqz_keys: bool,
    /// the public KEM keys of each UA it served
    #[serde(default = "default_keep")]
    pub keep_kem_keys: bool,
    /// the proofs it answered valid, a disclosure's never
    #[serde(default = "default_keep")]
    pub keep_proofs: bool,
    /// the most bytes of all kept keys together; a full store drops its oldest items
    #[serde(default = "default_keep_keys_bytes")]
    pub keep_keys_bytes: u64,
    /// the most bytes of all kept proofs together, their order their own
    #[serde(default = "default_keep_proofs_bytes")]
    pub keep_proofs_bytes: u64,
    /// VS-0081, the kept proofs of tokens whose transactions may carry the hash alone: the shortest time, in seconds, the operator
    /// states it keeps a landed one; 0, the default: no statement, and none is held
    #[serde(default)]
    pub keep_proofs_secs: u64,
    /// the share of `keep_proofs_bytes` for those not landed yet
    #[serde(default = "default_keep_proofs_unlanded_share")]
    pub keep_proofs_unlanded_share: f64,
    /// and for those of one token
    #[serde(default = "default_keep_proofs_token_share")]
    pub keep_proofs_token_share: f64,
    /// the `msig` verifier this signer is a member of (VS-0050); none by default
    #[serde(default)]
    pub msig: Option<msig::MsigConfig>,
    /// the mailbox (VS-0030): each store by a name of its own, which the records keep as a destination; none by default
    #[serde(default)]
    pub mailbox: BTreeMap<String, MailboxConfig>,
    /// release (implementation) address → parameter set
    pub releases: BTreeMap<Address, String>,
    /// which block is final where state is read for the kept proofs: the node's own two modes and words
    #[serde(default)]
    pub finality: Finality,
    /// CLI-RPC-0012: `failover` (the default: one node answers a whole request, every `rpc_urls` endpoint a node the operator
    /// trusts) or `strict_majority` (two endpoints or more: every chain read of a request agreed by ⌊n/2⌋ + 1 of them at one
    /// block, by hash, before the proof is checked)
    #[serde(default)]
    pub rpc_policy: RpcPolicy,
}

/// A store by its adapter (VS-0036).
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "adapter", rename_all = "snake_case", deny_unknown_fields)]
pub enum MailboxConfig {
    /// rows as files in a directory local processes share: its permissions are its only credentials
    Dir { path: PathBuf },
}

/// The block that is final: `{ mode = "tag" }`, the `finalized` tag, the default; or `{ mode = "depth", depth = N }`, N blocks behind the
/// head, at least 1, for a chain whose nodes serve no such tag. One never stands in for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Finality {
    // a struct, so that a `depth` beside it is refused
    Tag {},
    Depth { depth: std::num::NonZeroU64 },
}

impl Default for Finality {
    fn default() -> Self {
        Self::Tag {}
    }
}

/// The chain reads' policy (CLI-RPC-0012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPolicy {
    #[default]
    Failover,
    StrictMajority,
}

fn default_key_kind() -> String {
    "mldsa65".into()
}

fn default_request_max_secs() -> u64 {
    600
}

fn default_sync_wait_ms() -> u64 {
    2_000
}

fn default_result_keep_secs() -> u64 {
    86_400
}

fn default_poll_ms() -> u64 {
    2_000
}

fn default_keep() -> bool {
    true
}

fn default_keep_keys_bytes() -> u64 {
    256 << 20
}

fn default_keep_proofs_bytes() -> u64 {
    4 << 30
}

fn default_keep_proofs_unlanded_share() -> f64 {
    0.125
}

fn default_keep_proofs_token_share() -> f64 {
    0.25
}

fn default_password_env() -> String {
    "SCAAS_PQZ_VERIFIER_PASSWORD".into()
}

fn default_mnemonic_env() -> String {
    "SCAAS_PQZ_VERIFIER_MNEMONIC".into()
}

impl Config {
    /// The verdict key from exactly one source (VS-0014): the keystore with its password, or the seed file
    /// `<mnemonic_env>_FILE`; both named, neither, or a seed in the plain variable `<mnemonic_env>` is a named refusal.
    pub fn verdict_key(&self) -> anyhow::Result<Box<dyn VerdictSigner>> {
        let kind = self.key_kind()?;
        let file_var = format!("{}_FILE", self.mnemonic_env);
        // review CX-6: the plain variable's copy zeroed on every path, a refusal's too
        if let Some(raw) = std::env::var_os(&self.mnemonic_env)
            .map(|v| zeroize::Zeroizing::new(v.into_encoded_bytes()))
        {
            if !self.allow_seed_in_variable {
                anyhow::bail!(
                    "the verifier key: env {} holds a seed in a plain variable: refused (name a file with {file_var}; \
                     allow_seed_in_variable is for local tests only)",
                    self.mnemonic_env
                );
            }
            if self.keystore.is_some() || std::env::var_os(&file_var).is_some() {
                anyhow::bail!(
                    "the verifier key: env {} and another source both named (one source only)",
                    self.mnemonic_env
                );
            }
            return load_mnemonic(
                &raw,
                &format!("the seed (env {}, a plain variable)", self.mnemonic_env),
                kind,
                self.account,
                self.index,
            );
        }
        match (&self.keystore, std::env::var_os(&file_var)) {
            (Some(_), Some(_)) => anyhow::bail!(
                "the verifier key: keystore and env {file_var} both named (one source only)"
            ),
            (Some(ks), None) => {
                // review B-5: the keystore holds the key itself; a path configured beside it would be ignored
                anyhow::ensure!(
                    self.account == 0 && self.index == 0,
                    "the verifier key: account and index apply to the seed file only (keystore named)"
                );
                let password = password_from_env(&self.keystore_password_env)?;
                load_keystore(ks, &password[..], kind)
            }
            (None, Some(f)) => load_mnemonic_file(
                std::path::Path::new(&f),
                &format!("the seed file (env {file_var})"),
                kind,
                self.account,
                self.index,
            ),
            (None, None) => anyhow::bail!(
                "the verifier key: neither keystore nor env {file_var} named (one source)"
            ),
        }
    }

    /// The start line's note on the key (VS-0014): its kind and every setting that is on.
    pub fn start_note(&self) -> String {
        let mut n = format!("kind {}", self.key_kind);
        if self.allow_non_post_quantum_key {
            n += "; setting allow_non_post_quantum_key on (a key that is not post-quantum: tests and the control only)";
        }
        if self.allow_seed_in_variable {
            n += "; setting allow_seed_in_variable on (a seed in a plain variable: local tests only)";
        }
        n
    }

    /// [`Config::key_kind`]'s UA kind: `mldsa65`, `mldsa44`, `secp256k1`; any other name has no signer here (VS-0014).
    pub fn key_kind(&self) -> anyhow::Result<u16> {
        match self.key_kind.as_str() {
            "mldsa65" => Ok(MLDSA65),
            "mldsa44" => Ok(MLDSA44),
            "secp256k1" => Ok(SECP256K1),
            k => anyhow::bail!(
                "key_kind {k}: this service has no signer for it (VS-0014: mldsa65, mldsa44, secp256k1)"
            ),
        }
    }

    /// The stores of the mailbox, opened. A store takes a request row as far ahead as the service takes a request.
    pub fn stores(&self) -> anyhow::Result<Vec<mailbox::Store>> {
        let limits = StoreLimits {
            request_json: lean::row_limit(lean::Encoding::Json, self.sig_max as usize),
            request_abi: lean::row_limit(lean::Encoding::Abi, self.sig_max as usize),
            request_max_secs: self.request_max_secs,
            clock: Arc::new(system_clock),
        };
        let open = |(name, m): (&String, &MailboxConfig)| {
            let MailboxConfig::Dir { path } = m;
            let dir = Dir::open(path, limits.clone());
            let dir = dir.with_context(|| format!("mailbox {name}: {}", path.display()))?;
            Ok(mailbox::Store {
                name: name.clone(),
                at: Arc::new(dir),
            })
        };
        self.mailbox.iter().map(open).collect()
    }

    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let c: Self = toml::from_str(s)?;
        // normal mode (VS-0014): checked here, before the key is read, any RPC asked or the listener bound
        if c.key_kind()? == SECP256K1 && !c.allow_non_post_quantum_key {
            anyhow::bail!(
                "key_kind secp256k1: not post-quantum, refused in normal mode (allow_non_post_quantum_key: tests and \
                 the control only)"
            );
        }
        anyhow::ensure!(!c.releases.is_empty(), "no release configured");
        anyhow::ensure!(!c.rpc_urls.is_empty(), "rpc_urls: at least one");
        anyhow::ensure!(
            c.rpc_policy == RpcPolicy::Failover || c.rpc_urls.len() >= 2,
            "rpc_policy strict_majority: two rpc_urls or more"
        );
        anyhow::ensure!(
            c.chain_id != 0 && c.chain_uid != B256::ZERO && c.registry != Address::ZERO,
            "chain_id, chain_uid, registry: required, non-zero"
        );
        anyhow::ensure!(
            c.chain_id < 1 << 53,
            "chain_id: over 2^53 - 1, which a JSON number does not hold (VS-0007)"
        );
        anyhow::ensure!(
            (1..=MAX_GENERATION).contains(&c.registry_generation),
            "registry_generation: 1 to {MAX_GENERATION} (CTR-UA-70)"
        );
        for (a, set) in &c.releases {
            anyhow::ensure!(
                set == stmt::SET,
                "release {a}: set {set}; this build verifies {} only",
                stmt::SET
            );
        }
        anyhow::ensure!((1..=60).contains(&c.valid_minutes), "valid_minutes: 1..=60");
        anyhow::ensure!(
            c.concurrency >= 1 && c.queue >= c.concurrency,
            "need 1 <= concurrency <= queue"
        );
        anyhow::ensure!(c.rate_per_minute >= 1, "rate_per_minute: at least 1");
        anyhow::ensure!(!c.entries.is_empty(), "entries: at least one");
        for e in &c.entries {
            anyhow::ensure!(
                lean::ENTRIES.contains(&e.as_str())
                    && (stmt::pool::HAS_POOL || !e.starts_with("mtxPool")),
                "entries: {e} is no entry this service answers at {}",
                stmt::SET
            );
        }
        anyhow::ensure!(
            c.request_max_secs >= 60,
            "request_max_secs: at least 60 (expiresAt is a multiple of 60)"
        );
        anyhow::ensure!(
            (60..=3_600).contains(&c.valid_max_secs),
            "valid_max_secs: 60..=3600"
        );
        anyhow::ensure!(
            c.sig_max as usize >= lean::SIG_MAX_LEAST,
            "sig_max: at least {} (slhdsa128s)",
            lean::SIG_MAX_LEAST
        );
        anyhow::ensure!(c.key_claims_max >= 1, "key_claims_max: at least 1");
        anyhow::ensure!(c.list_max >= 1, "list_max: at least 1");
        for (name, share) in [
            ("keep_proofs_unlanded_share", c.keep_proofs_unlanded_share),
            ("keep_proofs_token_share", c.keep_proofs_token_share),
        ] {
            anyhow::ensure!(share > 0.0 && share <= 1.0, "{name}: over 0, at most 1");
        }
        anyhow::ensure!(
            c.keep_proofs || c.keep_proofs_secs == 0,
            "keep_proofs_secs: a time stated for proofs that keep_proofs = false does not keep"
        );
        if let Some(m) = &c.msig {
            m.check()?;
        }
        anyhow::ensure!(c.poll_ms >= 1, "poll_ms: at least 1");
        Ok(c)
    }
}

/// At start, beside `eth_chainId` ([`chain::Rpc::connect`]): every node's pinned registry answers the configured
/// `registry_generation` and `chain_uid` (Fable R-4). A wrong value would fail closed anyway (every verdict refused on
/// chain); this says so at start. The digest signed never reads them from the chain.
pub async fn check_pins(chain: &dyn Chain, cfg: &Config) -> anyhow::Result<()> {
    check_pins_with(chain, cfg, &selftest_hash()).await
}

/// The compiled set's `selftest.json` (the vectors pqz-ffi's build reads its `R_REG` proofs beside): its `hash` is the
/// `OP_SELFTEST` output an honest build of this set gives (the Nethermind plugin's `ExpectedHash`).
#[cfg(feature = "set-n2048-kmax1024")]
const SELFTEST_JSON: &str = include_str!("../../smartcontracts/vectors/pqz/selftest.json");
#[cfg(feature = "set-n2304-kmax4096")]
const SELFTEST_JSON: &str =
    include_str!("../../smartcontracts/vectors/pqz/n2304-kmax4096/selftest.json");
#[cfg(feature = "set-n2560-kmax16384")]
const SELFTEST_JSON: &str =
    include_str!("../../smartcontracts/vectors/pqz/n2560-kmax16384/selftest.json");
#[cfg(feature = "set-n2816-kmax65536")]
const SELFTEST_JSON: &str =
    include_str!("../../smartcontracts/vectors/pqz/n2816-kmax65536/selftest.json");

/// The `OP_SELFTEST` hash this build must give at start: the compiled set's `selftest.json` `hash` (hex, no `0x`).
pub fn selftest_hash() -> String {
    serde_json::from_str::<serde_json::Value>(SELFTEST_JSON)
        .ok()
        .and_then(|v| v["hash"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Q11 (VS-0014, controller call 3): the verifier is usable before it serves. The registry's record of the signer's own UA,
/// read by the configured policy as a request's reads are (ARCH-POS-0015, review CX-4): `failover`, the first node that
/// answers, at its head (a node that does not answer is passed over); `strict_majority`, the reads agreed by ⌊n/2⌋ + 1 nodes
/// at one block, by hash. The record: registered (`kindOf` not 0), of the signer's kind, holding the signer's key
/// (`keyOf`), and, where the registry checks it with the cache, with every part of its expanded key cached at the
/// generation holding the record (`expandedKeyOf` at `holderOf`'s holder, as `UAStore.cacheAt`: one part for `mldsa44`,
/// two for `mldsa65`). The registry checks it with the cache where the holding generation's verifier (review CX-3) has no
/// precompile (`PRECOMPILE()` answering 0, as the registry's `noPrecompile`; a revert is its "has one"), or, where the kind
/// is verify-only at the pinned registry (which then checks it with its own verifier, `requireAuthorized`), where that
/// verifier's `KEY_FORM()` is 1 (re-review FR1-1, CTR-UA-0060). Each failure is a named refusal printing the UA id and the
/// kind (both public); an RPC failure is that node's, never a skipped check; `strict_majority` over fewer than two nodes is
/// a named refusal (re-review RR1-B-2). A native key (`secp256k1`, the control) reads nothing. The endpoints' identity
/// pins stay `Rpc::connect_pinned` and [`check_pins`], on every node.
pub async fn check_verifier_ua(
    chain: &dyn Chain,
    signer: &dyn VerdictSigner,
    registry: Address,
    policy: RpcPolicy,
) -> anyhow::Result<()> {
    if signer.kind() == SECP256K1 {
        return Ok(());
    }
    let r = match policy {
        RpcPolicy::Failover => on_nodes(chain, false, |at| usable_at(at, signer, registry)).await,
        RpcPolicy::StrictMajority => {
            agree(
                chain,
                &strict_pool(chain.nodes())?,
                registry,
                &Usable(signer, registry),
            )
            .await
        }
    };
    r.map_err(|e| anyhow::anyhow!("{}: {}", e.error, e.detail))
}

/// [`check_verifier_ua`]'s reads at one node and block.
async fn usable_at(
    at: At<'_>,
    signer: &dyn VerdictSigner,
    registry: Address,
) -> Result<(), Refusal> {
    let (kind, ua, node) = (signer.kind(), signer.ua(), at.node);
    let who = format!("the verifier UA {ua} (kind {kind:#06x})");
    let no = |why: String| {
        refuse(
            "VERIFIER_NOT_USABLE",
            format!("{who}{why} (rpc_urls[{node}]); not started"),
        )
    };
    let k = read_at(at, registry, IUARegistry::kindOfCall { ua }).await?;
    if k == 0 {
        return Err(no(format!(" is not registered at registry {registry}")));
    }
    if k != kind {
        return Err(no(format!(
            ": the registry holds a record of kind {k:#06x} under this id"
        )));
    }
    let stored = read_at(at, registry, IUARegistry::keyOfCall { ua }).await?;
    if stored.as_ref() != signer.key_data().as_slice() {
        return Err(no(": the registry's record holds another key".into()));
    }
    let held = read_at(at, registry, IUARegistry::holderOfCall { ua })
        .await?
        .holder;
    // the generation holding the record (this one where none other does): its cache is the one checked
    // (`UAStore.cacheAt(h, …)`; re-review FR1-2)
    let holder = if held == Address::ZERO {
        registry
    } else {
        held
    };
    let verify_only =
        holder != registry && read_at(at, registry, IUARegistry::verifyOnlyCall { kind }).await?;
    let needs_cache = if verify_only {
        // re-review FR1-1 (CTR-UA-0060): this generation's verify-only verifier is handed the holder's complete cache iff
        // its key form is 1, the word's, equal to the verifier's `KEY_FORM()` (`_kindRule`, `_voCheck`); no `PRECOMPILE()`
        let verifier = read_at(at, registry, IUARegistry::verifierOfCall { kind }).await?;
        read_at(at, verifier, abi::IUAVerifyOnlyVerifier::KEY_FORMCall {}).await? == 1
    } else {
        let verifier = read_at(at, holder, IUARegistry::verifierOfCall { kind }).await?;
        // the registry's own probe: no precompile iff PRECOMPILE() answers one word, zero; a revert answers "has one"
        match at
            .chain
            .call(
                node,
                at.block,
                verifier,
                abi::IUAVerifyOnlyVerifier::PRECOMPILECall {}
                    .abi_encode()
                    .into(),
            )
            .await
        {
            Ok(out) => out.len() == 32 && out.iter().all(|b| *b == 0),
            Err(ChainError::Revert(_)) => false,
            Err(e) => return Err(chain_refusal("PRECOMPILE()", e)),
        }
    };
    if needs_cache {
        let parts = read_at(at, holder, IUARegistry::expandedKeyOfCall { ua }).await?;
        let n = if kind == MLDSA44 { 1 } else { 2 };
        if !parts[..n].iter().all(|p| !p.is_zero()) {
            return Err(no(format!(
                ": no cached expanded key (cacheExpandedKey, {n} part(s)) at the generation holding the record {holder}, \
                 and the registry checks the kind with that cache (its verifier has no precompile, or is verify-only of \
                 key form 1)"
            )));
        }
    }
    Ok(())
}

/// [`check_pins`] against the self-test hash `selftest`. Fable F-4 (F-CPZ-2's class): first `OP_SELFTEST`, which builds
/// every relation's specialised-verifier tables (`sv_setup_all`), runs the KAT and the `R_REG` proofs; a fault or another
/// hash refuses to start, never a service that answers every proof of a broken relation "invalid".
pub async fn check_pins_with(
    chain: &dyn Chain,
    cfg: &Config,
    selftest: &str,
) -> anyhow::Result<()> {
    let got = pqz_ffi::selftest::selftest().map_err(|_| {
        anyhow::anyhow!("PQZ self-test: a node fault (a relation's setup, the KAT or an R_REG check failed); not started")
    })?;
    anyhow::ensure!(
        hex::encode(got) == selftest,
        "PQZ self-test: {} at set {}, the set's selftest.json is {selftest}; not started",
        hex::encode(got),
        stmt::SET
    );
    // the pool circuit cache (owner 2026-12-07): the pool verifier's cached circuits, made here at the start (preload: built; file: loaded)
    // before any request; not made = not started, never a service that refuses every pool proof as a fault
    pqz_ffi::pool::init().map_err(|_| {
        anyhow::anyhow!(
            "PQZ pool cached circuits: a node fault (not built or not loaded at set {}); not started",
            stmt::SET
        )
    })?;
    async fn read<C: SolCall>(
        chain: &dyn Chain,
        node: usize,
        block: u64,
        to: Address,
        c: C,
    ) -> anyhow::Result<C::Return> {
        let out = chain
            .call(node, Block::Number(block), to, c.abi_encode().into())
            .await
            .map_err(|e| anyhow::anyhow!("rpc_urls[{node}]: {}: {e:?}", C::SIGNATURE))?;
        Ok(C::abi_decode_returns(&out)?)
    }
    for node in 0..chain.nodes() {
        let block = chain
            .head(node)
            .await
            .map_err(|e| anyhow::anyhow!("rpc_urls[{node}]: eth_blockNumber: {e:?}"))?;
        let g = read(
            chain,
            node,
            block,
            cfg.registry,
            IUARegistry::generationCall {},
        )
        .await?;
        anyhow::ensure!(
            g == cfg.registry_generation,
            "rpc_urls[{node}]: registry {} is generation {g}, the config pins {}",
            cfg.registry,
            cfg.registry_generation
        );
        let uid = read(
            chain,
            node,
            block,
            cfg.registry,
            IUARegistry::chainUidCall {},
        )
        .await?;
        anyhow::ensure!(
            uid == cfg.chain_uid,
            "rpc_urls[{node}]: registry {} has chainUid {uid}, the config pins {}",
            cfg.registry,
            cfg.chain_uid
        );
    }
    Ok(())
}

/// A named refusal (the HTTP status follows from `error`, `http.rs`).
#[derive(Debug, Serialize)]
pub struct Refusal {
    pub error: &'static str,
    pub detail: String,
    /// the data of the revert it answers
    #[serde(skip)]
    pub(crate) revert: Option<Bytes>,
}

pub fn refuse(error: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        error,
        detail: detail.into(),
        revert: None,
    }
}

/// `POST /v1/pqz-verdict`: named fields only.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerdictRequest {
    pub token: Address,
    pub chain_id: u64,
    pub op: Op,
    pub statement: Bytes,
    pub proof: Bytes,
    pub pqz_verifier_epoch: u32,
}

/// The operation as its named fields: `entry` one of the proof-carrying entries (a direct call and its signed
/// `UAEnvelope` form share the name; `binding` 0 = direct, else the envelope's binding) or `verifyTransferAmount`;
/// `args` the entry's argument struct; `amount` and `recipient` for `mtxUnshield`, `unwrap` for `mtxUnshieldUnwrap`; `auditorUA`,
/// `auditorKeyVersion` and `auditorCheck` for a payment (op 1, op 7, op 16; ABS-0010), all three required there.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Op {
    pub entry: String,
    pub args: serde_json::Value,
    #[serde(default)]
    pub binding: B256,
    pub amount: Option<U256>,
    pub recipient: Option<B256>,
    pub unwrap: Option<Unwrap>,
    #[serde(rename = "auditorUA")]
    pub auditor_ua: Option<B256>,
    #[serde(rename = "auditorKeyVersion")]
    pub auditor_key_version: Option<u64>,
    #[serde(rename = "auditorCheck")]
    pub auditor_check: Option<u8>,
}

/// The kinds with the taxed payment and its views (`TokenStore.KIND_NORMAL_PQZ_REGULATED`, `KIND_WRAPPED_PQZ_REGULATED`).
const KINDS_TAX: [u8; 2] = [12, 13];

/// The disclosure kind of C's own copy, which only an entry with a second auditor has (SAU-0060).
const SECOND_KIND: u8 = 3;

/// `verifyTransferAmount`'s statement arguments (`disclosureStatement`), and its twin's on an entry with a second auditor.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DisclosureArgs {
    pub entry_ref: B256,
    pub leg: U256,
    pub amount: U256,
    pub kind: u8,
    pub key_version: u64,
}

/// One request's reads: one node at one block (ARCH-POS-0015), from `chain` (the RPC, or under `strict_majority` a recorder of
/// one node's reads, then the agreed reads replayed); `reads_only`: the first pass of an agreed request, which runs no proof
/// and signs nothing (every read happens before the proof is checked, CLI-RPC-0012).
#[derive(Clone, Copy)]
struct At<'a> {
    node: usize,
    block: Block,
    chain: &'a dyn Chain,
    reads_only: bool,
}

/// What one request is: a verdict or a probe.
enum Req<'r> {
    Verdict(&'r VerdictRequest, &'r lean::Operation),
    Probe(Address, bool),
}

/// What a recorder keeps the read of a block's timestamp under.
const TIME: &[u8] = b"timestamp";

/// The end of a reads-only pass: every read made, nothing signed.
const READS_DONE: &str = "READS_DONE";

/// One read of a request and its result (a revert's data kept as bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Read {
    code: bool,
    to: Address,
    data: Bytes,
    result: Result<Bytes, Bytes>,
}

/// Every read of one request from one node, in order; compared whole (CLI-RPC-0005).
#[derive(Clone, Debug)]
struct Reads {
    registry: Address,
    reads: Vec<Read>,
}

impl PartialEq for Reads {
    fn eq(&self, o: &Self) -> bool {
        self.registry == o.registry && self.reads == o.reads
    }
}

/// The first pass of an agreed request on one node: its reads, recorded; a node that does not answer is that node's failure.
struct Recorder<'a> {
    inner: &'a dyn Chain,
    reads: Mutex<Vec<Read>>,
    failed: Mutex<Option<String>>,
}

impl Recorder<'_> {
    fn keep(
        &self,
        code: bool,
        to: Address,
        data: Bytes,
        r: Result<Bytes, ChainError>,
    ) -> Result<Bytes, ChainError> {
        let result = match &r {
            Ok(b) => Ok(b.clone()),
            Err(ChainError::Revert(d)) => Err(d.clone()),
            Err(ChainError::Rpc(m)) => {
                *self.failed.lock().unwrap() = Some(m.clone());
                return r;
            }
        };
        self.reads.lock().unwrap().push(Read {
            code,
            to,
            data,
            result,
        });
        r
    }
}

#[async_trait::async_trait]
impl Chain for Recorder<'_> {
    fn nodes(&self) -> usize {
        self.inner.nodes()
    }
    async fn head(&self, node: usize) -> Result<u64, ChainError> {
        self.inner.head(node).await
    }
    async fn header(&self, node: usize, number: u64) -> Result<B256, ChainError> {
        self.inner.header(node, number).await
    }
    async fn finalized(&self, node: usize) -> Result<u64, ChainError> {
        self.inner.finalized(node).await
    }
    /// Kept beside the code reads too: of no account, which has no slot of this name.
    async fn time(&self, node: usize, block: Block) -> Result<u64, ChainError> {
        let t = self.inner.time(node, block).await;
        let word = t.map(|t| B256::from(U256::from(t)).into());
        let kept = self.keep(true, Address::ZERO, TIME.into(), word)?;
        Ok(U256::from_be_slice(&kept).saturating_to())
    }
    async fn call(
        &self,
        node: usize,
        block: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        let r = self.inner.call(node, block, to, data.clone()).await;
        self.keep(false, to, data, r)
    }
    async fn code(&self, node: usize, block: Block, at: Address) -> Result<Bytes, ChainError> {
        let r = self.inner.code(node, block, at).await;
        self.keep(true, at, Bytes::new(), r)
    }
    /// Kept beside the code reads, which name no slot.
    async fn storage(
        &self,
        node: usize,
        block: Block,
        at: Address,
        slot: B256,
    ) -> Result<B256, ChainError> {
        let r = self.inner.storage(node, block, at, slot).await;
        let kept = self.keep(true, at, slot.into(), r.map(Bytes::from))?;
        Ok(B256::from_slice(&kept))
    }
}

/// The second pass of an agreed request: the agreed reads answered from memory; no node is asked.
struct Replay(Reads);

#[async_trait::async_trait]
impl Chain for Replay {
    fn nodes(&self) -> usize {
        1
    }
    async fn head(&self, _: usize) -> Result<u64, ChainError> {
        Err(ChainError::Rpc("no head under agreement".into()))
    }
    async fn header(&self, _: usize, _: u64) -> Result<B256, ChainError> {
        Err(ChainError::Rpc("no header under agreement".into()))
    }
    async fn finalized(&self, _: usize) -> Result<u64, ChainError> {
        Err(ChainError::Rpc("no head under agreement".into()))
    }
    async fn time(&self, _: usize, _: Block) -> Result<u64, ChainError> {
        let kept = self.find(true, Address::ZERO, &TIME.into())?;
        Ok(U256::from_be_slice(&kept).saturating_to())
    }
    async fn call(
        &self,
        _: usize,
        _: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        self.find(false, to, &data)
    }
    async fn code(&self, _: usize, _: Block, at: Address) -> Result<Bytes, ChainError> {
        self.find(true, at, &Bytes::new())
    }
    async fn storage(
        &self,
        _: usize,
        _: Block,
        at: Address,
        slot: B256,
    ) -> Result<B256, ChainError> {
        let kept = self.find(true, at, &slot.into())?;
        Ok(B256::from_slice(&kept))
    }
}

impl Replay {
    fn find(&self, code: bool, to: Address, data: &Bytes) -> Result<Bytes, ChainError> {
        match self
            .0
            .reads
            .iter()
            .find(|r| r.code == code && r.to == to && r.data == *data)
        {
            Some(r) => r.result.clone().map_err(ChainError::Revert),
            None => Err(ChainError::Rpc(
                "a read the agreed pass did not make".into(),
            )),
        }
    }
}

/// The final block of `node` by `finality`. A tag that gives none, block 0 among them, is that node's failure, named by the setting; the
/// depth is never taken instead.
async fn final_block(
    chain: &dyn Chain,
    node: usize,
    finality: Finality,
) -> Result<u64, ChainError> {
    let why = match finality {
        Finality::Depth { depth } => {
            return Ok(chain.head(node).await?.saturating_sub(depth.get()));
        }
        Finality::Tag {} => match chain.finalized(node).await {
            Ok(0) => "block 0".into(),
            Ok(n) => return Ok(n),
            Err(ChainError::Rpc(e)) => e,
            Err(e) => format!("{e:?}"),
        },
    };
    Err(ChainError::Rpc(format!(
        "no block by the setting finality (mode tag; see mode depth): {why}"
    )))
}

/// The verifier's nodes as the crate's pool reads them: identity checked at start (`Rpc::connect_pinned`: `eth_chainId`, and the
/// word block 0 derives against the pinned `chain_uid`, NET-ALL-0022, T13 S11).
struct Nodes<'a>(&'a dyn Chain);

fn node_failure(i: usize, e: ChainError) -> scaas_rpc::EndpointFailure {
    scaas_rpc::EndpointFailure::new(i, scaas_rpc::FailureKind::Transport, &format!("{e:?}"))
}

impl scaas_rpc::pool::Probe for Nodes<'_> {
    type Hash = B256;
    async fn same_chain(
        &self,
        _: usize,
        _: Option<std::time::Instant>,
    ) -> Result<bool, scaas_rpc::EndpointFailure> {
        Ok(true)
    }
    async fn head(
        &self,
        i: usize,
        _: Option<std::time::Instant>,
    ) -> Result<u64, scaas_rpc::EndpointFailure> {
        self.0.head(i).await.map_err(|e| node_failure(i, e))
    }
    async fn named(
        &self,
        i: usize,
        c: scaas_rpc::pool::BlockChoice,
        _: Option<std::time::Instant>,
    ) -> Result<u64, scaas_rpc::EndpointFailure> {
        use scaas_rpc::pool::BlockChoice as C;
        let n = match c {
            C::Depth(d) => self.0.head(i).await.map(|h| h.saturating_sub(d)),
            C::Latest => self.0.head(i).await,
            // a node that does not serve it fails at its header read
            C::Number(n) => Ok(n),
            C::Finalized => final_block(self.0, i, Finality::Tag {}).await,
        };
        n.map_err(|e| node_failure(i, e))
    }
    async fn header(
        &self,
        i: usize,
        n: u64,
        _: Option<std::time::Instant>,
    ) -> Result<B256, scaas_rpc::EndpointFailure> {
        self.0.header(i, n).await.map_err(|e| node_failure(i, e))
    }
}

/// `POST /v1/pqz-verdict/probe`. `proposal`: the typo guard before a verifier transfer (spec §4.2), asked of the proposed
/// `next` while the token still names another verifier (or none); without it the token must name this verifier.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProbeRequest {
    pub token: Address,
    pub chain_id: u64,
    #[serde(default)]
    pub proposal: bool,
}

/// The answer: the verdict and the verifier's `UASig` (a native EOA: `signature` only).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Signed {
    pub pqz_verdict: PqzVerdict,
    pub pqz_verdict_sig: WireSig,
    /// whether the proof is kept, and why not (VS-0081): of a token whose transactions may carry the hash alone, else neither
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_reason: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireSig {
    pub key_data: Bytes,
    pub signature: Bytes,
    pub members: Vec<serde_json::Value>,
}

/// The `PqzVerdict` digest in the token's own domain (`"SCaaS PqzToken"`, `"1"`, chainId, the token, salt `chainUid`).
pub fn verdict_digest(v: &PqzVerdict, chain_uid: B256) -> B256 {
    let d = auth::token_domain(v.chainId, v.token, chain_uid);
    v.eip712_signing_hash(&d)
}

/// The registry's `UAAuth` domain (`UAKinds.uaAuthDomainSeparator`): `"SCaaS UARegistry"`, the generation in decimal, the
/// chain id, the registry, salt `chainUid`.
pub fn registry_domain(
    generation: u8,
    chain_id: u64,
    registry: Address,
    chain_uid: B256,
) -> Eip712Domain {
    Eip712Domain::new(
        Some("SCaaS UARegistry".into()),
        Some(generation.to_string().into()),
        Some(U256::from(chain_id)),
        Some(registry),
        Some(chain_uid),
    )
}

/// What a native EOA verifier signs for a verdict digest (`UAKinds.uaAuthDigest`): `UAAuth{ua, PURPOSE_PQZ_VERDICT, digest}`
/// in the registry's domain, built locally.
pub fn verdict_auth_digest(registry: &Eip712Domain, ua: B256, digest: B256) -> B256 {
    UAAuth {
        ua,
        purpose: purpose_pqz_verdict(),
        digest,
    }
    .eip712_signing_hash(registry)
}

// One plan per request, moved once: the size difference of the variants (the opening's fields) costs nothing here.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Plan {
    Multi(PqzMultiArgs, NamedAuditor),
    Single(PqzTransferArgs, NamedAuditor),
    Burn(PqzBurnArgs, U256, B256),
    Unwrap(PqzBurnArgs, Unwrap),
    Disclose(DisclosureArgs),
    /// the taxed payment (op 16, PTX-0031), on the kinds 12 and 13
    Tax(Box<PqzPayWithTaxArgs>, NamedAuditor),
    /// the payments with a second auditor C (ops 18 and 19, SAU-0030), on the lean routes alone
    TransferSecond(PqzMultiArgs, PqzSecondAuditorArgs),
    TaxSecond(Box<(PqzPayWithTaxArgs, PqzTaxSecondAuditorArgs)>),
    /// a disclosure of an entry with C (SAU-0060), on the lean routes alone
    DiscloseSecond(DisclosureArgs),
    /// an entry of the anonymity pool, on the lean routes alone
    Pool(Pool),
}

/// A pool entry's `<Args>` (VS-0003, VS-0007): the arguments of its statement view, a hidden deposit's without `binding`.
#[allow(clippy::large_enum_variant)] // as `Plan`
#[derive(Debug)]
enum Pool {
    Hidden((PqzTransferArgs, PqzPoolDigest, PqzPoolDelivery)),
    NoteIn((PqzPoolNoteIn,)),
    Withdraw((PqzPoolWithdraw,)),
    StepA((PqzPoolWithdrawStepA,)),
    WithdrawHidden((PqzPoolWithdrawHidden, PqzPoolOutput)),
    StepB((PqzPoolWithdrawStepB, PqzPoolOutput)),
    Ragequit((PqzPoolRagequit, PqzPoolOutput)),
    Link((PqzPoolLinkOpen, PqzPoolLink)),
    PayWithTax((PqzPoolPayWithTax, PqzPoolTaxOutput)),
    // the payouts with a second auditor C (SAU-0039)
    WithdrawHiddenSecond(
        (
            PqzPoolWithdrawHidden,
            PqzPoolOutput,
            PqzPoolWithdrawHiddenSecondAuditorArgs,
        ),
    ),
    StepASecond((PqzPoolWithdrawStepA, PqzPoolWithdrawStepASecondAuditorArgs)),
    StepBSecond(
        (
            PqzPoolWithdrawStepB,
            PqzPoolOutput,
            PqzPoolWithdrawStepBSecondAuditorArgs,
        ),
    ),
    PayWithTaxSecond(
        (
            PqzPoolPayWithTaxSecondAuditor,
            PqzPoolTaxSecondAuditorOutput,
        ),
    ),
}

impl Pool {
    /// `abi.encode` of the arguments.
    fn params(&self) -> Vec<u8> {
        match self {
            Pool::Hidden(x) => x.abi_encode_params(),
            Pool::NoteIn(x) => x.abi_encode_params(),
            Pool::Withdraw(x) => x.abi_encode_params(),
            Pool::StepA(x) => x.abi_encode_params(),
            Pool::WithdrawHidden(x) => x.abi_encode_params(),
            Pool::StepB(x) => x.abi_encode_params(),
            Pool::Ragequit(x) => x.abi_encode_params(),
            Pool::Link(x) => x.abi_encode_params(),
            Pool::PayWithTax(x) => x.abi_encode_params(),
            Pool::WithdrawHiddenSecond(x) => x.abi_encode_params(),
            Pool::StepASecond(x) => x.abi_encode_params(),
            Pool::StepBSecond(x) => x.abi_encode_params(),
            Pool::PayWithTaxSecond(x) => x.abi_encode_params(),
        }
    }

    fn op(&self) -> u8 {
        match self {
            Pool::Hidden(_) => stmt::OP_TRANSFER,
            Pool::NoteIn(_) => stmt::pool::OP_POOL_NOTE_IN,
            Pool::Withdraw(_) | Pool::StepA(_) | Pool::StepASecond(_) => {
                stmt::pool::OP_POOL_WITHDRAW
            }
            Pool::WithdrawHidden(_) => stmt::pool::OP_POOL_WITHDRAW_HIDDEN,
            Pool::StepB(_) => stmt::pool::OP_POOL_NOTE_OUT,
            Pool::Ragequit(_) => stmt::pool::OP_POOL_RAGEQUIT,
            Pool::Link(_) => stmt::pool::OP_POOL_LINK,
            Pool::PayWithTax(_) => stmt::pool::OP_POOL_NOTE_OUT_TAX,
            Pool::WithdrawHiddenSecond(_) => stmt::pool::OP_POOL_WITHDRAW_HIDDEN_AUD2,
            Pool::StepBSecond(_) => stmt::pool::OP_POOL_NOTE_OUT_AUD2,
            Pool::PayWithTaxSecond(_) => stmt::pool::OP_POOL_NOTE_OUT_TAX_AUD2,
        }
    }

    /// The statement view's calldata.
    fn view(&self, binding: B256) -> Vec<u8> {
        use {IPqzPool as P, IPqzSecondAuditor as S};
        let selector = match self {
            Pool::Hidden((t, commitment, delivery)) => {
                return P::poolDepositHiddenStatementCall {
                    t: t.clone(),
                    commitment: commitment.clone(),
                    delivery: delivery.clone(),
                    binding,
                }
                .abi_encode()
            }
            Pool::NoteIn(_) => P::poolNoteInStatementCall::SELECTOR,
            Pool::Withdraw(_) => P::poolWithdrawStatementCall::SELECTOR,
            Pool::StepA(_) => P::poolStepAStatementCall::SELECTOR,
            Pool::WithdrawHidden(_) => P::poolWithdrawHiddenStatementCall::SELECTOR,
            Pool::StepB(_) => P::poolStepBStatementCall::SELECTOR,
            Pool::Ragequit(_) => P::poolRagequitStatementCall::SELECTOR,
            Pool::Link(_) => P::poolLinkStatementCall::SELECTOR,
            Pool::PayWithTax(_) => P::poolPayWithTaxStatementCall::SELECTOR,
            Pool::WithdrawHiddenSecond(_) => {
                S::poolWithdrawHiddenSecondAuditorStatementCall::SELECTOR
            }
            Pool::StepASecond(_) => S::poolStepASecondAuditorStatementCall::SELECTOR,
            Pool::StepBSecond(_) => S::poolStepBSecondAuditorStatementCall::SELECTOR,
            Pool::PayWithTaxSecond(_) => S::poolPayWithTaxSecondAuditorStatementCall::SELECTOR,
        };
        [&selector[..], &self.params()].concat()
    }
}

/// The auditor a payment names (ABS-0001): its UA, its key version and the check flag, as the statement views take them.
#[derive(Clone, Copy, Debug)]
struct NamedAuditor {
    ua: B256,
    key_version: u64,
    check: u8,
}

/// The statement view's refusal of a payment's named auditor (ABS-0001, ABS-0007), in the node's two classes and by the text the node
/// writes, `None` for any other revert. `AUDITOR_REFUSED` (`AuditorNotListed`, `AuditorNotAssigned`): ask again, the list or the
/// assignment may flip back. `AUDITOR_KEY_MOVED`: final only when `signedVersion` is below `currentVersion` (a version only
/// grows). The error's words are the request's and public state: nothing about a ciphertext (ARCH-POS-0013).
fn auditor_refusal(revert: &[u8]) -> Option<Refusal> {
    use abi::IPqzAuditor::IPqzAuditorErrors as E;
    let e = E::abi_decode(revert).ok()?;
    let class = match e {
        E::AuditorNotListed(_) | E::AuditorNotAssigned(_) => "AUDITOR_REFUSED",
        E::AuditorKeyMoved(_) => "AUDITOR_KEY_MOVED",
    };
    Some(refuse(class, format!("{e:?}")))
}

/// The landing's refusal `e` of a payment's second auditor `c` (SAU-0004, SAU-0022, SAU-0050) by the contract's name, in the node's two
/// classes: `SECOND_AUDITOR_KEY_MOVED`, final only when `signedVersion` is below `currentVersion`, and `SECOND_AUDITOR_REFUSED` for a
/// key C has not registered or shares with another party, which may change; any other, `KeyReused` of two other parties among them, is
/// `STATEMENT_VIEW_REVERTED`. The error's words are the request's and public state.
fn second_auditor_refusal(e: &SecondRefusal, c: B256) -> Refusal {
    let class = match e {
        SecondRefusal::SecondAuditorKeyMoved(_) => "SECOND_AUDITOR_KEY_MOVED",
        SecondRefusal::SecondAuditorKeyMissing(_) => "SECOND_AUDITOR_REFUSED",
        SecondRefusal::KeyReused(k) if k.ua == c => "SECOND_AUDITOR_REFUSED",
        _ => "STATEMENT_VIEW_REVERTED",
    };
    refuse(class, format!("{e:?}"))
}

fn args<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, Refusal> {
    serde_json::from_value(v).map_err(|e| refuse("BAD_REQUEST", format!("op.args: {e}")))
}

fn fields(entry: &str, ok: bool) -> Result<(), Refusal> {
    if ok {
        Ok(())
    } else {
        Err(refuse(
            "BAD_REQUEST",
            format!("op: not the fields of {entry}"),
        ))
    }
}

impl Plan {
    fn of(op: &Op) -> Result<(Self, B256), Refusal> {
        let Op {
            entry,
            args: a,
            binding,
            amount,
            recipient,
            unwrap,
            auditor_ua,
            auditor_key_version,
            auditor_check,
        } = op.clone();
        let e = entry.as_str();
        let named = auditor_ua.zip(auditor_key_version).zip(auditor_check).map(
            |((ua, key_version), check)| NamedAuditor {
                ua,
                key_version,
                check,
            },
        );
        let unnamed = [
            auditor_ua.is_none(),
            auditor_key_version.is_none(),
            auditor_check.is_none(),
        ] == [true; 3];
        let plain = amount.is_none() && recipient.is_none() && unwrap.is_none();
        let payment = || {
            let n = named.filter(|_| plain);
            let n = n.ok_or_else(|| fields(e, false).unwrap_err())?;
            if n.check > 2 {
                // ABS-0015: no state lifts it (`BadAuditorCheck`)
                let what = format!("op.auditorCheck: {} is no flag (0, 1 or 2)", n.check);
                return Err(refuse("BAD_REQUEST", what));
            }
            Ok(n)
        };
        let plan = match e {
            "mtxConfidentialTransfer" | "mtxConfidentialTransferCompact" => {
                let n = payment()?;
                Plan::Multi(args(a)?, n)
            }
            "mtxConfidentialTransferSingle" | "mtxConfidentialTransferSingleCompact" => {
                let n = payment()?;
                Plan::Single(args(a)?, n)
            }
            "mtxUnshield" => match (amount, recipient, unwrap) {
                (Some(m), Some(r), None) if unnamed => Plan::Burn(args(a)?, m, r),
                _ => return Err(fields(e, false).unwrap_err()),
            },
            "mtxUnshieldUnwrap" => match (amount, recipient, unwrap) {
                (None, None, Some(x)) if unnamed => Plan::Unwrap(args(a)?, x),
                _ => return Err(fields(e, false).unwrap_err()),
            },
            "mtxConfidentialPayWithTax" => {
                let n = payment()?;
                Plan::Tax(args(a)?, n)
            }
            "verifyTransferAmount" => {
                fields(e, plain && unnamed && binding.is_zero())?;
                Plan::Disclose(args(a)?)
            }
            _ => return Err(refuse("UNKNOWN_ENTRY", e)),
        };
        Ok((plan, binding))
    }

    /// The precompile op of the statement.
    fn op(&self) -> u8 {
        match self {
            Plan::Multi(..) => stmt::OP_TRANSFER_MULTI,
            Plan::Single(..) => stmt::OP_TRANSFER,
            Plan::Burn(..) | Plan::Unwrap(..) => stmt::OP_BURN,
            Plan::Disclose(d) | Plan::DiscloseSecond(d) if d.kind == 0 => stmt::OP_DISCLOSE_SENDER,
            Plan::Disclose(_) | Plan::DiscloseSecond(_) => stmt::OP_DISCLOSE_RECEIVER,
            Plan::Tax(..) => stmt::tax::OP_TRANSFER_TAX,
            Plan::TransferSecond(..) => stmt::aud2::OP_TRANSFER_AUD2,
            Plan::TaxSecond(_) => stmt::aud2::OP_TRANSFER_TAX_AUD2,
            Plan::Pool(p) => p.op(),
        }
    }

    /// The token's auditor as a payment names it; none on any other operation.
    fn named(&self) -> Option<NamedAuditor> {
        let of = |ua, key_version, check| NamedAuditor {
            ua,
            key_version,
            check,
        };
        match self {
            Plan::Multi(_, n) | Plan::Single(_, n) | Plan::Tax(_, n) => Some(*n),
            Plan::TransferSecond(_, a) => {
                Some(of(a.auditorUA, a.auditorKeyVersion, a.auditorCheck))
            }
            Plan::TaxSecond(x) => {
                let a = &x.1;
                Some(of(a.auditorUA, a.auditorKeyVersion, a.auditorCheck))
            }
            Plan::Burn(..)
            | Plan::Unwrap(..)
            | Plan::Disclose(_)
            | Plan::DiscloseSecond(_)
            | Plan::Pool(_) => None,
        }
    }

    /// An entry under the token's proof system of a second auditor, `secondAuditorPsid()` (SAU-0021): the payments from a balance with
    /// C and the disclosure of C's own copy. The other kinds on an entry with C are the token's own; the pool's have ids of their own.
    fn second(&self) -> bool {
        matches!(self, Plan::TransferSecond(..) | Plan::TaxSecond(_))
            || matches!(self, Plan::DiscloseSecond(d) if d.kind == SECOND_KIND)
    }

    /// C and the version of its key, as a payment from a balance names them.
    fn second_auditor(&self) -> Option<(B256, u64)> {
        match self {
            Plan::TransferSecond(_, a) => Some((a.secondAuditorUA, a.secondAuditorKeyVersion)),
            Plan::TaxSecond(x) => Some((x.1.secondAuditorUA, x.1.secondAuditorKeyVersion)),
            _ => None,
        }
    }

    fn tax(&self) -> bool {
        matches!(self, Plan::Tax(..))
    }

    /// The op byte of an entry under the pool's own proof system (VS-0003): every pool entry but the hidden deposit's first step,
    /// which is a transfer of the token.
    fn pool_op(&self) -> Option<u8> {
        match self {
            Plan::Pool(Pool::Hidden(_)) => None,
            Plan::Pool(p) => Some(p.op()),
            _ => None,
        }
    }

    /// A debit of a balance: authenticated by `pqzAuth`, its `binding` part of the operation (VS-0003).
    fn debit(&self) -> bool {
        matches!(self, Plan::Pool(Pool::Hidden(_)))
            || !matches!(
                self,
                Plan::Pool(_) | Plan::Disclose(_) | Plan::DiscloseSecond(_)
            )
    }

    /// The nullifier a pool entry names.
    fn nullifier(&self) -> Option<&PqzPoolDigest> {
        match self {
            Plan::Pool(p) => match p {
                Pool::Hidden(_) | Pool::NoteIn(_) => None,
                Pool::Withdraw((w,)) => Some(&w.nullifier),
                Pool::StepA((w,)) => Some(&w.nullifier),
                Pool::WithdrawHidden((w, _)) => Some(&w.nullifier),
                Pool::StepB((b, _)) => Some(&b.nullifier),
                Pool::Ragequit((r, _)) => Some(&r.nullifier),
                Pool::Link((l, _)) => Some(&l.nullifier),
                Pool::PayWithTax((b, _)) => Some(&b.nullifier),
                Pool::WithdrawHiddenSecond((w, ..)) => Some(&w.nullifier),
                Pool::StepASecond((w, _)) => Some(&w.nullifier),
                Pool::StepBSecond((b, ..)) => Some(&b.nullifier),
                Pool::PayWithTaxSecond((b, _)) => Some(&b.nullifier),
            },
            _ => None,
        }
    }

    /// The one signature of a request of this entry (VS-0003): 0 `pqzAuth`, 1 `poolAuth`, 2 `requestSig`.
    fn auth(&self) -> usize {
        match self {
            Plan::Pool(Pool::Ragequit(_)) => 1,
            p if p.debit() => 0,
            _ => 2,
        }
    }

    /// The token's statement view for this operation.
    fn view(&self, binding: B256) -> Vec<u8> {
        match self {
            Plan::Multi(t, n) => IPqzToken::transferStatementCall {
                t: t.clone(),
                auditorUA: n.ua,
                auditorKeyVersion: n.key_version,
                auditorCheck: n.check,
                binding,
            }
            .abi_encode(),
            Plan::Single(t, n) => IPqzToken::transferSingleStatementCall {
                t: t.clone(),
                auditorUA: n.ua,
                auditorKeyVersion: n.key_version,
                auditorCheck: n.check,
                binding,
            }
            .abi_encode(),
            Plan::Burn(b, amount, recipient) => IPqzToken::burnStatementCall {
                b: b.clone(),
                amount: *amount,
                recipient: *recipient,
                binding,
            }
            .abi_encode(),
            Plan::Unwrap(b, x) => IPqzToken::unshieldUnwrapStatementCall {
                b: b.clone(),
                x: x.clone(),
                binding,
            }
            .abi_encode(),
            Plan::Disclose(d) => IPqzToken::disclosureStatementCall {
                entryRef: d.entry_ref,
                leg: d.leg,
                amount: d.amount,
                kind: d.kind,
                keyVersion: d.key_version,
            }
            .abi_encode(),
            Plan::Tax(t, n) => abi::tax_statement_call(t, n.ua, n.key_version, n.check, binding),
            Plan::TransferSecond(t, a) => IPqzSecondAuditor::transferSecondAuditorStatementCall {
                t: t.clone(),
                a: a.clone(),
                // a hint only the landing reads: no byte of the statement is of it
                accHint: Bytes::new(),
                binding,
            }
            .abi_encode(),
            Plan::TaxSecond(x) => abi::tax_second_statement_call(&x.0, &x.1, binding),
            Plan::DiscloseSecond(d) => IPqzSecondAuditor::disclosureSecondAuditorStatementCall {
                entryRef: d.entry_ref,
                leg: d.leg,
                amount: d.amount,
                kind: d.kind,
                keyVersion: d.key_version,
            }
            .abi_encode(),
            Plan::Pool(p) => p.view(binding),
        }
    }
}

/// The key class of an `OFFCHAIN` token (CTR-PQZ-0037): its keys are scoped records, scope the token with `pqzOwnKey` (class 3),
/// else 0 (class 2).
#[derive(Clone, Copy)]
struct Scope {
    at: Address,
    class: u8,
}

impl Scope {
    fn of(cfg: &abi::PqzVerifyConfig, token: Address) -> Self {
        if cfg.pqzOwnKey {
            Scope {
                at: token,
                class: 3,
            }
        } else {
            Scope {
                at: Address::ZERO,
                class: 2,
            }
        }
    }
}

/// A factory instance of a configured release whose code names the pinned registry and `chainUid`.
struct Token {
    at: Address,
}

/// A key by whose it is, where and which: never by `ua` alone (3g KV-12); the scope since the three-key model, `None` the registry
/// key: what is known of it never stands for another scope's record (Fable's forward note on the round review).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct KeyOf {
    ua: B256,
    scope: Option<Address>,
    version: u64,
    /// `pqzKeyHash`
    h: B256,
}

/// The words of a version's record that a key passed under: a record of others is not proven by it (VS-0027).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Proven {
    ptr: Address,
    pop_hash: B256,
}

#[derive(Default)]
struct Keys {
    /// the keys that passed spec §6, each with the record it passed under
    ok: HashSet<(KeyOf, Proven)>,
    /// `pqzKeyHash` → the one `(ua, version)` this verifier accepted it for (single ownership across UAs and versions)
    owner: HashMap<B256, (B256, u64)>,
}

impl Keys {
    /// `(ua, version, h)` passed: cached, and `h` recorded as `(ua, version)`'s. The cache starts over when full; the
    /// ownership record is bounded by `OWNER_MAX` and, full, refuses a new key (`KEY_RECORD_FULL`) rather than forget
    /// one (Fable C-5).
    // ponytail: the ownership record lives in memory and is lost on restart; persist it if one verifier must keep
    // refusing a key reused across UAs after a restart, or past OWNER_MAX keys
    fn record(&mut self, of: KeyOf, record: Proven) -> Result<(), Refusal> {
        let KeyOf { ua, version, h, .. } = of;
        Service::elsewhere(self, ua, version, h)?;
        if !self.owner.contains_key(&h) && self.owner.len() >= OWNER_MAX {
            return Err(refuse(
                "KEY_RECORD_FULL",
                format!("{OWNER_MAX} keys recorded; restart to start over"),
            ));
        }
        if self.ok.len() >= CACHE_MAX {
            self.ok.clear();
        }
        self.ok.insert((of, record));
        self.owner.insert(h, (ua, version));
        Ok(())
    }
}

pub struct Service {
    chain: Arc<dyn Chain>,
    pqz: Pqz,
    signer: Box<dyn VerdictSigner>,
    ua: B256,
    chain_id: u64,
    chain_uid: B256,
    registry: Address,
    registry_domain: Eip712Domain,
    member: Option<msig::Member>,
    releases: HashSet<Address>,
    valid_secs: u64,
    work: Semaphore,
    keys: Mutex<Keys>,
    /// `rpc_policy = "strict_majority"`: the crate's pool over the nodes (CLI-RPC-0012)
    strict: Option<Arc<scaas_rpc::pool::Pool>>,
    entries: HashSet<String>,
    request_max_secs: u64,
    valid_max_secs: u64,
    clock: Clock,
    finality: Finality,
    records: Arc<dyn records::RecordStore>,
    key_claims_max: u64,
    result_keep_secs: u64,
    quota: Option<Arc<dyn Quota>>,
    sig_max: usize,
    list_max: usize,
    stores: Vec<mailbox::Store>,
    passed: mailbox::PassedRows,
    answers: Mutex<checks::Answers>,
    kept: Arc<kept::Kept>,
}

/// The one clock of the service, in Unix seconds; a test sets its own ([`Service::with_clock`]).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A deployment's own bound on the work it does for a subject (VS-0024): asked once per record, by the endpoint that created it.
#[async_trait::async_trait]
pub trait Quota: Send + Sync {
    /// `Err`: the refusal's code, 1 to 64 characters of `A`-`Z`, `0`-`9` and `_`; any other finalises `VERIFIER_FAULT`.
    async fn quota(&self, subject: &B256, request: &lean::Request, id: &B256)
        -> Result<(), String>;
}

fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One pass of checks at one node and block, by its reads (a method, so its borrows outlive the recorder [`agree`] owns).
trait Pass: Sync {
    type Out: Send;
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self::Out, Refusal>> + Send + 'a>>;
}

/// A request's pass.
struct OnReq<'s, 'r>(&'s Service, &'s Req<'r>);

impl Pass for OnReq<'_, '_> {
    type Out = Signed;
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Signed, Refusal>> + Send + 'a>>
    {
        Box::pin(self.0.request_at(at, self.1))
    }
}

/// The start's UA check's pass.
struct Usable<'s>(&'s dyn VerdictSigner, Address);

impl Pass for Usable<'_> {
    type Out = ();
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Refusal>> + Send + 'a>> {
        Box::pin(usable_at(at, self.0, self.1))
    }
}

/// CLI-RPC-0012 under `strict_majority`: every node runs `pass`'s reads (a reads-only pass, pinned by hash to the block of
/// `Depth(1)`, no proof, nothing signed); ⌊n/2⌋ + 1 equal complete sets of reads stand (`scaas_rpc::pool::Pool::agree`);
/// then `pass` runs its checks in their order on the agreed values, no node asked again. No majority is `RPC_NO_MAJORITY`,
/// nothing signed. A request (`Service::request`) and the start's UA check ([`check_verifier_ua`]) both.
async fn agree<P: Pass>(
    chain: &dyn Chain,
    pool: &scaas_rpc::pool::Pool,
    registry: Address,
    pass: &P,
) -> Result<P::Out, Refusal> {
    agree_at(chain, pool, registry, pass, BlockChoice::Depth(1), None)
        .await
        .map(|r| r.0)
}

/// [`agree`] at the block the nodes choose by `choice`, and its number; every read at `block` where one is given: the reads after a
/// request stand at its own.
async fn agree_at<P: Pass>(
    chain: &dyn Chain,
    pool: &scaas_rpc::pool::Pool,
    registry: Address,
    pass: &P,
    choice: BlockChoice,
    block: Option<Block>,
) -> Result<(P::Out, u64), Refusal> {
    use scaas_rpc::pool::{ReadAt, ReadError};
    let nodes = Nodes(chain);
    let r = pool
        .agree(
            &nodes,
            choice,
            scaas_rpc::Purpose::Plain,
            |p: ReadAt<B256>| async move {
                let rec = Recorder {
                    inner: chain,
                    reads: Mutex::default(),
                    failed: Mutex::default(),
                };
                let at = At {
                    node: p.endpoint,
                    block: block.unwrap_or(Block::Hash(p.hash)),
                    chain: &rec,
                    reads_only: true,
                };
                let left = p
                    .deadline
                    .map(|d| d.saturating_duration_since(std::time::Instant::now()))
                    .unwrap_or(chain::RPC_TIMEOUT);
                if tokio::time::timeout(left, pass.run(at)).await.is_err() {
                    return Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
                        p.endpoint,
                        scaas_rpc::FailureKind::Timeout,
                        "the read's deadline",
                    )));
                }
                if let Some(m) = rec.failed.lock().unwrap().take() {
                    return Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
                        p.endpoint,
                        scaas_rpc::FailureKind::Transport,
                        &m,
                    )));
                }
                Ok(Reads {
                    registry,
                    reads: rec.reads.into_inner().unwrap(),
                })
            },
        )
        .await;
    match r {
        Ok(a) => {
            let replay = Replay(a.value);
            let out = pass.run(At {
                node: a.members[0],
                block: block.unwrap_or(Block::Hash(a.hash)),
                chain: &replay,
                reads_only: false,
            });
            Ok((out.await?, a.number))
        }
        Err(e) => {
            // one node's own fault, its text bounded and without a URL
            let why = match &e {
                RpcError::EndpointNoMajority { failures, .. } => failures.first(),
                _ => None,
            };
            let why = why.map_or(String::new(), |f| format!("; {}", f.text()));
            let what = format!("the nodes do not agree: {e}{why}");
            Err(refuse("RPC_NO_MAJORITY", what))
        }
    }
}

/// ARCH-POS-0015: node by node in the configured order, each at its latest block, every read of one pass from that one
/// node at that one block; the next node starts over only when an RPC does not answer (a revert is an answer). `by_hash`: the block
/// is named by its hash, so a node that changes fork under the number answers no further read (the lean routes, VS-0018 step 3).
async fn on_nodes<'c, T, F, Fut>(chain: &'c dyn Chain, by_hash: bool, f: F) -> Result<T, Refusal>
where
    F: Fn(At<'c>) -> Fut,
    Fut: std::future::Future<Output = Result<T, Refusal>>,
{
    let mut last = refuse("RPC_UNAVAILABLE", "no RPC endpoint");
    for node in 0..chain.nodes() {
        let r = match latest(chain, node, by_hash).await {
            Ok(block) => {
                f(At {
                    node,
                    block,
                    chain,
                    reads_only: false,
                })
                .await
            }
            Err(e) => Err(chain_refusal("eth_blockNumber", e)),
        };
        match r {
            Err(e) if e.error == "RPC_UNAVAILABLE" => last = e,
            r => return r,
        }
    }
    Err(last)
}

/// Node `node`'s latest block, by its number or by its header's hash.
async fn latest(chain: &dyn Chain, node: usize, by_hash: bool) -> Result<Block, ChainError> {
    let n = chain.head(node).await?;
    Ok(if by_hash {
        Block::Hash(chain.header(node, n).await?)
    } else {
        Block::Number(n)
    })
}

/// One `eth_call` of `c` to `to` at `at`, decoded.
async fn read_at<C: SolCall>(at: At<'_>, to: Address, c: C) -> Result<C::Return, Refusal> {
    let out = at
        .chain
        .call(at.node, at.block, to, c.abi_encode().into())
        .await
        .map_err(|e| chain_refusal(C::SIGNATURE, e))?;
    C::abi_decode_returns(&out)
        .map_err(|e| refuse("CHAIN_READ_FAILED", format!("{}: {e}", C::SIGNATURE)))
}

/// The `strict_majority` pool over `n` named endpoints (T13 S11: pinned by `Rpc::connect_pinned`); fewer than two is the
/// named refusal `Config::parse` makes too.
fn strict_pool(n: usize) -> anyhow::Result<scaas_rpc::pool::Pool> {
    scaas_rpc::pool::Pool::of_classes(
        &vec![scaas_rpc::Class::Named; n],
        scaas_rpc::Policy::StrictMajority,
        scaas_rpc::endpoint::READ_TIMEOUT_MS,
        true,
    )
    .map_err(|_| anyhow::anyhow!("rpc_policy strict_majority: two rpc_urls or more"))
}

fn chain_refusal(what: &str, e: ChainError) -> Refusal {
    match e {
        ChainError::Revert(d) => Refusal {
            revert: Some(d.clone()),
            ..refuse("CHAIN_READ_REVERTED", format!("{what}: {d}"))
        },
        ChainError::Rpc(m) => refuse("RPC_UNAVAILABLE", format!("{what}: {m}")),
    }
}

/// The bytes of a `u` and of a `v` packed in an op blob, at `PACK_BITS` = q's bit length.
fn packed() -> (usize, usize) {
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    (PK / 32 * group, stmt::V_BYTES / 32 * group)
}

/// The owner of leg `leg`, and whether the entry has the auditor's copies, of an op blob `R ‖ P(v_f) ‖ ownTag ‖ kv(8·n) ‖ [origin] ‖ u8(n)`
/// (group 3h; `PqzCore.rOf`, `_legOf`,
/// `_bundleShape`; packed at `PACK_BITS` = q's bit length): `R = salt ‖ u_0 … u_{G−1} ‖ (v_j ‖ [v_{a,j}] ‖ UA_j)_{j<M}`.
/// On a token with the sealed opening (`opening`, CTR-PQZ-0040) a transfer's blob is `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖
/// tail`: `R` is cut as `rOf` cuts it, the `n` openings and `P(u_f)` removed (`_vfOf`; a burn, `n = 0`, has no `P(u_f)`).
fn leg_owner(blob: &[u8], leg: U256, opening: bool) -> Option<(B256, bool)> {
    let (pkp, vp) = packed();
    // the tail `ownTag(32) ‖ kv(8·n) ‖ [origin] ‖ u8(n)` (`_tailLen`), then `P(v_f)`. The origin (PFS-0003), where `n` is not 0: a
    // balance's `fromUA(32) ‖ sendCounter(8) ‖ 1`, a pool payout's nullifier (64) and 2; another kind is no blob of this layout
    let (count, rest) = blob.split_last()?;
    let n = usize::from(*count);
    let origin = match (n, rest.last()) {
        (0, _) => 0,
        (_, Some(1)) => 41,
        (_, Some(2)) => 65,
        _ => return None,
    };
    let tail = 33 + 8 * n + origin;
    let open = if opening {
        n * OPENING + if n != 0 { pkp } else { 0 }
    } else {
        0
    };
    let r = &blob[..blob.len().checked_sub(tail + vp + open)?];

    if r.len() < 16 + pkp {
        return None;
    }
    let g = (r.len() - 16) / pkp;
    let rem = r.len() - 16 - pkp * g;
    let (m, ls, copies) = [1usize, 0].into_iter().find_map(|a| {
        let ls = 32 + vp * (1 + a);
        let m = rem / ls;
        (m != 0 && m <= 8 && rem == ls * m && stmt::groups(m, a == 1) == g).then_some((
            m,
            ls,
            a == 1,
        ))
    })?;
    let j = usize::try_from(leg).ok().filter(|&j| j < m)?;
    let end = 16 + pkp * g + ls * (j + 1);
    Some((B256::from_slice(&r[end - 32..end]), copies))
}

impl Service {
    /// The service over `chain` with the verdict key `signer` and the configuration `cfg`; `strict_majority` over fewer than
    /// two nodes is the named refusal `Config::parse` makes (re-review RR1-B-2's class: a hand-built `Config` too).
    pub fn new(
        chain: Arc<dyn Chain>,
        pqz: Pqz,
        signer: impl VerdictSigner + 'static,
        cfg: &Config,
    ) -> anyhow::Result<Self> {
        let strict = match cfg.rpc_policy {
            RpcPolicy::StrictMajority => Some(Arc::new(strict_pool(chain.nodes())?)),
            RpcPolicy::Failover => None,
        };
        let member = msig::Member::of(cfg);
        anyhow::ensure!(
            member.as_ref().is_none_or(|m| m.ua != signer.ua()),
            "msig.ua: this signer's own UA"
        );
        Ok(Self {
            chain: chain.clone(),
            pqz,
            member,
            ua: signer.ua(),
            signer: Box::new(signer),
            chain_id: cfg.chain_id,
            chain_uid: cfg.chain_uid,
            registry: cfg.registry,
            registry_domain: registry_domain(
                cfg.registry_generation,
                cfg.chain_id,
                cfg.registry,
                cfg.chain_uid,
            ),
            releases: cfg.releases.keys().copied().collect(),
            valid_secs: cfg.valid_minutes * 60,
            work: Semaphore::new(cfg.concurrency),
            keys: Mutex::default(),
            strict,
            entries: cfg.entries.iter().cloned().collect(),
            request_max_secs: cfg.request_max_secs,
            valid_max_secs: cfg.valid_max_secs,
            clock: Arc::new(system_clock),
            finality: cfg.finality,
            records: Arc::new(records::Sqlite::open(&cfg.record_store)),
            key_claims_max: cfg.key_claims_max,
            result_keep_secs: cfg.result_keep_secs,
            sig_max: cfg.sig_max as usize,
            list_max: cfg.list_max as usize,
            stores: Vec::new(),
            passed: Default::default(),
            quota: None,
            answers: Mutex::new(checks::Answers::new(CACHE_MAX)),
            kept: Arc::new(kept::Kept::open(cfg)),
        })
    }

    /// The service over another record store than the configured file.
    pub fn with_records(mut self, records: Arc<dyn records::RecordStore>) -> Self {
        self.records = records;
        self
    }

    /// The service with the stores `stores` as its mailbox.
    pub fn with_stores(mut self, stores: Vec<mailbox::Store>) -> Self {
        self.stores = stores;
        self
    }

    pub fn stores(&self) -> &[mailbox::Store] {
        &self.stores
    }

    /// The service with a quota; without one every request is admitted.
    pub fn with_quota(mut self, quota: Arc<dyn Quota>) -> Self {
        self.quota = Some(quota);
        self
    }

    /// The service under another clock.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The verifier UA: the signer's address as a native id (`secp256k1`), else `uaOf(kind, pk)`.
    pub fn ua(&self) -> B256 {
        self.ua
    }

    /// The verdict key's UA kind.
    pub fn kind(&self) -> u16 {
        self.signer.kind()
    }

    async fn read<C: SolCall>(&self, at: At<'_>, to: Address, c: C) -> Result<C::Return, Refusal> {
        read_at(at, to, c).await
    }

    async fn code(&self, r: At<'_>, at: Address) -> Result<Bytes, Refusal> {
        r.chain
            .code(r.node, r.block, at)
            .await
            .map_err(|e| chain_refusal("eth_getCode", e))
    }

    /// pqz-ffi's verdict ([`Service::precompile`]); a reads-only pass runs no proof and goes on reading as if it passed.
    async fn proof(&self, at: At<'_>, input: Vec<u8>) -> Result<Word, Refusal> {
        if at.reads_only {
            return Ok(VALID);
        }
        self.precompile(input).await
    }

    /// pqz-ffi's verdict, off the async workers, at most `concurrency` at once.
    async fn precompile(&self, input: Vec<u8>) -> Result<Word, Refusal> {
        let _slot = self
            .work
            .acquire()
            .await
            .map_err(|_| refuse("BUSY", "closing"))?;
        let pqz = self.pqz.clone();
        match tokio::task::spawn_blocking(move || pqz(&input)).await {
            Ok(Ok(w)) => Ok(w),
            // over MAX_INPUT: the precompile reverts, no …01
            Ok(Err(pqz_ffi::Error::Revert)) => Ok(INVALID),
            // Capacity: a result longer than a word (op 13, PQP-0054), never an answer of the off-chain entry
            Ok(Err(pqz_ffi::Error::NodeFault | pqz_ffi::Error::Capacity)) | Err(_) => {
                Err(refuse("VERIFIER_FAULT", "pqz-ffi gave no result"))
            }
        }
    }

    async fn token(&self, r: At<'_>, at: Address) -> Result<Token, Refusal> {
        let c = self.code(r, at).await?;
        if c.len() < 138 || c[..10] != PROXY_HEAD || c[30..45] != PROXY_TAIL {
            return Err(refuse(
                "NOT_A_TOKEN",
                format!("{at}: not a factory instance"),
            ));
        }
        let release = Address::from_slice(&c[10..30]);
        if !self.releases.contains(&release) {
            return Err(refuse(
                "UNKNOWN_RELEASE",
                format!("{at}: release {release} is not configured"),
            ));
        }
        // ChainEnvCode: proxy ‖ chainUid ‖ registry ‖ …; the shape proves nothing, the pinned values do (Fable C-1)
        let (chain_uid, registry) = (
            B256::from_slice(&c[45..77]),
            Address::from_slice(&c[77..97]),
        );
        if registry != self.registry {
            return Err(refuse(
                "FOREIGN_REGISTRY",
                format!("{at}: names registry {registry}, not {}", self.registry),
            ));
        }
        if chain_uid != self.chain_uid {
            return Err(refuse(
                "FOREIGN_CHAIN_UID",
                format!("{at}: names chainUid {chain_uid}, not {}", self.chain_uid),
            ));
        }
        Ok(Token { at })
    }

    /// The token's verifier configuration, `OFFCHAIN`.
    async fn offchain(&self, at: At<'_>, t: &Token) -> Result<abi::PqzVerifyConfig, Refusal> {
        let cfg = self
            .read(at, t.at, IPqzToken::pqzVerifyConfigCall {})
            .await?;
        if cfg.pqzVerifyMode != OFFCHAIN {
            return Err(refuse(
                "NOT_OFFCHAIN",
                format!("{}: pqzVerifyMode {}", t.at, cfg.pqzVerifyMode),
            ));
        }
        Ok(cfg)
    }

    /// The token's verifier configuration: `OFFCHAIN`, naming this verifier.
    async fn served(&self, at: At<'_>, t: &Token) -> Result<abi::PqzVerifyConfig, Refusal> {
        let cfg = self.offchain(at, t).await?;
        if cfg.verifier != self.ua {
            return Err(refuse(
                "NOT_THIS_VERIFIER",
                format!("{}: verifier {}", t.at, cfg.verifier),
            ));
        }
        Ok(cfg)
    }

    /// Spec §11.2: sign only when every check passes.
    pub async fn verdict(&self, req: VerdictRequest) -> Result<Signed, Refusal> {
        if req.chain_id != self.chain_id {
            return Err(refuse(
                "CHAIN_MISMATCH",
                format!("chain {}, not {}", req.chain_id, self.chain_id),
            ));
        }
        let (plan, binding) = Plan::of(&req.op)?;
        if !self.entries.contains(&req.op.entry) {
            return Err(refuse("OP_NOT_SERVED", req.op.entry));
        }
        let st = &req.statement[..];
        // the set from the statement itself: one of its lengths for the entry, then word 32 one of the set's ids for the entry
        // (the tax ids for the taxed payment and for no other, VS-0003)
        let (known, ids) = if plan.tax() {
            let known = stmt::tax::TAX_FORMS.iter().any(|f| f.4 == st.len());
            (
                known,
                [stmt::tax::PQZL_TAX_ID, stmt::tax::PQZL_TAX_SPLIT_ID],
            )
        } else {
            let known = statement_lengths().contains(&st.len());
            (known, [stmt::PQZL_ID, stmt::PQZL_SPLIT_ID])
        };
        if !known {
            return Err(refuse(
                "STATEMENT_LENGTH",
                format!("{} B is no {} statement", st.len(), stmt::SET),
            ));
        }
        if !ids.iter().any(|id| st[32..64] == *id) {
            return Err(refuse(
                "STATEMENT_PROOF_SYSTEM",
                "the statement's word 32 is not one of the set's PQZL ids for the entry",
            ));
        }
        // before any read of a chain: no relation of any entry has a longer proof (VS-0003)
        if req.proof.len() > stmt::MAX_PROOF_PQZL {
            return Err(refuse(
                "PROOF_TOO_LARGE",
                format!("{} B, over {}", req.proof.len(), stmt::MAX_PROOF_PQZL),
            ));
        }
        let op = lean::Operation {
            entry: lean::entry_of(&req.op.entry)?,
            plan,
            binding,
            subject_role: 0,
            sender_counter: 0,
        };
        self.request(&Req::Verdict(&req, &op)).await
    }

    /// One request by the configured policy: `failover` (today's path, [`on_nodes`]) or `strict_majority` (the request's
    /// reads agreed first, then checked from the agreed values: [`agree`]).
    async fn request(&self, req: &Req<'_>) -> Result<Signed, Refusal> {
        match &self.strict {
            None => on_nodes(&*self.chain, false, |at| self.request_at(at, req)).await,
            Some(pool) => agree(&*self.chain, pool, self.registry, &OnReq(self, req)).await,
        }
    }

    async fn request_at(&self, at: At<'_>, req: &Req<'_>) -> Result<Signed, Refusal> {
        match req {
            Req::Verdict(r, op) => self.verdict_at(at, r, op).await,
            Req::Probe(token, proposal) => self.probe_at(at, *token, *proposal).await,
        }
    }

    async fn verdict_at(
        &self,
        at: At<'_>,
        req: &VerdictRequest,
        op: &lean::Operation,
    ) -> Result<Signed, Refusal> {
        let (plan, binding) = (&op.plan, op.binding);
        let st = &req.statement[..];
        let t = self.token(at, req.token).await?;
        let cfg = self.served(at, &t).await?;
        if cfg.pqzVerifierEpoch != req.pqz_verifier_epoch {
            return Err(refuse(
                "EPOCH_MISMATCH",
                format!("the token's epoch is {}", cfg.pqzVerifierEpoch),
            ));
        }
        // a taxed statement's length is one of the token's opening flag's four, before its id (VS-0003)
        if plan.tax()
            && !stmt::tax::TAX_FORMS
                .iter()
                .any(|f| f.0 == cfg.pqzOpening && f.4 == st.len())
        {
            return Err(refuse(
                "STATEMENT_LENGTH",
                format!("{} B is no taxed statement of this token's", st.len()),
            ));
        }
        // the token's id (K3-0004: PQZL_SPLIT_ID with the opening, PQZL_ID without; PTX-0021: for the taxed payment its tax
        // id), the statement's word 32 the same
        let (psid, want) = self.proof_system(at, &t, &cfg, plan.tax()).await?;
        if st[32..64] != want {
            return Err(refuse(
                "PROOF_SYSTEM",
                "the token's proofSystemId and the statement's are not its class's PQZL id",
            ));
        }
        let scope = Some(Scope::of(&cfg, t.at));
        // the statement the token's own view builds at the current state, byte for byte; for a payment the view first runs the
        // landing's checks of the named auditor (`PqzCore._auditor`: the list, its key version, the flag's assignment)
        let out = at
            .chain
            .call(at.node, at.block, t.at, plan.view(binding).into())
            .await
            .map_err(|e| match e {
                ChainError::Revert(d) => plan
                    .named()
                    .and_then(|_| auditor_refusal(&d))
                    .unwrap_or_else(|| refuse("STATEMENT_VIEW_REVERTED", d.to_string())),
                e => chain_refusal("statement view", e),
            })?;
        let rebuilt = Bytes::abi_decode(&out)
            .map_err(|e| refuse("CHAIN_READ_FAILED", format!("statement view: {e}")))?;
        // round 3t (CTR-PQZ-0036, Fable P3-4: one source): the fee word the proof was built over (word 256) against the view's,
        // by name before the byte compare; the fee is the token's, not this service's policy
        if rebuilt.get(256..288) != st.get(256..288) {
            let w = |b: &[u8]| {
                b.get(256..288)
                    .map(alloy::primitives::U256::from_be_slice)
                    .unwrap_or_default()
            };
            return Err(refuse(
                "FEE_WORD_MISMATCH",
                format!(
                    "the statement's fee word is {}, the token's is {} (its verifier fee {}): \
                rebuild the statement from the token's view and prove again",
                    w(st),
                    w(&rebuilt),
                    cfg.verifierFee
                ),
            ));
        }
        if rebuilt[..] != *st {
            return Err(refuse(
                "STATEMENT_MISMATCH",
                "the token's view builds other bytes at the current state",
            ));
        }
        if self
            .proof(at, stmt::input(plan.op(), st, &req.proof))
            .await?
            != VALID
        {
            return Err(refuse("VERDICT_ZERO", "pqz-ffi does not accept the proof"));
        }
        for (ua, version, off) in self
            .named_keys(at, plan, st, &t, scope, cfg.pqzOpening)
            .await?
        {
            self.check_key(at, ua, scope, version, &st[off..off + PK], false)
                .await?;
        }
        let hash = self.carries_hash(at, &t).await?;
        let until = (self.clock)() + self.valid_secs;
        // as the lean route: the proof is held before the verdict over it is signed (VS-0081)
        let held = match hash && !at.reads_only {
            true => {
                let call = lean::Call {
                    chain_id: U256::from(req.chain_id),
                    token: req.token,
                    op,
                    statement: &req.statement,
                    proof: &req.proof,
                };
                Some(self.hold(&call, until).await?)
            }
            false => None,
        };
        let hashes = [keccak256(st), keccak256(&req.proof)];
        let mut signed = self
            .sign_at(at, &t, psid, hashes, cfg.pqzVerifierEpoch, until)
            .await?;
        signed.kept = held.map(|h| h == lean::Held::Yes);
        signed.kept_reason = match held {
            Some(lean::Held::No(why)) => Some(why),
            _ => None,
        };
        Ok(signed)
    }

    /// Spec §4.2's probe: a verdict over [`PROBE_STATEMENT`] and an empty proof at the token's current epoch, for an
    /// `OFFCHAIN` token of the pinned chain, registry and `chainUid` that names this verifier, or, with `proposal`, names
    /// any (the typo guard of the proposed `next`). Only the fixed probe statement is ever signed here.
    pub async fn probe(&self, req: ProbeRequest) -> Result<Signed, Refusal> {
        if req.chain_id != self.chain_id {
            return Err(refuse(
                "CHAIN_MISMATCH",
                format!("chain {}, not {}", req.chain_id, self.chain_id),
            ));
        }
        self.request(&Req::Probe(req.token, req.proposal)).await
    }

    async fn probe_at(
        &self,
        at: At<'_>,
        token: Address,
        proposal: bool,
    ) -> Result<Signed, Refusal> {
        let t = self.token(at, token).await?;
        let cfg = self.offchain(at, &t).await?;
        if !proposal && cfg.verifier != self.ua {
            return Err(refuse(
                "NOT_THIS_VERIFIER",
                format!(
                    "{}: verifier {} (a proposal probe says proposal)",
                    t.at, cfg.verifier
                ),
            ));
        }
        // cx B-4: the token's id checked as a verdict checks it: a release of another set (or the other class) is refused
        let (psid, _) = self.proof_system(at, &t, &cfg, false).await?;
        self.sign_at(
            at,
            &t,
            psid,
            [keccak256(PROBE_STATEMENT), keccak256(b"")],
            cfg.pqzVerifierEpoch,
            (self.clock)() + self.valid_secs,
        )
        .await
    }

    /// The token's `proofSystemId`, required to be its class's PQZL id of this build's set (K3-0004: `PQZL_SPLIT_ID` with the
    /// opening, `PQZL_ID` without), and that id; else `PROOF_SYSTEM`. The verdict and both probes (cx B-4). `tax`: the taxed
    /// payment's, `proofSystemIdTax()` and the tax ids (PTX-0021).
    async fn proof_system(
        &self,
        at: At<'_>,
        t: &Token,
        cfg: &abi::PqzVerifyConfig,
        tax: bool,
    ) -> Result<(B256, Word), Refusal> {
        let psid = if tax {
            self.read(at, t.at, IPqzTaxedPayment::proofSystemIdTaxCall {})
                .await?
        } else {
            self.read(at, t.at, IPqzToken::proofSystemIdCall {}).await?
        };
        let want = match (tax, cfg.pqzOpening) {
            (false, false) => stmt::PQZL_ID,
            (false, true) => stmt::PQZL_SPLIT_ID,
            (true, false) => stmt::tax::PQZL_TAX_ID,
            (true, true) => stmt::tax::PQZL_TAX_SPLIT_ID,
        };
        if psid != B256::from(want) {
            return Err(refuse(
                "PROOF_SYSTEM",
                "the token's proofSystemId and the statement's are not its class's PQZL id",
            ));
        }
        Ok((psid, want))
    }

    /// The token's `secondAuditorPsid()`, required to be this set's id for its opening flag (SAU-0021), and that id.
    async fn second_system(
        &self,
        at: At<'_>,
        t: &Token,
        opening: bool,
    ) -> Result<(B256, Word), Refusal> {
        let c = IPqzSecondAuditor::secondAuditorPsidCall {};
        let psid = self.read(at, t.at, c).await?;
        let want = if opening {
            stmt::aud2::PQZL_AUD2_SPLIT_ID
        } else {
            stmt::aud2::PQZL_AUD2_ID
        };
        if psid != B256::from(want) {
            let what = "the token's secondAuditorPsid is not this set's";
            return Err(refuse("PROOF_SYSTEM", what));
        }
        Ok((psid, want))
    }

    /// The token's proof system of the pool op `op`: `poolTaxPsid()` for the taxed payment, `poolPsid()` else, and their twins for a
    /// payout with a second auditor; one of this set's that serves the op.
    async fn pool_system(&self, at: At<'_>, t: &Token, op: u8) -> Result<B256, Refusal> {
        use {stmt::pool as p, IPqzSecondAuditor as S};
        let id = match op {
            p::OP_POOL_NOTE_OUT_TAX => self.read(at, t.at, IPqzPool::poolTaxPsidCall {}).await?,
            p::OP_POOL_NOTE_OUT_AUD2 | p::OP_POOL_WITHDRAW_HIDDEN_AUD2 => {
                self.read(at, t.at, S::poolSecondAuditorPsidCall {}).await?
            }
            p::OP_POOL_NOTE_OUT_TAX_AUD2 => {
                let c = S::poolTaxSecondAuditorPsidCall {};
                self.read(at, t.at, c).await?
            }
            _ => self.read(at, t.at, IPqzPool::poolPsidCall {}).await?,
        };
        if !stmt::pool::id_serves(op, &id.0) {
            let what = "the token's pool id is none of this set's for the entry";
            return Err(refuse("PROOF_SYSTEM", what));
        }
        Ok(id)
    }

    /// The current version of `ua`'s key: on an `OFFCHAIN` token its scoped record of the token's scope (CTR-UA-0043), else its
    /// registry key.
    async fn current(&self, at: At<'_>, ua: B256, scope: Option<Scope>) -> Result<u64, Refusal> {
        Ok(match scope {
            Some(s) => {
                self.read(
                    at,
                    self.registry,
                    IUARegistry::pqzScopedKeyOfCall { ua, scope: s.at },
                )
                .await?
                .version
            }
            None => {
                self.read(at, self.registry, IUARegistry::pqzKeyOfCall { ua })
                    .await?
                    .version
            }
        })
    }

    /// The record of `entry_ref`'s taxed payment (PTX-0034), `None` for an entry of another op (`part` 0). Only the kinds of
    /// [`KINDS_TAX`] have the view: any other has no taxed entry and is not asked, and on those a revert, with data or without,
    /// is a refusal by name (CLI-RPC-0050 Q5), never read as the lack of the view.
    async fn taxed_entry(
        &self,
        at: At<'_>,
        t: &Token,
        entry_ref: B256,
    ) -> Result<Option<TaxedBlobView>, Refusal> {
        let kind = self.read(at, t.at, IPqzToken::kindCall {}).await?;
        if !KINDS_TAX.contains(&kind) {
            return Ok(None);
        }
        let c = IPqzTaxedPayment::taxedEntryCall {
            entryRef: entry_ref,
        };
        let r = self.read(at, t.at, c).await?.record;
        match r.part {
            0 => Ok(None),
            1 => Ok(Some(r)),
            p => Err(refuse(
                "CHAIN_READ_FAILED",
                format!("taxedEntry: part {p} is no main blob"),
            )),
        }
    }

    /// The key owner of a disclosure of a taxed entry, by its record and PTX-0034's offsets, never by a blob's length: leg 0 the
    /// payee and leg 1 the tax account in the main blob, leg 2 the fee payee in the fee blob (the code of `other`), or after
    /// the other two with `feeShared`, only with `feeLeg`; for kind 2 the auditor of the landing, only with `auditorOn`
    /// (`auditorUAOf` alone answers for an entry that
    /// opted out too). `UNKNOWN_ENTRY` for a leg or an auditor the record lacks.
    async fn taxed_owner(
        &self,
        at: At<'_>,
        t: &Token,
        r: &TaxedBlobView,
        d: &DisclosureArgs,
    ) -> Result<B256, Refusal> {
        let none = || refuse("UNKNOWN_ENTRY", "no such leg in the taxed entry");
        let legs = if r.feeLeg { 3 } else { 2 };
        let j = usize::try_from(d.leg)
            .ok()
            .filter(|&j| j < legs)
            .ok_or_else(none)?;
        if d.kind == 2 {
            return if r.auditorOn {
                Ok(r.auditorUA)
            } else {
                Err(none())
            };
        }
        let (pkp, vp) = packed();
        let leg = vp * (1 + usize::from(r.auditorOn)) + 32; // `P(v) ‖ [P(v_a)] ‖ UA`

        // a fee leg that shares the group (PPX-0063) is in the main blob, and `other` is zero
        let (blob, end) = if j == 2 && !r.feeShared {
            let code = self.code(at, r.other).await?;
            (code.get(1..).unwrap_or_default().to_vec(), pkp + leg)
        } else {
            let c = IPqzToken::pqzEntryBlobCall {
                entryRef: d.entry_ref,
            };
            let blob = self.read(at, t.at, c).await?;
            (blob.to_vec(), 16 + pkp + leg * (j + 1))
        };
        blob.get(end - 32..end)
            .map(B256::from_slice)
            .ok_or_else(none)
    }

    /// The keys the statement names, `(ua, version, offset)`: the sender at the args' `keyVersion`, the receiver or every
    /// leg at their current version (`PqzCore._receiver`, `_legs`), the auditor the payment names at the version it names, which
    /// the view held against the current one (ABS-0010); a disclosure's key owner at its
    /// `keyVersion` (`PqzCore.disclosureBuffer`): the leg's owner, read from the entry's blob as the token's key class cuts it
    /// (`opening`), or for kind 2 the auditor of the entry's epoch (`auditorUAOf`, CTR-PQZ-0043), as `_legOf` names it; of a
    /// taxed entry, by its record ([`Service::taxed_owner`]). A taxed payment names the payee, the tax account and a fee payee
    /// after the sender (PTX-0033 step 3), its keys after the rule block.
    async fn named_keys(
        &self,
        at: At<'_>,
        plan: &Plan,
        st: &[u8],
        t: &Token,
        scope: Option<Scope>,
        opening: bool,
    ) -> Result<Vec<(B256, u64, usize)>, Refusal> {
        let mut keys_at = HEADER;
        let mut k = match plan {
            Plan::Burn(b, ..) | Plan::Unwrap(b, _) => {
                return Ok(vec![(b.fromUA, b.keyVersion, HEADER)])
            }
            Plan::Disclose(d) => {
                let owner = if let Some(r) = self.taxed_entry(at, t, d.entry_ref).await? {
                    self.taxed_owner(at, t, &r, d).await?
                } else if d.kind == 2 {
                    self.read(
                        at,
                        t.at,
                        IPqzToken::auditorUAOfCall {
                            entryRef: d.entry_ref,
                        },
                    )
                    .await?
                } else {
                    let blob = self
                        .read(
                            at,
                            t.at,
                            IPqzToken::pqzEntryBlobCall {
                                entryRef: d.entry_ref,
                            },
                        )
                        .await?;
                    leg_owner(&blob, d.leg, opening)
                        .ok_or_else(|| refuse("UNKNOWN_ENTRY", "no such leg in the entry"))?
                        .0
                };
                return Ok(vec![(owner, d.key_version, stmt::DISC_WORDS * 32)]);
            }
            Plan::DiscloseSecond(d) => {
                let entry_ref = d.entry_ref;
                let owner = match d.kind {
                    SECOND_KIND => {
                        let c = IPqzSecondAuditor::secondAuditorOfCall { r#ref: entry_ref };
                        self.read(at, t.at, c).await?.secondAuditorUA
                    }
                    2 => {
                        let c = IPqzToken::auditorUAOfCall {
                            entryRef: entry_ref,
                        };
                        self.read(at, t.at, c).await?
                    }
                    _ => self.second_leg(at, t, d).await?.ua,
                };
                return Ok(vec![(owner, d.key_version, stmt::DISC_WORDS * 32)]);
            }
            Plan::Pool(_) => return Err(lean::not_served("a pool entry")),
            Plan::Single(a, _) => vec![
                (a.fromUA, a.keyVersion, HEADER),
                (a.toUA, self.current(at, a.toUA, scope).await?, HEADER + PK),
            ],
            Plan::Multi(a, _) => {
                let mut k = vec![(a.fromUA, a.keyVersion, HEADER)];
                for l in &a.legs {
                    let v = self.current(at, l.ua, scope).await?;
                    k.push((l.ua, v, HEADER + k.len() * PK));
                }
                k
            }
            Plan::TransferSecond(a, _) => {
                keys_at += 32; // `payId`
                let mut k = vec![(a.fromUA, a.keyVersion, keys_at)];
                for l in &a.legs {
                    let v = self.current(at, l.ua, scope).await?;
                    k.push((l.ua, v, keys_at + k.len() * PK));
                }
                k
            }
            Plan::Tax(..) | Plan::TaxSecond(_) => {
                let a = match plan {
                    Plan::Tax(a, _) => &**a,
                    Plan::TaxSecond(x) => &x.0,
                    _ => unreachable!("the two of this arm"),
                };
                keys_at += stmt::tax::TAX_BLOCK_BYTES;
                let mut k = vec![(a.fromUA, a.keyVersion, keys_at)];
                for ua in [a.payee, a.taxAccount, a.feePayee] {
                    if ua.is_zero() {
                        continue; // no fee leg; the view refuses a zero payee or tax account
                    }
                    let v = self.current(at, ua, scope).await?;
                    k.push((ua, v, keys_at + k.len() * PK));
                }
                k
            }
        };
        if let Some(n) = plan.named() {
            if st[stmt::H_AUDITOR_ON * 32..][..32] == B256::with_last_byte(1)[..] {
                k.push((n.ua, n.key_version, keys_at + k.len() * PK));
            }
        }
        // C's key at the version the payment names, which the view held against the current one (SAU-0004)
        if let Some((ua, version)) = plan.second_auditor() {
            k.push((ua, version, keys_at + k.len() * PK));
        }
        Ok(k)
    }

    /// The leg a disclosure of an entry with C names, as the token cuts it (SAU-0038): never by the built reader.
    async fn second_leg(
        &self,
        at: At<'_>,
        t: &Token,
        d: &DisclosureArgs,
    ) -> Result<abi::SecondAuditorLeg, Refusal> {
        let c = IPqzSecondAuditor::secondAuditorLegCall {
            r#ref: d.entry_ref,
            leg: d.leg,
        };
        self.read(at, t.at, c).await
    }

    /// Spec §6 and 3g KV-12 for key `pk` of `(ua, version)`: one owner (the registry's `keyOwner`, and this verifier's
    /// own record across UAs and versions); the version's record, on every request; then once per `(ua, scope, version,
    /// pqzKeyHash)` and that record: it holds `pk`, its `pqzPop` bytes are stored and hash to its `pqzPopHash` (a
    /// hash-only record is refused), and they verify as `R_REG` over that version's message. That a key passed is known
    /// from the memory or the kept item (VS-0027), and stands only while the record gives the same pointer and hash.
    /// `Ok`: that record, and whether the key had passed before.
    async fn check_key(
        &self,
        at: At<'_>,
        ua: B256,
        scope: Option<Scope>,
        version: u64,
        pk: &[u8],
        lean: bool,
    ) -> Result<(Proven, bool), Refusal> {
        let registry = self.registry;
        let h = pqz_key_hash(pk);
        let owner = self
            .read(at, registry, IUARegistry::keyOwnerCall { keyHash: h })
            .await?;
        if owner != B256::ZERO && owner != ua {
            return Err(refuse(
                "KEY_OWNED_ELSEWHERE",
                format!("key {h} is {owner}'s"),
            ));
        }
        Self::elsewhere(&self.keys.lock().unwrap(), ua, version, h)?;
        let (ptr, pop_hash) = match scope {
            Some(s) => {
                let r = self
                    .read(
                        at,
                        registry,
                        IUARegistry::pqzScopedKeyAtCall {
                            ua,
                            scope: s.at,
                            version,
                        },
                    )
                    .await?;
                (r.ptr, r.pqzPopHash)
            }
            None => {
                let r = self
                    .read(at, registry, IUARegistry::pqzKeyAtCall { ua, version })
                    .await?;
                (r.ptr, r.pqzPopHash)
            }
        };
        if ptr == Address::ZERO {
            return Err(refuse("KEY_NOT_STORED", format!("{ua} version {version}")));
        }
        let record = Proven { ptr, pop_hash };
        let of = KeyOf {
            ua,
            scope: scope.map(|s| s.at),
            version,
            h,
        };
        let known = self.keys.lock().unwrap().ok.contains(&(of, record));
        let passed = known || self.kept.has_pqz_key(&self.key_id(&of), &record, pk).await;
        // under agreement every node's reads are compared whole: a hit in the middle of them would leave some out
        if passed && self.strict.is_none() {
            if !known && !lean {
                self.remember(of, record)?;
            }
            return Ok((record, true));
        }
        if self.code(at, ptr).await?.get(1..) != Some(pk) {
            return Err(refuse(
                "KEY_MISMATCH",
                format!("{ua} version {version}: the record holds another key"),
            ));
        }
        let pop = match scope {
            Some(s) => {
                self.read(
                    at,
                    registry,
                    IUARegistry::pqzScopedPopOfCall {
                        ua,
                        scope: s.at,
                        version,
                    },
                )
                .await?
            }
            None => {
                self.read(at, registry, IUARegistry::pqzPopOfCall { ua, version })
                    .await?
            }
        };
        if pop.is_empty() {
            return Err(refuse(
                "POP_NOT_STORED",
                format!("{ua} version {version}: only the proof's hash is stored"),
            ));
        }
        if keccak256(&pop) != pop_hash {
            return Err(refuse("POP_HASH", format!("{ua} version {version}")));
        }
        let message = match scope {
            // K3-0003: what `storePqzScopedPop` checks, `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, pqzScopedKeyDigest(…))`
            Some(s) => {
                let d = IUARegistry::pqzScopedKeyDigestCall {
                    ua,
                    keyClass: s.class,
                    chainUid: self.chain_uid,
                    token: s.at,
                    version,
                    pqzKeyHash: h,
                };
                let digest = self.read(at, registry, d).await?;
                let purpose = keccak256("scaas.ua.purpose.pqz-scoped-key.v1");
                self.read(
                    at,
                    registry,
                    IUARegistry::uaMessageCall {
                        kind: PQZ_MLWE,
                        purposeTag: purpose,
                        digest,
                    },
                )
                .await?
            }
            None => self.rreg_message(at, registry, ua, version, h).await?,
        };
        let rreg = [
            Form::Register.op_tag().as_slice(),
            &stmt::PQZL_ID,
            message.as_slice(),
            pk,
        ]
        .concat();
        if !passed
            && self
                .proof(at, stmt::input(stmt::OP_REGISTER, &rreg, &pop))
                .await?
                != VALID
        {
            return Err(refuse(
                "POP_INVALID",
                format!("{ua} version {version}: R_REG does not verify"),
            ));
        }
        // nothing is remembered from a pass that checked no proof; a lean request's key is claimed first (`keys_held`)
        if !(at.reads_only || lean) {
            self.remember(of, record)?;
            if !passed {
                self.kept.pqz_key(&self.key_id(&of), &record, pk);
            }
        }
        Ok((record, passed))
    }

    fn elsewhere(k: &Keys, ua: B256, version: u64, h: B256) -> Result<(), Refusal> {
        match k.owner.get(&h) {
            Some(&(u, v)) if (u, v) != (ua, version) => Err(refuse(
                "KEY_OWNED_ELSEWHERE",
                format!("key {h} is {u}'s version {v} here"),
            )),
            _ => Ok(()),
        }
    }

    fn remember(&self, of: KeyOf, record: Proven) -> Result<(), Refusal> {
        self.keys.lock().unwrap().record(of, record)
    }

    /// What a kept PQZ key stands under (VS-0027): a registry key's scope is the registry.
    fn key_id(&self, of: &KeyOf) -> Vec<u8> {
        let scope = of.scope.unwrap_or(self.registry);
        [&of.ua[..], &scope[..], &of.version.to_be_bytes(), &of.h[..]].concat()
    }

    /// The `R_REG` message of `(ua, version)`, as `storePqzPop` checks it, by the registry's own digest views: v ≥ 1 over
    /// `UAPqzKeyVersion`; version 0 from `setPqzKey` (a stored signature) over `UAPqzKey`; version 0 from `register`
    /// (none) over the portable record with its initial KEM commitment. One path is never evidence for another.
    async fn rreg_message(
        &self,
        at: At<'_>,
        reg: Address,
        ua: B256,
        version: u64,
        h: B256,
    ) -> Result<B256, Refusal> {
        let pqz_key = keccak256("scaas.ua.purpose.pqz-key.v1");
        let (purpose, digest) = if version != 0 {
            (
                pqz_key,
                self.read(
                    at,
                    reg,
                    IUARegistry::pqzKeyVersionDigestCall {
                        ua,
                        version,
                        pqzKeyHash: h,
                    },
                )
                .await?,
            )
        } else if !self
            .read(at, reg, IUARegistry::pqzKeySigOfCall { ua, version: 0 })
            .await?
            .is_empty()
        {
            (
                pqz_key,
                self.read(at, reg, IUARegistry::pqzKeyDigestCall { ua, pqzKeyHash: h })
                    .await?,
            )
        } else {
            let kind = self.read(at, reg, IUARegistry::kindOfCall { ua }).await?;
            let a = self
                .read(at, reg, IUARegistry::registrationOfCall { ua })
                .await?
                .attrs;
            let kem = if a.kemPkHash != B256::ZERO {
                // a hash-committed KEM key: UAKinds.kemRecordHash(ua, 0, scheme, kemPkHash)
                let th = keccak256(
                    "UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)",
                );
                keccak256((th, ua, 0u64, U256::from(a.kem.scheme), a.kemPkHash).abi_encode())
            } else {
                self.read(
                    at,
                    reg,
                    IUARegistry::kemRecordHashCall {
                        ua,
                        version: 0,
                        kem: a.kem,
                    },
                )
                .await?
            };
            let d = IUARegistry::portableRecordDigestCall {
                ua,
                kind,
                pqzKeyHash: h,
                kemRecordHash: kem,
            };
            (
                keccak256("scaas.ua.purpose.pop.v2"),
                self.read(at, reg, d).await?,
            )
        };
        self.read(
            at,
            reg,
            IUARegistry::uaMessageCall {
                kind: PQZ_MLWE,
                purposeTag: purpose,
                digest,
            },
        )
        .await
    }

    /// [`Service::sign`]; a reads-only pass ends here, unsigned. `hashes`: the statement's and the proof's.
    async fn sign_at(
        &self,
        at: At<'_>,
        t: &Token,
        psid: B256,
        hashes: [B256; 2],
        epoch: u32,
        valid_until: u64,
    ) -> Result<Signed, Refusal> {
        if at.reads_only {
            return Err(refuse(READS_DONE, ""));
        }
        self.sign(t, psid, hashes, epoch, valid_until).await
    }

    /// The verdict and its `UASig` by the signing seam ([`VerdictSigner`]): a native key over the `UAAuth` digest built
    /// locally from the pinned chain id, `chainUid` and registry (never a hash an RPC returned: Fable C-1), a post-quantum key
    /// through `ua-rs` over the verdict digest (VS-0014); logged with the token and both hashes. The only signing path; a
    /// failure of the key is `VERIFIER_FAULT`, nothing signed (Q13).
    async fn sign(
        &self,
        t: &Token,
        psid: B256,
        [statement_hash, proof_hash]: [B256; 2],
        epoch: u32,
        valid_until: u64,
    ) -> Result<Signed, Refusal> {
        let v = PqzVerdict {
            token: t.at,
            chainId: U256::from(self.chain_id),
            proofSystemId: psid,
            statementHash: statement_hash,
            proofHash: proof_hash,
            pqzVerifierEpoch: epoch,
            validUntil: valid_until,
        };
        Ok(Signed {
            pqz_verdict_sig: self.sign_verdict(&v)?,
            pqz_verdict: v,
            kept: None,
            kept_reason: None,
        })
    }

    fn sign_verdict(&self, v: &PqzVerdict) -> Result<WireSig, Refusal> {
        let sig = self
            .signer
            .sign_verdict(&self.registry_domain, verdict_digest(v, self.chain_uid))
            .map_err(|e| refuse("VERIFIER_FAULT", format!("{e:#}")))?;
        tracing::info!(token = %v.token, statement_hash = %v.statementHash, proof_hash = %v.proofHash,
            epoch = v.pqzVerifierEpoch, valid_until = v.validUntil, "pqz verdict signed");
        Ok(sig)
    }

    /// The part of the member `m` in the `msig`'s signature of `v` (VS-0051); nothing else of the request is signed.
    fn sign_part(&self, m: &msig::Member, v: &PqzVerdict) -> Result<Bytes, Refusal> {
        let md = m.digest(verdict_digest(v, self.chain_uid));
        let sig = self.signer.sign_member(&m.registry, md);
        let sig = sig.map_err(|e| refuse("VERIFIER_FAULT", format!("{e:#}")))?;
        tracing::info!(token = %v.token, statement_hash = %v.statementHash, proof_hash = %v.proofHash,
            epoch = v.pqzVerifierEpoch, valid_until = v.validUntil, msig = %m.ua, "pqz verdict part signed");
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(set: &str) -> String {
        format!(
                "bind = \"127.0.0.1:0\"\nrpc_urls = [\"http://127.0.0.1:1\"]\nchain_id = 22779\n\
                 chain_uid = \"0x{}\"\nregistry = \"0x5CA5000000000000000000000000000000000001\"\n\
                 registry_generation = 1\nkeystore = \"k.json\"\nkey_kind = \"secp256k1\"\nallow_non_post_quantum_key = true\nkeystore_password_env = \"P\"\nvalid_minutes = 5\n\
                 concurrency = 2\nqueue = 8\nrate_per_minute = 1\nentries = [\"mtxUnshield\"]\nvalid_max_secs = 1200\nsig_max = 7856\nrecord_store = \"r.sqlite\"\nkey_claims_max = 1\nlist_max = 100\n\
                 [releases]\n\"0x5CA5000000000000000000000000000000000002\" = \"{set}\"\n",
                "24".repeat(32)
            )
    }

    /// CPZ-7: a build serves the set of its own `set-<set>` feature: a release of that set is accepted, of another
    /// refused by name.
    #[test]
    fn config_serves_the_builds_set() {
        let cfg = config;
        assert!(Config::parse(&cfg(stmt::SET)).is_ok(), "{}", stmt::SET);
        let other = if stmt::SET == "n2304-kmax4096" {
            "n2560-kmax16384"
        } else {
            "n2304-kmax4096"
        };
        let e = Config::parse(&cfg(other)).unwrap_err().to_string();
        assert!(e.contains("this build verifies"), "{e}");
    }

    /// Fable C-5: the ownership record is bounded; full, a new key is refused by name and a recorded one still passes.
    #[test]
    fn ownership_record_bounded() {
        let mut k = Keys::default();
        let ua = B256::repeat_byte(1);
        k.owner
            .extend((0..OWNER_MAX as u64).map(|i| (B256::from(U256::from(i)), (ua, 0))));
        let h = B256::repeat_byte(0xee);
        let of = |h| KeyOf {
            ua,
            scope: None,
            version: 0,
            h,
        };
        let record = Proven {
            ptr: Address::ZERO,
            pop_hash: h,
        };
        assert_eq!(
            k.record(of(h), record).unwrap_err().error,
            "KEY_RECORD_FULL"
        );
        assert!(!k.owner.contains_key(&h) && k.ok.is_empty());
        assert!(
            k.record(of(B256::from(U256::from(7u8))), record).is_ok(),
            "a recorded key"
        );
        assert_eq!(k.owner.len(), OWNER_MAX);
    }

    /// A registry that holds one key of its own scope at version 1, and what was asked of it.
    struct Registry {
        pk: Vec<u8>,
        record: Mutex<Proven>,
        seen: Mutex<Vec<[u8; 4]>>,
    }

    #[async_trait::async_trait]
    impl Chain for Registry {
        fn nodes(&self) -> usize {
            1
        }
        async fn head(&self, _: usize) -> Result<u64, ChainError> {
            unreachable!()
        }
        async fn header(&self, _: usize, _: u64) -> Result<B256, ChainError> {
            unreachable!()
        }
        async fn finalized(&self, _: usize) -> Result<u64, ChainError> {
            unreachable!()
        }
        async fn time(&self, _: usize, _: Block) -> Result<u64, ChainError> {
            unreachable!()
        }
        async fn call(
            &self,
            _: usize,
            _: Block,
            _: Address,
            data: Bytes,
        ) -> Result<Bytes, ChainError> {
            let sel: [u8; 4] = data[..4].try_into().unwrap();
            self.seen.lock().unwrap().push(sel);
            let r = *self.record.lock().unwrap();
            Ok(match sel {
                IUARegistry::pqzKeyAtCall::SELECTOR | IUARegistry::pqzScopedKeyAtCall::SELECTOR => {
                    (r.ptr, r.pop_hash, false).abi_encode().into()
                }
                IUARegistry::pqzPopOfCall::SELECTOR | IUARegistry::pqzScopedPopOfCall::SELECTOR => {
                    let again = r.pop_hash == keccak256(b"again");
                    let pop: &[u8] = if again { b"again" } else { b"pop" };
                    Bytes::from_static(pop).abi_encode().into()
                }
                _ => vec![0; 32].into(),
            })
        }
        async fn code(&self, _: usize, _: Block, _: Address) -> Result<Bytes, ChainError> {
            self.seen.lock().unwrap().push([0; 4]);
            Ok([&[0], &self.pk[..]].concat().into())
        }
        async fn storage(
            &self,
            _: usize,
            _: Block,
            _: Address,
            _: B256,
        ) -> Result<B256, ChainError> {
            unreachable!()
        }
    }

    /// A registry's own key, which no route asks for today, by VS-0027's rule: its record is read each time, and one that left or gives
    /// another word is no hit, by the memory and by the item alike.
    #[tokio::test]
    async fn a_registrys_own_key_stands_by_its_record() {
        let dir = std::env::temp_dir().join(format!("pqzv-{}-own-key", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let good = Proven {
            ptr: Address::repeat_byte(1),
            pop_hash: keccak256(b"pop"),
        };
        let chain = Arc::new(Registry {
            pk: vec![7; PK],
            record: Mutex::new(good),
            seen: Mutex::default(),
        });
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let chain_uid = B256::repeat_byte(0x24);
        let start_on = |chain_uid: B256| {
            let mut cfg = Config::parse(&config(stmt::SET)).unwrap();
            cfg.record_store = dir.join("records.sqlite");
            cfg.chain_uid = chain_uid;
            let (n, key) = (checks.clone(), zeroize::Zeroizing::new(vec![1; 32]));
            let pqz: Pqz = Arc::new(move |_: &[u8]| {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(VALID)
            });
            let signer = VerdictKey::from_secret(key).unwrap();
            Service::new(chain.clone(), pqz, signer, &cfg).unwrap()
        };
        let start = || start_on(chain_uid);
        // the end, how many reads, how many registration proofs checked
        let ask_in = async |s: &Service, scope: Option<Scope>, record: Proven| {
            *chain.record.lock().unwrap() = record;
            chain.seen.lock().unwrap().clear();
            checks.store(0, std::sync::atomic::Ordering::SeqCst);
            let at = At {
                node: 0,
                block: Block::Number(1),
                chain: &*chain,
                reads_only: false,
            };
            let ua = B256::repeat_byte(9);
            let r = s.check_key(at, ua, scope, 1, &chain.pk, false).await;
            s.settled().await;
            let reads = chain.seen.lock().unwrap().len();
            let checks = checks.load(std::sync::atomic::Ordering::SeqCst);
            (r.map(|_| ()).map_err(|e| e.error), reads, checks)
        };
        let ask = async |s: &Service, record: Proven| ask_in(s, None, record).await;
        let first = start();
        // the owner, the record, the code, the proof, the digest, the message
        assert_eq!(ask(&first, good).await, (Ok(()), 6, 1));
        for s in [&first, &start()] {
            assert_eq!(ask(s, good).await, (Ok(()), 2, 0));
        }
        let absent = Proven {
            ptr: Address::ZERO,
            ..good
        };
        let hash = Proven {
            pop_hash: B256::ZERO,
            ..good
        };
        for (record, end) in [
            (absent, (Err("KEY_NOT_STORED"), 2, 0)),
            (hash, (Err("POP_HASH"), 4, 0)),
        ] {
            assert_eq!(ask(&start(), record).await, end, "from the item");
            assert_eq!(ask(&first, record).await, end, "from memory");
        }
        // the version stored again, at another pointer or with another proof: checked once, and kept beside the first
        let pointer = Proven {
            ptr: Address::repeat_byte(2),
            ..good
        };
        let proof = Proven {
            pop_hash: keccak256(b"again"),
            ..good
        };
        for record in [pointer, proof] {
            assert_eq!(ask(&start(), record).await, (Ok(()), 6, 1));
            assert_eq!(ask(&start(), record).await, (Ok(()), 2, 0), "beside");
            assert_eq!(ask(&start(), good).await, (Ok(()), 2, 0), "the first");
        }
        // the same record on another chain, whose name a scoped key's proof is over: an item of the first is none of the second
        let token = Scope {
            at: Address::repeat_byte(3),
            class: 3,
        };
        for scope in [None, Some(token)] {
            ask_in(&start(), scope, good).await.0.unwrap();
            assert_eq!(ask_in(&start(), scope, good).await, (Ok(()), 2, 0));
            let other = start_on(B256::repeat_byte(0x25));
            assert_eq!(ask_in(&other, scope, good).await, (Ok(()), 6, 1));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
