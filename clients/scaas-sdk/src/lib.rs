// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas-sdk`: the one API apps call (CLI-SDK-0001, docs/clients/scaas-sdk.md; spec docs/superpowers/specs/2026-11-17-scaas-sdk.md).
//! Every signature comes from `scaas-ua`, every chain read and send goes through `scaas-rpc`; the SDK holds no cryptography of
//! its own and no transport. UNAUDITED.
// The SDK's own code has no unsafe: held by every build without `uniffi` or `wasm`; UniFFI's generated scaffolding (feature
// `uniffi`, spec §16.1) carries the FFI's unsafe, which a crate-level forbid would refuse, so the two UniFFI modules
// (`binding`, `sync_cpp`) deny it themselves; under `wasm` (spec §16.4) unsafe is denied but for the one-thread `Send` items
// of `wasm::js`, each allowed where it stands.
#![cfg_attr(not(any(feature = "uniffi", feature = "wasm")), forbid(unsafe_code))]
#![cfg_attr(all(feature = "wasm", not(feature = "uniffi")), deny(unsafe_code))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

/// An attribute for `flutter_rust_bridge_codegen`'s scan of this crate (spec §16.1; plan T20), written as the doc line its `frb`
/// macro encodes (`frb_encoded(<hex of "#[frb(...)]">)`), so the SDK needs no FRB dependency: active only under the codegen's
/// `--cfg frb_expand`, no effect on a build. Use: `#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]`.
#[allow(unused_macros)]
macro_rules! frb_hint {
    // #[frb(ignore)]: a Rust-only item, or one the FRB surface (clients/scaas-sdk/ffi/src/api) wraps
    (ignore) => {
        "frb_encoded(235b6672622869676e6f7265295d)"
    };
    // #[frb(non_opaque)]: a record or enum translated field by field (FRB makes a foreign crate's data enum opaque by default)
    (non_opaque) => {
        "frb_encoded(235b667262286e6f6e5f6f7061717565295d)"
    };
    // #[frb(opaque)]: a record holding a JSON value, built and read through the FRB surface's helpers
    (opaque) => {
        "frb_encoded(235b667262286f7061717565295d)"
    };
}

#[cfg(not(feature = "vault"))]
compile_error!("scaas-sdk needs the feature `vault` (every module does)");
#[cfg(all(feature = "vectors", not(debug_assertions)))]
compile_error!("scaas-sdk's feature `vectors` is test-only: never in a release build");
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("scaas-sdk's feature `test-hooks` is test-only: never in a release build");
#[cfg(all(feature = "test-fixtures", not(debug_assertions)))]
compile_error!("scaas-sdk's feature `test-fixtures` is test-only: never in a release build");

// decisions CLI-SDK-0033 (100): the UniFFI surface is built over `evm` (the reference library's default features); UniFFI's
// `#[uniffi::export]` on an impl block exports every method whatever its `#[cfg]`, so a list entry under `evm` cannot drop out
#[cfg(all(feature = "uniffi", not(feature = "evm")))]
compile_error!(
    "scaas-sdk's feature `uniffi` needs `evm`: the bindings build the SDK's default features"
);
#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("scaas_sdk");

#[cfg(feature = "account")]
pub mod account;
#[cfg(feature = "admin")]
pub mod admin;
#[cfg(feature = "app-core")]
pub mod app_core;
#[cfg(feature = "arweave")]
pub mod arweave;
#[cfg(feature = "uniffi")]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub mod binding;
#[cfg(any(feature = "uniffi", all(feature = "wasm", target_arch = "wasm32")))]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
mod binding_list;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub mod confidential;
pub mod config;
#[cfg(feature = "dex")]
pub mod dex;
pub mod error;
pub mod events;
#[cfg(feature = "frb")]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub mod frb;
#[cfg(feature = "evm")]
pub mod line;
#[cfg(feature = "evm")]
pub mod op;
/// Without `evm`: the operation rows alone (spec §13.4), which the families' operations write ahead (plan T41.soroban) and an
/// import's preview reads (user-profiles review C-5)
#[cfg(all(
    any(feature = "soroban", feature = "user-profile"),
    not(feature = "evm")
))]
pub(crate) mod op {
    pub(crate) mod row;
    pub(crate) mod state;
}
pub mod platform;
#[cfg(feature = "pqchat-records")]
pub mod pqchat_keys;
#[cfg(feature = "pqchat-records")]
pub mod pqchat_records;
#[cfg(feature = "pqchat-records")]
pub mod pqchat_tree;
/// The UniFFI surface of the user profiles (plan W7)
#[cfg(all(feature = "uniffi", feature = "user-profile"))]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub mod profile_binding;
#[cfg(all(feature = "evm", any(feature = "account", feature = "pqz")))]
mod records;
pub mod surface;
#[cfg(feature = "sync-api")]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub mod sync_cpp;
pub mod tax;
pub(crate) mod text;
#[cfg(feature = "user-profile")]
pub mod user_profile;
pub mod vault;
#[cfg(feature = "wallet")]
pub mod wallet;
#[cfg(feature = "wasm")]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub mod wasm;
#[cfg(feature = "evm")]
mod watch;

pub use config::{
    ChainProfile, Clock, EndpointConfig, Family, FamilyParams, Finality, GasBase, GasLine,
    GasPerByte, GasPerItem, GasRows, GasTable, GasVerify, L1Fee, Limits, ListedDex, ListedToken,
    NativeCap, PositionReader, RuntimeChoice, SdkConfig,
};
pub use error::SdkError;
pub use events::{Event, InFlight, OpState, Subscription};
#[cfg(feature = "evm")]
pub use line::UaLine;
/// The plaintexts the SDK hands out (an app core's decrypted content, `open`'s output): named here so an app core above the SDK
/// holds them without a `scaas-ua` dependency of its own (CLI-PQC-0001).
pub use scaas_ua::wallet::SecretBytes;
pub use vault::Vault;

use scaas_rpc::endpoint::{READ_TIMEOUT_MS, SLOW_TIMEOUT_MS, TIMEOUT_MS};
use scaas_rpc::{Endpoint, NodeList};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use tokio::sync::{broadcast, Semaphore};

/// The binding surface's version (§16.3): 1 until a first release (owner 2026-11-18; wave-2 review D-5), then raised by any
/// change a generated binding could misread; until then a binding is regenerated with the library it loads (`bind-gen --check`).
pub const API_VERSION: u32 = 1;

/// What the user is told where a store begins from a seed's words or from an export (OPL-0010, limit iv): what another store sent is
/// not known here, and a payment begun there is paid here only after it was seen, there or by the payee, not to have landed and to
/// be past its deadline. A code among the `warnings` of [`vault::Vault::import_words`]'s answer and of an import's review.
pub const OTHER_STORE: &str = "other_store_payments";

/// The feature bits of spec §3.3, appended only; bit 12 (the withdrawn `chat`) is never reused.
pub mod bits {
    pub const VAULT: u64 = 1 << 0;
    pub const ACCOUNT: u64 = 1 << 1;
    pub const WALLET: u64 = 1 << 2;
    pub const NATIVE_NETWORKS: u64 = 1 << 3;
    pub const ZETHER: u64 = 1 << 4;
    pub const PQZ: u64 = 1 << 5;
    pub const PQZ_SET_N2048_KMAX1024: u64 = 1 << 6;
    pub const PQZ_SET_N2304_KMAX4096: u64 = 1 << 7;
    pub const PQZ_SET_N2560_KMAX16384: u64 = 1 << 8;
    pub const PQZ_SET_N2816_KMAX65536: u64 = 1 << 9;
    pub const DEX: u64 = 1 << 10;
    pub const ADMIN: u64 = 1 << 11;
    pub const MLOCK: u64 = 1 << 13;
    pub const SOROBAN: u64 = 1 << 14;
    pub const SOLANA: u64 = 1 << 15;
    pub const NEAR: u64 = 1 << 16;
    pub const ALGORAND: u64 = 1 << 17;
    pub const APTOS: u64 = 1 << 18;
    pub const SUI: u64 = 1 << 19;
    pub const COSMOS: u64 = 1 << 20;
    pub const TON: u64 = 1 << 21;
    pub const FILE_STORE: u64 = 1 << 22;
    pub const RAW_NATIVE: u64 = 1 << 23;
    pub const CLASSICAL_ROOTS: u64 = 1 << 24;
    pub const OPAQUE_CALLS: u64 = 1 << 25;
    pub const APP_CORE: u64 = 1 << 26;
    pub const PQCHAT_RECORDS: u64 = 1 << 27;
    /// test-only entry points (pqchat-core T1): never in a release build nor a binding
    pub const VECTORS: u64 = 1 << 28;
    /// T32's read part: native DOT on Polkadot Hub's Substrate side
    pub const SUBSTRATE: u64 = 1 << 29;
    /// T41.evm step 0: the EVM part (alloy's providers, the operations, the registry); `account` and `wallet` hold none
    pub const EVM: u64 = 1 << 30;
    /// T41.arweave: Arweave uploads and reads (CLI-SDK-0021)
    pub const ARWEAVE: u64 = 1 << 31;
    /// development chain profiles: `Finality::Depth(0)` on any chain (owner 2026-11-23, T26 B-22); never in a release build
    pub const DEV_CHAIN_PROFILES: u64 = 1 << 32;
    /// user-profiles: many protected local profiles (spec 2026-11-27-user-profiles §11)
    pub const USER_PROFILE: u64 = 1 << 33;
    /// user-profiles spec §7.5: the test KDF set and hooks; never in a release build nor a binding
    pub const TEST_HOOKS: u64 = 1 << 34;
    /// Zether anonymity L4 Task 1 (ZAP-0077): the Zether pool's calls
    pub const ZETHER_ANON: u64 = 1 << 35;
}

/// The load check of a binding (spec §16.3): `AbiMismatch` unless this library's `api_version` is `expect_api`, it has every
/// bit of `need_features`, and `scaas-ua` is not the test-only `vectors` build (ARCH-POS-0013). Every binding's opening runs it
/// first (`BindingConfig`'s `expect_api` and `need_features`; FRB's `sdk_open` its first two parameters, review T26 C-2).
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub fn load_check(expect_api: u32, need_features: u64) -> Result<(), SdkError> {
    if expect_api != API_VERSION || features() & need_features != need_features || scaas_ua::VECTORS
    {
        return Err(SdkError::AbiMismatch);
    }
    Ok(())
}

/// The bits of this build's features.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub fn features() -> u64 {
    use bits::*;
    let on = [
        (cfg!(feature = "vault"), VAULT),
        (cfg!(feature = "account"), ACCOUNT),
        (cfg!(feature = "wallet"), WALLET),
        (cfg!(feature = "native-networks"), NATIVE_NETWORKS),
        (cfg!(feature = "zether"), ZETHER),
        (cfg!(feature = "pqz"), PQZ),
        (
            cfg!(feature = "pqz-set-n2048-kmax1024"),
            PQZ_SET_N2048_KMAX1024,
        ),
        (
            cfg!(feature = "pqz-set-n2304-kmax4096"),
            PQZ_SET_N2304_KMAX4096,
        ),
        (
            cfg!(feature = "pqz-set-n2560-kmax16384"),
            PQZ_SET_N2560_KMAX16384,
        ),
        (
            cfg!(feature = "pqz-set-n2816-kmax65536"),
            PQZ_SET_N2816_KMAX65536,
        ),
        (cfg!(feature = "dex"), DEX),
        (cfg!(feature = "admin"), ADMIN),
        (cfg!(feature = "mlock"), MLOCK),
        (cfg!(feature = "soroban"), SOROBAN),
        (cfg!(feature = "solana"), SOLANA),
        (cfg!(feature = "near"), NEAR),
        (cfg!(feature = "algorand"), ALGORAND),
        (cfg!(feature = "aptos"), APTOS),
        (cfg!(feature = "sui"), SUI),
        (cfg!(feature = "cosmos"), COSMOS),
        (cfg!(feature = "ton"), TON),
        (cfg!(feature = "file-store"), FILE_STORE),
        (cfg!(feature = "raw-native"), RAW_NATIVE),
        (cfg!(feature = "classical-roots"), CLASSICAL_ROOTS),
        (cfg!(feature = "opaque-calls"), OPAQUE_CALLS),
        (cfg!(feature = "app-core"), APP_CORE),
        (cfg!(feature = "pqchat-records"), PQCHAT_RECORDS),
        (cfg!(feature = "vectors"), VECTORS),
        (cfg!(feature = "substrate"), SUBSTRATE),
        (cfg!(feature = "evm"), EVM),
        (cfg!(feature = "arweave"), ARWEAVE),
        (cfg!(feature = "dev-chain-profiles"), DEV_CHAIN_PROFILES),
        (cfg!(feature = "user-profile"), USER_PROFILE),
        (cfg!(feature = "test-hooks"), TEST_HOOKS),
        (cfg!(feature = "zether-anon"), ZETHER_ANON),
    ];
    on.iter()
        .filter(|(enabled, _)| *enabled)
        .fold(0, |acc, (_, bit)| acc | bit)
}

/// The local development chain's id (anvil's and Hardhat's default): the one chain profile `Finality::Depth(0)` opens on outside a
/// `dev-chain-profiles` build (owner 2026-11-23, T26 B-22).
pub(crate) const LOCAL_CHAIN_ID: u64 = 31337;

/// A chain as the SDK holds it once its chain profile passed `Sdk::open`'s checks: the chain profile, its EVM pool, its gateway list.
pub(crate) struct Chain {
    // read by the chain calls of `account` and `wallet`; a build of `vault` alone holds the chain profile and reads none of it
    #[cfg_attr(not(any(feature = "account", feature = "wallet")), allow(dead_code))]
    pub(crate) chain_profile: ChainProfile,
    /// an EVM chain's one pool for the session (closing review P2-3): its identity checks, head floors and failover counts
    /// hold across calls; pinned to the chain profile's `chain_uid`
    #[cfg(feature = "evm")]
    pub(crate) pool: Option<Arc<scaas_rpc::evm::EvmPool>>,
    /// whether the chain has P256VERIFY, asked once ([`line::checked_by`]): an answer is kept while the SDK is open, a failed read not
    #[cfg(feature = "evm")]
    pub(crate) p256: tokio::sync::OnceCell<bool>,
    #[allow(dead_code)] // the gateways of a chain profile without the `wallet` feature
    pub(crate) gateways: Option<NodeList>,
    /// the chain profile's PQZ verifiers (spec §9.3; owner 2026-11-19, T16-a)
    #[cfg(feature = "pqz")]
    pub(crate) verifiers: Option<scaas_rpc::node::VerifierClient>,
    /// a NEAR chain profile's family client (plan T24), named by its params' genesis hash (base58)
    #[cfg(all(feature = "wallet", feature = "near"))]
    pub(crate) near: Option<Arc<scaas_rpc::near::Near>>,
    /// an Algorand chain profile's family client (plan T24), named by its params' genesis hash (base64)
    #[cfg(all(feature = "wallet", feature = "algorand"))]
    pub(crate) algorand: Option<Arc<scaas_rpc::algorand::Algorand>>,
    /// a Cosmos chain profile's family client (plan T24), named by its params' chain id and first block (`genesis` at
    /// `initial_height`, NET-ALL-0022)
    #[cfg(all(feature = "wallet", feature = "cosmos"))]
    pub(crate) cosmos: Option<Arc<scaas_rpc::cosmos::Cosmos>>,
    /// an Aptos chain profile's family client (plan T24), named by its params' chain id
    #[cfg(all(feature = "wallet", feature = "aptos"))]
    pub(crate) aptos: Option<Arc<scaas_rpc::aptos::Aptos>>,
    /// a Solana chain profile's family client (plan T24.solana), named by its params' genesis hash (base58), and its params'
    /// program
    #[cfg(all(feature = "wallet", feature = "solana"))]
    pub(crate) solana: Option<(Arc<scaas_rpc::solana::Solana>, [u8; 32])>,
    /// a Soroban chain profile's family client (plan T24.soroban), named by its params' passphrase, and the XLM SAC's contract id
    #[cfg(all(feature = "wallet", feature = "soroban"))]
    pub(crate) soroban: Option<(Arc<scaas_rpc::soroban::Soroban>, [u8; 32])>,
    /// a Sui chain profile's GraphQL client (plan T24.sui), named by its params' genesis checkpoint digest (base58)
    #[cfg(all(feature = "wallet", feature = "sui"))]
    pub(crate) sui: Option<Arc<scaas_rpc::sui::SuiGraphql>>,
    /// a TON chain profile's family client (plan T24.ton): its TON Center endpoints (`rpc`), named by its params' zero state
    /// where an endpoint serves v2 `getMasterchainInfo` (NET-ALL-0022); else endpoint 0 is this network by the chain profile
    /// constant, the later ones by its masterchain block's root hash (scaas-rpc T24.6)
    #[cfg(all(feature = "wallet", feature = "ton"))]
    pub(crate) ton: Option<Arc<scaas_rpc::ton::Ton>>,
    /// a chain profile's Substrate side (T32's read part: Polkadot Hub), named by its params' genesis, and its SS58 prefix
    #[cfg(all(feature = "wallet", feature = "substrate"))]
    pub(crate) substrate: Option<(Arc<scaas_rpc::substrate::Substrate>, u16)>,
}

/// The runtime every exported async call is spawned on (§14). An owned one shuts down in the background when the SDK goes, so
/// dropping the SDK from inside an async context never blocks.
pub(crate) struct Rt {
    // wasm32: no runtime of the SDK's own (the page's event loop), so never read there
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) handle: tokio::runtime::Handle,
    #[cfg(not(target_arch = "wasm32"))]
    owned: Option<tokio::runtime::Runtime>,
}

impl Drop for Rt {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(rt) = self.owned.take() {
            rt.shutdown_background();
        }
    }
}

/// The top object (spec §4).
pub struct Sdk {
    /// the chains with their pools and gateway lists; emptied by [`Sdk::close`] (the pools dropped with the credentials they
    /// hold); read through [`Sdk::chain_where`]
    #[allow(dead_code)]
    chains: RwLock<Vec<Arc<Chain>>>,
    /// the tasks this SDK spawned (exported calls, detached sends, the watch loop), aborted by [`Sdk::close`]; `None`: closed,
    /// every later call `ProfileLocked` (user-profiles spec §10 "lock")
    tasks: Mutex<Option<Vec<tokio::task::AbortHandle>>>,
    /// held (read) by every task of [`Sdk::task`] until its future ends or is dropped; [`Sdk::close`] takes it (write) to wait
    /// for the tasks it aborted
    #[cfg(not(target_arch = "wasm32"))]
    running: Arc<tokio::sync::RwLock<()>>,
    pub(crate) limits: Limits,
    /// the module gas tables of the configuration and the SCaaS reference table (`reference`); a chain reads one only when its
    /// chain profile opts in (spec §13.3)
    #[allow(dead_code)] // read by the quote (`wallet`)
    pub(crate) gas_tables: Vec<GasTable>,
    #[cfg_attr(not(feature = "evm"), allow(dead_code))] // read by the EVM operations
    clock: Option<Clock>,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) rt: Option<Rt>,
    pub(crate) authenticator: Option<Arc<dyn platform::Authenticator>>,
    pub(crate) rp_id: Option<String>,
    pub(crate) keystore: vault::KeystoreFile,
    pub(crate) events: broadcast::Sender<Event>,
    pub(crate) heavy: Arc<Semaphore>,
    /// heavy jobs running now and the most seen at once (`heavy_peak`)
    heavy_now: Arc<std::sync::atomic::AtomicU32>,
    heavy_max: Arc<std::sync::atomic::AtomicU32>,
    /// the seeds unlocked in this session, by id
    pub(crate) open: Mutex<HashMap<String, Arc<vault::OpenSeed>>>,
    /// hidden sets of this session: session id -> (its seed's id, its wallet); never written
    pub(crate) hidden: Mutex<HashMap<String, (String, Arc<vault::OpenSeed>)>>,
    /// the pools' sealed items of the hidden sets, by session id (ZAP-0078, PQP-0117, CLI-SDK-0004): never written, dropped
    /// when the set's seed locks
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub(crate) pool_session: Mutex<confidential::pool_shelf::Session>,
    /// the pools opened in this session ([`confidential::pool_shelf::Opened`])
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub(crate) pool_opened: Mutex<confidential::pool_shelf::Opened>,
    /// the receive calls confirmed in this process, by group id (ZAP-0078's Change of 2026-12-22): never written
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub(crate) receives: Mutex<std::collections::BTreeSet<String>>,
    /// the operation rows of the hidden sets ([`op::state::Row::hidden`]): never written, dropped when the set's seed locks
    #[cfg(any(feature = "evm", feature = "soroban", feature = "user-profile"))]
    pub(crate) session_ops: Mutex<Vec<op::state::Row>>,
    /// the store of the keystore and of `sdk.state` (spec §6.9)
    #[allow(dead_code)]
    pub(crate) store: Arc<dyn vault::SecureStore>,
    /// the operations prepared in this session, by id (spec §13.1: a `Prepared` not here is `PreparedUnknown`)
    #[cfg(feature = "evm")]
    pub(crate) prepared: Mutex<HashMap<String, Arc<op::Prepared>>>,
    /// the registry writes prepared in this session, by id (spec §7: one not here is `PreparedUnknown`), held weakly: a write
    /// whose every handle the caller dropped can never be submitted and is pruned at the next preparation (review A2-9)
    #[cfg(all(feature = "account", feature = "evm"))]
    pub(crate) registry_writes: Mutex<HashMap<String, std::sync::Weak<account::RegistryWrite>>>,
    /// the registrations built and not signed in this session, by id, held as `registry_writes` (ZAP-0077)
    #[cfg(all(feature = "account", feature = "evm"))]
    pub(crate) unsigned_registrations:
        Mutex<HashMap<String, std::sync::Weak<account::UnsignedRegistration>>>,
    /// tokens read in this session, by (chain, address) (spec §8.2: metadata read once per session)
    #[cfg(feature = "evm")]
    pub(crate) tokens: Mutex<HashMap<(String, String), wallet::TokenInfo>>,
    /// per operation, the first block its executed event was not yet looked for: every block below it was read at a final
    /// block by a decisive read without the event (T26 B-13), so a poll scans only the blocks after it; held for the session
    #[cfg(feature = "evm")]
    pub(crate) scanned: Mutex<HashMap<String, u64>>,
    /// the next transaction nonce of each payer by (chain, address) after this session's own signed transactions: a quote's
    /// floor above the endpoints' pending nonce (spec §8.5; under `strict_majority` the agreed nonce is the committed one)
    #[cfg(feature = "evm")]
    pub(crate) sent_nonces: Mutex<HashMap<(String, String), u64>>,
    /// the self-relayed operations whose nonce was given back at a refused simulation in this session (review R3-B-1: only
    /// such a row's `resend` can meet its nonce taken by a later write)
    #[cfg(feature = "evm")]
    pub(crate) given_back: Mutex<std::collections::HashSet<String>>,
    /// where each chain's signers take an authenticated verdict request, by chain key
    #[cfg(feature = "pqz")]
    pub(crate) lean: Mutex<HashMap<String, Arc<confidential::pqz_pool::ask::Lean>>>,
    /// the outcome of every handed-over proof verified in this session (PQP-0104)
    #[cfg(feature = "pqz")]
    pub(crate) handed: Mutex<confidential::pqz_pool::verifier::Proofs>,
    /// held from the payer nonce an attach takes to the write of its row, so that of two calls attaching one row the second
    /// finds it written and takes none (OPL-0004)
    // ponytail: one lock for every payer; one a payer if a slow endpoint of one ever holds up another
    #[cfg(feature = "evm")]
    pub(crate) attaching: tokio::sync::Mutex<()>,
    /// the watched pairs and the polls' last reads (spec §14)
    #[cfg(feature = "evm")]
    pub(crate) watching: Mutex<watch::Watching>,
    /// the watch's pause while a preview is unanswered (BCF-0006)
    #[cfg(feature = "evm")]
    pub(crate) preview: watch::Preview,
    /// `sdk.state`'s `rev` last seen by a poll or written by this SDK (R17)
    #[cfg(feature = "evm")]
    pub(crate) state_seen: std::sync::atomic::AtomicU64,
    /// the tests' count of SCaaS signatures made (`op::submit::signature`)
    #[cfg(all(test, feature = "evm"))]
    pub(crate) signs: std::sync::atomic::AtomicU32,
    /// the tests' count of the withdraw proofs and of a registration's PQZ key proofs asked of `ua-rs`, and of the ragequit proofs
    /// it made
    #[cfg(all(test, any(feature = "zether-anon", feature = "pqz")))]
    pub(crate) proofs: std::sync::atomic::AtomicU32,
    /// the tests' count of the pool scans that began to try and to match what they read
    #[cfg(all(test, any(feature = "zether-anon", feature = "pqz")))]
    pub(crate) trials: std::sync::atomic::AtomicU32,
    /// the tests' copy of the auditor's terms the last pool withdraw was proved over: no field of the entry says them
    #[cfg(all(test, feature = "zether-anon"))]
    pub(crate) proved_auditor: Mutex<serde_json::Value>,
    /// a user profile's `Sdk` (`UserProfile::sdk`): the open profile, held as long as this `Sdk` lives (review C-4: its instance
    /// lock with it), its core read by [`Sdk::secrets_allowed`]; unset for a plain [`Sdk::open`]
    #[cfg(feature = "user-profile")]
    pub(crate) profile: std::sync::OnceLock<Arc<scaas_profile::OpenProfile>>,
    /// test-only (feature `test-hooks`): called at the named points of an unlock, a hidden open and [`Sdk::close`] (review C-1)
    #[cfg(feature = "test-hooks")]
    pub(crate) test_hook: Mutex<Option<TestHook>>,
}

/// Test-only (feature `test-hooks`): a hook called with a point's name ([`Sdk::close`], the unlocks).
#[cfg(feature = "test-hooks")]
pub(crate) type TestHook = Arc<dyn Fn(&'static str) + Send + Sync>;

/// The configuration's module gas tables, then the SCaaS reference table: `Argument` for a module named `reference`, two of one
/// name, or a family other than `evm` (the only one with a table today).
fn gas_tables(modules: Vec<GasTable>) -> Result<Vec<GasTable>, SdkError> {
    let mut names = HashSet::new();
    for t in &modules {
        if t.name == "reference" || t.family != "evm" || !names.insert(t.name.clone()) {
            return Err(SdkError::Argument);
        }
    }
    #[allow(unused_mut)]
    let mut out = modules;
    #[cfg(feature = "evm")]
    out.push(GasTable::parse(op::gas::reference_file())?);
    Ok(out)
}

/// A `vectors` build makes no key handle before the process took the test marker: a test's every SDK takes it as it is opened,
/// and a test that makes a key handle with no SDK calls this first.
#[cfg(test)]
pub(crate) fn vectors_unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Sdk {
    /// Checks the configuration and builds the endpoint lists; no network I/O. Refuses: a chain profile without a `0x` + 64 hex
    /// `chain_uid` and two chain profiles with one `key` (`Argument`); an empty RPC list (`EndpointListEmpty`); `strict_majority` with
    /// one endpoint, a scheme other than `http` / `https`, or two equal endpoints (`scaas-rpc`'s codes); a gas opt-in naming a
    /// table the SDK does not hold (or one twice), a module gas table named `reference`, of a family other than `evm`, or two of
    /// one name (`Argument`).
    pub async fn open(config: SdkConfig) -> Result<Arc<Sdk>, SdkError> {
        Self::open_at(config, &|_| None).await
    }

    /// Test-only (feature `test-fixtures`, chain-uid-derived T6, spec §6 "Fixtures"): [`Sdk::open`] with a checkpoint (block
    /// number, hash) per EVM endpoint URL, for the suites whose `chain_uid` is a frozen vector word that no genesis derives: their
    /// fake serves no block 0, and the endpoint is that chain by its checkpoint (CLI-RPC-0003).
    #[cfg(all(feature = "test-fixtures", feature = "evm"))]
    #[doc(hidden)]
    pub async fn open_with_checkpoints(
        config: SdkConfig,
        checkpoints: HashMap<String, (u64, [u8; 32])>,
    ) -> Result<Arc<Sdk>, SdkError> {
        Self::open_at(config, &|u| checkpoints.get(u).copied()).await
    }

    /// Test-only (feature `test-fixtures`; PQZ pool L4 Task 25): the verifier `ua` of chain `chain` takes authenticated requests at
    /// `url`, as if the chain profile's `pqz_signers` named it: for an address known only once the SDK is open.
    #[cfg(all(feature = "test-fixtures", feature = "pqz"))]
    #[doc(hidden)]
    pub fn verify_at(&self, chain: &str, ua: [u8; 32], url: &str) -> Result<(), SdkError> {
        let e = scaas_rpc::Endpoint::new(url, scaas_rpc::Class::Named, None, None)?;
        let policy = scaas_rpc::Policy::Failover;
        let list = scaas_rpc::NodeList::new(vec![e], policy, 5_000, 5_000, 10_000)?;
        let mut lean = confidential::pqz_pool::ask::Lean::default();
        let client = scaas_rpc::verify::VerifyClient::new(list)?;
        lean.paths.endpoints.insert(ua, client);
        let mut l = self.lean.lock().unwrap_or_else(PoisonError::into_inner);
        l.insert(chain.into(), Arc::new(lean));
        Ok(())
    }

    async fn open_at(
        config: SdkConfig,
        checkpoint: &CheckpointOf<'_>,
    ) -> Result<Arc<Sdk>, SdkError> {
        #[cfg(test)]
        vectors_unlock();
        config.limits.check()?;
        let gas_tables = gas_tables(config.gas_tables)?;
        let mut keys = HashSet::new();
        let mut words = HashSet::new();
        let mut chains = Vec::with_capacity(config.chain_profiles.len());
        #[cfg(feature = "pqz")]
        let mut lean = HashMap::new();
        for p in config.chain_profiles {
            if !config::is_word_hex(&p.chain_uid) {
                return Err(SdkError::Argument);
            }
            if !keys.insert(p.key.clone()) {
                return Err(SdkError::Argument);
            }
            // one word names one chain (NET-ALL-0022): two chain profiles with one `chain_uid` are refused, whatever the family
            if !words.insert(p.chain_uid.to_ascii_lowercase()) {
                return Err(SdkError::Argument);
            }
            if p.family_params.as_ref().is_some_and(|f| !f.fits(p.family)) {
                return Err(SdkError::Argument);
            }
            // NET-ALL-0022, non-EVM (every family but EVM and Hedera): `chain_uid` is the word derived from the identity the
            // params name; a chain profile without its params, or with another word (the raw identity), is refused
            if let Some(w) = config::family_word(p.family, p.family_params.as_ref())? {
                if text::unhex(&p.chain_uid.to_ascii_lowercase())?.as_slice() != w.as_slice() {
                    return Err(SdkError::Argument);
                }
            }
            // the head as final (`Depth(0)`) only on a local chain (anvil's chain id) or in a `dev-chain-profiles` build (owner
            // 2026-11-23, T26 B-22): on a real chain it would make decisive and decryption reads rest on the head
            if p.finality == Finality::Depth(0)
                && !cfg!(feature = "dev-chain-profiles")
                && !(p.family == Family::Evm && p.chain_id == Some(LOCAL_CHAIN_ID))
            {
                return Err(SdkError::Argument);
            }
            // an L1 data fee model is an EVM chain's (plan T38)
            if p.l1_fee.is_some() && p.family != Family::Evm {
                return Err(SdkError::Argument);
            }
            // pinned reads untrusted is an EVM pool's setting (decisions ARCH-POS-0020 (2)); no other family reads by it
            if !p.pinned_reads && p.family != Family::Evm {
                return Err(SdkError::Argument);
            }
            // a disabled kind is a UA kind's name or `pqz` (owner 2026-11-22)
            if p.disabled_kinds
                .iter()
                .any(|k| k != "pqz" && !scaas_ua::KINDS.iter().any(|x| x.name == k))
            {
                return Err(SdkError::Argument);
            }
            // the DEX list and the wrapper list hold addresses (CLI-SGN-0035)
            let readers = p.dexes.iter().flat_map(|d| {
                d.position_readers
                    .iter()
                    .flat_map(|r| [&r.manager, &r.reader])
            });
            if !p
                .dexes
                .iter()
                .map(|d| &d.address)
                .chain(&p.wrappers)
                .chain(readers)
                .all(|a| config::is_address_hex(a))
            {
                return Err(SdkError::Argument);
            }
            // an opt-in names a table the SDK holds, once
            let mut seen = HashSet::new();
            if !p
                .gas_opt_in
                .iter()
                .all(|n| seen.insert(n) && gas_tables.iter().any(|t| &t.name == n))
            {
                return Err(SdkError::Argument);
            }
            let rpc = list_at(&p.rpc, p.rpc_policy, checkpoint)?;
            let gateways = if p.gateways.is_empty() {
                None
            } else {
                Some(list(&p.gateways, scaas_rpc::Policy::Failover)?)
            };
            #[cfg(all(feature = "wallet", feature = "near"))]
            let near = match &p.family_params {
                Some(FamilyParams::Near { genesis }) => {
                    let client = scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?;
                    Some(Arc::new(scaas_rpc::near::Near::new(client, genesis)))
                }
                _ => None,
            };
            #[cfg(all(feature = "wallet", feature = "algorand"))]
            let algorand = match &p.family_params {
                Some(FamilyParams::Algorand { genesis }) => {
                    let client = scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?;
                    Some(Arc::new(scaas_rpc::algorand::Algorand::new(
                        client, genesis,
                    )))
                }
                _ => None,
            };
            // a Cosmos chain profile's family client (plan T24.cosmos): its CometBFT endpoints (`rpc`) and its REST gateways, named by
            // the chain id of its params and its first block, the hash at `initial_height` on both lists (T7b)
            #[cfg(all(feature = "wallet", feature = "cosmos"))]
            let cosmos = match &p.family_params {
                Some(FamilyParams::Cosmos {
                    chain_id,
                    rest,
                    rest_policy,
                    genesis,
                    initial_height,
                    ..
                }) => Some(Arc::new(
                    scaas_rpc::cosmos::Cosmos::new(
                        scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?,
                        scaas_rpc::family::Client::new(list(rest, *rest_policy)?)?,
                        chain_id,
                    )
                    .with_genesis(
                        *initial_height,
                        config::hex_32(genesis).ok_or(SdkError::Argument)?,
                    ),
                )),
                _ => None,
            };
            // an Aptos chain profile's family client (plan T24.aptos): its REST endpoints (`rpc`), named by the chain id of its
            // params; the reads use no Indexer API, so the indexer slot holds the same list, never asked
            #[cfg(all(feature = "wallet", feature = "aptos"))]
            let aptos = match &p.family_params {
                Some(FamilyParams::Aptos { chain_id, .. }) => {
                    Some(Arc::new(scaas_rpc::aptos::Aptos::new(
                        scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?,
                        scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?,
                        *chain_id,
                    )))
                }
                _ => None,
            };
            // a Solana chain profile's family client (plan T24.solana): its JSON-RPC endpoints (`rpc`), named by the params'
            // genesis hash; the params' program decoded to its 32 bytes, else `Argument`
            #[cfg(all(feature = "wallet", feature = "solana"))]
            let solana = match &p.family_params {
                Some(FamilyParams::Solana { program, genesis }) => {
                    let program: [u8; 32] = bs58::decode(program)
                        .into_vec()
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or(SdkError::Argument)?;
                    let client = scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?;
                    Some((
                        Arc::new(scaas_rpc::solana::Solana::new(client, genesis)),
                        program,
                    ))
                }
                _ => None,
            };
            // a Soroban chain profile's family client (plan T24.soroban): its RPC endpoints (`rpc`), named by the params' passphrase
            // (its word checked above); the XLM SAC decoded from its strkey, else `Argument`
            #[cfg(all(feature = "wallet", feature = "soroban"))]
            let soroban = match &p.family_params {
                Some(FamilyParams::Soroban {
                    passphrase,
                    xlm_sac,
                }) => {
                    let sac = match wallet::families::soroban::holder(xlm_sac) {
                        Some(wallet::families::soroban::Holder::Contract(k)) => k,
                        _ => return Err(SdkError::Argument),
                    };
                    let client = scaas_rpc::family::Client::new(list(&p.rpc, p.rpc_policy)?)?;
                    Some((
                        Arc::new(scaas_rpc::soroban::Soroban::new(client, passphrase)),
                        sac,
                    ))
                }
                _ => None,
            };
            // a Sui chain profile's GraphQL client (plan T24.sui): its params' endpoints, pinned to the params' genesis checkpoint
            // digest (base58; its word checked above)
            #[cfg(all(feature = "wallet", feature = "sui"))]
            let sui = match &p.family_params {
                Some(FamilyParams::Sui {
                    graphql,
                    graphql_policy,
                    genesis_checkpoint,
                }) => Some(Arc::new(scaas_rpc::sui::SuiGraphql::pinned(
                    scaas_rpc::family::Client::new(list(graphql, *graphql_policy)?)?,
                    Some(genesis_checkpoint),
                ))),
                _ => None,
            };
            // a TON chain profile's family client (plan T24.ton): its TON Center endpoints (`rpc`), named by its params' zero
            // state (T7b)
            #[cfg(all(feature = "wallet", feature = "ton"))]
            let ton = match &p.family_params {
                Some(FamilyParams::Ton {
                    zero_state_root,
                    zero_state_file,
                }) => {
                    let id = |s: &str| config::base64_32(s).ok_or(SdkError::Argument);
                    Some(Arc::new(
                        scaas_rpc::ton::Ton::new(scaas_rpc::family::Client::new(list(
                            &p.rpc,
                            p.rpc_policy,
                        )?)?)
                        .with_zero_state(id(zero_state_root)?, id(zero_state_file)?),
                    ))
                }
                _ => None,
            };
            // a chain profile's Substrate side (T32's read part): its params' endpoints, named by the params' genesis
            #[cfg(all(feature = "wallet", feature = "substrate"))]
            let substrate = match &p.family_params {
                Some(FamilyParams::Substrate {
                    rpc,
                    rpc_policy,
                    genesis,
                    ss58_prefix,
                }) => Some((
                    Arc::new(scaas_rpc::substrate::Substrate::new(
                        scaas_rpc::family::Client::new(list(rpc, *rpc_policy)?)?,
                        genesis,
                    )),
                    *ss58_prefix,
                )),
                _ => None,
            };
            // T41.evm step 0: a well-formed EVM chain profile needs the feature `evm` (the shared `FeatureMissing`; `open` reads
            // nothing and derives no key)
            if p.family == Family::Evm && !cfg!(feature = "evm") {
                return Err(SdkError::FeatureMissing);
            }
            #[cfg(feature = "evm")]
            let pool = match (p.family, p.chain_id) {
                (Family::Evm, Some(id)) => {
                    let uid = p.chain_uid.parse().map_err(|_| SdkError::Argument)?;
                    Some(Arc::new(
                        scaas_rpc::evm::EvmPool::connect(rpc, id, Some(uid))?
                            .with_pinned_reads(p.pinned_reads),
                    ))
                }
                _ => None,
            };
            #[cfg(not(feature = "evm"))]
            drop(rpc);
            // T16-a: the PQZ verifiers, a list with its own policy (ARCH-POS-0015)
            #[cfg(feature = "pqz")]
            let verifiers = if p.verifiers.is_empty() {
                None
            } else {
                Some(scaas_rpc::node::VerifierClient::new(list(
                    &p.verifiers,
                    p.verifier_policy,
                )?)?)
            };
            #[cfg(feature = "pqz")]
            if !p.pqz_signers.is_empty() {
                let of = confidential::pqz_pool::ask::Lean::of(&p.pqz_signers, |e| {
                    list(e, scaas_rpc::Policy::Failover)
                })?;
                lean.insert(p.key.clone(), Arc::new(of));
            }
            chains.push(Chain {
                chain_profile: p,
                #[cfg(feature = "evm")]
                pool,
                #[cfg(feature = "evm")]
                p256: tokio::sync::OnceCell::new(),
                gateways,
                #[cfg(feature = "pqz")]
                verifiers,
                #[cfg(all(feature = "wallet", feature = "near"))]
                near,
                #[cfg(all(feature = "wallet", feature = "algorand"))]
                algorand,
                #[cfg(all(feature = "wallet", feature = "cosmos"))]
                cosmos,
                #[cfg(all(feature = "wallet", feature = "aptos"))]
                aptos,
                #[cfg(all(feature = "wallet", feature = "solana"))]
                solana,
                #[cfg(all(feature = "wallet", feature = "soroban"))]
                soroban,
                #[cfg(all(feature = "wallet", feature = "sui"))]
                sui,
                #[cfg(all(feature = "wallet", feature = "ton"))]
                ton,
                #[cfg(all(feature = "wallet", feature = "substrate"))]
                substrate,
            });
        }
        let rt = runtime(config.runtime)?;
        let keystore = vault::KeystoreFile::new(config.store.clone());
        // the keystore is read once here: a container this build refuses is refused at open; a migrated user profile's store
        // refuses it until it is sealed (user-profiles spec §12), and its first vault call after the seal reads it
        match keystore.load().await {
            Err(SdkError::ProfilePassphraseRequired) | Ok(_) => {}
            Err(e) => return Err(e),
        }
        let (events, _) = broadcast::channel(config.limits.event_queue.max(1) as usize);
        let heavy = Arc::new(Semaphore::new(
            config.limits.max_concurrent_heavy.max(1) as usize
        ));
        Ok(Arc::new(Sdk {
            chains: RwLock::new(chains.into_iter().map(Arc::new).collect()),
            tasks: Mutex::new(Some(vec![])),
            #[cfg(not(target_arch = "wasm32"))]
            running: Arc::default(),
            limits: config.limits,
            gas_tables,
            clock: config.clock,
            rt,
            authenticator: config.authenticator,
            rp_id: config.rp_id,
            keystore,
            events,
            heavy,
            heavy_now: Arc::default(),
            heavy_max: Arc::default(),
            open: Mutex::new(HashMap::new()),
            hidden: Mutex::new(HashMap::new()),
            #[cfg(any(feature = "zether-anon", feature = "pqz"))]
            pool_session: Mutex::default(),
            #[cfg(any(feature = "zether-anon", feature = "pqz"))]
            pool_opened: Mutex::default(),
            #[cfg(any(feature = "zether-anon", feature = "pqz"))]
            receives: Mutex::default(),
            #[cfg(any(feature = "evm", feature = "soroban", feature = "user-profile"))]
            session_ops: Mutex::default(),
            store: config.store,
            #[cfg(feature = "evm")]
            prepared: Mutex::new(HashMap::new()),
            #[cfg(all(feature = "account", feature = "evm"))]
            registry_writes: Mutex::new(HashMap::new()),
            #[cfg(all(feature = "account", feature = "evm"))]
            unsigned_registrations: Mutex::new(HashMap::new()),
            #[cfg(feature = "evm")]
            tokens: Mutex::new(HashMap::new()),
            #[cfg(feature = "evm")]
            scanned: Mutex::new(HashMap::new()),
            #[cfg(feature = "evm")]
            sent_nonces: Mutex::new(HashMap::new()),
            #[cfg(feature = "evm")]
            given_back: Mutex::default(),
            #[cfg(feature = "pqz")]
            lean: Mutex::new(lean),
            #[cfg(feature = "pqz")]
            handed: Mutex::default(),
            #[cfg(feature = "evm")]
            attaching: tokio::sync::Mutex::default(),
            #[cfg(feature = "evm")]
            watching: Mutex::default(),
            #[cfg(feature = "evm")]
            preview: watch::Preview::default(),
            #[cfg(feature = "evm")]
            state_seen: std::sync::atomic::AtomicU64::new(watch::REV_UNSEEN),
            #[cfg(all(test, feature = "evm"))]
            signs: std::sync::atomic::AtomicU32::new(0),
            #[cfg(all(test, any(feature = "zether-anon", feature = "pqz")))]
            proofs: std::sync::atomic::AtomicU32::new(0),
            #[cfg(all(test, any(feature = "zether-anon", feature = "pqz")))]
            trials: std::sync::atomic::AtomicU32::new(0),
            #[cfg(all(test, feature = "zether-anon"))]
            proved_auditor: Mutex::default(),
            #[cfg(feature = "user-profile")]
            profile: std::sync::OnceLock::new(),
            #[cfg(feature = "test-hooks")]
            test_hook: Mutex::new(None),
        }))
    }

    /// Runs `f` on the SDK's runtime and waits for it (spec §14): a generator that polls the caller's future from a foreign
    /// executor never runs I/O outside a reactor, a dropped caller future leaves the task to complete, and a panic inside it is
    /// `Internal`. Rust-only (outside the binding surface).
    /// After [`Sdk::close`] it is `ProfileLocked`, and a task the close aborted ends `ProfileLocked`; a task cancelled otherwise
    /// (an adopted runtime shut down under it) is `Internal` (review C-8).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn spawn<T: Send + 'static>(
        &self,
        f: impl Future<Output = Result<T, SdkError>> + Send + 'static,
    ) -> Result<T, SdkError> {
        match self.task(f)?.await {
            Ok(r) => r,
            Err(e) if e.is_cancelled() && self.live().is_err() => Err(SdkError::ProfileLocked),
            Err(_) => Err(SdkError::Internal),
        }
    }

    /// wasm32: one thread, the page's event loop; `f` is awaited where it is called (the RPC transport's futures are not
    /// `Send` there, so no runtime handle could take them), so [`Sdk::close`] aborts nothing: a call in flight runs to its end.
    #[cfg(target_arch = "wasm32")]
    pub async fn spawn<T: 'static>(
        &self,
        f: impl Future<Output = Result<T, SdkError>> + 'static,
    ) -> Result<T, SdkError> {
        self.live()?;
        f.await
    }

    /// `f` as a task of the SDK's runtime (else of the current one), its abort handle kept for [`Sdk::close`]: the check and
    /// the push under one lock, so no task starts after the close (`ProfileLocked`).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn task<F>(&self, f: F) -> Result<tokio::task::JoinHandle<F::Output>, SdkError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        live(&tasks)?;
        // `close` waits for this guard: it goes with the future, at its end or its abort
        let running = self
            .running
            .clone()
            .try_read_owned()
            .map_err(|_| SdkError::ProfileLocked)?;
        let f = async move {
            let _running = running;
            f.await
        };
        let h = match &self.rt {
            Some(rt) => rt.handle.spawn(f),
            None => tokio::spawn(f),
        };
        if let Some(t) = tasks.as_mut() {
            t.retain(|a| !a.is_finished());
            t.push(h.abort_handle());
        }
        Ok(h)
    }

    /// `ProfilePassphraseRequired` on an unprotected user profile's `Sdk` (user-profiles spec §7.6, §12): the first check of
    /// every call that would create a secret, before any work; a migrated "default" is unprotected until `set_passphrase` too.
    /// A plain [`Sdk::open`] is not a profile's: always `Ok`.
    pub(crate) fn secrets_allowed(&self) -> Result<(), SdkError> {
        #[cfg(feature = "user-profile")]
        if self.profile.get().is_some_and(|p| !p.core().protected()) {
            return Err(SdkError::ProfilePassphraseRequired);
        }
        Ok(())
    }

    /// `ProfileLocked` once [`Sdk::close`] ran.
    pub(crate) fn live(&self) -> Result<(), SdkError> {
        live(&self.tasks.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Closes the SDK for good (user-profiles spec §10 "lock", §11): the closed flag first, so every later call is
    /// `ProfileLocked`; its tasks (exported calls in flight, detached sends, the watch loop) aborted; every seed and hidden set
    /// locked, as `Vault::lock_all` (an unlock or a hidden open checks the flag under its map's lock before it keeps a wallet,
    /// so none is kept after the flag: review C-1); its chains' pools and gateway lists dropped; then it waits for the aborted
    /// tasks to end (one polled at the abort runs to its next await), so no request leaves on it once `close` returned.
    /// Returns the abandoned hidden operations, as `lock_all`. wasm32: nothing is aborted or waited for (a call runs where it is
    /// awaited, a detached send on the page's event loop): those in flight finish after the close (review C-8). Again: nothing.
    pub async fn close(&self) -> Vec<String> {
        let tasks = self
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        tasks.into_iter().flatten().for_each(|t| t.abort());
        #[cfg(feature = "test-hooks")]
        self.hook("close");
        let out = self.lock_every().await;
        let chains =
            std::mem::take(&mut *self.chains.write().unwrap_or_else(PoisonError::into_inner));
        drop(chains);
        #[cfg(not(target_arch = "wasm32"))]
        drop(self.running.write().await);
        out
    }

    /// Test-only (feature `test-hooks`): the hook at `point`, when one is set.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn hook(&self, point: &'static str) {
        let h = self
            .test_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(h) = h {
            h(point);
        }
    }

    /// The first chain `pred` takes (`ChainUnknown`; `ProfileLocked` after [`Sdk::close`]).
    #[cfg(feature = "wallet")]
    pub(crate) fn chain_where(
        &self,
        pred: impl Fn(&Chain) -> bool,
    ) -> Result<Arc<Chain>, SdkError> {
        self.live()?;
        self.chains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|c| pred(c))
            .cloned()
            .ok_or(SdkError::ChainUnknown)
    }

    /// `f` off the async workers, at most `Limits::max_concurrent_heavy` at once (scrypt, Argon2id, proofs, slow keygen).
    pub(crate) async fn heavy<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, SdkError> + Send + 'static,
    ) -> Result<T, SdkError> {
        use std::sync::atomic::Ordering::SeqCst;
        self.live()?;
        let _permit = self.heavy.acquire().await.map_err(|_| SdkError::Internal)?;
        let (now, max) = (self.heavy_now.clone(), self.heavy_max.clone());
        let job = move || {
            max.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
            let r = f();
            now.fetch_sub(1, SeqCst);
            r
        };
        // wasm32: no blocking pool and no runtime of the SDK's own; the page's one thread runs it (closing review P2-9)
        #[cfg(target_arch = "wasm32")]
        return job();
        #[cfg(not(target_arch = "wasm32"))]
        tokio::task::spawn_blocking(job)
            .await
            .map_err(|_| SdkError::Internal)?
    }

    /// The most heavy jobs (scrypt, Argon2id, proofs) seen running at once in this SDK: a check of
    /// `Limits::max_concurrent_heavy` (Rust-only).
    pub fn heavy_peak(&self) -> u32 {
        self.heavy_max.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    /// A subscription to the SDK's events (spec §14).
    pub fn subscribe(&self) -> Arc<Subscription> {
        Subscription::new(&self.events)
    }

    /// The app's authenticator, if any (Rust-only).
    pub fn authenticator(&self) -> Option<Arc<dyn platform::Authenticator>> {
        self.authenticator.clone()
    }

    /// The seed module.
    pub fn vault(self: &Arc<Self>) -> Arc<Vault> {
        Arc::new(Vault { sdk: self.clone() })
    }

    /// The binding surface's version (§16.3).
    pub fn api_version() -> u32 {
        API_VERSION
    }

    /// This build's feature bits (§3.3).
    pub fn features() -> u64 {
        features()
    }

    /// The limits in force.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Unix seconds now on the SDK's clock (the configured one, else the device's; 0 when the device's is unreadable, which
    /// refuses every window: fail closed).
    #[cfg_attr(not(feature = "evm"), allow(dead_code))]
    pub(crate) fn now(&self) -> u64 {
        if let Some(c) = &self.clock {
            return c();
        }
        #[cfg(not(target_arch = "wasm32"))]
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        #[cfg(target_arch = "wasm32")]
        let t = wasmtimer::std::SystemTime::now().duration_since(wasmtimer::std::UNIX_EPOCH);
        t.map_or(0, |d| d.as_secs())
    }

    /// The signing window of chain `chain`: its chain profile's, else `Limits::max_valid_secs`.
    #[cfg(feature = "evm")]
    pub(crate) fn window(&self, chain: &str) -> u64 {
        self.chain(chain)
            .ok()
            .and_then(|c| c.chain_profile.max_valid_secs)
            .unwrap_or(self.limits.max_valid_secs)
    }

    /// Where the signers of chain `chain`'s tokens are asked by authenticated requests; `None`: not configured.
    #[cfg(feature = "pqz")]
    pub(crate) fn lean(&self, chain: &str) -> Option<Arc<confidential::pqz_pool::ask::Lean>> {
        let l = self.lean.lock().unwrap_or_else(PoisonError::into_inner);
        l.get(chain).cloned()
    }

    /// The verifier client of chain `chain`'s PQZ verifiers (`ChainUnknown`; `VerdictRefused`: the chain profile lists none).
    #[cfg(feature = "pqz")]
    pub(crate) fn verifiers(
        &self,
        chain: &str,
    ) -> Result<scaas_rpc::node::VerifierClient, SdkError> {
        let c = self.chain(chain)?;
        c.verifiers.clone().ok_or(SdkError::VerdictRefused)
    }

    /// The chain of chain profile `chain` (`ChainUnknown`; `ProfileLocked` after [`Sdk::close`]).
    #[cfg(feature = "wallet")]
    pub(crate) fn chain(&self, chain: &str) -> Result<Arc<Chain>, SdkError> {
        self.chain_where(|c| c.chain_profile.key == chain)
    }

    /// An EVM chain's chain profile, chain id and the session's pool (`ChainUnknown`; `Argument`: not an EVM chain profile with a chain id).
    #[cfg(feature = "evm")]
    pub(crate) fn evm(
        &self,
        chain: &str,
    ) -> Result<(ChainProfile, u64, Arc<scaas_rpc::evm::EvmPool>), SdkError> {
        let c = self.chain(chain)?;
        let id = c.chain_profile.chain_id.ok_or(SdkError::Argument)?;
        let pool = c.pool.clone().ok_or(SdkError::Argument)?;
        Ok((c.chain_profile.clone(), id, pool))
    }
}

/// The closed flag of [`Sdk::tasks`]: `ProfileLocked` once closed.
fn live(tasks: &Option<Vec<tokio::task::AbortHandle>>) -> Result<(), SdkError> {
    match tasks {
        Some(_) => Ok(()),
        None => Err(SdkError::ProfileLocked),
    }
}

/// An endpoint URL's checkpoint (block number, hash), if it names one ([`Sdk::open`]: none; test-only otherwise).
type CheckpointOf<'a> = dyn Fn(&str) -> Option<(u64, [u8; 32])> + Sync + 'a;

fn list(entries: &[EndpointConfig], policy: scaas_rpc::Policy) -> Result<NodeList, SdkError> {
    list_at(entries, policy, &|_| None)
}

/// [`list`], each endpoint naming the checkpoint `checkpoint` gives for its URL ([`Sdk::open`]: none).
fn list_at(
    entries: &[EndpointConfig],
    policy: scaas_rpc::Policy,
    checkpoint: &CheckpointOf<'_>,
) -> Result<NodeList, SdkError> {
    let endpoints = entries
        .iter()
        .map(|e| {
            let x = Endpoint::new(&e.url, e.class, e.label.as_deref(), e.auth.clone())?;
            Ok::<_, SdkError>(match checkpoint(&e.url) {
                Some((n, h)) => x.with_checkpoint(n, h),
                None => x,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(NodeList::new(
        endpoints,
        policy,
        TIMEOUT_MS,
        SLOW_TIMEOUT_MS,
        READ_TIMEOUT_MS,
    )?)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn runtime(choice: RuntimeChoice) -> Result<Option<Rt>, SdkError> {
    Ok(Some(match choice {
        RuntimeChoice::Adopt(handle) => Rt {
            handle,
            owned: None,
        },
        RuntimeChoice::Own => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| SdkError::Internal)?;
            Rt {
                handle: rt.handle().clone(),
                owned: Some(rt),
            }
        }
    }))
}

/// wasm32: the futures run on the page's event loop; an adopted handle is kept, `Own` starts nothing.
#[cfg(target_arch = "wasm32")]
fn runtime(choice: RuntimeChoice) -> Result<Option<Rt>, SdkError> {
    Ok(match choice {
        RuntimeChoice::Adopt(handle) => Some(Rt { handle }),
        RuntimeChoice::Own => None,
    })
}
