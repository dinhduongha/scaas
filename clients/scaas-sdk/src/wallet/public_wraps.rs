// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Public wraps (PWR-0015 of the public-wraps spec; plan A8): the read [`Wallet::public_wraps`] and the action
//! [`Wallet::create_public_wraps`]. A public wrap is a wrap of an underlying made by the factory's public creator, with no
//! admin; the factory vouches for no underlying, so the SDK's text names it "public wrap" and nothing more.
//!
//! - The read takes the six places of `publicWraps(underlying)` by name through the chain's node list (ARCH-POS-0015: the
//!   chain profile's policy), each non-zero one checked against PWR-0004's address (`scaas-ua`): another answer is that node's
//!   failure. In the same read, at one block: the underlying's `decimals()`, the deciding call `createPublicWraps(underlying,
//!   PQZ)` (one gas limit, one sender: the zero address; its value "success, or the revert's data") and the facts a wallet
//!   shows of each wrap there. Under `strict_majority` all of it is one agreed read (CLI-RPC-0005); a read with no answer of the
//!   chain is its error, and no default kind is named.
//! - The action is PWR-0005's loop with a native account's own transaction (PWR-0013 rules 1 and 2): one logical read on one
//!   endpoint pinned to one block (the simulation at the direct-send limit, its step-down, and the second `publicWraps` read),
//!   then a send, its receipt, and again; three sends at most. The node's plain job and the relay-fee send are not built here.
//!
//! No gas figure: the reserve of a step-down is the release's `publicWrapGas()`. UNAUDITED.
use super::tokens::selector;
use super::Wallet;
use crate::op::gas::{Figure, GasFrom, GasSources};
use crate::op::quote::{payer_address, self_relay};
use crate::op::submit::sign_tx;
use crate::op::{addr20, evm, final_block, hex, sim, KeyRef};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::network::TransactionBuilder;
use alloy::primitives::{address, b256, Address, Bytes, B256, U256};
use alloy::rpc::types::TransactionRequest;
use scaas_rpc::evm::{BroadcastOutcome, EvmPool};
use scaas_rpc::pool::{BlockChoice, Probe, ReadAt, ReadError};
use scaas_rpc::{EndpointFailure, FailureKind, Fanout, Purpose, RpcError};
use scaas_ua::factory as f;
use std::future::Future;

/// The public wrap kinds (PWR-0003): `zether` makes the factory's kind 3, `pqz` its kind 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "lowercase")]
pub enum WrapKind {
    Zether,
    Pqz,
}

impl WrapKind {
    fn ua(self) -> f::WrapKind {
        match self {
            WrapKind::Zether => f::WrapKind::Zether,
            WrapKind::Pqz => f::WrapKind::Pqz,
        }
    }
}

/// One kind's three places, `d` = 0, 2, 6: a wrap's address (`0x` + 40 hex), or none.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PublicWrapPlaces {
    pub d0: Option<String>,
    pub d2: Option<String>,
    pub d6: Option<String>,
}

/// A warning shown before value moves into a wrap; none refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PublicWrapWarning {
    /// the wrap's release is deprecated: it keeps its address, and only a new factory generation makes another
    ReleaseDeprecated,
    /// the wrap's leg is not `10^(D − d)` for the underlying's `decimals()` now: never shown as "the `d` wrap" of it
    RateMismatch,
}

/// What a wallet shows of one wrap before it moves value into it (PWR-0015), read from the token and the factory.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PublicWrapFacts {
    pub wrap: String,
    pub wrap_kind: WrapKind,
    pub d: u8,
    /// always shown, never only its symbol
    pub underlying: String,
    /// "public wrap" only when `infoOf(wrap).creatorId` is the public creator on the chain profile's factory; never from a name
    pub label: Option<String>,
    /// `infoOf(wrap).creatorId`, `0x` + 64 hex
    pub creator_id: String,
    pub admin_zero: bool,
    /// `features()`, `0x` hex
    pub features: String,
    /// the underlying's leg: `num` and `den` as read (a public wrap's is `1` and `10^(D − d)`), decimal
    pub rate_num: String,
    pub rate_den: String,
    /// `rescueTo()`: a surplus on this wrap is swept by anyone to this address
    pub rescue_to: String,
    pub version: u64,
    /// `isTokenDeprecated(kind, version)`
    pub deprecated: bool,
    /// the confidential side is classical (the Zether wrap)
    pub classical: bool,
    pub warnings: Vec<PublicWrapWarning>,
}

/// [`Wallet::public_wraps`]: the six places by name, the underlying's decimals, the pair `(wrap_kind, d)` the SDK names with its
/// reason, and the facts of each wrap there.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PublicWraps {
    pub underlying: String,
    pub zether: PublicWrapPlaces,
    pub pqz: PublicWrapPlaces,
    /// `decimals()` of the underlying at the read's block; none: unreadable
    pub decimals: Option<u8>,
    pub default_kind: WrapKind,
    pub default_d: u8,
    pub default_reason: String,
    pub facts: Vec<PublicWrapFacts>,
}

/// Why a place has no public wrap (PWR-0015's `not_possible`). No reason is cached: a release, a chain upgrade or the
/// underlying's later `decimals()` may cure it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum NotPossible {
    Decimals,
    NoRelease,
    NoHook,
    NoPrecompile,
    NoPool,
    NoKeyKind,
    NotPqzl,
    /// a refusal of the underlying by the release, by its error's name
    UnderlyingRefused {
        error: String,
    },
}

/// Why a place has no public wrap yet (PWR-0015's `not_now`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum NotNow {
    /// a relay-fee send whose simulation at its gas limit did not succeed (the relay-fee send is not built yet)
    RelayLimit,
    NotYet {
        public_from: u64,
    },
    Deprecated,
    KindDisabled,
}

/// One place's result (PWR-0015).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum PublicWrapResult {
    /// there before this call, or made meanwhile by another sender
    Exists {
        address: String,
    },
    /// made by this call: its receipt's `TokenCreated` and the read after it agree
    Created {
        address: String,
    },
    NotPossible {
        reason: NotPossible,
    },
    NotNow {
        reason: NotNow,
    },
}

/// [`Wallet::create_public_wraps`]'s request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct CreatePublicWraps {
    pub chain: String,
    /// `0x` + 40 hex
    pub underlying: String,
    pub wrap_kind: WrapKind,
    /// the native `evm` key that sends the transactions itself, the caller's word (PWR-0013 rule 1)
    pub payer: KeyRef,
    /// the client's own record that the underlying charges the sender a fee on top of the amount (CTR-TOK-0011): refused
    /// `UnderlyingFeeOnTop`, nothing built
    pub underlying_fee_on_top: bool,
}

/// [`Wallet::create_public_wraps`]'s result: one result per `d`, and the transactions this call sent (`0x` + 64 hex).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PublicWrapsCreated {
    pub wrap_kind: WrapKind,
    pub d0: PublicWrapResult,
    pub d2: PublicWrapResult,
    pub d6: PublicWrapResult,
    pub sends: Vec<String>,
}

/// EIP-7825's per-transaction cap, 2^24: the direct-send limit and the deciding call's gas (PWR-0013 rule 1, PWR-0015), lowered
/// by the chain profile's `tx_gas_cap` and the block gas limit.
const TX_CAP: u64 = 1 << 24;
/// The step-down's steps (PWR-0013 rule 2).
const STEPS: usize = 3;
/// The sends of one call (PWR-0005's repeat).
const SENDS: usize = 3;
/// The receipt polls of one send, `Limits::watch_poll_ms` apart; then `PublicWrapsUnfinished` (the next call reads what landed).
const RECEIPT_POLLS: u32 = 240;
/// The PQZ precompile (`PqzSafety.PQZ`) and its op 6 input.
const PQZ: Address = address!("000000000000000000000000000000005caa0f01");
const OP_SELFTEST: [u8; 5] = [6, 0, 0, 0, 0];
/// Each set's `PqzSet.PQZL_ID` and `PqzSet.SELFTEST` (`pqz-core/params/sets/<set>/PqzSet.sol`, held equal by a test).
const SETS: [(&str, B256, B256); 4] = [
    (
        "n2048-kmax1024",
        b256!("ef784a3afe1facd2ade10fd9ca7ee529eda93185cc8f42f6cc642711f5d7a68e"),
        b256!("37c45f201c3f7a8f4dd3c84df85176f85f574d31a0209435761b1056519bfa9d"),
    ),
    (
        "n2304-kmax4096",
        b256!("9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2"),
        b256!("d6c01fbcda23be8d8dc72d0b245be63713bd37a5ffa58c4093b39c83d6c4f68d"),
    ),
    (
        "n2560-kmax16384",
        b256!("38f22619d8ece38f4ab290e7f4cab4c5e3f421e3b41e3792ae42ad51ed632931"),
        b256!("fb14244dbd6a4ca4c44f673ef878937d2437f164246260ef45f427a9f98de1cb"),
    ),
    (
        "n2816-kmax65536",
        b256!("5950f4e3f09adb8fa7fcec43632c8c834d34f58aec35c245520a20b1d9a23526"),
        b256!("1e69e3cd195ff67983e603a8ea969e73e6edcd70f4ac04fa4e5d75c09ddee740"),
    ),
];

/// This build's set (its `pqz-set-*` feature; `n2304-kmax4096`, the default set, without one).
const BUILD_SET: &str = if cfg!(feature = "pqz-set-n2048-kmax1024") {
    "n2048-kmax1024"
} else if cfg!(feature = "pqz-set-n2560-kmax16384") {
    "n2560-kmax16384"
} else if cfg!(feature = "pqz-set-n2816-kmax65536") {
    "n2816-kmax65536"
} else {
    "n2304-kmax4096"
};

/// `(PQZL_ID, SELFTEST)` of this build's set.
fn set_words() -> (B256, B256) {
    SETS.iter()
        .find(|s| s.0 == BUILD_SET)
        .map_or((B256::ZERO, B256::ZERO), |s| (s.1, s.2))
}

/// The errors the factory and the release answer `createPublicWraps` with, by signature.
const ERRORS: [&str; 18] = [
    "PublicWrapsComplete()",
    "VersionUnknown(uint8,uint64)",
    "PublicWrapUnsupported(uint8,uint64)",
    "SelfTestFailed(address)",
    "NotPqz(address,bytes32)",
    "PublicWrapNeedsPool()",
    "PublicWrapNeedsKeyKind(uint16)",
    "PublicWrapNeedsPqzl()",
    "PqzhValueUnsupported()",
    "UnderlyingConfidential(address)",
    "DecimalsUnreadable(address)",
    "VersionNotYetUsable(uint8,uint64,uint64)",
    "VersionDeprecated(uint8,uint64)",
    "KindDisabled(uint8)",
    "PublicWrapConfigFailed(uint8,uint64,uint8)",
    "PublicWrapGasLow(uint256)",
    "ProbeGasLow(uint256)",
    "ChainNotConfigured()",
];

/// A revert's error name and its argument words, when it is one of [`ERRORS`].
fn named(data: &[u8]) -> Option<(&'static str, &[u8])> {
    let sel = data.get(..4)?;
    let sig = ERRORS.iter().find(|s| selector(s) == sel)?;
    Some((sig.split('(').next().unwrap_or(sig), data.get(4..)?))
}

/// Argument word `i` as a number, `None` above 64 bits.
fn arg(args: &[u8], i: usize) -> Option<u64> {
    let w = args.get(i * 32..i * 32 + 32)?;
    let (hi, lo) = w.split_at(24);
    hi.iter()
        .all(|b| *b == 0)
        .then(|| lo.iter().fold(0u64, |a, b| a << 8 | u64::from(*b)))
}

/// What a named revert of the simulation means for the places still missing (PWR-0015's table).
#[derive(Debug, PartialEq)]
enum Answer {
    Complete,
    NotPossible(NotPossible),
    NotNow(NotNow),
    /// `SelfTestFailed(PQZ)`: `no_precompile` only once op 6 at ample gas does not answer the set's word
    ConfirmPrecompile,
    /// `PublicWrapNeedsKeyKind(kind)`: `no_key_kind` only once the registry's own read at ample gas confirms it
    ConfirmKeyKind(u16),
    /// everything else, returned verbatim
    Error,
}

fn answer(data: &[u8]) -> Answer {
    let Some((name, args)) = named(data) else {
        return Answer::Error;
    };
    let p = Answer::NotPossible;
    match name {
        "PublicWrapsComplete" => Answer::Complete,
        "VersionUnknown" if arg(args, 1) == Some(0) => p(NotPossible::NoRelease),
        "PublicWrapUnsupported" => p(NotPossible::NoHook),
        // an env read, not a gas-dependent call: no confirmation
        "SelfTestFailed" if arg(args, 0) == Some(0) => p(NotPossible::NoPrecompile),
        "SelfTestFailed" => Answer::ConfirmPrecompile,
        "NotPqz" => p(NotPossible::NoPrecompile),
        "PublicWrapNeedsPool" => p(NotPossible::NoPool),
        "PublicWrapNeedsKeyKind" => match arg(args, 0).and_then(|k| u16::try_from(k).ok()) {
            Some(k) => Answer::ConfirmKeyKind(k),
            None => Answer::Error,
        },
        "PublicWrapNeedsPqzl" | "PqzhValueUnsupported" => p(NotPossible::NotPqzl),
        "UnderlyingConfidential" | "DecimalsUnreadable" => p(NotPossible::UnderlyingRefused {
            error: name.to_string(),
        }),
        "VersionNotYetUsable" => match arg(args, 2) {
            Some(public_from) => Answer::NotNow(NotNow::NotYet { public_from }),
            None => Answer::Error,
        },
        "VersionDeprecated" => Answer::NotNow(NotNow::Deprecated),
        "KindDisabled" => Answer::NotNow(NotNow::KindDisabled),
        _ => Answer::Error,
    }
}

/// A revert returned verbatim.
fn verbatim(data: Vec<u8>) -> SdkError {
    let reason = named(&data).map_or_else(|| hex(&data), |(n, _)| n.to_string());
    SdkError::Rpc(RpcError::Revert {
        endpoint: 0,
        data,
        reason,
    })
}

/// One call's answer: success with its return, a revert with data, or out of gas (an empty revert counts as one, PWR-0013).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Ok(Vec<u8>),
    Revert(Vec<u8>),
    OutOfGas,
}

fn bad(at: &ReadAt<B256>, what: &str) -> ReadError {
    ReadError::Failure(EndpointFailure::new(
        at.endpoint,
        FailureKind::AnswerMalformed,
        what,
    ))
}

/// `eth_call` of `data` on `to` at the read's block, from `from` with `gas`: a revert or out of gas is a value; any other
/// failure is the endpoint's.
async fn call(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    to: Address,
    data: &[u8],
    from: Address,
    gas: u64,
) -> Result<Call, ReadError> {
    let tx = TransactionRequest::default()
        .with_from(from)
        .with_to(to)
        .with_input(Bytes::from(data.to_vec()))
        .with_gas_limit(gas);
    match pool.call_tx_at(at, tx).await {
        Ok(b) => Ok(Call::Ok(b.to_vec())),
        Err(ReadError::Revert { data, .. }) if data.is_empty() => Ok(Call::OutOfGas),
        Err(ReadError::Revert { data, .. }) => Ok(Call::Revert(data)),
        Err(ReadError::Failure(e))
            if e.text().contains("out of gas") || e.text().contains("gas required exceeds") =>
        {
            Ok(Call::OutOfGas)
        }
        Err(e) => Err(e),
    }
}

/// A view's answer at the read's block; a revert is the endpoint's malformed answer.
async fn view(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    to: Address,
    data: Vec<u8>,
) -> Result<Vec<u8>, ReadError> {
    match pool.call_at(at, to, Bytes::from(data)).await {
        Ok(b) => Ok(b.to_vec()),
        Err(ReadError::Revert { .. }) => Err(bad(at, "a public wrap view reverted")),
        Err(e) => Err(e),
    }
}

fn w32(b: &[u8], i: usize) -> Option<[u8; 32]> {
    b.get(i * 32..i * 32 + 32)?.try_into().ok()
}

fn padded(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn with_address(sig: &str, a: &[u8; 20]) -> Vec<u8> {
    [selector(sig), padded(a).to_vec()].concat()
}

fn with_words(sig: &str, words: &[u64]) -> Vec<u8> {
    let mut d = selector(sig);
    for n in words {
        d.extend_from_slice(&U256::from(*n).to_be_bytes::<32>());
    }
    d
}

/// `publicWraps(underlying)` at the read's block, every non-zero place checked against PWR-0004's address: another answer is
/// this endpoint's refusal (another node of the list may answer rightly).
async fn places(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    factory: [u8; 20],
    u: [u8; 20],
) -> Result<f::PublicWraps, ReadError> {
    let b = view(
        pool,
        at,
        factory.into(),
        with_address("publicWraps(address)", &u),
    )
    .await?;
    let p = f::decode_public_wraps(&b).map_err(|_| bad(at, "publicWraps: not six addresses"))?;
    for kind in [WrapKind::Zether, WrapKind::Pqz] {
        for (d, a) in kind_places(&p, kind) {
            let want = f::public_wrap_address(&factory, &u, kind.ua(), d)
                .map_err(|_| bad(at, "publicWraps"))?;
            if a != [0; 20] && a != want {
                return Err(ReadError::Failure(EndpointFailure::new(
                    at.endpoint,
                    FailureKind::AnswerRefused,
                    "publicWraps answered an address that is not the public creator's (PWR-0004)",
                )));
            }
        }
    }
    Ok(p)
}

/// One kind's places as `(d, address)`.
fn kind_places(p: &f::PublicWraps, kind: WrapKind) -> [(u8, [u8; 20]); 3] {
    let k = match kind {
        WrapKind::Zether => p.zether,
        WrapKind::Pqz => p.pqz,
    };
    [(0, k.d0), (2, k.d2), (6, k.d6)]
}

fn named_places(p: &f::PublicWraps, kind: WrapKind) -> PublicWrapPlaces {
    let o = |a: [u8; 20]| (a != [0; 20]).then(|| hex(&a));
    let [(_, d0), (_, d2), (_, d6)] = kind_places(p, kind);
    PublicWrapPlaces {
        d0: o(d0),
        d2: o(d2),
        d6: o(d6),
    }
}

/// The deciding call's and the direct send's gas: 2^24, or the chain profile's `tx_gas_cap` or the block gas limit where lower.
async fn tx_cap(cp: &ChainProfile, pool: &EvmPool) -> Result<u64, SdkError> {
    let block = pool.block_gas().await.map_err(sim)?.limit;
    Ok(TX_CAP.min(cp.tx_gas_cap.unwrap_or(u64::MAX)).min(block))
}

fn factory_of(cp: &ChainProfile) -> Result<[u8; 20], SdkError> {
    addr20(
        &cp.factory
            .as_deref()
            .ok_or(SdkError::Argument)?
            .to_ascii_lowercase(),
    )
}

/// The default `d`: 6, else the largest of 0, 2, 6 not above the underlying's decimals.
fn default_d(decimals: Option<u8>) -> u8 {
    match decimals {
        Some(n) if n < 2 => 0,
        Some(n) if n < 6 => 2,
        _ => 6,
    }
}

/// A wrap's facts as read, compared whole under `strict_majority`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Raw {
    wrap: [u8; 20],
    kind: WrapKind,
    d: u8,
    creator: [u8; 32],
    admin: [u8; 32],
    features: U256,
    num: U256,
    den: U256,
    rescue: [u8; 20],
    version: u64,
    deprecated: bool,
}

async fn raw_facts(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    factory: [u8; 20],
    u: [u8; 20],
    wrap: [u8; 20],
    kind: WrapKind,
    d: u8,
) -> Result<Raw, ReadError> {
    let m = |what: &str| bad(at, what);
    let info = view(
        pool,
        at,
        factory.into(),
        with_address("infoOf(address)", &wrap),
    )
    .await?;
    let creator = w32(&info, 1).ok_or_else(|| m("infoOf"))?;
    let token_kind = arg(&info, 3).ok_or_else(|| m("infoOf"))?;
    let version = arg(&info, 4).ok_or_else(|| m("infoOf"))?;
    let admin = view(pool, at, wrap.into(), selector("admin()")).await?;
    let features = view(pool, at, wrap.into(), selector("features()")).await?;
    let leg = view(pool, at, wrap.into(), with_address("legOf(address)", &u)).await?;
    let rescue = view(pool, at, wrap.into(), selector("rescueTo()")).await?;
    let dep = view(
        pool,
        at,
        factory.into(),
        with_words("isTokenDeprecated(uint8,uint64)", &[token_kind, version]),
    )
    .await?;
    let word = |b: &[u8], i| w32(b, i).ok_or_else(|| m("a public wrap view"));
    let rescue = word(&rescue, 0)?;
    Ok(Raw {
        wrap,
        kind,
        d,
        creator,
        admin: word(&admin, 0)?,
        features: U256::from_be_bytes(word(&features, 0)?),
        num: U256::from_be_bytes(word(&leg, 0)?),
        den: U256::from_be_bytes(word(&leg, 1)?),
        rescue: rescue[12..].try_into().map_err(|_| m("rescueTo"))?,
        version,
        deprecated: word(&dep, 0)? != [0; 32],
    })
}

fn facts(r: &Raw, factory: &[u8; 20], u: &[u8; 20], decimals: Option<u8>) -> PublicWrapFacts {
    let mut warnings = vec![];
    if r.deprecated {
        warnings.push(PublicWrapWarning::ReleaseDeprecated);
    }
    let rate_ok = decimals
        .and_then(|n| n.checked_sub(r.d))
        .is_some_and(|e| r.num == U256::from(1) && r.den == U256::from(10).pow(U256::from(e)));
    if !rate_ok {
        warnings.push(PublicWrapWarning::RateMismatch);
    }
    PublicWrapFacts {
        wrap: hex(&r.wrap),
        wrap_kind: r.kind,
        d: r.d,
        underlying: hex(u),
        label: (r.creator == padded(factory)).then(|| "public wrap".to_string()),
        creator_id: hex(&r.creator),
        admin_zero: r.admin == [0; 32],
        features: format!("{:#x}", r.features),
        rate_num: r.num.to_string(),
        rate_den: r.den.to_string(),
        rescue_to: hex(&r.rescue),
        version: r.version,
        deprecated: r.deprecated,
        classical: r.kind == WrapKind::Zether,
        warnings,
    }
}

/// The read's value at one block, compared whole under `strict_majority`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    places: f::PublicWraps,
    decimals: Option<u8>,
    /// the deciding call `createPublicWraps(underlying, PQZ)`: success, or the revert's data (empty: out of gas)
    pqz: Result<(), Vec<u8>>,
    facts: Vec<Raw>,
}

async fn seen(
    pool: &EvmPool,
    at: ReadAt<B256>,
    factory: [u8; 20],
    u: [u8; 20],
    gas: u64,
) -> Result<Seen, ReadError> {
    let p = places(pool, &at, factory, u).await?;
    let decimals = match pool
        .call_at(&at, u.into(), Bytes::from(selector("decimals()")))
        .await
    {
        Ok(b) => w32(&b, 0)
            .filter(|w| w[..31].iter().all(|x| *x == 0))
            .map(|w| w[31]),
        Err(ReadError::Revert { .. }) => None,
        Err(e) => return Err(e),
    };
    let data = f::create_public_wraps_calldata(&u, f::WrapKind::Pqz);
    let pqz = match call(pool, &at, factory.into(), &data, Address::ZERO, gas).await? {
        Call::Ok(_) => Ok(()),
        Call::Revert(d) => Err(d),
        Call::OutOfGas => Err(vec![]),
    };
    let mut raws = vec![];
    for kind in [WrapKind::Zether, WrapKind::Pqz] {
        for (d, a) in kind_places(&p, kind) {
            if a != [0; 20] {
                raws.push(raw_facts(pool, &at, factory, u, a, kind, d).await?);
            }
        }
    }
    Ok(Seen {
        places: p,
        decimals,
        pqz,
        facts: raws,
    })
}

/// The pair `(wrap_kind, d)` and its reason (PWR-0015): `pqz` where its wrap of the default `d` exists, or the deciding call
/// ends in a creation; every other answer of the chain `zether`.
fn pair(s: &Seen) -> (WrapKind, u8, String) {
    let d = default_d(s.decimals);
    let pqz_there = kind_places(&s.places, WrapKind::Pqz)
        .iter()
        .any(|(x, a)| *x == d && *a != [0; 20]);
    if pqz_there {
        return (
            WrapKind::Pqz,
            d,
            format!("the PQZ public wrap of d = {d} exists"),
        );
    }
    match &s.pqz {
        Ok(()) => (WrapKind::Pqz, d, "a PQZ public wrap can be made now".into()),
        Err(data) => {
            let why = named(data).map_or_else(
                || {
                    if data.is_empty() {
                        "out of gas".into()
                    } else {
                        hex(data)
                    }
                },
                |(n, _)| n.to_string(),
            );
            (
                WrapKind::Zether,
                d,
                format!("no PQZ public wrap of d = {d} now: {why}"),
            )
        }
    }
}

/// One logical read: `f` on one endpoint pinned to one block (its `latest`), failed over whatever the list's policy (the
/// simulation and the second read rest on the simulation's endpoint, PWR-0015); the sticky read where pinned reads are not
/// trusted.
async fn one_block<T, F, Fut>(pool: &EvmPool, f: F) -> Result<T, SdkError>
where
    F: Fn(ReadAt<B256>) -> Fut,
    Fut: Future<Output = Result<T, ReadError>>,
{
    if !pool.pinned_reads() {
        return Ok(pool.read_sticky(Purpose::Plain, f).await?.value);
    }
    let f = &f;
    let a = pool
        .pool()
        .failover(pool, Purpose::Plain, |i| async move {
            let number = pool.named(i, BlockChoice::Latest, None).await?;
            let hash = pool.header(i, number, None).await?;
            let v = f(ReadAt {
                endpoint: i,
                number,
                hash,
                deadline: None,
            })
            .await?;
            if pool.header(i, number, None).await? != hash {
                return Err(bad_block(i, number));
            }
            Ok(v)
        })
        .await?;
    Ok(a.value)
}

fn bad_block(i: usize, number: u64) -> ReadError {
    ReadError::Failure(EndpointFailure::new(
        i,
        FailureKind::BlockChanged,
        &format!("block {number} changed"),
    ))
}

/// The release's `PUBLIC_WRAP_GAS` of `kind` at the read's block (the factory's latest release), if it answers one word.
async fn reserve(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    factory: [u8; 20],
    kind: WrapKind,
) -> Result<Option<u64>, ReadError> {
    let tk = u64::from(kind.ua().token_kind());
    let latest = |b: Vec<u8>| arg(&b, 0);
    let Some(v) = latest(
        view(
            pool,
            at,
            factory.into(),
            with_words("latestVersion(uint8)", &[tk]),
        )
        .await?,
    ) else {
        return Ok(None);
    };
    let rel = view(
        pool,
        at,
        factory.into(),
        with_words("releaseOf(uint8,uint64)", &[tk, v]),
    )
    .await?;
    let Some(imp) = w32(&rel, 0) else {
        return Ok(None);
    };
    let imp: [u8; 20] = imp[12..].try_into().unwrap_or_default();
    let g = view(pool, at, imp.into(), selector("publicWrapGas()")).await?;
    Ok(arg(&g, 0))
}

/// One round of the action at one block: the simulation from the payer at the direct-send limit (lowered to what its balance
/// covers), its step-down, then the second `publicWraps` read.
struct Round {
    call: Call,
    limit: u64,
    places: f::PublicWraps,
}

#[allow(clippy::too_many_arguments)]
async fn round(
    pool: &EvmPool,
    at: ReadAt<B256>,
    factory: [u8; 20],
    u: [u8; 20],
    kind: WrapKind,
    from: Address,
    cap: u64,
    fee: u128,
) -> Result<Round, ReadError> {
    let data = f::create_public_wraps_calldata(&u, kind.ua());
    let balance = pool.balance_at(&at, from).await?;
    let covered = u64::try_from(balance / U256::from(fee.max(1))).unwrap_or(u64::MAX);
    let mut limit = cap.min(covered);
    let mut c = call(pool, &at, factory.into(), &data, from, limit).await?;
    let mut r = None;
    for _ in 0..STEPS {
        if c != Call::OutOfGas {
            break;
        }
        if r.is_none() {
            r = reserve(pool, &at, factory, kind).await?;
        }
        let Some(step) = r.filter(|s| *s > 0 && *s < limit) else {
            break;
        };
        limit -= step;
        c = call(pool, &at, factory.into(), &data, from, limit).await?;
    }
    Ok(Round {
        call: c,
        limit,
        places: places(pool, &at, factory, u).await?,
    })
}

/// The confirmation of `no_precompile` (PWR-0015): op 6 at ample gas does not answer this build's set's word.
async fn no_precompile(pool: &EvmPool, cap: u64) -> Result<bool, SdkError> {
    let (_, word) = set_words();
    let c = one_block(pool, |at| async move {
        call(pool, &at, PQZ, &OP_SELFTEST, Address::ZERO, cap).await
    })
    .await?;
    Ok(!matches!(c, Call::Ok(b) if b.as_slice() == word.as_slice()))
}

/// The confirmation of `no_key_kind` (PWR-0015) by the registry at ample gas: `kindHome(kind)` is none; for PQZ's `0x0142`
/// also its `verifierOf(0x0142)` whose `PROOF_SYSTEM_ID()` is not this build's set's PQZL id. No registry: not confirmed.
async fn no_key_kind(
    pool: &EvmPool,
    cp: &ChainProfile,
    kind: u16,
    cap: u64,
) -> Result<bool, SdkError> {
    let Some(reg) = cp.registry.as_deref() else {
        return Ok(false);
    };
    let reg: Address = addr20(&reg.to_ascii_lowercase())?.into();
    let (pqzl, _) = set_words();
    one_block(pool, |at| async move {
        let ask = |to: Address, data: Vec<u8>| {
            let at = at.clone();
            async move {
                Ok::<_, ReadError>(
                    match call(pool, &at, to, &data, Address::ZERO, cap).await? {
                        Call::Ok(b) => w32(&b, 0),
                        _ => None,
                    },
                )
            }
        };
        let addr = |w: Option<[u8; 32]>| {
            w.filter(|w| w[..12].iter().all(|x| *x == 0))
                .map(|w| Address::from_slice(&w[12..]))
                .filter(|a| *a != Address::ZERO)
        };
        let Some(home) = addr(ask(reg, with_words("kindHome(uint16)", &[kind.into()])).await?)
        else {
            return Ok(true);
        };
        if kind != 0x0142 {
            return Ok(false);
        }
        let Some(v) = addr(ask(home, with_words("verifierOf(uint16)", &[kind.into()])).await?)
        else {
            return Ok(true);
        };
        Ok(ask(v, selector("PROOF_SYSTEM_ID()")).await? != Some(pqzl.0))
    })
    .await
}

/// The public creator's `TokenCreated` tokens in a receipt's logs, emitted by the factory.
fn created_in(r: &alloy::rpc::types::TransactionReceipt, factory: &[u8; 20]) -> Vec<[u8; 20]> {
    let topic = B256::from(scaas_ua::keccak256(
        b"TokenCreated(address,bytes32,uint8,uint64,address,uint256,uint256,address[])",
    ));
    let creator = B256::from(padded(factory));
    r.logs()
        .iter()
        .filter(|l| l.address() == Address::from(*factory))
        .filter_map(|l| match l.topics() {
            [t, token, c, ..] if *t == topic && *c == creator => {
                token.get(12..).and_then(|b| b.try_into().ok())
            }
            _ => None,
        })
        .collect()
}

async fn pause(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    #[cfg(target_arch = "wasm32")]
    wasmtimer::tokio::sleep(std::time::Duration::from_millis(ms)).await;
}

/// The receipt of `id`, polled; `PublicWrapsUnfinished` when none came (the transaction may still land: the next call reads it).
async fn receipt(
    sdk: &Sdk,
    pool: &EvmPool,
    id: B256,
) -> Result<alloy::rpc::types::TransactionReceipt, SdkError> {
    for _ in 0..RECEIPT_POLLS {
        if let Ok(Some(r)) = pool.receipt(id).await {
            return Ok(r);
        }
        pause(sdk.limits.watch_poll_ms.max(1)).await;
    }
    Err(SdkError::PublicWrapsUnfinished)
}

/// Each place's result after the last round: a place set is `created` when this call's receipts made it, else `exists`; a
/// place still zero takes `missing`.
fn finish(
    p: &f::PublicWraps,
    kind: WrapKind,
    made: &[[u8; 20]],
    missing: &PublicWrapResult,
    sends: Vec<String>,
) -> PublicWrapsCreated {
    let [r0, r2, r6] = kind_places(p, kind).map(|(_, a)| {
        if a == [0; 20] {
            missing.clone()
        } else if made.contains(&a) {
            PublicWrapResult::Created { address: hex(&a) }
        } else {
            PublicWrapResult::Exists { address: hex(&a) }
        }
    });
    PublicWrapsCreated {
        wrap_kind: kind,
        d0: r0,
        d2: r2,
        d6: r6,
        sends,
    }
}

impl Wallet {
    /// The public wraps of `underlying` on `chain` (PWR-0015): the six places by name, each checked against PWR-0004's address;
    /// the pair `(wrap_kind, d)` the SDK names with its reason; the facts and warnings of each wrap there. Through the chain's
    /// node list (the chain profile's policy; under `strict_majority` one agreed read at one block). `ChainUnknown`, `Argument`
    /// (no factory, a bad address); a read with no answer of the chain is its error (`EndpointAllFailed`,
    /// `EndpointNoMajority`), with no default kind.
    pub async fn public_wraps(
        &self,
        chain: String,
        underlying: String,
    ) -> Result<PublicWraps, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (cp, _, pool) = evm(&sdk, &chain)?;
                let factory = factory_of(&cp)?;
                let u = addr20(&underlying.to_ascii_lowercase())?;
                let gas = tx_cap(&cp, &pool).await?;
                let pool = &pool;
                let s = pool
                    .read_at_block(final_block(&cp), Purpose::Plain, |at| {
                        seen(pool, at, factory, u, gas)
                    })
                    .await?
                    .value;
                let (default_kind, default_d, default_reason) = pair(&s);
                Ok(PublicWraps {
                    underlying: hex(&u),
                    zether: named_places(&s.places, WrapKind::Zether),
                    pqz: named_places(&s.places, WrapKind::Pqz),
                    decimals: s.decimals,
                    default_kind,
                    default_d,
                    default_reason,
                    facts: s
                        .facts
                        .iter()
                        .map(|r| facts(r, &factory, &u, s.decimals))
                        .collect(),
                })
            })
            .await
    }

    /// A token's pool as the wallet shows it (public wraps spec §3, PWR-0002; owner 2026-12-20): `None` for a kind with no
    /// pool (the chain profile's factory's `versionOf`: not 2, 3, 4 or 5), no `poolOn()` call made; else `poolOn()`, read at the
    /// final block through the node list. A failed read is its error (`EndpointAllFailed`, `EndpointNoMajority`), never "off".
    /// `ChainUnknown`, `Argument` (no factory, a bad address).
    pub async fn pool_on(&self, chain: String, token: String) -> Result<Option<bool>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (cp, _, pool) = evm(&sdk, &chain)?;
                let factory = factory_of(&cp)?;
                let t = addr20(&token.to_ascii_lowercase())?;
                let pool = &pool;
                let on = pool
                    .read_at_block(final_block(&cp), Purpose::Plain, |at| async move {
                        let v = view(
                            pool,
                            &at,
                            factory.into(),
                            with_address("versionOf(address)", &t),
                        )
                        .await?;
                        let Some(kind) = arg(&v, 0) else {
                            return Err(bad(&at, "versionOf"));
                        };
                        if !(2..=5).contains(&kind) {
                            return Ok(None);
                        }
                        let b = view(pool, &at, t.into(), selector("poolOn()")).await?;
                        match w32(&b, 0).map(U256::from_be_bytes) {
                            Some(x) if x <= U256::from(1) => Ok(Some(x == U256::from(1))),
                            _ => Err(bad(&at, "poolOn")),
                        }
                    })
                    .await?
                    .value;
                Ok(on)
            })
            .await
    }

    /// Makes the public wraps of `underlying` of `wrap_kind` that can be made (PWR-0005's loop, PWR-0013's direct send): read;
    /// simulate at the direct-send limit from the payer (its step-down on out of gas or an empty revert); on a simulated
    /// `PublicWrapsComplete` the places of the read made with that simulation; else send, wait for the receipt, again, three sends
    /// at most. `UnderlyingFeeOnTop` (the request's record, nothing built); a named revert as PWR-0015's result, or verbatim
    /// (`Revert`); `PublicWrapsUnfinished` when a send reverted and the next simulation is not complete, three sends were made
    /// and something is still to make, or a receipt did not come.
    pub async fn create_public_wraps(
        &self,
        req: CreatePublicWraps,
    ) -> Result<PublicWrapsCreated, SdkError> {
        if req.underlying_fee_on_top {
            return Err(SdkError::UnderlyingFeeOnTop);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (cp, chain_id, pool) = evm(&sdk, &req.chain)?;
                let factory = factory_of(&cp)?;
                let u = addr20(&req.underlying.to_ascii_lowercase())?;
                let kind = req.wrap_kind;
                let from = payer_address(&sdk, &req.payer)?;
                let pool = &pool;
                let first = pool
                    .read_at_block(final_block(&cp), Purpose::Plain, |at| async move {
                        places(pool, &at, factory, u).await
                    })
                    .await?
                    .value;
                let none = PublicWrapResult::NotPossible {
                    reason: NotPossible::Decimals,
                };
                if kind_places(&first, kind).iter().all(|(_, a)| *a != [0; 20]) {
                    return Ok(finish(&first, kind, &[], &none, vec![]));
                }
                let cap = tx_cap(&cp, pool).await?;
                let fee = pool.fees(Purpose::Plain).await?.max_fee_per_gas;
                let data = f::create_public_wraps_calldata(&u, kind.ua());
                let (mut sends, mut made, mut reverted) = (vec![], vec![], false);
                loop {
                    let r = one_block(pool, |at| round(pool, at, factory, u, kind, from, cap, fee))
                        .await?;
                    let missing = match r.call {
                        Call::Ok(_) if reverted || sends.len() >= SENDS => {
                            return Err(SdkError::PublicWrapsUnfinished)
                        }
                        Call::Ok(_) => None,
                        Call::OutOfGas => {
                            return Err(SdkError::Rpc(RpcError::Revert {
                                endpoint: 0,
                                data: vec![],
                                reason: "out of gas".into(),
                            }))
                        }
                        Call::Revert(d) => Some(match answer(&d) {
                            Answer::Complete => none.clone(),
                            Answer::NotPossible(reason) => PublicWrapResult::NotPossible { reason },
                            Answer::NotNow(reason) => PublicWrapResult::NotNow { reason },
                            Answer::ConfirmPrecompile if no_precompile(pool, cap).await? => {
                                PublicWrapResult::NotPossible {
                                    reason: NotPossible::NoPrecompile,
                                }
                            }
                            Answer::ConfirmKeyKind(k) if no_key_kind(pool, &cp, k, cap).await? => {
                                PublicWrapResult::NotPossible {
                                    reason: NotPossible::NoKeyKind,
                                }
                            }
                            _ => return Err(verbatim(d)),
                        }),
                    };
                    if let Some(m) = missing {
                        return Ok(finish(&r.places, kind, &made, &m, sends));
                    }
                    let quote = self_relay(
                        &sdk,
                        &req.chain,
                        &req.payer,
                        factory.into(),
                        U256::ZERO,
                        Bytes::from(data.clone()),
                        "0".into(),
                        false,
                        Some(Figure::whole(r.limit, GasSources::both(GasFrom::App))),
                        None,
                    )
                    .await?;
                    let (raw, id) =
                        sign_tx(&sdk, chain_id, &quote, factory, U256::ZERO, data.clone())?;
                    let id: B256 = id.parse().map_err(|_| SdkError::Internal)?;
                    if let BroadcastOutcome::Rejected { .. } =
                        pool.broadcast(&raw, Fanout::All).await?
                    {
                        return Err(SdkError::PublicWrapsUnfinished);
                    }
                    sends.push(format!("{id:#x}"));
                    let rc = receipt(&sdk, pool, id).await?;
                    reverted = !rc.status();
                    made.extend(created_in(&rc, &factory));
                }
            })
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    /// The set table equals each set's generated `PqzSet.sol` (`PQZL_ID`, `SELFTEST`).
    #[test]
    fn set_words_are_the_sets_pqz_set_sol() {
        for (name, pqzl, selftest) in super::SETS {
            let p = format!(
                "{}/../../pqz-core/params/sets/{name}/PqzSet.sol",
                env!("CARGO_MANIFEST_DIR")
            );
            let sol = std::fs::read_to_string(&p).unwrap();
            let word = |c: &str| {
                let l = sol
                    .lines()
                    .find(|l| l.contains(&format!("bytes32 internal constant {c} = ")))
                    .unwrap();
                l.rsplit("0x")
                    .next()
                    .unwrap()
                    .trim_end_matches(';')
                    .to_string()
            };
            assert_eq!(word("PQZL_ID"), alloy::hex::encode(pqzl), "{name}");
            assert_eq!(word("SELFTEST"), alloy::hex::encode(selftest), "{name}");
        }
        assert_eq!(
            super::set_words().0,
            super::SETS[1].1,
            "the default build's set"
        );
    }

    /// Every error signature names itself, and `answer` maps the ones PWR-0015's table names (an unknown one is an error).
    #[test]
    fn answers_by_name() {
        use super::{answer, selector, Answer, NotPossible};
        assert_eq!(answer(&selector("PublicWrapsComplete()")), Answer::Complete);
        assert_eq!(answer(&selector("Nope()")), Answer::Error);
        let mut v = selector("VersionUnknown(uint8,uint64)");
        v.extend([0u8; 64]);
        assert_eq!(answer(&v), Answer::NotPossible(NotPossible::NoRelease));
        v[67] = 1;
        assert_eq!(
            answer(&v),
            Answer::Error,
            "another version than 0 is no `no_release`"
        );
    }
}
