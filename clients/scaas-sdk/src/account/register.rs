// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Registration (spec §7 "Registration"; plan T13): a UA key's registry write built by `scaas-ua` (`registration_args`, the
//! PoP by `sign_ua` under `pop` v2, role Pop, CLI-UAL-0017; the calldata by `entries::registry_call`), self-relayed by the
//! user's payer while the gateway's `POST /v1/ua/register` is not served (§13.3). Owner 2026-11-20: a registration carrying a
//! `pqzPop` is quoted in one transaction first; when its whole gas is above 66 % of the chain's block gas limit (read from
//! the node; owner 2026-12-02, was half), its regular gas above the regular cap, its whole above `Limits::max_gas`, or its
//! estimate fails, it goes in two steps, the registration without `pqzPop`, then `storePqzPop` (F22's restart-safe flow); each step held to the same
//! (`GasAboveTxCap`, `GasAboveBlockShare`; ARCH-POS-0033), nothing kept or sent otherwise, and [`RegistryWrite::registration_gas`]
//! states the transactions, each step's gas and the total. A KEM key in its hash-commit form is filled by `setKemKey(ua, 0, kem, UASig())`.
//! An ML-DSA key on a registry that caches expanded keys (`cacheExpandedKey(kind, pk, 0)` simulates; with the precompile the
//! registry refuses it) first gets each part `expandedKeyOf(ua)` shows missing (CTR-UA-0023 MD-3; owner 2026-11-19, T1).
//! A registry write is an opaque [`RegistryWrite`] kept in the SDK's table, quoted and submitted like a native send (sign →
//! write ahead → simulate → send). Its gas (controller call, owner auto-run 2026-11-19): where the gas table has its form's rows
//! ([`GasShape`]: `register` by the UA's kind, plus a KEM key's and a PQZ key's (with or without its proof) additions,
//! `registerWebAuthn`, `storePqzPop`, `setKemKey`, `cacheExpandedKey`, `registerMsig` / `acceptMembership` / `updateMsig` by
//! `members` plus each signing slot's verify row), the gas limit max(the node's estimate, the table's) and the regular bound
//! the table's plus the estimate's excess over it (wave-2 review B-1: gas the rows do not describe is of unknown kind); without them the estimate, whole, held to the cap (a successful estimate is never read as proof that the
//! regular gas fits: anvil and a node that does not enforce the cap pass anything); it lands **by its record** (`isRegistered`, `pqzPopOf(…)` non-empty:
//! the proof stored, proven or not, as on a chain with no PoP verifier (owner 2026-11-19, S2), `kemKeyAt(…)`), whoever sent
//! it: a registration is portable, its PoP binds no caller (CTR-UA-0007). UNAUDITED.
use super::Account;
use crate::op::gas::slot_signer;
use crate::op::gas::{Figure, GasFrom, GasSources};
use crate::op::quote::{check_caps, payer_address};
use crate::op::state::{self, Row};
use crate::op::submit::{detach, send, sign_tx};
use crate::op::{
    evm, field, hex, key, sim, unhex, Key, KeyRef, ReviewField, Source, SubmitPath, SubmitQuote,
};
use crate::{Sdk, SdkError};
use alloy::network::TransactionBuilder;
use alloy::primitives::{Address, Bytes, U256};
use alloy::rpc::types::TransactionRequest;
use alloy::sol_types::SolCall;
use scaas_rpc::evm::EvmPool;
use scaas_ua::wallet::entries::registry_call;
use serde_json::{json, Value};
use std::sync::{Arc, PoisonError};

/// What a registration carries besides the key (spec §7): the PQZ key with its `R_REG` proof, the KEM key (version 0).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RegisterAttrs {
    pub pqz_key: bool,
    pub kem: bool,
    /// the payment KEM families published with the registration (ZAP-0077): both by default
    #[serde(default)]
    pub payment_kem: super::review::PaymentKemAttrs,
}

/// `review_register`: the UA key `key` (a seed's `KeyRef::Ua`, or a stored key row) registered on `chain`, its writes self-relayed by `payer` (a
/// native `evm` key).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub key: KeyRef,
    pub chain: String,
    pub attrs: RegisterAttrs,
    pub payer: KeyRef,
}

alloy::sol! {
    struct StoredKem { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    function kemKeyAt(bytes32 ua, uint64 version) external view returns (StoredKem kem, bytes sig);
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (StoredKem kem, bytes32 kemPkHash, bytes sig);
    struct StoredRequest { uint64 kemVersion; bytes32 kemPkHash; uint32 k; bytes aK; bytes sig; }
    function paymentRequests(bytes32 ua, uint8 family, address token, uint256 from, uint256 n) external view returns (StoredRequest[] requests);
}

/// The record that shows a registry write landed (read at the chain profile's final block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Landed {
    /// `isRegistered(ua)`
    Registered,
    /// `pqzPopOf(ua, v)` non-empty: the proof stored, proven by a verifier or not (owner 2026-11-19, S2)
    PqzPop(u64),
    /// `kemKeyAt(ua, v).kem.scheme != 0`
    Kem(u64),
    /// `msigStateOf(ua).accepted` has bit `i`: the slot accepted (CTR-UA-0037; enabled or not)
    Accepted(u16),
    /// `msigStateOf(ua).version >= v` and `keccak256(msigOf(ua))` the update's structure hash: the `msig` at or past update `v`
    /// on this registry with this update's structure (CTR-UA-0044; whoever sent it, as a registration; M3, owner 2026-11-19: a
    /// competing update of the same version by another quorum is not this one)
    MsigUpdate(u64, [u8; 32]),
    /// `expandedKeyOf(ua)[p] != 0`: part `p` of an ML-DSA key's expanded-key cache stored (CTR-UA-0023 MD-3, MD-4)
    Cached(u64),
    /// `paymentKemAt(ua, family, v).kem.scheme != 0`: the payment KEM record published (ZAP-0054; write-once)
    PaymentKem(u8, u64),
    /// `paymentRequestCount(ua, family, token) > seq` and the request at `seq` this one ([`request_hash`]): the token's request
    /// published (ZAP-0054; append-only: another one there keeps the place, OPL §4)
    #[cfg_attr(not(any(feature = "zether-anon", feature = "pqz")), allow(dead_code))]
    PaymentRequest(u8, [u8; 20], u32, [u8; 32]),
}

impl Landed {
    pub(crate) fn name(self) -> String {
        match self {
            Landed::Registered => "registered".into(),
            Landed::PqzPop(v) => format!("pqzPop:{v}"),
            Landed::Kem(v) => format!("kem:{v}"),
            Landed::Accepted(i) => format!("accepted:{i}"),
            Landed::MsigUpdate(v, h) => format!("msigUpdate:{v}:{}", crate::op::hex(&h)),
            Landed::Cached(p) => format!("cached:{p}"),
            Landed::PaymentKem(f, v) => format!("paymentKem:{f}:{v}"),
            Landed::PaymentRequest(f, t, n, h) => {
                let (t, h) = (crate::op::hex(&t), crate::op::hex(&h));
                format!("paymentRequest:{f}:{t}:{n}:{h}")
            }
        }
    }
    pub(crate) fn parse(s: &str) -> Option<Landed> {
        match s.split_once(':') {
            None if s == "registered" => Some(Landed::Registered),
            Some(("pqzPop", v)) => v.parse().ok().map(Landed::PqzPop),
            Some(("kem", v)) => v.parse().ok().map(Landed::Kem),
            Some(("accepted", i)) => i.parse().ok().map(Landed::Accepted),
            Some(("msigUpdate", r)) => {
                let (v, h) = r.split_once(':')?;
                let h: [u8; 32] = crate::op::unhex(h).ok()?.try_into().ok()?;
                v.parse().ok().map(|v| Landed::MsigUpdate(v, h))
            }
            Some(("cached", p)) => p.parse().ok().map(Landed::Cached),
            Some(("paymentKem", r)) => {
                let (f, v) = r.split_once(':')?;
                Some(Landed::PaymentKem(f.parse().ok()?, v.parse().ok()?))
            }
            Some(("paymentRequest", r)) => {
                let mut p = r.splitn(4, ':');
                let (f, t, n, h) = (p.next()?, p.next()?, p.next()?, p.next()?);
                let t = crate::op::unhex(t).ok()?.try_into().ok()?;
                let h = crate::op::unhex(h).ok()?.try_into().ok()?;
                let (f, n) = (f.parse().ok()?, n.parse().ok()?);
                Some(Landed::PaymentRequest(f, t, n, h))
            }
            _ => None,
        }
    }
}

/// One step of a registration carrying its PQZ key's proof as quoted at prepare (owner 2026-11-20).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct StepGas {
    /// `register` (or `registerWebAuthn`, `registerMsig`), with or without the proof, or `storePqzPop`
    pub entry: String,
    /// the step's gas limit: max(the node's estimate, the gas table's figure), the table's with the intrinsic cost, the
    /// calldata and the margin; `None` where neither is known yet (a later step is not estimated before the one before it
    /// landed)
    pub gas: Option<u64>,
    /// the bound of its regular part (EIP-8037): the table's, plus the estimate's excess over the table's figure (review B-1);
    /// the estimate, whole, where the table has no row
    pub regular_gas: Option<u64>,
}

/// A registration carrying its PQZ key's proof as the SDK quoted it at prepare (owner 2026-11-20): one transaction, or two
/// (`register` without the proof, then `storePqzPop`, F22's restart-safe flow) when the one transaction's gas is above 66 %
/// of the chain's block gas limit (owner 2026-12-02, was half) or its regular gas above the per-transaction cap; each
/// step's gas and the total.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RegistrationGas {
    /// 1 or 2
    pub transactions: u32,
    /// the steps prepared, in the order they land (after a restart between the two, the second alone)
    pub steps: Vec<StepGas>,
    /// the steps' gas added; `None` when a step's is not known
    pub total_gas: Option<u64>,
}

/// What a registry write's gas rows read (controller call, owner auto-run 2026-11-19; spec §13.3): its base rows `(entry,
/// kind)`, added, at a fresh lane; the `members` count the counted ones read; the signing slots whose verify rows it adds (an
/// `msig`'s PoP, update or acceptance slots, by verify-row signer: an EOA member the native reference, 0).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GasShape {
    pub rows: Vec<(String, String)>,
    pub members: u64,
    pub signers: Vec<u16>,
}

/// A registry write as the user reviews it (spec §7, §13.1): opaque, kept in the SDK's table; it holds public data only
/// (the PoP binds no caller). `submit_registry_write` sends exactly its calldata to the chain profile's registry.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct RegistryWrite {
    id: String,
    chain: String,
    entry: String,
    ua: [u8; 32],
    review: Vec<ReviewField>,
    payer: KeyRef,
    pub(crate) calldata: Vec<u8>,
    pub(crate) landed: Landed,
    pub(crate) shape: GasShape,
    registration: Option<RegistrationGas>,
    /// the generation the write goes to on the bound registry's line (`line::write_target`)
    pub(crate) to: Address,
    /// a write of a reviewed registration, or any other that carries a signature
    held: Option<Held>,
}

/// A write no request made for before the user confirms its send carries a signature of (ZAP-0077, CLI-SDK-0030's Changes of
/// 2026-12-13); its fees follow that Change's table.
struct Held {
    args: Value,
    /// each signature's place in `args` and its longest length; none: the write carries none, its call is its own
    at: super::review::Blanks,
    /// a write of a reviewed registration, held to both caps (its cache parts, its proof and its KEM fill too)
    reviewed: bool,
}

impl std::fmt::Debug for RegistryWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryWrite")
            .field("id", &self.id)
            .field("entry", &self.entry)
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl RegistryWrite {
    pub fn id(&self) -> String {
        self.id.clone()
    }
    pub fn chain(&self) -> String {
        self.chain.clone()
    }
    /// The registry function: `register`, `registerWebAuthn`, …, `storePqzPop`, `setKemKey`, `cacheExpandedKey`, `registerMsig`,
    /// `acceptMembership`, `updateMsig`.
    pub fn entry(&self) -> String {
        self.entry.clone()
    }
    /// The UA it registers (`0x` + 64 hex).
    pub fn ua(&self) -> String {
        hex(&self.ua)
    }
    pub fn review(&self) -> Vec<ReviewField> {
        self.review.clone()
    }
    /// The calldata the payer's transaction carries to the registry (`0x` hex; public data).
    pub fn calldata(&self) -> String {
        hex(&self.calldata)
    }
    /// The payer whose transaction sends it (linked on chain to the UA's registration).
    pub fn payer(&self) -> KeyRef {
        self.payer.clone()
    }
    /// A registration carrying its PQZ key's proof (`register` and its `storePqzPop`): one transaction or two, each step's gas
    /// and the total as quoted at prepare (owner 2026-11-20); `None` for any other write.
    pub fn registration_gas(&self) -> Option<RegistrationGas> {
        self.registration.clone()
    }
}

/// A registration as the registry holds it (`registration_of`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RegistrationState {
    pub registered: bool,
    /// the hash commit of the KEM key (`attrs.kemPkHash`, `0x` + 64 hex; all zero: none)
    pub kem_pk_hash: String,
    /// the KEM key of version 0 is stored (a commit filled, or the full key given at `register`)
    pub kem_stored: bool,
    /// the PQZ key of version 0 has its proof stored (`pqzPopOf`; owner 2026-11-19, S2)
    pub pqz_pop_stored: bool,
    /// and a PoP verifier checked it (`pqzKeyAt(…).proven`; false on a chain with none)
    pub pqz_proven: bool,
}

pub(crate) fn registry_of(sdk: &Sdk, chain: &str) -> Result<Address, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    chain_profile
        .registry
        .as_deref()
        .and_then(|r| r.parse().ok())
        .ok_or(SdkError::Argument)
}

fn selector(sig: &str) -> Vec<u8> {
    scaas_ua::keccak256(sig.as_bytes())
        .get(..4)
        .unwrap_or_default()
        .to_vec()
}

fn word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// The view call of `landed` on `ua`.
pub(crate) fn record_call(landed: Landed, ua: &[u8; 32]) -> Bytes {
    let mut d = match landed {
        Landed::Registered => selector("isRegistered(bytes32)"),
        Landed::PqzPop(_) => selector("pqzPopOf(bytes32,uint64)"),
        Landed::Kem(_) => selector("kemKeyAt(bytes32,uint64)"),
        Landed::Accepted(_) | Landed::MsigUpdate(..) => selector("msigStateOf(bytes32)"),
        Landed::Cached(_) => selector("expandedKeyOf(bytes32)"),
        Landed::PaymentKem(..) => selector("paymentKemAt(bytes32,uint8,uint64)"),
        Landed::PaymentRequest(..) => selector("paymentRequestCount(bytes32,uint8,address)"),
    };
    d.extend_from_slice(ua);
    match landed {
        Landed::PaymentKem(f, v) => {
            d.extend_from_slice(&word_u64(f.into()));
            d.extend_from_slice(&word_u64(v));
        }
        Landed::PaymentRequest(f, t, ..) => {
            d.extend_from_slice(&word_u64(f.into()));
            d.extend_from_slice(&[0; 12]);
            d.extend_from_slice(&t);
        }
        Landed::PqzPop(v) | Landed::Kem(v) => d.extend_from_slice(&word_u64(v)),
        Landed::Registered | Landed::Accepted(_) | Landed::MsigUpdate(..) | Landed::Cached(_) => {}
    }
    Bytes::from(d)
}

/// The hash of a payment request's own fields, its signature left out: two signatures of one request are one request.
#[cfg_attr(not(any(feature = "zether-anon", feature = "pqz")), allow(dead_code))]
pub(crate) fn request_hash(version: u64, kem_pk_hash: &[u8; 32], k: u32, a_k: &[u8]) -> [u8; 32] {
    let head = [&version.to_be_bytes()[..], kem_pk_hash, &k.to_be_bytes()].concat();
    scaas_ua::keccak256(&[&head, a_k].concat())
}

/// The second view of `landed` on `ua`, read when the first holds (M3: `msigOf(ua)`, the current structure; ZAP-0054:
/// `paymentRequests(..)`, the request at its place).
pub(crate) fn record_call2(landed: Landed, ua: &[u8; 32]) -> Option<Bytes> {
    if let Landed::PaymentRequest(family, token, seq, _) = landed {
        let c = paymentRequestsCall {
            ua: (*ua).into(),
            family,
            token: token.into(),
            from: U256::from(seq),
            n: U256::from(1),
        };
        return Some(c.abi_encode().into());
    }
    let Landed::MsigUpdate(..) = landed else {
        return None;
    };
    let mut d = selector("msigOf(bytes32)");
    d.extend_from_slice(ua);
    Some(Bytes::from(d))
}

/// The second view's answer: the current structure (`msigOf`), its key data's keccak256 the update's, or the request at the
/// place, its fields the write's; `None` for another shape.
pub(crate) fn record_holds2(landed: Landed, out: &[u8]) -> Option<bool> {
    if let Landed::PaymentRequest(.., h) = landed {
        let r = paymentRequestsCall::abi_decode_returns(out).ok()?;
        let [q] = &r[..] else {
            return None;
        };
        return Some(request_hash(q.kemVersion, &q.kemPkHash.0, q.k, &q.aK) == h);
    }
    let Landed::MsigUpdate(_, h) = landed else {
        return Some(true);
    };
    super::msig::decode_structure(out).map(|kd| scaas_ua::keccak256(&kd) == h)
}

fn word(out: &[u8], i: usize) -> Option<U256> {
    // F24 / M5: `i` may come from an RPC answer
    let at = i.checked_mul(32)?;
    out.get(at..at.checked_add(32)?).map(U256::from_be_slice)
}

/// The record's answer: present or not; `None` for an answer of another shape.
pub(crate) fn record_holds(landed: Landed, out: &[u8]) -> Option<bool> {
    match landed {
        // one ABI `bool`, exactly 0 or 1
        Landed::Registered => match (out.len(), word(out, 0)?) {
            (32, w) if w <= U256::from(1) => Some(w == U256::from(1)),
            _ => None,
        },
        // `bytes`: its offset, then its length; stored when not empty
        Landed::PqzPop(_) => {
            let off = usize::try_from(word(out, 0)?).ok()?;
            let len = usize::try_from(word(out, off / 32)?).ok()?;
            // F24: offsets from an RPC answer, added checked
            let end = off.checked_add(32)?.checked_add(len)?;
            (off % 32 == 0 && out.len() >= end).then_some(len > 0)
        }
        // the whole answer, as the ABI writes it: a stored key's scheme is not 0
        Landed::Kem(_) => {
            let r = kemKeyAtCall::abi_decode_returns(out).ok()?;
            (kemKeyAtCall::abi_encode_returns(&r) == out).then_some(r.kem.scheme != 0)
        }
        Landed::PaymentKem(..) => {
            let r = paymentKemAtCall::abi_decode_returns(out).ok()?;
            (paymentKemAtCall::abi_encode_returns(&r) == out).then_some(r.kem.scheme != 0)
        }
        Landed::PaymentRequest(_, _, n, _) => {
            (out.len() == 32).then(|| word(out, 0).is_some_and(|w| w > U256::from(n)))
        }
        // `(uint64 version, uint256 enabled, uint256 accepted)`
        Landed::Accepted(i) => (out.len() == 96)
            .then(|| i < 256 && word(out, 2).is_some_and(|w| w.bit(usize::from(i)))),
        Landed::MsigUpdate(v, _) => match (out.len(), word(out, 0)?) {
            (96, w) if w <= U256::from(u64::MAX) => Some(w >= U256::from(v)),
            _ => None,
        },
        // `address[3]`: part `p`'s pointer
        Landed::Cached(p) => (out.len() == 96)
            .then(|| word(out, usize::try_from(p).unwrap_or(3)).is_some_and(|w| !w.is_zero())),
    }
}

pub(crate) async fn read_record(
    pool: &EvmPool,
    registry: Address,
    landed: Landed,
    ua: &[u8; 32],
) -> Result<bool, SdkError> {
    // T26 A2-2: the record and its second view one logical read, on one endpoint at one block
    let (out, out2) = pool
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Latest,
            scaas_rpc::Purpose::Plain,
            |at| async move {
                let out = pool.call_at(&at, registry, record_call(landed, ua)).await?;
                let out2 = match record_call2(landed, ua) {
                    Some(c2) if record_holds(landed, &out) == Some(true) => {
                        Some(pool.call_at(&at, registry, c2).await?.to_vec())
                    }
                    _ => None,
                };
                Ok((out.to_vec(), out2))
            },
        )
        .await?
        .value;
    let bad = || {
        SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None,
        })
    };
    if !record_holds(landed, &out).ok_or_else(bad)? {
        return Ok(false);
    }
    match out2 {
        None => Ok(true),
        Some(out) => record_holds2(landed, &out).ok_or_else(bad),
    }
}

/// `pqzKeyAt`'s `(address ptr, bytes32 pqzPopHash, bool proven)`: `proven`.
fn proven_of(out: &[u8]) -> Option<bool> {
    word(out, 2)
        .filter(|w| *w <= U256::from(1))
        .map(|w| w == U256::from(1))
}

/// `pqzKeyAt(ua, 0).pqzPopHash`: the hash of the proof the registration committed to (`storePqzPop` takes only that proof).
pub(super) async fn pqz_pop_hash(
    pool: &EvmPool,
    registry: Address,
    ua: &[u8; 32],
) -> Result<[u8; 32], SdkError> {
    let mut d = selector("pqzKeyAt(bytes32,uint64)");
    d.extend_from_slice(ua);
    d.extend_from_slice(&word_u64(0));
    let tx = TransactionRequest::default()
        .with_to(registry)
        .with_input(Bytes::from(d));
    let out = pool
        .call_tx(tx, alloy::eips::BlockNumberOrTag::Pending)
        .await
        .map_err(sim)?;
    // `(address ptr, bytes32 pqzPopHash, bool proven)`
    out.get(32..64)
        .and_then(|w| w.try_into().ok())
        .ok_or(SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None,
        }))
}

/// `registrationOf(ua)`'s `attrs.kemPkHash` (zero for an unregistered UA).
async fn kem_pk_hash(
    pool: &EvmPool,
    registry: Address,
    ua: &[u8; 32],
) -> Result<[u8; 32], SdkError> {
    let mut d = selector("registrationOf(bytes32)");
    d.extend_from_slice(ua);
    let tx = TransactionRequest::default()
        .with_to(registry)
        .with_input(Bytes::from(d));
    let out = pool
        .call_tx(tx, alloy::eips::BlockNumberOrTag::Pending)
        .await
        .map_err(sim)?;
    kem_hash_of(&out).ok_or(SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
        last: None,
        failover_revert: None,
    }))
}

/// `registrationOf`'s `(uint16 kind, bytes keyData, UAAttrs attrs, bytes pop, bytes pqzPop)`: `attrs` by its offset,
/// `kemPkHash` its fourth word.
fn kem_hash_of(out: &[u8]) -> Option<[u8; 32]> {
    let off = word(out, 2).and_then(|w| usize::try_from(w).ok())?;
    let at = off.checked_add(96)?;
    out.get(at..at.checked_add(32)?)?.try_into().ok()
}

/// The rows a registry write's arguments name (controller call, owner auto-run 2026-11-19): the form's base row, then a KEM
/// key's addition (full or committed) and a PQZ key's (`pqz-pop` with its proof, `pqz-key` without), an `msig` structure's
/// `members` and its `pop` slots' signers. `acceptMembership` and `updateMsig` take their count and signers from the
/// registry's structure ([`keep_with`]).
pub(crate) fn shape_of(entry: &str, args: &Value) -> GasShape {
    shape_by(entry, args, write_kind(entry, args))
}

/// [`shape_of`] of a UA of kind `kind`: the row of a write that stores a signature of it beside a KEM key (a payment KEM
/// record, a registration's payment entries, a `setKemKey` above version 0) is its kind's, since a signature's length and
/// its check are; without the kind such a write has no row.
pub(super) fn shape_by(entry: &str, args: &Value, kind: Option<u16>) -> GasShape {
    let mut g = GasShape::default();
    let ua = |k: u64| format!("ua-{k:#06x}");
    let base = match entry {
        "register" | "cacheExpandedKey" => args.get("kind").and_then(Value::as_u64).map(ua),
        "registerWebAuthn" => Some(ua(0x0100)),
        "registerMsig" | "acceptMembership" | "updateMsig" => Some("msig".into()),
        "storePqzPop" => Some("pqz".into()),
        // version 0 fills a commit and carries no signature
        "setKemKey" => match args.get("version").and_then(Value::as_u64) {
            Some(0) => Some("kem".into()),
            _ => kind.map(|k| format!("kem-{k:#06x}")),
        },
        "setPaymentKemKey" => kind.map(|k| format!("payment-kem-{k:#06x}")),
        "setPaymentRequest" => args
            .get("family")
            .and_then(Value::as_u64)
            .map(|f| format!("payment-request-family{f}")),
        _ => None,
    };
    let Some(base) = base else { return g };
    g.rows.push((entry.into(), base));
    let set = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .is_some_and(|h| h.trim_start_matches("0x").bytes().any(|b| b != b'0'))
    };
    if let (true, Some(a)) = (entry.starts_with("register"), args.get("attrs")) {
        let kem = a
            .pointer("/kem/scheme")
            .and_then(Value::as_u64)
            .is_some_and(|k| k != 0);
        if kem || set(a.get("kemPkHash")) {
            g.rows.push(("register".into(), "kem".into()));
        }
        // what one payment KEM entry and two add to a registration (more has no row: no figure)
        let of = kind.map_or("unknown".into(), |k| format!("{k:#06x}"));
        match a
            .get("paymentKems")
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
        {
            0 => {}
            1 => g
                .rows
                .push(("register".into(), format!("payment-kem-one-{of}"))),
            2 => g
                .rows
                .push(("register".into(), format!("payment-kem-two-{of}"))),
            n => g
                .rows
                .push(("register".into(), format!("payment-kem-{n}-entries"))),
        }
        if a.get("pqzKey")
            .and_then(Value::as_str)
            .is_some_and(|k| k != "0x")
        {
            let pop = args
                .get("pqzPop")
                .and_then(Value::as_str)
                .is_some_and(|p| p != "0x");
            let kind = if pop { "pqz-pop" } else { "pqz-key" };
            g.rows.push(("register".into(), kind.into()));
        }
    }
    if entry == "registerMsig" {
        let members = args.pointer("/structure/members").and_then(Value::as_array);
        g.members = members.map_or(0, |m| m.len() as u64);
        let kind = |i: u64| {
            members?
                .get(usize::try_from(i).ok()?)?
                .get("kind")?
                .as_u64()
        };
        for slot in args
            .get("pop")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let k = slot.get("index").and_then(Value::as_u64).and_then(kind);
            // a slot whose kind cannot be read: a signer without a row (no figure)
            g.signers.push(
                k.and_then(|k| u16::try_from(k).ok())
                    .map_or(u16::MAX, slot_signer),
            );
        }
    }
    g
}

/// The gas table's figure of `shape` on `chain` for `len` bytes of calldata ([`crate::op::gas::registry_gas`]: the intrinsic
/// cost, the calldata, the margin on the data-dependent parts only); `None` without every row. A slot's verify row, and the
/// own check of a P-256 kind or of ML-DSA-87 in a base row, on the chain's verify path (review X-1).
pub(super) async fn step_figure(
    sdk: &Sdk,
    chain: &str,
    shape: &GasShape,
    len: usize,
) -> Result<Option<Figure>, SdkError> {
    let c = sdk.chain(chain)?;
    let (_, _, pool) = evm(sdk, chain)?;
    let mut kinds = shape.signers.clone();
    let own = |(_, kind): &(String, String)| crate::op::gas::twin_row(kind);
    kinds.extend(shape.rows.iter().filter_map(own));
    let precompiled =
        crate::line::precompiled(&pool, c.chain_profile.registry.as_deref(), &kinds).await;
    crate::op::gas::registry_gas(
        &c.chain_profile.gas,
        &c.chain_profile.gas_opt_in,
        &sdk.gas_tables,
        &shape.rows,
        shape.members,
        &shape.signers,
        &precompiled,
        len,
    )
}

/// What a registration step is held to (owner 2026-11-20, ARCH-POS-0033): its regular gas to the regular cap (`Limits::max_regular_gas`,
/// else the chain profile's per-transaction cap), its whole to 66 % of the block gas limit (`op::quote::block_share`; the
/// node's latest block, the read the quote does: `GasAboveBlockShare`) and to `Limits::max_gas` (`GasAboveTxCap`).
pub(super) struct Caps {
    tx: Option<u64>,
    share: u64,
    max: Option<u64>,
}

impl Caps {
    pub(super) async fn of(sdk: &Sdk, chain: &str, pool: &EvmPool) -> Result<Caps, SdkError> {
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let block = pool.block_gas().await.map_err(sim)?;
        Ok(Caps {
            tx: crate::op::quote::regular_cap(&sdk.limits, &chain_profile),
            share: crate::op::quote::block_share(block.limit),
            max: sdk.limits.max_gas,
        })
    }

    /// The step's refusal, `None` where it fits (a figure not known yet is not held).
    pub(super) fn refusal(&self, s: &StepGas) -> Option<SdkError> {
        if s.regular_gas.zip(self.tx).is_some_and(|(r, c)| r > c) {
            return Some(SdkError::GasAboveTxCap);
        }
        if s.gas.is_some_and(|g| g > self.share) {
            return Some(SdkError::GasAboveBlockShare);
        }
        s.gas
            .zip(self.max)
            .is_some_and(|(g, m)| g > m)
            .then_some(SdkError::GasAboveTxCap)
    }
}

/// A step's gas (owner 2026-11-20): the table's figure of `entry` with `args`, and with `estimate` the node's (`None` when the
/// estimate fails); the gas the larger, the regular bound the table's plus the estimate's excess over it (review B-1), else
/// the estimate, whole.
#[allow(clippy::too_many_arguments)]
async fn step(
    sdk: &Sdk,
    chain: &str,
    pool: &EvmPool,
    from: Address,
    registry: Address,
    entry: &str,
    args: &Value,
    estimate: bool,
) -> Result<Option<StepGas>, SdkError> {
    let cd = registry_call(entry, args)?;
    let table = step_figure(sdk, chain, &shape_of(entry, args), cd.len()).await?;
    let est = match estimate {
        false => None,
        true => match pool.simulate_from(from, registry, Bytes::from(cd)).await {
            Ok(g) => Some(g),
            Err(_) => return Ok(None),
        },
    };
    // the table's figure against the estimate (`Figure::with_estimate`, review B-1); without the table the estimate, whole
    let fig = match (table, est) {
        (Some(t), Some(e)) => Some(t.with_estimate(e)),
        (t, e) => t.or(e.map(|e| Figure::whole(e, GasSources::both(GasFrom::Estimate)))),
    };
    Ok(Some(StepGas {
        entry: entry.into(),
        gas: fig.as_ref().map(|f| f.gas),
        regular_gas: fig.map(|f| f.regular),
    }))
}

pub(super) fn flatten(prefix: &str, v: &Value, out: &mut Vec<ReviewField>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                flatten(&format!("{prefix}.{k}"), x, out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                flatten(&format!("{prefix}[{i}]"), x, out);
            }
        }
        Value::String(s) => out.push(field(prefix, s, s, Source::Signed)),
        other => {
            let s = other.to_string();
            out.push(field(prefix, &s, &s, Source::Signed));
        }
    }
}

/// The kind a registration's (or cache part's) named arguments carry: `kind`, else the entry's own.
fn write_kind(entry: &str, args: &Value) -> Option<u16> {
    match entry {
        "registerWebAuthn" => Some(0x0100),
        "registerBlsMulti" => Some(0x0121),
        _ => args
            .get("kind")
            .and_then(Value::as_u64)
            .and_then(|k| u16::try_from(k).ok()),
    }
}

/// The proof kept for `ua`'s registration on `chain` (`None`: dropped, its write landed).
async fn keep_pop(
    sdk: &Sdk,
    chain: &str,
    ua: &[u8; 32],
    pop: Option<&str>,
) -> Result<(), SdkError> {
    let k = super::review::kept_key(sdk, chain, ua)?;
    state::keep_registration(sdk, &k, |r| {
        r.pop = pop.map(str::to_owned);
        if pop.is_none() {
            r.proofs.clear();
        }
    })
    .await
}

/// One write kept in the table, its gas rows read from its arguments ([`shape_of`]).
pub(crate) async fn keep(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: [u8; 32],
    args: &Value,
    payer: &KeyRef,
    landed: Landed,
) -> Result<Arc<RegistryWrite>, SdkError> {
    let shape = shape_of(entry, args);
    keep_with(sdk, chain, entry, ua, args, payer, landed, shape, None).await
}

/// [`keep`] with its gas rows `shape` and, for a registration carrying its proof, the plan it was quoted in; its target the
/// generation of the bound registry's line it belongs to (`line::write_target`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn keep_with(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: [u8; 32],
    args: &Value,
    payer: &KeyRef,
    landed: Landed,
    shape: GasShape,
    registration: Option<RegistrationGas>,
) -> Result<Arc<RegistryWrite>, SdkError> {
    let (bound, pool) = crate::line::bound(sdk, chain)?;
    let registry =
        crate::line::write_target(&pool, bound, entry, ua, write_kind(entry, args)).await?;
    keep_at(
        sdk,
        chain,
        entry,
        ua,
        args,
        payer,
        landed,
        shape,
        registration,
        registry,
        None,
    )
}

/// [`keep_with`] of a write that carries a signature at each of `at`: none leaves the device before its send is confirmed.
#[allow(clippy::too_many_arguments)]
pub(super) async fn keep_signed(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: [u8; 32],
    args: &Value,
    payer: &KeyRef,
    landed: Landed,
    (shape, at): (GasShape, super::review::Blanks),
) -> Result<Arc<RegistryWrite>, SdkError> {
    let (bound, pool) = crate::line::bound(sdk, chain)?;
    let to = crate::line::write_target(&pool, bound, entry, ua, write_kind(entry, args)).await?;
    let held = Some((at, false));
    keep_at(
        sdk, chain, entry, ua, args, payer, landed, shape, None, to, held,
    )
}

/// The rows every registry write's review starts with.
pub(super) fn head_fields(entry: &str, ua: &[u8; 32], to: Address) -> Vec<ReviewField> {
    let (u, t) = (hex(ua), format!("{to:#x}"));
    vec![
        field("entry", entry, entry, Source::Derived),
        field("ua", &u, &u, Source::Derived),
        field("registry", &t, &t, Source::Derived),
    ]
}

/// [`keep_with`] at the target `to` read before: nothing read here.
#[allow(clippy::too_many_arguments)]
pub(super) fn keep_at(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: [u8; 32],
    args: &Value,
    payer: &KeyRef,
    landed: Landed,
    shape: GasShape,
    registration: Option<RegistrationGas>,
    to: Address,
    held: Option<(super::review::Blanks, bool)>,
) -> Result<Arc<RegistryWrite>, SdkError> {
    let calldata = registry_call(entry, args)?;
    let mut review = head_fields(entry, &ua, to);
    flatten("args", args, &mut review);
    let w = Arc::new(RegistryWrite {
        id: crate::vault::uuid4()?,
        chain: chain.into(),
        entry: entry.into(),
        ua,
        review,
        payer: payer.clone(),
        calldata,
        landed,
        shape,
        registration,
        to,
        held: held.map(|(at, reviewed)| Held {
            args: args.clone(),
            at,
            reviewed,
        }),
    });
    let mut t = sdk
        .registry_writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // review A2-9: a write no caller holds any more is gone (the table never grows with writes prepared and dropped)
    t.retain(|_, x| x.strong_count() > 0);
    t.insert(w.id.clone(), Arc::downgrade(&w));
    drop(t);
    Ok(w)
}

/// The parts of `pk`'s expanded key the registry misses, each with its `cacheExpandedKey` arguments: an ML-DSA key on a
/// registry that caches it (no precompile: `cacheExpandedKey` of part 0 simulates; with a precompile it reverts
/// `UAKeyCache`), before the registration (CTR-UA-0023 MD-3). Empty for any other key.
pub(super) async fn missing_cache(
    pool: &EvmPool,
    registry: Address,
    from: Address,
    kind: u16,
    pk: &[u8],
    ua: &[u8; 32],
) -> Result<Vec<(u64, Value)>, SdkError> {
    let parts = scaas_ua::mldsa_cache::parts(kind);
    let mut out = vec![];
    if parts == 0 {
        return Ok(out);
    }
    let probe = scaas_ua::mldsa_cache::part_call(kind, pk, 0).map_err(|_| SdkError::Argument)?;
    if pool
        .simulate_from(from, registry, Bytes::from(probe))
        .await
        .is_ok()
    {
        for p in 0..parts {
            if !read_record(pool, registry, Landed::Cached(p), ua).await? {
                out.push((p, json!({"kind": kind, "pk": hex(pk), "part": p})));
            }
        }
    }
    Ok(out)
}

/// The writes of a registration with its arguments `args` (named fields, `entry` among them, as `scaas-ua`'s
/// `registration_args_json` gives them) and `kem_fill` (the `setKemKey` of a hash-committed KEM key): skipped when `ua` is
/// registered already (its KEM fill added when the commit is unfilled, its `storePqzPop` when a split's second part never
/// landed); in two steps when it carries a `pqzPop` and does not fit one transaction (module doc). `GasAboveTxCap`,
/// `GasAboveBlockShare`: a step that alone does not fit.
pub(crate) async fn writes(
    sdk: &Arc<Sdk>,
    chain: &str,
    payer: &KeyRef,
    ua: [u8; 32],
    args: &Value,
    kem_fill: Option<&Value>,
) -> Result<Vec<Arc<RegistryWrite>>, SdkError> {
    writes_by(sdk, chain, payer, ua, args, kem_fill, None).await
}

/// [`writes`]; `signed`: the gas rows and the signatures' places of a registration without a proof whose signatures stay on
/// the device until its send is confirmed ([`keep_signed`]).
pub(super) async fn writes_by(
    sdk: &Arc<Sdk>,
    chain: &str,
    payer: &KeyRef,
    ua: [u8; 32],
    args: &Value,
    kem_fill: Option<&Value>,
    signed: Option<(GasShape, super::review::Blanks)>,
) -> Result<Vec<Arc<RegistryWrite>>, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    // a kind the chain profile disables (owner 2026-11-22): the key's kind, a PQZ key attachment, before anything is signed
    if let Some(k) = args
        .get("kind")
        .and_then(Value::as_u64)
        .and_then(|k| u16::try_from(k).ok())
    {
        crate::op::ua_kind_enabled(&chain_profile, k)?;
    }
    if let Some(k) = args
        .pointer("/attrs/pqzKey")
        .and_then(Value::as_str)
        .filter(|k| *k != "0x")
    {
        crate::op::kind_enabled(&chain_profile, "pqz")?;
        // another UA's key: neither step is made, the split's first would leave this UA a key it can never prove
        crate::line::pqz_key_free(sdk, chain, ua, &unhex(k)?).await?;
    }
    let registry = registry_of(sdk, chain)?;
    let entry = args
        .get("entry")
        .and_then(Value::as_str)
        .ok_or(SdkError::Argument)?
        .to_string();
    let from = payer_address(sdk, payer)?;
    let mut out = Vec::new();
    let registered = read_record(&pool, registry, Landed::Registered, &ua).await?;
    if !registered {
        // the parts of an ML-DSA key's cache not stored yet, before the registration
        let mut cache_pending = false;
        if entry == "register" {
            let kind = args
                .get("kind")
                .and_then(Value::as_u64)
                .and_then(|k| u16::try_from(k).ok())
                .ok_or(SdkError::Argument)?;
            let pk = unhex(
                args.get("keyData")
                    .and_then(Value::as_str)
                    .ok_or(SdkError::Argument)?,
            )?;
            for (p, a) in missing_cache(&pool, registry, from, kind, &pk, &ua).await? {
                let l = Landed::Cached(p);
                out.push(keep(sdk, chain, "cacheExpandedKey", ua, &a, payer, l).await?);
                cache_pending = true;
            }
        }
        let pqz_pop = args.get("pqzPop").and_then(Value::as_str).unwrap_or("0x");
        // owner 2026-11-20: the one transaction first; with the cache pending it cannot be estimated yet
        // (`UAKeyNotCached`): two steps, each quoted after the one before it landed
        let caps = Caps::of(sdk, chain, &pool).await?;
        let one = match pqz_pop != "0x" && !cache_pending {
            true => step(sdk, chain, &pool, from, registry, &entry, args, true).await?,
            false => None,
        };
        if pqz_pop == "0x" {
            let l = Landed::Registered;
            out.push(match signed {
                Some(s) => keep_signed(sdk, chain, &entry, ua, args, payer, l, s).await?,
                None => keep(sdk, chain, &entry, ua, args, payer, l).await?,
            });
        } else if let Some(s) = one.filter(|s| caps.refusal(s).is_none()) {
            let plan = RegistrationGas {
                transactions: 1,
                total_gas: s.gas,
                steps: vec![s],
            };
            let shape = shape_of(&entry, args);
            out.push(
                keep_with(
                    sdk,
                    chain,
                    &entry,
                    ua,
                    args,
                    payer,
                    Landed::Registered,
                    shape,
                    Some(plan),
                )
                .await?,
            );
        } else {
            let mut first = args.clone();
            first
                .as_object_mut()
                .ok_or(SdkError::Argument)?
                .insert("pqzPop".into(), json!("0x"));
            let store = json!({"ua": hex(&ua), "version": 0, "pqzPop": pqz_pop});
            // a first step the node cannot estimate (it reverts) is not sent
            let s1 = step(
                sdk,
                chain,
                &pool,
                from,
                registry,
                &entry,
                &first,
                !cache_pending,
            )
            .await?
            .ok_or(SdkError::GasAboveTxCap)?;
            let s2 = step(
                sdk,
                chain,
                &pool,
                from,
                registry,
                "storePqzPop",
                &store,
                false,
            )
            .await?
            .ok_or(SdkError::Internal)?;
            if let Some(e) = caps.refusal(&s1).or_else(|| caps.refusal(&s2)) {
                return Err(e);
            }
            let plan = RegistrationGas {
                transactions: 2,
                total_gas: s1.gas.zip(s2.gas).map(|(a, b)| a.saturating_add(b)),
                steps: vec![s1, s2],
            };
            let shape = shape_of(&entry, &first);
            out.push(
                keep_with(
                    sdk,
                    chain,
                    &entry,
                    ua,
                    &first,
                    payer,
                    Landed::Registered,
                    shape,
                    Some(plan.clone()),
                )
                .await?,
            );
            let shape = shape_of("storePqzPop", &store);
            out.push(
                keep_with(
                    sdk,
                    chain,
                    "storePqzPop",
                    ua,
                    &store,
                    payer,
                    Landed::PqzPop(0),
                    shape,
                    Some(plan),
                )
                .await?,
            );
            // the second part's proof outlives this process (M1)
            keep_pop(sdk, chain, &ua, Some(pqz_pop)).await?;
        }
    }
    // F22, M1 (reviews 2026-11-20): a split whose first part landed and whose `storePqzPop` did not (the app closed between
    // the two parts, a lost handle, a failed submit): the second part again, with the proof the registration committed to
    // (`pqzKeyAt(ua, 0).pqzPopHash`): the one kept at the split, or this call's when it hashes the same (a sponsor's blob);
    // a proof proved again hashes otherwise (hedged), so none matching is `RegistrationPopInvalid`
    let pqz_pop = args.get("pqzPop").and_then(Value::as_str).unwrap_or("0x");
    let uah = hex(&ua);
    if registered && pqz_pop != "0x" {
        if read_record(&pool, registry, Landed::PqzPop(0), &ua).await? {
            keep_pop(sdk, chain, &ua, None).await?;
        } else {
            let want = pqz_pop_hash(&pool, registry, &ua).await?;
            let kept = state::kept_registration(sdk, &super::review::kept_key(sdk, chain, &ua)?)
                .await?
                .pop;
            let pop = [Some(pqz_pop.to_string()), kept]
                .into_iter()
                .flatten()
                .find(|p| unhex(p).is_ok_and(|b| scaas_ua::keccak256(&b) == want))
                .ok_or(SdkError::RegistrationPopInvalid)?;
            let store = json!({"ua": uah, "version": 0, "pqzPop": pop});
            let to = crate::line::write_target(&pool, registry, "storePqzPop", ua, None).await?;
            // the second of two steps (owner 2026-11-20), held as at the split: estimated now the registration landed (the
            // table's alone where the node cannot)
            let est = step(sdk, chain, &pool, from, to, "storePqzPop", &store, true).await?;
            let s2 = match est {
                Some(s) => s,
                None => step(sdk, chain, &pool, from, to, "storePqzPop", &store, false)
                    .await?
                    .ok_or(SdkError::Internal)?,
            };
            if let Some(e) = Caps::of(sdk, chain, &pool).await?.refusal(&s2) {
                return Err(e);
            }
            let plan = RegistrationGas {
                transactions: 2,
                total_gas: s2.gas,
                steps: vec![s2],
            };
            let shape = shape_of("storePqzPop", &store);
            out.push(
                keep_with(
                    sdk,
                    chain,
                    "storePqzPop",
                    ua,
                    &store,
                    payer,
                    Landed::PqzPop(0),
                    shape,
                    Some(plan),
                )
                .await?,
            );
        }
    }
    if let Some(fill) = kem_fill {
        let filled = registered && read_record(&pool, registry, Landed::Kem(0), &ua).await?;
        if !filled {
            out.push(keep(sdk, chain, "setKemKey", ua, fill, payer, Landed::Kem(0)).await?);
        }
    }
    Ok(out)
}

/// `submit_registry_write`'s re-check of what it takes: one of this SDK's writes (`PreparedUnknown`).
fn known(sdk: &Sdk, w: &Arc<RegistryWrite>) -> Result<(), SdkError> {
    match sdk
        .registry_writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&w.id)
    {
        Some(x) if std::ptr::eq(x.as_ptr(), Arc::as_ptr(w)) => Ok(()),
        _ => Err(SdkError::PreparedUnknown),
    }
}

/// Takes `w` out of the table (one submit: a second, concurrent or later, is `PreparedUnknown`).
fn take(sdk: &Sdk, w: &Arc<RegistryWrite>) -> Result<(), SdkError> {
    let mut t = sdk
        .registry_writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match t.get(&w.id) {
        Some(x) if std::ptr::eq(x.as_ptr(), Arc::as_ptr(w)) => {
            t.remove(&w.id);
            Ok(())
        }
        _ => Err(SdkError::PreparedUnknown),
    }
}

/// A seed key's registration by `scaas-ua` (`registration_args_json`; the PoP by `sign_ua` under `pop` v2, the Zether UA's by
/// its facade): the UA and `{args, kemFill, …}`.
pub(crate) fn build(
    sdk: &Sdk,
    key_ref: &KeyRef,
    attrs: RegisterAttrs,
) -> Result<([u8; 32], Value), SdkError> {
    let (mut pqz_key, mut pqz_pop) = (vec![], vec![]);
    let (kind, key_data, ua, pop, kem_pk) = match key(sdk, key_ref)? {
        Key::Ua(_, k) => {
            let ua = k.ua().ok_or(SdkError::Argument)?;
            let kem_pk = if attrs.kem {
                k.kem_key(0)?.kem_pk()
            } else {
                vec![]
            };
            if attrs.pqz_key {
                // a kind that holds no PQZ key is refused before anything is proved
                if !scaas_ua::is_pqz_holder(k.kind()) {
                    return Err(SdkError::Argument);
                }
                (pqz_key, pqz_pop) = pqz_attr(sdk, key_ref, k.kind(), &ua, &kem_pk)?;
            }
            let hp = scaas_ua::holder_pop_message(
                k.kind(),
                &ua,
                &k.key_data(),
                Some(&pqz_key),
                Some(&pqz_pop),
                None,
                Some(&kem_pk),
            )
            .map_err(|_| SdkError::Argument)?;
            let pop = k.sign_ua(
                &scaas_ua::ua_portable::pop_v2_tag(),
                &hp.registration_digest,
            )?;
            (k.kind(), k.key_data(), ua, pop, kem_pk)
        }
        #[cfg(feature = "zether")]
        Key::Zether(_, z) => {
            if attrs.kem || attrs.pqz_key {
                return Err(SdkError::Argument); // a Zether UA holds no KEM key
            }
            let (y, pop) = z.pop()?;
            (crate::confidential::ZETHER_KIND, y, z.ua(), pop, vec![])
        }
        Key::Native(..) | Key::External(..) => return Err(SdkError::Argument),
    };
    Ok((
        ua,
        args_of(
            kind,
            &key_data,
            &pqz_key,
            &pqz_pop,
            &kem_pk,
            &hex(&pop),
            &[],
        )?,
    ))
}

/// `scaas-ua`'s registration of these parts (`registration_args_json`): `{args, kemFill, …}`.
pub(super) fn args_of(
    kind: u16,
    key_data: &[u8],
    pqz_key: &[u8],
    pqz_pop: &[u8],
    kem_pk: &[u8],
    pop: &str,
    payment_kems: &[Value],
) -> Result<Value, SdkError> {
    let pop_hash = match pqz_pop.is_empty() {
        true => "0x".to_string(),
        false => hex(&scaas_ua::keccak256(pqz_pop)),
    };
    let input = json!({
        "kind": kind, "keyData": hex(key_data), "pqzKey": hex(pqz_key), "pqzPopHash": pop_hash, "pqzPop": hex(pqz_pop),
        "kemPk": hex(kem_pk), "pop": pop, "paymentKems": payment_kems,
    });
    serde_json::from_str(
        &scaas_ua::json::registration_args_json(&input.to_string())
            .map_err(|_| SdkError::Argument)?,
    )
    .map_err(|_| SdkError::Internal)
}

/// [`build`] for every key a registration takes (owner 2026-11-19, T2): a stored key row (a passkey's `registerWebAuthn`, a
/// secure element's `p256` `register`) signs its PoP through the `Authenticator` (`external::answer`, then `scaas-ua`'s
/// `ua_sig` over an `ExternalKey` returning that answer, which `scaas-ua` verifies); neither holds a KEM or PQZ key
/// (`Argument`).
pub(crate) async fn build_key(
    sdk: &Sdk,
    key_ref: &KeyRef,
    attrs: RegisterAttrs,
) -> Result<([u8; 32], Value), SdkError> {
    if !matches!(key_ref, KeyRef::Key { .. }) {
        return build(sdk, key_ref, attrs);
    }
    if attrs.kem || attrs.pqz_key {
        return Err(SdkError::Argument);
    }
    let Key::External(row, _) = crate::op::key_opened(sdk, key_ref).await? else {
        return Err(SdkError::Internal);
    };
    let hp = scaas_ua::holder_pop_message(row.kind, &row.ua, &row.key_data, None, None, None, None)
        .map_err(|_| SdkError::Argument)?;
    let tag = scaas_ua::ua_portable::pop_v2_tag();
    let answer = crate::op::external::answer(sdk, &row, &tag, &hp.registration_digest).await?;
    let device = scaas_ua::wallet::ExternalKey::new(row.key_ref(), move |_| Ok(answer.clone()));
    let pop = scaas_ua::wallet::ua_sig(&device, None, &tag, &hp.registration_digest)?.signature;
    Ok((
        row.ua,
        args_of(row.kind, &row.key_data, &[], &[], &[], &hex(&pop), &[])?,
    ))
}

/// The PQZ key a seed's UA key registers (`Wallet::pqz_key`, version 0), unproved.
#[cfg(feature = "pqz")]
pub(super) fn pqz_public(sdk: &Sdk, key_ref: &KeyRef) -> Result<Vec<u8>, SdkError> {
    let KeyRef::Ua {
        seed,
        account,
        index,
        ..
    } = key_ref
    else {
        return Err(SdkError::Argument);
    };
    Ok(sdk.open_seed(seed)?.wallet.pqz_key(*account, *index)?.pk())
}

#[cfg(not(feature = "pqz"))]
pub(super) fn pqz_public(_: &Sdk, _: &KeyRef) -> Result<Vec<u8>, SdkError> {
    Err(SdkError::FeatureMissing)
}

/// The PQZ key attribute of a seed's UA key (spec §7): the PQZ key of the same wallet account and index
/// (`Wallet::pqz_key`, version 0) and its `R_REG` proof by `scaas-ua`'s `proveRegister` over `pqz_reg_message(kind, ua, pk,
/// kem)`, under this build's PQZL `proofSystemId` (`pqz_set`, the set the build carries; the registry's PoP verifier takes
/// PQZL). `(pqzKey, pqzPop)`. `FeatureMissing` without feature `pqz`.
#[cfg(feature = "pqz")]
fn pqz_attr(
    sdk: &Sdk,
    key_ref: &KeyRef,
    kind: u16,
    ua: &[u8; 32],
    kem_pk: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    let KeyRef::Ua {
        seed,
        account,
        index,
        ..
    } = key_ref
    else {
        return Err(SdkError::Argument);
    };
    let pk = sdk.open_seed(seed)?.wallet.pqz_key(*account, *index)?;
    let mut req = serde_json::Map::new();
    req.insert(
        "proofSystemId".into(),
        json!(hex(&scaas_ua::facade::pqz::pqz_set().pqzl_id)),
    );
    req.insert("kind".into(), json!(kind));
    req.insert("ua".into(), json!(hex(ua)));
    if !kem_pk.is_empty() {
        req.insert("kemPk".into(), json!(hex(kem_pk)));
    }
    let req = Value::Object(req);
    let a: Value = serde_json::from_str(&pk.call("proveRegister", req.to_string().as_bytes())?)
        .map_err(|_| SdkError::Internal)?;
    let proof = unhex(
        a.get("proof")
            .and_then(Value::as_str)
            .ok_or(SdkError::Internal)?,
    )?;
    Ok((pk.pk(), proof))
}

#[cfg(not(feature = "pqz"))]
fn pqz_attr(
    _: &Sdk,
    _: &KeyRef,
    _: u16,
    _: &[u8; 32],
    _: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    Err(SdkError::FeatureMissing)
}

impl Account {
    /// The quote of `write` by its payer (spec §13.3): its gas (controller call, owner auto-run 2026-11-19: where the gas table
    /// has the write's rows, the gas limit max(the estimate of its calldata, the table's) and the regular bound the table's
    /// plus the estimate's excess over it, review B-1;
    /// else the estimate, whole), the chain's and the SDK's caps (a registration step also 66 % of the block gas limit, owner
    /// 2026-11-20, 2026-12-02), the payer's nonce. Quote a later step only after the one before it landed (its estimate
    /// reverts before).
    /// `PreparedUnknown`, `GasAboveTxCap`, `GasAboveBlockShare`, `GasCountUnknown` (an `msig` above the counts measured),
    /// `FeeAboveCap`.
    pub async fn quote_registry_write(
        &self,
        write: Arc<RegistryWrite>,
    ) -> Result<Option<SubmitQuote>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                known(&sdk, &write)?;
                let registry = write.to;
                let (chain_profile, _, pool) = evm(&sdk, &write.chain)?;
                let from = payer_address(&sdk, &write.payer)?;
                let held = write.held.as_ref();
                let reviewed = held.is_some_and(|h| h.reviewed);
                // stored meanwhile is landed (CLI-SDK-0030's Change of 2026-12-13), by the read that ends a sent write: no
                // transaction
                let stored = matches!(write.landed, Landed::Cached(_) | Landed::PqzPop(_));
                if reviewed
                    && stored
                    && crate::op::follow::record_landed(
                        &pool,
                        &chain_profile,
                        registry,
                        write.landed,
                        write.ua,
                    )
                    .await?
                {
                    return Ok(None);
                }
                // a placeholder is of one request alone
                let call = || match held {
                    Some(h) => super::review::unsigned_call(&write.entry, &h.args, &h.at),
                    None => Ok(None),
                };
                let len = write.calldata.len();
                let table = step_figure(&sdk, &write.chain, &write.shape, len).await?;
                let (fig, data) = match call()? {
                    // a write that carries a signature: the unsigned call only checks for a refusal, the figure is the table's
                    Some(data) => {
                        super::review::refusal_check(
                            &sdk,
                            &write.chain,
                            &write.entry,
                            &write.ua,
                            registry,
                            &data,
                        )
                        .await?;
                        let next = call()?.ok_or(SdkError::Internal)?;
                        (table.ok_or(SdkError::GasUnquoted)?, Bytes::from(next))
                    }
                    None => {
                        let data = Bytes::from(write.calldata.clone());
                        let est = pool
                            .simulate_from(from, registry, data.clone())
                            .await
                            .map_err(sim)?;
                        let fig = match table {
                            Some(t) => t.with_estimate(est),
                            None => Figure::whole(est, GasSources::both(GasFrom::Estimate)),
                        };
                        (fig, data)
                    }
                };
                if write.registration.is_some() || reviewed {
                    let s = StepGas {
                        entry: write.entry.clone(),
                        gas: Some(fig.gas),
                        regular_gas: Some(fig.regular),
                    };
                    if let Some(e) = Caps::of(&sdk, &write.chain, &pool).await?.refusal(&s) {
                        return Err(e);
                    }
                }
                crate::op::quote::registry_relay(
                    &sdk,
                    &write.chain,
                    &write.payer,
                    registry,
                    data,
                    fig,
                    held.is_some(),
                )
                .await
                .map(Some)
            })
            .await
    }

    /// Signs the payer's transaction carrying exactly `write`, writes the operation's row, returns its id; the send runs on
    /// and reports as `Event::OpState`; `Op::state` follows it to `Landed` by the record. `PreparedUnknown` (a write not of
    /// this SDK, or submitted already), `Argument` (a quote of another payer), `FeeAboveCap`; the quote held to the caps as
    /// its quote held it: `GasAboveTxCap`, and a registration's `GasAboveBlockShare` (reviews B-5, R2-B-4); a failed signing of
    /// the payer's transaction (`WalletLocked`, …) leaves the write in the table, submittable again.
    pub async fn submit_registry_write(
        &self,
        write: Arc<RegistryWrite>,
        quote: SubmitQuote,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                known(&sdk, &write)?;
                let fee = quote
                    .max_fee_per_gas
                    .parse::<u128>()
                    .map_err(|_| SdkError::Argument)?;
                check_caps(&sdk, quote.gas_limit, fee)?;
                if !matches!(&quote.path, SubmitPath::SelfRelay { payer } if *payer == write.payer)
                {
                    return Err(SdkError::Argument);
                }
                let (chain_profile, chain_id, pool) = evm(&sdk, &write.chain)?;
                // review B-5: the quote handed back held to the gas caps as its quote held it (ARCH-POS-0033)
                let block = pool.block_gas().await.map_err(sim)?;
                crate::op::quote::above_caps(
                    &sdk.limits,
                    &chain_profile,
                    quote.regular_gas,
                    quote.gas_limit,
                    quote.gas_limit,
                    block.limit,
                )?;
                // review R2-B-4: a registration's quote handed back held to the block share too, as its quote held it
                // (owner 2026-11-20)
                let handed_back = StepGas {
                    entry: write.entry.clone(),
                    gas: Some(quote.gas_limit),
                    regular_gas: Some(quote.regular_gas),
                };
                if write.registration.is_some() || write.held.as_ref().is_some_and(|h| h.reviewed) {
                    if let Some(e) = Caps::of(&sdk, &write.chain, &pool)
                        .await?
                        .refusal(&handed_back)
                    {
                        return Err(e);
                    }
                }
                let registry = write.to;
                // the cost as its quote held it, the L1 data fee among it
                crate::op::quote::cost_with_l1(
                    &sdk,
                    &write.chain,
                    &quote,
                    registry,
                    U256::ZERO,
                    &write.calldata,
                    write.held.is_some(),
                )
                .await?;
                let from_block = crate::op::final_number(&pool, &chain_profile).await?;
                // one submit of a write: taken out of the table before it is signed, put back when the signing fails (owner
                // 2026-11-19, R4: as `Op::submit`)
                take(&sdk, &write)?;
                let (raw, id, taken) = match sign_tx(
                    &sdk,
                    chain_id,
                    &quote,
                    registry.into_array(),
                    U256::ZERO,
                    write.calldata.clone(),
                ) {
                    Ok(x) => x,
                    Err(e) => {
                        sdk.registry_writes
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .entry(write.id.clone())
                            .or_insert_with(|| Arc::downgrade(&write));
                        return Err(e);
                    }
                };
                let row = Row {
                    refusal: None,
                    raised: None,
                    op: crate::vault::uuid4()?,
                    chain: write.chain.clone(),
                    entry: write.entry.clone(),
                    name: write.entry.clone(),
                    kind: "registry".into(),
                    contract: format!("{registry:#x}"),
                    from: hex(&write.ua),
                    batch: write.landed.name(),
                    nonce: String::new(),
                    valid_until: u64::MAX,
                    digest: id.clone(),
                    op_json: Value::Null,
                    calldata: hex(&write.calldata),
                    raw: Some(hex(&raw)),
                    tx_id: Some(id),
                    tx_nonce: Some(quote.tx_nonce),
                    path: "self".into(),
                    payer: Some(format!("{:#x}", payer_address(&sdk, &write.payer)?)),
                    members: None,
                    slots: vec![],
                    sum: None,
                    check: Default::default(),
                    variants: vec![],
                    from_block,
                    state: "signed".into(),
                    detail: "Signed".into(),
                    landed: None,
                    imported: false,
                    attempt: None,
                    payment: None,
                    reference: None,
                    read_at: None,
                    tried: None,
                    hidden: None,
                    relayer_bound: false,
                    gas_limit: Some(quote.gas_limit),
                    signer_kind: None,
                    unsigned_len: None,
                    ended_at: None,
                    fact: None,
                    verdict: None,
                    door: None,
                    posted: vec![],
                    pool: None,
                    pqz_pool: None,
                    basis: None,
                    message: Value::Null,
                    extra: Value::Null,
                };
                state::put(&sdk, &row).await?;
                taken.keep();
                #[cfg(any(feature = "zether-anon", feature = "pqz"))]
                if let Some(h) = &write.held {
                    crate::confidential::receive::publishes_first(
                        &sdk,
                        &write.entry,
                        write.ua,
                        &h.args,
                    )
                    .await;
                }
                let (s2, op) = (sdk.clone(), row.op.clone());
                detach(&sdk, async move { send(&s2, row).await });
                Ok(op)
            })
            .await
    }

    /// The registration of `ua` (`0x` + 64 hex) on `chain` as the registry holds it now.
    pub async fn registration_of(
        &self,
        chain: String,
        ua: String,
    ) -> Result<RegistrationState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let ua: [u8; 32] = unhex(&ua)?.try_into().map_err(|_| SdkError::Argument)?;
                // F2 (A2-2): one read of the line; the record at its holder, the PQZ attachment at its home (CTR-UA-0071)
                let (r, _) = crate::line::read_line(
                    &sdk,
                    &chain,
                    scaas_rpc::pool::BlockChoice::Latest,
                    scaas_rpc::Purpose::Plain,
                    |pool, at, line| async move {
                        let bad = || crate::line::malformed(&at, "a registration view");
                        let Some((h, _, home)) = line.holder_of(&pool, &at, ua).await? else {
                            return Ok(None);
                        };
                        let p = home.unwrap_or(h);
                        let reg = pool
                            .call_at(
                                &at,
                                h,
                                Bytes::from(
                                    [selector("registrationOf(bytes32)"), ua.to_vec()].concat(),
                                ),
                            )
                            .await?;
                        let kem = pool
                            .call_at(&at, h, record_call(Landed::Kem(0), &ua))
                            .await?;
                        let pop = pool
                            .call_at(&at, p, record_call(Landed::PqzPop(0), &ua))
                            .await?;
                        let key = pool
                            .call_at(
                                &at,
                                p,
                                Bytes::from(
                                    [
                                        selector("pqzKeyAt(bytes32,uint64)"),
                                        ua.to_vec(),
                                        word_u64(0).to_vec(),
                                    ]
                                    .concat(),
                                ),
                            )
                            .await?;
                        Ok(Some((
                            kem_hash_of(&reg).ok_or_else(bad)?,
                            record_holds(Landed::Kem(0), &kem).ok_or_else(bad)?,
                            record_holds(Landed::PqzPop(0), &pop).ok_or_else(bad)?,
                            proven_of(&key).ok_or_else(bad)?,
                        )))
                    },
                )
                .await?;
                let Some((kem_pk_hash, kem_stored, pqz_pop_stored, pqz_proven)) = r else {
                    return Ok(RegistrationState {
                        kem_pk_hash: hex(&[0; 32]),
                        ..Default::default()
                    });
                };
                Ok(RegistrationState {
                    registered: true,
                    kem_pk_hash: hex(&kem_pk_hash),
                    kem_stored,
                    pqz_pop_stored,
                    pqz_proven,
                })
            })
            .await
    }

    /// The KEM repair (CTR-UA-0007, `scaas-ua` `kem_repair`): after a registration in the hash-commit form, or one landed by
    /// someone else in that form, the `setKemKey(ua, 0, kem, UASig())` that stores `key`'s KEM key (version 0) when the commit
    /// is unfilled; `None` when nothing is to repair (no commit, or filled). `WalletLocked`; `Argument` as `prepare_register`.
    pub async fn prepare_kem_repair(
        &self,
        key: KeyRef,
        chain: String,
        payer: KeyRef,
    ) -> Result<Option<Arc<RegistryWrite>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let Key::Ua(_, k) = crate::op::key(&sdk, &key)? else {
                    return Err(SdkError::Argument);
                };
                let ua = k.ua().ok_or(SdkError::Argument)?;
                let kem_pk = k.kem_key(0)?.kem_pk();
                let (_, _, pool) = evm(&sdk, &chain)?;
                let registry = registry_of(&sdk, &chain)?;
                if !read_record(&pool, registry, Landed::Registered, &ua).await? {
                    return Ok(None);
                }
                let Some(args) = kem_fill(&pool, registry, &ua, &kem_pk).await? else {
                    return Ok(None);
                };
                Ok(Some(
                    keep(&sdk, &chain, "setKemKey", ua, &args, &payer, Landed::Kem(0)).await?,
                ))
            })
            .await
    }
}

/// The `setKemKey(ua, 0, kem, UASig())` a registered `ua` misses (`scaas-ua` `kem_repair`): its KEM key committed by hash and
/// not stored; `None`: no commit, or filled.
pub(super) async fn kem_fill(
    pool: &EvmPool,
    registry: Address,
    ua: &[u8; 32],
    kem_pk: &[u8],
) -> Result<Option<Value>, SdkError> {
    let hash = kem_pk_hash(pool, registry, ua).await?;
    let stored = if read_record(pool, registry, Landed::Kem(0), ua).await? {
        // any non-empty stored key: `kem_repair` only asks whether one is stored
        scaas_ua::ua_portable::KemKey {
            scheme: 1,
            ..Default::default()
        }
    } else {
        scaas_ua::ua_portable::KemKey::default()
    };
    let fix = scaas_ua::ua_portable::kem_repair(ua, &hash, &stored, kem_pk)
        .map_err(|_| SdkError::Argument)?;
    // the fill carries no signature: the PoP signed the same `UAKemRecord` (CTR-UA-0007)
    Ok(fix.map(|fix| {
        json!({
            "ua": hex(&fix.ua), "version": fix.version,
            "kem": {"scheme": fix.kem.scheme, "mlkemEk": hex(&fix.kem.mlkem_ek), "x25519": hex(&fix.kem.x25519)},
            "sig": {"keyData": "0x", "signature": "0x", "members": []},
        })
    }))
}

/// `setKemKey(ua, version, kem, sig)` of the UA key `k` at KEM key version `version` ≥ 1 (KEM key rotation, owner
/// 2026-11-22): the key `k.kem_key(version)` derives, `sig` its signature over `uaMessage(kind, PURPOSE_KEM,
/// kemRecordDigest(ua, version, kemPk))` (no key data, no members: the registry's `setKemKey` check, `scaas-ua`
/// `check_kem_record`, which runs here before anything is returned). Version 0 (`register`'s key) or a kind that holds no KEM
/// key: `Argument`.
pub(crate) fn set_kem_key_args(
    k: &scaas_ua::wallet::UaKey,
    version: u64,
) -> Result<Value, SdkError> {
    use scaas_ua::wallet::Signer;
    let scaas_ua::wallet::KeyRef::Ua { kind, key_data } = k.key_ref() else {
        return Err(SdkError::Argument);
    };
    let ua = k.ua().ok_or(SdkError::Argument)?;
    if version == 0 || !scaas_ua::ua_portable::is_kem_holder(kind) {
        return Err(SdkError::Argument);
    }
    let kem_pk = k.kem_key(version)?.kem_pk();
    let digest = scaas_ua::ua_portable::kem_record_digest(&ua, version, &kem_pk)
        .map_err(|_| SdkError::Argument)?;
    let tag = scaas_ua::purpose_tag("kem").map_err(|_| SdkError::Argument)?;
    let sig = k.sign_ua(&tag, &digest)?;
    // the registry's own check of the record, here first: nothing is returned that `setKemKey` would refuse
    let none = |_: [u8; 32]| None;
    scaas_ua::ua_portable::check_kem_record(kind, &key_data, &ua, version, &kem_pk, &sig, &none)
        .map_err(|_| SdkError::Argument)?;
    let (Some(ek), Some(x)) = (kem_pk.get(1..1 + 1568), kem_pk.get(1 + 1568..)) else {
        return Err(SdkError::Argument);
    };
    Ok(json!({
        "ua": hex(&ua), "version": version,
        "kem": {"scheme": 1, "mlkemEk": hex(ek), "x25519": hex(x)},
        "sig": {"keyData": "0x", "signature": hex(&sig), "members": []},
    }))
}

impl Account {
    /// KEM key rotation (owner 2026-11-22): the `setKemKey(ua, version, kem, sig)` that stores `key`'s KEM key of version
    /// `version` ≥ 1 ([`set_kem_key_args`]), quoted and landed by its record (`kemKeyAt(ua, version)` non-empty) as every
    /// registry write; `None` when that version is already stored. An unregistered UA: `Argument` (the registry refuses it).
    /// No PqVault name: any app core wraps to the new version once it lands (`kemKeyOf` follows the highest).
    pub async fn prepare_set_kem_key(
        &self,
        key: KeyRef,
        chain: String,
        version: u64,
        payer: KeyRef,
    ) -> Result<Option<Arc<RegistryWrite>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let Key::Ua(_, k) = crate::op::key(&sdk, &key)? else {
                    return Err(SdkError::Argument);
                };
                let args = set_kem_key_args(&k, version)?;
                let ua = k.ua().ok_or(SdkError::Argument)?;
                let (_, _, pool) = evm(&sdk, &chain)?;
                let registry = registry_of(&sdk, &chain)?;
                if !read_record(&pool, registry, Landed::Registered, &ua).await? {
                    return Err(SdkError::Argument);
                }
                if read_record(&pool, registry, Landed::Kem(version), &ua).await? {
                    return Ok(None);
                }
                let entry = "setKemKey";
                let shape = shape_by(entry, &args, Some(k.kind()));
                let at = super::review::blanks(entry, &args, k.kind())?;
                let l = Landed::Kem(version);
                Ok(Some(
                    keep_signed(&sdk, &chain, entry, ua, &args, &payer, l, (shape, at)).await?,
                ))
            })
            .await
    }
}

#[cfg(test)]
#[path = "register_tests.rs"]
mod tests;
