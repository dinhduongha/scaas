// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The registry line (spec 2026-11-19-registry-verify-only-kinds §11.1, §11.2, §12 CTR-UA-0065): where a registration, a key
//! write and a PQZ write go, where a UA's record is read, and the PQZ decoy candidates over the line. The rule for every
//! off-chain reader: resolve `holderOf(ua)` once on the bound registry (the chain profile's `registry`), read the record at
//! `holder` and the PQZ attachment at `pqzHome`; never assume the bound registry holds the record. Every read goes through
//! the chain's pool (the chain profile's RPC list under its policy, ARCH-POS-0015); only the SDK reads the line (owner C6: no RPC in
//! the `ua-*` libraries). UNAUDITED.
use crate::op::sim;
use crate::{Sdk, SdkError};
use alloy::network::TransactionBuilder;
use alloy::primitives::{Address, U256};
use alloy::rpc::types::TransactionRequest;
use alloy::sol_types::abi::AbiDecoderConfig;
use alloy::sol_types::SolCall;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadAt, ReadError};
use scaas_rpc::{EndpointFailure, FailureKind, Purpose};
#[cfg(any(feature = "zether", feature = "pqz"))]
use scaas_rpc::{Policy, RpcError};
use std::sync::Arc;

/// The registry views the line reads (a private module: the generated call types stay out of the bindings' surface).
mod abi {
    alloy::sol! {
        function registry() external view returns (address);
        function holderOf(bytes32 ua) external view returns (address holder, uint16 kind, address pqzHome);
        function kindHome(uint16 kind) external view returns (address);
        function kindEnabled(uint16 kind) external view returns (bool);
        function predecessor() external view returns (address);
        function generation() external view returns (uint256);
        function uaCount(uint16 kind) external view returns (uint256);
        function uaPage(uint16 kind, uint256 start, uint256 n) external view returns (bytes32[]);
        function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function verifierOf(uint16 kind) external view returns (address);
        function keyOwner(bytes32 keyHash) external view returns (bytes32);
        function PRECOMPILE() external view returns (address);
    }
}
use abi::*;

/// The PQZ key kind, whose per-generation list is the decoy set (CTR-UA-0029, §11.2).
pub(crate) const PQZ_MLWE: u16 = 0x0142;
/// `MAX_GENERATION` (CTR-UA-0070): the longest walk.
const MAX_GENERATION: usize = 16;
/// A `uaPage` read's length.
const PAGE: u64 = 256;
/// The decoy candidates read at most over the whole line.
// ponytail: one key read per candidate (its hash, owner P19); a larger set needs an indexer's hashes, not more reads
pub(crate) const DECOYS_MAX: u64 = 4_096;

/// Where a UA's record and its PQZ attachment live, as the bound registry's one walk answers (`holderOf`, §11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "wasm", serde(deny_unknown_fields))]
pub struct UaLine {
    /// the generation holding the record (`0x` + 40 hex): the target of a key write, where its record is read
    pub holder: String,
    pub kind: u16,
    /// the record's PQZ home (§11.2): the target of a PQZ write, where its attachment is read; `None`: no home on the walk
    pub pqz_home: Option<String>,
}

impl UaLine {
    /// The target of a key write of the UA: its holder (§12).
    pub fn key_target(&self) -> String {
        self.holder.clone()
    }

    /// The target of a PQZ write of the UA: its PQZ home (§12); `PqzHomeNone` where the walk has none.
    pub fn pqz_target(&self) -> Result<String, SdkError> {
        self.pqz_home.clone().ok_or(SdkError::PqzHomeNone)
    }
}

fn addr(a: Address) -> String {
    format!("{a:#x}")
}

/// The chain's bound registry (the chain profile's `registry`) and its pool: `Argument` without one.
pub(crate) fn bound(
    sdk: &Sdk,
    chain: &str,
) -> Result<(Address, std::sync::Arc<scaas_rpc::evm::EvmPool>), SdkError> {
    let (chain_profile, _, pool) = sdk.evm(chain)?;
    let r = chain_profile
        .registry
        .as_deref()
        .and_then(|r| r.parse().ok())
        .ok_or(SdkError::Argument)?;
    Ok((r, pool))
}

/// One view call `c` on `to` at the pending block, so for the chain's settings alone, never a record a waiting transaction may
/// change; an answer that does not decode is `AbiMismatch`.
async fn view<C: SolCall>(
    pool: &scaas_rpc::evm::EvmPool,
    to: Address,
    c: C,
) -> Result<C::Return, SdkError> {
    let tx = TransactionRequest::default()
        .with_to(to)
        .with_input(c.abi_encode());
    let out = pool
        .call_tx(tx, alloy::eips::BlockNumberOrTag::Pending)
        .await
        .map_err(sim)?;
    C::abi_decode_returns(&out).map_err(|_| SdkError::AbiMismatch)
}

pub(crate) use crate::config::{FNDSA, P256};

/// The PQ verify kinds whose verifier may name a precompile (spec 2026-12-21-pq-kind-path KP-13): mldsa44, mldsa65, mldsa87
/// (their cached path without one) and the [`FNDSA`] kinds (Solidity without one).
pub(crate) const PQ_VERIFY: [u16; 5] = [0x0130, 0x0131, 0x0132, 0x0134, 0x0135];

/// The kinds of `kinds` whose verifier on the chain profile's `registry` names a precompile (wave-2 review X-1, R2-X-3; spec
/// 2026-12-21-pq-kind-path KP-12, KP-13): each distinct [`PQ_VERIFY`] kind read at its own verifier (`verifierOf(kind)`, then
/// its `PRECOMPILE()`), the answer per kind, never one for the operation. A kind is left out, its software path (an ML-DSA
/// kind's `cache` rows; a Falcon kind's `solidity` rows), without a registry to read (review R2-B-2), when its read fails or
/// does not decode (R2-B-3), and when it is not
/// asked: the safe side. Nothing is read from a chain profile but its `registry` (KP-12).
pub(crate) async fn precompiled(pool: &EvmPool, registry: Option<&str>, kinds: &[u16]) -> Vec<u16> {
    let mut pq: Vec<u16> = kinds
        .iter()
        .copied()
        .filter(|k| PQ_VERIFY.contains(k))
        .collect();
    pq.sort_unstable();
    pq.dedup();
    let Some(r) = registry.and_then(|r| r.parse::<Address>().ok()) else {
        return Vec::new();
    };
    let mut on = Vec::with_capacity(pq.len());
    for kind in pq {
        let Ok(v) = view(pool, r, verifierOfCall { kind }).await else {
            continue;
        };
        if view(pool, v, PRECOMPILECall {})
            .await
            .is_ok_and(|p| p != Address::ZERO)
        {
            on.push(kind);
        }
    }
    on
}

/// Every kind that a precompile may check.
#[cfg(test)]
pub(crate) const BY_PRECOMPILE: [u16; 7] = [0x0100, 0x0101, 0x0130, 0x0131, 0x0132, 0x0134, 0x0135];
/// P256VERIFY (RIP-7212, EIP-7951).
const P256VERIFY: Address =
    alloy::primitives::address!("0x0000000000000000000000000000000000000100");
/// `h ‖ r ‖ s ‖ x ‖ y` of the one fixed signature the deployed verifiers probe it with (`P256Precompile`): a constant of the
/// contracts under the private key 1, so the read names no user and no operation.
const P256_PROBE: [u8; 160] = alloy::primitives::hex!(
    "8708b9c1b15ea4b9eceaf938fc2b0ac2f8643b92d02c9c9d202a540a97c0f1e9"
    "b73892af0c08dbba796b57346b43b924c690fa3c5e70a70904ce3285b2f4ca89"
    "6da50c09d4911f559acd8c1bfbdb1e82b16a9ed0f53ed7f9ed3e56e1d793bef1"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);

/// The kinds of `kinds` that the chain `c` checks by a precompile: [`precompiled`]'s, and both [`P256`] kinds where one of them is asked
/// and the chain has P256VERIFY (the word 1 for [`P256_PROBE`]; anything else is a chain without it). That is asked once a chain while the
/// SDK is open. A read that fails is the quote's failure, never the cheaper row, and is asked again.
pub(crate) async fn checked_by(
    c: &crate::Chain,
    pool: &EvmPool,
    kinds: &[u16],
) -> Result<Vec<u16>, SdkError> {
    let mut on = precompiled(pool, c.chain_profile.registry.as_deref(), kinds).await;
    if kinds.iter().any(|k| P256.contains(k)) {
        let asked = c.p256.get_or_try_init(|| async {
            let tx = TransactionRequest::default()
                .with_to(P256VERIFY)
                .with_input(P256_PROBE);
            let at = alloy::eips::BlockNumberOrTag::Pending;
            let out = pool.call_tx(tx, at).await.map_err(sim)?;
            Ok::<_, SdkError>(out.as_ref() == U256::ONE.to_be_bytes::<32>())
        });
        if *asked.await? {
            on.extend(P256);
        }
    }
    Ok(on)
}

/// The target of a registration of `kind` on the bound `registry` (§12): `kindHome(kind)`. `RegistrationKindDisabled`
/// where no generation of the line registers it; `RegistrationVerifyOnly` where the home is another generation (the bound
/// registry carries the kind verify-only, or not at all): nothing is sent to it.
pub(crate) async fn register_target(
    pool: &scaas_rpc::evm::EvmPool,
    registry: Address,
    kind: u16,
) -> Result<Address, SdkError> {
    let home = view(pool, registry, kindHomeCall { kind }).await?;
    match home {
        h if h == Address::ZERO => Err(SdkError::RegistrationKindDisabled),
        h if h == registry => Ok(h),
        _ => Err(SdkError::RegistrationVerifyOnly),
    }
}

/// Where a registry write goes on the bound `registry`'s line (§12, CTR-UA-0065; the round's merge review A3): a registration
/// (and a cache part) of a kind to `kindHome(kind)` ([`register_target`]: refused where that is another generation),
/// `registerMsig` to the bound registry (every generation registers an `msig`), a key write (`setKemKey`,
/// `setPaymentKemKey`, `setPaymentRequest`, `acceptMembership`, `updateMsig`) to the UA's holder, a PQZ write (`storePqzPop`, `setPqzKey`, the scoped ones) to its PQZ
/// home. A UA not registered yet (the second part of a registration, the KEM fill of one) goes to the bound registry. The
/// holder comes from [`Line`] (F2, review A-7): one endpoint at one block; a holder or home off the line and a revert are the
/// error, never a fallback.
pub(crate) async fn write_target(
    pool: &EvmPool,
    registry: Address,
    entry: &str,
    ua: [u8; 32],
    kind: Option<u16>,
) -> Result<Address, SdkError> {
    let line = || async {
        Ok::<_, SdkError>(
            read_one(pool, BlockChoice::Latest, Purpose::Plain, |at| async move {
                Line::read(pool, &at, registry)
                    .await?
                    .holder_of(pool, &at, ua)
                    .await
            })
            .await?,
        )
    };
    match entry {
        "register" | "registerWebAuthn" | "registerMuSig2" | "registerFrost"
        | "registerBlsMulti" | "cacheExpandedKey" => {
            register_target(pool, registry, kind.ok_or(SdkError::Argument)?).await
        }
        "setKemKey" | "setPaymentKemKey" | "setPaymentRequest" | "acceptMembership"
        | "updateMsig" => Ok(line().await?.map_or(registry, |(h, _, _)| h)),
        "storePqzPop" | "setPqzKey" | "setPqzScopedKey" | "storePqzScopedPop" => {
            Ok(line().await?.map_or(registry, |(h, _, p)| p.unwrap_or(h)))
        }
        _ => Ok(registry),
    }
}

/// The UA's line on the bound `registry`: its holder, kind and PQZ home by [`Line`] (§11.1);
/// `UaUnregistered` where no generation holds it.
pub(crate) async fn ua_line(
    pool: &EvmPool,
    registry: Address,
    ua: [u8; 32],
) -> Result<UaLine, SdkError> {
    let r = read_one(pool, BlockChoice::Latest, Purpose::Plain, |at| async move {
        Line::read(pool, &at, registry)
            .await?
            .holder_of(pool, &at, ua)
            .await
    })
    .await?;
    let (holder, kind, pqz_home) = r.ok_or(SdkError::UaUnregistered)?;
    Ok(UaLine {
        holder: addr(holder),
        kind,
        pqz_home: pqz_home.map(addr),
    })
}

/// A read's block (the pinned read of CLI-RPC-0005).
pub(crate) type At = ReadAt<alloy::primitives::B256>;

/// An answer endpoint `at` gave that no honest registry gives: that endpoint's failure (the read fails over, never guesses).
pub(crate) fn malformed(at: &At, why: &str) -> ReadError {
    ReadError::Failure(EndpointFailure::new(
        at.endpoint,
        FailureKind::AnswerMalformed,
        why,
    ))
}

/// The nodes at whose block a walk's place is past the account's credits. Such a node may only be behind the one that gave the place, so
/// it has not answered: the next one is asked.
#[cfg(any(feature = "zether", feature = "pqz"))]
#[derive(Default)]
pub(crate) struct Short(
    std::sync::Mutex<std::collections::BTreeMap<usize, (u64, alloy::primitives::B256)>>,
);

#[cfg(any(feature = "zether", feature = "pqz"))]
impl Short {
    pub(crate) fn at(&self, at: &At) -> ReadError {
        if let Ok(mut m) = self.0.lock() {
            m.insert(at.endpoint, (at.number, at.hash));
        }
        ReadError::Failure(Self::failure(at.endpoint))
    }

    fn failure(endpoint: usize) -> EndpointFailure {
        let why = "the account's credits end below the place asked for";
        EndpointFailure::new(endpoint, FailureKind::BehindHead, why)
    }

    /// The refusal of a read that failed with `e`: `Argument` where every node of `pool` said so of one block, else, where any did, that
    /// this node is behind.
    pub(crate) fn refusal(self, pool: &EvmPool, purpose: Purpose, e: RpcError) -> SdkError {
        let m = self.0.into_inner().unwrap_or_default();
        let Some((&first, block)) = m.first_key_value() else {
            return e.into();
        };
        let asked = match pool.pool().policy() {
            Policy::Failover => pool.pool().usable(purpose).map_or(0, |v| v.len()),
            Policy::StrictMajority => pool.pool().len(),
        };
        if m.len() == asked && m.values().all(|b| b == block) {
            return SdkError::Argument;
        }
        match e {
            RpcError::EndpointAllFailed {
                failover_revert, ..
            } => RpcError::EndpointAllFailed {
                last: Some(Self::failure(first)),
                failover_revert,
            }
            .into(),
            // the kinds of its failures say it
            e => e.into(),
        }
    }
}

/// `eth_call` of `sig(args…)` on `to` at the read's block.
pub(crate) async fn call_at(
    pool: &EvmPool,
    at: &At,
    to: Address,
    sig: &str,
    args: &[[u8; 32]],
) -> Result<Vec<u8>, ReadError> {
    let sel = scaas_ua::keccak256(sig.as_bytes());
    let d = [sel.get(..4).unwrap_or_default(), &args.concat()].concat();
    pool.call_at(at, to, d.into()).await.map(|b| b.to_vec())
}

/// The records a read asks for at once.
pub(crate) const AHEAD: usize = 32;

/// `f` over `items` in their order, [`AHEAD`] at a time, each group waited for whole, a failed one too: how fast a node
/// answers changes nothing that is asked.
pub(crate) async fn each<X, T, F>(
    items: impl IntoIterator<Item = X>,
    f: impl Fn(X) -> F,
) -> Result<Vec<T>, ReadError>
where
    F: std::future::Future<Output = Result<T, ReadError>>,
{
    let mut items = items.into_iter();
    let mut out = vec![];
    loop {
        let group: Vec<F> = items.by_ref().take(AHEAD).map(&f).collect();
        if group.is_empty() {
            return Ok(out);
        }
        for one in scaas_rpc::join_all(group).await {
            out.push(one?);
        }
    }
}

/// One view call `c` on `to` at the read's block; an answer that does not decode is the endpoint's failure.
pub(crate) async fn view_at<C: SolCall>(
    pool: &EvmPool,
    at: &At,
    to: Address,
    c: C,
) -> Result<C::Return, ReadError> {
    view_within(pool, at, to, c, usize::MAX).await
}

/// [`view_at`], an answer above `most` bytes refused before any of it is decoded. The decoder takes no more memory than the answer has
/// bytes: parts that point to the same place are not multiplied.
pub(crate) async fn view_within<C: SolCall>(
    pool: &EvmPool,
    at: &At,
    to: Address,
    c: C,
    most: usize,
) -> Result<C::Return, ReadError> {
    let out = pool.call_at(at, to, c.abi_encode().into()).await?;
    if out.len() > most {
        return Err(malformed(at, "a view's answer above its bound"));
    }
    let config = AbiDecoderConfig::new().memory_limit(out.len());
    C::abi_decode_returns_with_config(&out, config)
        .map_err(|_| malformed(at, "a registry view that does not decode"))
}

/// F2 (owner 2026-11-23; CTR-UA-0070, CTR-UA-0072; folds in review A-7): the bound registry's line as one endpoint answers it at
/// one block, oldest generation first (`gens[g - 1]` is generation `g`, the last the bound registry). Every SDK registry read
/// goes through it ([`read_line`]): a record is read at its holder, a native key signs `UAAuth` in the holder's domain at the
/// holder's generation, a key write goes to the holder; a holder off the line, a line that is not consecutive and a revert are
/// the read's failure, never a fallback to the bound registry. UNAUDITED.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    gens: Vec<Address>,
}

impl Line {
    /// The walk from `bound` (`predecessor()`, at most [`MAX_GENERATION`]), each `generation()` one below its successor's and
    /// generation 1's predecessor 0: anything else is the endpoint's failure.
    pub(crate) async fn read(pool: &EvmPool, at: &At, bound: Address) -> Result<Line, ReadError> {
        let mut gens = vec![bound];
        let top = view_at(pool, at, bound, generationCall {}).await?;
        let top = usize::try_from(top)
            .ok()
            .filter(|g| (1..=MAX_GENERATION).contains(g))
            .ok_or_else(|| malformed(at, "a generation outside 1..=16"))?;
        loop {
            let last = *gens.last().ok_or(malformed(at, "empty line"))?;
            let p = view_at(pool, at, last, predecessorCall {}).await?;
            if gens.len() == top {
                if p != Address::ZERO {
                    return Err(malformed(at, "generation 1 with a predecessor"));
                }
                break;
            }
            if p == Address::ZERO || gens.contains(&p) {
                return Err(malformed(at, "a line that is not consecutive"));
            }
            let g = view_at(pool, at, p, generationCall {}).await?;
            if g != U256::from(top - gens.len()) {
                return Err(malformed(at, "a line that is not consecutive"));
            }
            gens.push(p);
        }
        gens.reverse();
        Ok(Line { gens })
    }

    /// The generations, oldest first.
    #[cfg(any(feature = "account", all(feature = "pqz", feature = "wallet")))]
    pub(crate) fn gens(&self) -> &[Address] {
        &self.gens
    }

    /// The bound registry (the chain profile's).
    pub(crate) fn bound(&self) -> Address {
        self.gens.last().copied().unwrap_or_default()
    }

    /// `a`'s generation, `None` off the line.
    pub(crate) fn generation(&self, a: Address) -> Option<u32> {
        let i = self.gens.iter().position(|g| *g == a)?;
        u32::try_from(i + 1).ok()
    }

    /// The generation holding `ua`'s record, its kind and its PQZ home (`None`: no home on the walk): one `holderOf(ua)` on the bound
    /// registry; `None` where no generation holds it (a native-space id without a call). A holder or home off the line is the
    /// endpoint's failure (A-7).
    pub(crate) async fn holder_of(
        &self,
        pool: &EvmPool,
        at: &At,
        ua: [u8; 32],
    ) -> Result<Option<(Address, u16, Option<Address>)>, ReadError> {
        if scaas_ua::in_native_space(&ua) {
            return Ok(None);
        }
        let r = view_at(pool, at, self.bound(), holderOfCall { ua: ua.into() }).await?;
        if r.holder == Address::ZERO {
            return Ok(None);
        }
        let on = |a: Address| self.generation(a).is_some();
        if !on(r.holder) || (r.pqzHome != Address::ZERO && !on(r.pqzHome)) {
            return Err(malformed(at, "a holder off the line"));
        }
        let home = (r.pqzHome != Address::ZERO).then_some(r.pqzHome);
        Ok(Some((r.holder, r.kind, home)))
    }

    /// [`Line::holder_of`]'s holder.
    pub(crate) async fn holder(
        &self,
        pool: &EvmPool,
        at: &At,
        ua: [u8; 32],
    ) -> Result<Option<Address>, ReadError> {
        Ok(self.holder_of(pool, at, ua).await?.map(|(h, _, _)| h))
    }

    /// The `UAAuth` domain a native key signs in for a record `holder` holds (CTR-UA-0060: the bound registry hands the check
    /// to the holder): the holder's own at its generation; `None` (a native signer, a native id, an unregistered one) the
    /// bound registry's.
    pub(crate) fn domain(
        &self,
        holder: Option<Address>,
        chain_id: u64,
        chain_uid: [u8; 32],
    ) -> scaas_ua::Domain {
        let at = holder
            .filter(|h| self.generation(*h).is_some())
            .unwrap_or(self.bound());
        scaas_ua::Domain {
            generation: self.generation(at).unwrap_or(1),
            chain_id,
            registry: at.into_array(),
            chain_uid,
        }
    }
}

/// F2's reader: `f` over chain `chain`'s line (the chain profile's registry), every call of it by one endpoint at one block
/// (`choice`; ARCH-POS-0015: a logical read never mixes nodes or blocks, review A2-2), under `purpose`. `f` gets the pool, the
/// block and the [`Line`] read at it; the answer is `f`'s with that line. `Argument` without a registry. On a chain whose RPC
/// is not trusted on a pinned read (the chain profile's `pinnedReads` false) a read at the latest block is the sticky read
/// ([`read_one`]); a read feeding a decryption or at another block is `PinnedReadsUntrusted` there.
pub(crate) async fn read_line<T, F, Fut>(
    sdk: &Sdk,
    chain: &str,
    choice: BlockChoice,
    purpose: Purpose,
    f: F,
) -> Result<(T, Line), SdkError>
where
    T: Clone + PartialEq,
    F: Fn(Arc<EvmPool>, At, Line) -> Fut,
    Fut: std::future::Future<Output = Result<T, ReadError>>,
{
    let (bound, pool) = self::bound(sdk, chain)?;
    let (f, p) = (&f, &pool);
    Ok(read_one(&pool, choice, purpose, |at| async move {
        let line = Line::read(p, &at, bound).await?;
        let v = f(p.clone(), at, line.clone()).await?;
        Ok((v, line))
    })
    .await?)
}

/// One logical read on `pool` (ARCH-POS-0015; owner 2026-11-23, sticky endpoint): pinned to one block by one endpoint
/// ([`EvmPool::read_at_block`]) where the chain's pinned reads are trusted; else, at the latest block, the sticky read
/// ([`EvmPool::read_sticky`]: one endpoint whose head did not move, a read feeding a decryption refused); another block
/// choice there is `PinnedReadsUntrusted`.
pub(crate) async fn read_one<T, F, Fut>(
    pool: &EvmPool,
    choice: BlockChoice,
    purpose: Purpose,
    f: F,
) -> Result<T, scaas_rpc::RpcError>
where
    T: Clone + PartialEq,
    F: Fn(At) -> Fut,
    Fut: std::future::Future<Output = Result<T, ReadError>>,
{
    Ok(if pool.pinned_reads() || choice != BlockChoice::Latest {
        pool.read_at_block(choice, purpose, f).await?
    } else {
        pool.read_sticky(purpose, f).await?
    }
    .value)
}

/// The decoy candidates (owner P19, §11.2 M5): the lists, oldest generation first, each `(ua, key hash)`, concatenated;
/// a key hash already drawn (one key held by two UAs of the line, the §11.2 residual) and a UA already listed count once.
pub(crate) fn distinct_by_key(lists: &[Vec<([u8; 32], [u8; 32])>]) -> Vec<[u8; 32]> {
    let (mut uas, mut keys) = (
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    );
    lists
        .iter()
        .flatten()
        .filter(|(ua, key)| uas.insert(*ua) & keys.insert(*key))
        .map(|(ua, _)| *ua)
        .collect()
}

/// The PQZ decoy candidates of the bound `registry`'s line (owner P19, §11.2, §12): the `0x0142` list of every generation of
/// its [`Line`] that enables `0x0142`, oldest first, concatenated; each UA's key read through the bound registry (`pqzKeyOf`,
/// which forwards to its home) and hashed (`keyHashOf(0x0142, key)`), so the set is distinct by key hash
/// ([`distinct_by_key`]). One logical read ([`read_one`]) of the latest block: a registration still in the pool is no candidate,
/// its key is in no block. A listed UA without a key there is the endpoint's failure. `Argument` above [`DECOYS_MAX`]
/// candidates.
#[cfg(feature = "account")]
pub(crate) async fn decoy_candidates(
    pool: &EvmPool,
    registry: Address,
) -> Result<Vec<[u8; 32]>, SdkError> {
    Ok(distinct_by_key(&decoy_lists(pool, registry).await?))
}

/// The lists of [`decoy_candidates`] as they stand, each `(ua, key hash)`.
pub(crate) async fn decoy_lists(
    pool: &EvmPool,
    registry: Address,
) -> Result<Vec<Vec<([u8; 32], [u8; 32])>>, SdkError> {
    let lists = read_one(pool, BlockChoice::Latest, Purpose::Plain, |at| async move {
        let line = Line::read(pool, &at, registry).await?;
        let mut lists = Vec::new();
        let mut total = 0u64;
        for g in line.gens {
            if !view_at(pool, &at, g, kindEnabledCall { kind: PQZ_MLWE }).await? {
                continue;
            }
            let n = view_at(pool, &at, g, uaCountCall { kind: PQZ_MLWE }).await?;
            let n = u64::try_from(n).unwrap_or(u64::MAX);
            total = total.saturating_add(n);
            if total > DECOYS_MAX {
                return Ok(None);
            }
            let mut uas = Vec::new();
            while (uas.len() as u64) < n {
                let start = uas.len() as u64;
                let page = uaPageCall {
                    kind: PQZ_MLWE,
                    start: U256::from(start),
                    n: U256::from(PAGE.min(n - start)),
                };
                let page = view_at(pool, &at, g, page).await?;
                if page.is_empty() {
                    return Err(malformed(&at, "a list shorter than its count"));
                }
                uas.extend(page);
            }
            let at = &at;
            let keyed = |ua: alloy::primitives::B256| async move {
                let k = view_at(pool, at, registry, pqzKeyOfCall { ua }).await?;
                let code = pool.code_at(at, k.ptr).await?;
                // SSTORE2: the key is the pointer's code without its leading STOP byte
                code.get(1..)
                    .filter(|key| !key.is_empty())
                    .and_then(|key| scaas_ua::key_hash_of(PQZ_MLWE, key).ok().flatten())
                    .map(|hash| (ua.0, hash))
                    .ok_or_else(|| malformed(at, "a listed UA without a PQZ key"))
            };
            lists.push(each(uas, keyed).await?);
        }
        Ok(Some(lists))
    })
    .await?;
    lists.ok_or(SdkError::Argument)
}

/// Spec §7 "One PQZ key, one UA": the PQZ key `pk` a registration of `ua` carries belongs to no other UA in any generation of the
/// line, one read. `RegistrationPqzKeyInUse`, naming the UA that holds it. A key without a proof has no owner.
#[cfg(feature = "account")]
pub(crate) async fn pqz_key_free(
    sdk: &Sdk,
    chain: &str,
    ua: [u8; 32],
    pk: &[u8],
) -> Result<(), SdkError> {
    let hash = scaas_ua::key_hash_of(PQZ_MLWE, pk)
        .ok()
        .flatten()
        .ok_or(SdkError::Argument)?;
    let (held, _) = read_line(
        sdk,
        chain,
        BlockChoice::Latest,
        Purpose::Plain,
        |pool, at, line| async move {
            for g in line.gens() {
                let c = keyOwnerCall {
                    keyHash: hash.into(),
                };
                let owner = view_at(&pool, &at, *g, c).await?;
                if owner != ua && !owner.is_zero() {
                    return Ok(Some(owner.0));
                }
            }
            Ok(None)
        },
    )
    .await?;
    match held {
        Some(by) => Err(SdkError::RegistrationPqzKeyInUse(
            alloy::hex::encode_prefixed(by),
        )),
        None => Ok(()),
    }
}

/// What an entry takes as its receiver (spec §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Receiver {
    /// a payee in public units: a native id, or a UA of a kind that signs, a Zether UA among them (CTR-UA-0027)
    Payee,
    /// a UA's credit in public units (CTR-UA-0028): as a payee, a native id not taken
    Derived,
    /// the credit of a Zether account: a record of the token's Zether kind (ZAP-0020), which no native id has
    #[cfg(feature = "zether")]
    ZetherAccount,
    /// the credit of an account of this PQZ token: a key the token reads as usable, of a holder kind its value proofs take
    /// (`PqzCore._creditKey`)
    #[cfg(feature = "pqz")]
    PqzAccount(Address),
}

/// The receiver a struct signed as `name` in a domain of `kind` credits: its field in the message, and what the entry of `contract`
/// asks of it, no more (read from the contracts, one line an entry). `None`: it credits no UA, or it carries a proof and its receiver
/// is checked before that is made (`tests::every_receiver_is_classified` names each). An order's 0 is its signer, which passes as the
/// native id it is written as.
pub(crate) fn credited(
    name: &str,
    kind: &str,
    contract: [u8; 20],
) -> Option<(&'static str, Receiver)> {
    let _ = (kind, contract);
    Some(match name {
        "UAMetaTransfer" | "UAOperatorTransfer" => ("/to", Receiver::Payee),
        "UAPayWithTax" | "UAPayeeFee" => ("/payment/to", Receiver::Payee),
        "UAPayUnderMandate" | "UARelayFee" => ("/payee", Receiver::Payee),
        "UAWrapOrder" | "UATradeOrder" => ("/destination", Receiver::Payee),
        "LiquidityOrder" => ("/recipient", Receiver::Payee),
        "WrapToUA" | "UAUnwrapToUA" | "UAMintToUA" => ("/to", Receiver::Derived),
        #[cfg(feature = "zether")]
        "UAShield" | "WrapShield" if kind == "zether" => ("/toUA", Receiver::ZetherAccount),
        #[cfg(feature = "pqz")]
        "UAShield" | "WrapShield" if kind == "pqz" => {
            ("/toUA", Receiver::PqzAccount(contract.into()))
        }
        _ => return None,
    })
}

/// The contracts whose transfer credits the receiver of a struct signed as `name` for `contract`: the token `message` names where the
/// signed contract pays in another one's units (an underlying, a mandate wallet's token, an order's, a wrapper that mints), else
/// `contract` itself. Each checks the receiver on its own env's registry (CTR-UA-0073).
fn credits_in(
    name: &str,
    contract: [u8; 20],
    message: &serde_json::Value,
) -> Result<Vec<[u8; 20]>, SdkError> {
    let token = |of: &serde_json::Value, at: &str| {
        let t = of.pointer(at).and_then(serde_json::Value::as_str);
        crate::op::addr20(t.ok_or(SdkError::Argument)?)
    };
    let at = match name {
        "UAUnwrapToUA" => "/underlying",
        "UAPayUnderMandate" => "/token",
        "UATradeOrder" => "/receiveToken",
        "UAWrapOrder" => "/wrappedToken",
        "LiquidityOrder" => {
            let outputs = message.get("outputs").and_then(|o| o.as_array());
            let outputs = outputs.ok_or(SdkError::Argument)?.iter();
            return outputs.map(|o| token(o, "/token")).collect();
        }
        _ => return Ok(vec![contract]),
    };
    Ok(vec![token(message, at)?])
}

/// [`receiver_accepted`] of the receiver `message` credits ([`credited`]) by each contract that credits it ([`credits_in`]), before it is
/// signed. A UA that nothing credits (an order whose whole output is a position, which the DEX gives a native id alone) is
/// `ReceiverUnregistered`.
pub(crate) async fn credit_accepted(
    sdk: &Sdk,
    chain: &str,
    (name, kind, contract): (&str, &str, [u8; 20]),
    message: &serde_json::Value,
) -> Result<(), SdkError> {
    let Some((at, of)) = credited(name, kind, contract) else {
        return Ok(());
    };
    let to = message.pointer(at).and_then(serde_json::Value::as_str);
    let to: [u8; 32] = crate::op::unhex(to.ok_or(SdkError::Argument)?)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let by = credits_in(name, contract, message)?;
    if by.is_empty() && !scaas_ua::in_native_space(&to) {
        return Err(SdkError::ReceiverUnregistered);
    }
    for contract in by {
        receiver_accepted(sdk, chain, contract, &to, of).await?;
    }
    Ok(())
}

/// The registry of `contract`'s env (`registry()`): `None` where it has none or does not say, so no UA is known to it.
async fn registry_of(
    pool: &EvmPool,
    at: &At,
    contract: [u8; 20],
) -> Result<Option<Address>, ReadError> {
    let call = registryCall {}.abi_encode();
    let out = match pool.call_at(at, contract.into(), call.into()).await {
        Err(ReadError::Revert { .. }) => return Ok(None),
        r => r?,
    };
    let r = registryCall::abi_decode_returns(&out).ok();
    Ok(r.filter(|r| !r.is_zero()))
}

/// The receiver check of a credit and of a pool's public payout (spec §7.1, owner 2026-11-19 R3; T26 B2-9; PQP-0116, ZAP-0077),
/// before anything is proved, signed or sent. `contract` is the one that credits `to`: it serves its env's registry generation and the
/// ones before it, never a later one (CTR-UA-0073), so its registry's line is asked, not the chain profile's (one endpoint, one
/// block). `ReceiverUnregistered`: `to` a derived UA that no generation of that line holds, or a contract without a registry or a
/// chain profile naming none (fail closed), or a native id (its top 12 bytes all zero) where `of` takes a UA alone, or a UA with no key the PQZ token
/// reads as usable. `ReceiverKindNotAccepted`: its record is of a kind `of` does not take. A native id passes as a payee with nothing
/// read.
pub(crate) async fn receiver_accepted(
    sdk: &Sdk,
    chain: &str,
    contract: [u8; 20],
    to: &[u8; 32],
    of: Receiver,
) -> Result<(), SdkError> {
    if scaas_ua::in_native_space(to) {
        return match of {
            Receiver::Payee => Ok(()),
            _ => Err(SdkError::ReceiverUnregistered),
        };
    }
    let (chain_profile, _, pool) = crate::op::evm(sdk, chain)?;
    if chain_profile.registry.is_none() {
        return Err(SdkError::ReceiverUnregistered);
    }
    let (to, pool) = (*to, &pool);
    let held = read_one(pool, BlockChoice::Latest, Purpose::Plain, |at| async move {
        let Some(registry) = registry_of(pool, &at, contract).await? else {
            return Ok(None);
        };
        let line = Line::read(pool, &at, registry).await?;
        let Some((_, kind, _)) = line.holder_of(pool, &at, to).await? else {
            return Ok(None);
        };
        Ok(match of {
            Receiver::Payee | Receiver::Derived => Some(scaas_ua::is_signing(kind)),
            #[cfg(feature = "zether")]
            Receiver::ZetherAccount => Some(scaas_ua::is_zether(kind)),
            #[cfg(feature = "pqz")]
            Receiver::PqzAccount(token) => {
                let at_token = (line.bound(), token);
                crate::confidential::pqz::credits(pool, &at, at_token, (&to, kind)).await?
            }
        })
    })
    .await?;
    match held {
        None => Err(SdkError::ReceiverUnregistered),
        Some(false) => Err(SdkError::ReceiverKindNotAccepted),
        Some(true) => Ok(()),
    }
}

/// The ERC-7201 root of `scaas.pqz`: `keccak256(abi.encode(uint256(keccak256(id)) − 1)) & ~0xff`.
#[cfg(any(feature = "account", feature = "pqz"))]
pub(crate) fn pqz_root() -> [u8; 32] {
    let mut m = scaas_ua::keccak256(b"scaas.pqz");
    for b in m.iter_mut().rev() {
        let borrow = *b == 0;
        *b = b.wrapping_sub(1);
        if !borrow {
            break;
        }
    }
    let mut r = scaas_ua::keccak256(&m);
    r[31] = 0;
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    fn w(b: u8) -> [u8; 32] {
        [b; 32]
    }

    /// Decision (161): a simulation's revert keeps the chain's reason (a refused write named its error nowhere before).
    #[test]
    fn a_simulated_revert_keeps_its_reason() {
        let e = crate::op::sim(scaas_rpc::evm::SimError::Revert("UAPqzHolder(0x01)".into()));
        assert!(format!("{e:?}").contains("UAPqzHolder(0x01)"), "{e:?}");
    }

    #[test]
    fn decoys_concatenated_distinct_hash() {
        // gen 1's list, then gen 3's: one key held by two UAs (the residual) counts once, the oldest first; a UA twice once
        let lists = vec![
            vec![(w(1), w(0xa1)), (w(2), w(0xa2))],
            vec![
                (w(3), w(0xa3)),
                (w(4), w(0xa1)),
                (w(2), w(0xa9)),
                (w(5), w(0xa5)),
            ],
        ];
        assert_eq!(distinct_by_key(&lists), vec![w(1), w(2), w(3), w(5)]);
        // control: every hash and UA distinct, every candidate kept, concatenated in order
        let lists = vec![
            vec![(w(1), w(0xa1))],
            vec![(w(3), w(0xa3)), (w(4), w(0xa4))],
        ];
        assert_eq!(distinct_by_key(&lists), vec![w(1), w(3), w(4)]);
    }
}
