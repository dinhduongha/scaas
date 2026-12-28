// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `msig` (spec §7 "msig"; plan T13; CTR-UA-0009, CTR-UA-0037, CTR-UA-0038, CTR-UA-0044): the structure, its state on the chain profile's
//! registry, the three registry writes (`registerMsig`, `acceptMembership`, `updateMsig`) as [`RegistryWrite`]s landed by the
//! record (`isRegistered`; `msigStateOf(ua).accepted` bit `i`; `msigStateOf(ua).version` at or past the update's), and signing
//! as an `msig` (`KeyRef::Msig`). `scaas-ua`'s lookups are synchronous, so every record a signature needs is read first: the
//! `msig`'s first structure (`registrationOf(ua).keyData`, the id for ever), its current one (`msigOf`) and its state
//! (`msigStateOf`), the same for each `msig` member of the current structure; then `scaas-ua` builds the signature
//! (`msig_sig_current`, `membership_sig_current`), refusing a set not minimal at either level (`UAPoP`) or a disabled slot.
//! The SDK refuses before anything is signed a slot (or an inner leaf) that is not enabled and accepted on this registry
//! (CTR-UA-0037: an `msig` names no signer until then; `MsigSlotInactive`, M2). Every record is read through F2's line reader
//! ([`crate::line::read_line`]: one endpoint, one block) at the generation that holds it; a native member signs an operation
//! as `UAAuth` in the holder's domain at the holder's generation (CTR-UA-0060), an `updateMsig` binds the holder (where it is
//! written), and a `registerMsig` PoP is the registration's typed data (`scaas-ua` `registration_typed_data`, M1).
//!
//! Members on different devices (M1, owner 2026-11-19): [`crate::op::Op::member_sign`] signs one slot of a prepared operation
//! (its check first) and returns that slot's `MemberSig`; the device that submits names it as `MsigSlot::Signed` beside its own
//! slots, each signed apart (`sign_scaas_member`, CLI-SGN-0088) and combined by `msig_combine` (index order, minimal). A passkey or
//! secure-element row signs a slot through the external flow (M5): a dry run that only refuses, then the device asked for
//! `uaMessage(kind, member, memberDigest(msig, uaMessage(msig, purpose, digest)))`, then `scaas-ua` verifies its answer.
//! An exclusion from a pool goes the same way under its own checks ([`Check::Exclusion`]), and so does an entry of the PQZ pool
//! ([`Check::Pqz`]), whose member signatures name the structure they were made over too. UNAUDITED.
use super::register::{keep_signed, writes, writes_by, GasShape, Landed, RegistryWrite};
use super::review::Blanks;
use super::Account;
use crate::line::{call_at, read_line, At, Line};
use crate::op::gas::slot_signer;
use crate::op::{evm, hex, key_opened, unhex, Key, KeyRef, MsigSlot};
pub(crate) use crate::records::decode_structure;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::Purpose;
use scaas_ua::ua_portable::{
    msig_slots_minimal, msig_update_digest, plan_msig_update, MsigMember, MsigStructure,
    MsigUpdateState, UASig,
};
use scaas_ua::ua_portable::{InnerSig, MemberSig};
use scaas_ua::wallet::{
    membership_sig_current, msig_combine, msig_sig_current, msig_update_typed_data,
    registration_typed_data, scaas_purpose, sign_scaas, sign_scaas_member, Expect, ExternalKey,
    OwnShield, Slot, TypedData,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const MSIG: u16 = 0x0120;

/// One member of an `msig` structure (CTR-UA-0009): its kind, its id (`0x` + 64 hex), its weight.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct MsigMemberArgs {
    pub kind: u16,
    pub id: String,
    pub weight: u16,
}

/// An `msig` structure: the threshold and the members, in slot order.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct MsigStructureArgs {
    pub threshold: u16,
    pub members: Vec<MsigMemberArgs>,
}

impl MsigStructureArgs {
    fn typed(&self) -> Result<MsigStructure, SdkError> {
        let members = self
            .members
            .iter()
            .map(|m| {
                Ok(MsigMember {
                    kind: m.kind,
                    id: id32(&m.id)?,
                    weight: m.weight,
                })
            })
            .collect::<Result<Vec<_>, SdkError>>()?;
        Ok(MsigStructure {
            threshold: self.threshold,
            members,
        })
    }

    fn of(s: &MsigStructure) -> Self {
        MsigStructureArgs {
            threshold: s.threshold,
            members: s
                .members
                .iter()
                .map(|m| MsigMemberArgs {
                    kind: m.kind,
                    id: hex(&m.id),
                    weight: m.weight,
                })
                .collect(),
        }
    }

    /// The UA of this structure registered as a new `msig` (`keccak256(TAG(msig) ‖ keyData)`, CTR-UA-0044 MM-1).
    pub fn ua(&self) -> Result<String, SdkError> {
        let kd = self.typed()?.key_data();
        Ok(hex(&scaas_ua::derive_ua(MSIG, &kd, false).map_err(ua_err)?))
    }
}

/// `msig_structure(members, threshold)` (spec §7): the members sorted by id (CTR-UA-0009: strictly), the threshold at least 1 and
/// at most the total weight, every weight at least 1; `Argument` otherwise (one id twice included). The registry checks the
/// rest (kinds, registered members, the bound).
pub fn msig_structure(
    mut members: Vec<MsigMemberArgs>,
    threshold: u16,
) -> Result<MsigStructureArgs, SdkError> {
    for m in &mut members {
        m.id = hex(&id32(&m.id)?);
    }
    members.sort_by(|a, b| a.id.cmp(&b.id));
    let total: u32 = members.iter().map(|m| u32::from(m.weight)).sum();
    if threshold == 0
        || u32::from(threshold) > total
        || members.iter().any(|m| m.weight == 0)
        || members
            .windows(2)
            .any(|w| w.first().map(|m| &m.id) == w.get(1).map(|m| &m.id))
    {
        return Err(SdkError::Argument);
    }
    Ok(MsigStructureArgs { threshold, members })
}

/// One slot of an `msig` as the registry holds it now.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct MsigSlotState {
    pub kind: u16,
    pub id: String,
    pub weight: u16,
    pub enabled: bool,
    /// accepted (CTR-UA-0037; never cleared, whether enabled or not)
    pub accepted: bool,
    /// `memberSigHashOf(ua, i)` (`0x` + 64 hex; zero for a slot not accepted): what a copy to another registry checks
    pub sig_hash: String,
}

/// An `msig` on the chain profile's registry (`msig_state`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct MsigState {
    pub ua: String,
    /// the structure the id derives from (`registrationOf`)
    pub first: MsigStructureArgs,
    /// the current threshold (`msigOf`)
    pub threshold: u16,
    /// the current slots, disabled ones included
    pub slots: Vec<MsigSlotState>,
    /// `msigStateOf`'s update counter (0: never updated here)
    pub version: u64,
    /// the weight of the slots enabled and accepted
    pub active_weight: u32,
    /// that weight reaches the threshold: until then the `msig` authorizes nothing (CTR-UA-0037)
    pub active: bool,
}

/// `prepare_msig_register`: the `msig` `structure` registered on `chain` (`registerMsig`), its `pop` signed by `slots` (a
/// minimal set, CTR-UA-0007; none: an empty `pop`, a classical-dominant `msig`'s), sent by `payer`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct MsigRegister {
    pub chain: String,
    pub structure: MsigStructureArgs,
    pub slots: Vec<MsigSlot>,
    pub payer: KeyRef,
}

/// `accept_membership` (CTR-UA-0037): slot `slot` of the `msig` `ua` accepts on `chain`, sent by `payer`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AcceptMembership {
    pub chain: String,
    pub ua: String,
    pub slot: MsigSlot,
    pub payer: KeyRef,
}

/// `update_msig` (CTR-UA-0044): the `msig` `ua` on `chain`'s registry becomes `structure` (every slot, the stored ones unchanged,
/// new members appended), `enabled` the slots that count, valid to block `valid_until_block`; signed by `slots` of the
/// **stored** structure, sent by `payer`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct UpdateMsig {
    pub chain: String,
    pub ua: String,
    pub structure: MsigStructureArgs,
    pub enabled: Vec<u16>,
    pub valid_until_block: u64,
    pub slots: Vec<MsigSlot>,
    pub payer: KeyRef,
    /// the caller's facts for `plan_msig_update` (M4, owner 2026-11-19): a token names this `msig` as its PQZ verifier; the UA is
    /// in use on a family with no `msig` update yet. Whether it holds a PQZ key is read (`pqzKeyAt(ua, 0)`).
    pub verifier: bool,
    pub family_without_update: bool,
}

/// A prepared update: its write and `scaas-ua`'s warnings (`plan_msig_update`, none a refusal), in their `Debug` form.
#[derive(Debug)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "wasm", serde(deny_unknown_fields))]
pub struct MsigUpdatePlan {
    #[cfg_attr(feature = "wasm", serde(with = "crate::wasm::handle"))]
    pub write: Arc<RegistryWrite>,
    pub warnings: Vec<String>,
}

/// One `msig` as read from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct View {
    /// the generation that holds it (F2)
    holder: Address,
    first: Vec<u8>,
    current: Vec<u8>,
    version: u64,
    enabled: [u8; 32],
    accepted: [u8; 32],
}

impl View {
    fn active(&self, i: u16) -> bool {
        bit(&self.enabled, i) && bit(&self.accepted, i)
    }

    /// The weight of the enabled and accepted slots of `current`, its current structure (CTR-UA-0037).
    fn active_weight(&self, current: &MsigStructure) -> u32 {
        let slots = (0u16..).zip(&current.members);
        slots
            .filter(|(i, _)| self.active(*i))
            .map(|(_, m)| u32::from(m.weight))
            .sum()
    }
}

fn bit(w: &[u8; 32], i: u16) -> bool {
    let i = usize::from(i);
    i < 256 && w.get(31 - i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1)
}

fn id32(s: &str) -> Result<[u8; 32], SdkError> {
    unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

fn word(out: &[u8], at: usize) -> Option<U256> {
    out.get(at..at.checked_add(32)?).map(U256::from_be_slice)
}

fn small(out: &[u8], at: usize, max: u64) -> Option<usize> {
    word(out, at)
        .filter(|w| *w <= U256::from(max))
        .and_then(|w| usize::try_from(w).ok())
}

/// `registrationOf(ua).keyData`, at most 256 slots' bytes.
fn decode_key_data(out: &[u8]) -> Option<Vec<u8>> {
    let off = small(out, 32, 1 << 20)?;
    let len = small(out, off, 4 + 36 * 256)?;
    out.get(off + 32..off + 32 + len).map(<[u8]>::to_vec)
}

/// The `msig` `ua` at the read's block, read at the generation that holds it (F2, [`Line`]): `None` when no generation holds
/// an `msig` of that id; an answer that does not decode is the endpoint's failure.
async fn view_at(
    pool: &EvmPool,
    at: &At,
    line: &Line,
    ua: &[u8; 32],
) -> Result<Option<View>, ReadError> {
    let bad = || crate::line::malformed(at, "an msig view that does not decode");
    let Some(holder) = line.holder(pool, at, *ua).await? else {
        return Ok(None);
    };
    let first =
        decode_key_data(&call_at(pool, at, holder, "registrationOf(bytes32)", &[*ua]).await?)
            .ok_or_else(bad)?;
    if scaas_ua::derive_ua(MSIG, &first, false).ok() != Some(*ua) {
        return Ok(None);
    }
    let current = decode_structure(&call_at(pool, at, holder, "msigOf(bytes32)", &[*ua]).await?)
        .ok_or_else(bad)?;
    let st = call_at(pool, at, holder, "msigStateOf(bytes32)", &[*ua]).await?;
    let w = |i: usize| -> Result<[u8; 32], ReadError> {
        st.get(32 * i..32 * i + 32)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)
    };
    if st.len() != 96 {
        return Err(bad());
    }
    Ok(Some(View {
        holder,
        version: u64::try_from(U256::from_be_bytes(w(0)?)).map_err(|_| bad())?,
        enabled: w(1)?,
        accepted: w(2)?,
        first,
        current,
    }))
}

/// The views of `ids` and of each `msig` member of their current structures (two levels) at the read's block; `None` when
/// one of `ids` is no `msig`.
async fn views_at(
    pool: &EvmPool,
    at: &At,
    line: &Line,
    ids: &[[u8; 32]],
) -> Result<Option<HashMap<[u8; 32], View>>, ReadError> {
    let mut out = HashMap::new();
    for id in ids {
        let Some(v) = view_at(pool, at, line, id).await? else {
            return Ok(None);
        };
        let Ok(s) = MsigStructure::from_key_data(&v.current) else {
            return Err(crate::line::malformed(
                at,
                "an msig structure that does not parse",
            ));
        };
        for m in s.members {
            if m.kind == MSIG && !out.contains_key(&m.id) {
                let Some(mv) = view_at(pool, at, line, &m.id).await? else {
                    return Ok(None);
                };
                out.insert(m.id, mv);
            }
        }
        out.insert(*id, v);
    }
    Ok(Some(out))
}

/// [`views_at`] as one read (F2's [`read_line`]: one endpoint, one block, the latest; review A2-2) with the line it was read
/// on; `Argument` when one of `ids` is no `msig`.
async fn views(
    sdk: &Sdk,
    chain: &str,
    ids: &[[u8; 32]],
) -> Result<(HashMap<[u8; 32], View>, Line), SdkError> {
    let ids = ids.to_vec();
    let ids = &ids;
    let (v, line) = read_line(
        sdk,
        chain,
        BlockChoice::Latest,
        Purpose::Plain,
        |pool, at, line| async move { views_at(&pool, &at, &line, ids).await },
    )
    .await?;
    Ok((v.ok_or(SdkError::Argument)?, line))
}

/// The `msig` `ua` for a pool's custody check (ZAP-0053, ZAP-0077; PQP-0112): its first and current structures, every current
/// member's registered key data and, with `kem`, the registry's word of that slot (a version's `kemPkHash`), all at one final
/// block of one node, chosen by public words alone. `Argument`: no `msig` of that id there.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub(crate) async fn custody_read(
    sdk: &Sdk,
    chain: &str,
    ua: [u8; 32],
    kem: Option<[u8; 32]>,
) -> Result<crate::confidential::receive::MsigRead, SdkError> {
    use crate::confidential::{receive::MsigRead, words};
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let last = crate::op::final_block(&chain_profile);
    let slot = kem;
    let read = |pool: Arc<EvmPool>, at: At, line: Line| async move {
        let Some(v) = view_at(&pool, &at, &line, &ua).await? else {
            return Ok(None);
        };
        let bad = |what| crate::line::malformed(&at, what);
        let s = MsigStructure::from_key_data(&v.current)
            .map_err(|_| bad("an msig structure that does not parse"))?;
        let mut members = vec![];
        for m in s.members {
            // a native id has no record: its address is its key
            let key = match line.holder(&pool, &at, m.id).await? {
                Some(h) => {
                    let out = call_at(&pool, &at, h, "registrationOf(bytes32)", &[m.id]).await?;
                    decode_key_data(&out)
                        .ok_or_else(|| bad("a registration that does not decode"))?
                }
                None => vec![],
            };
            members.push((m.kind, m.id, key));
        }
        let kem = match slot {
            Some(s) => words::word(&pool, &at, v.holder, &s).await?,
            None => [0; 32],
        };
        Ok(Some((v, members, kem)))
    };
    let (out, _) = read_line(sdk, chain, last, words::PURPOSE, read).await?;
    let (v, members, kem) = out.ok_or(SdkError::Argument)?;
    Ok(MsigRead {
        first: v.first,
        current: v.current,
        version: v.version,
        enabled: v.enabled,
        members,
        kem,
    })
}

/// The keys of `slots` in their order (a slot's key, then an `msig` slot's leaves); a key that is an `msig` itself `Argument`.
/// A slot signed elsewhere (`Signed`) has none.
async fn open(sdk: &Sdk, slots: &[MsigSlot]) -> Result<Vec<Key>, SdkError> {
    let mut keys = vec![];
    for s in slots {
        let refs: Vec<&KeyRef> = match s {
            MsigSlot::Member { key, .. } => vec![key],
            MsigSlot::Msig { members, .. } => members.iter().map(|l| &l.key).collect(),
            MsigSlot::Signed { .. } => vec![],
        };
        for r in refs {
            // a slot's key is a single key: never an `msig` nor a `bls12381-multi` group (M16; a group slot PLANNED)
            if matches!(r, KeyRef::Msig { .. } | KeyRef::BlsMulti { .. }) {
                return Err(SdkError::Argument);
            }
            keys.push(key_opened(sdk, r).await?);
        }
    }
    Ok(keys)
}

/// `scaas-ua`'s slots over the opened `keys` (as [`open`] ordered them).
fn ua_slots<'a>(slots: &[MsigSlot], keys: &'a [Key]) -> Result<Vec<Slot<'a>>, SdkError> {
    let mut it = keys.iter();
    let mut next = || it.next().map(Key::signer).ok_or(SdkError::Internal);
    slots
        .iter()
        .map(|s| {
            Ok(match s {
                MsigSlot::Member { index, .. } => Slot::Member {
                    index: *index,
                    key: next()?,
                },
                MsigSlot::Msig { index, members } => Slot::Msig {
                    index: *index,
                    members: members
                        .iter()
                        .map(|l| Ok((l.index, next()?)))
                        .collect::<Result<_, SdkError>>()?,
                },
                MsigSlot::Signed { .. } => return Err(SdkError::Argument),
            })
        })
        .collect()
}

/// Each inner `msig` the slots name, with the leaves they name of it, `structure` the outer's.
fn leaves<'a>(
    views: &'a HashMap<[u8; 32], View>,
    structure: &MsigStructure,
    slots: &[MsigSlot],
) -> Result<Vec<(&'a View, Vec<u16>)>, SdkError> {
    let mut all = vec![];
    for s in slots {
        let leaves: Vec<u16> = match s {
            MsigSlot::Msig { members, .. } => members.iter().map(|l| l.index).collect(),
            // review A2-11: a slot signed elsewhere names its inner leaves too, checked as a local slot's
            MsigSlot::Signed { member, .. } => {
                let m = member_of(member)?;
                if m.members.is_empty() {
                    continue;
                }
                m.members.iter().map(|l| l.index).collect()
            }
            MsigSlot::Member { .. } => continue,
        };
        let id = structure
            .members
            .get(usize::from(s.index()))
            .ok_or(SdkError::Argument)?
            .id;
        all.push((views.get(&id).ok_or(SdkError::Argument)?, leaves));
    }
    Ok(all)
}

/// The kind of every slot that signs `p` where an `msig` signs it, an inner `msig`'s own slots after them all, by the current
/// structures: what its quote adds up. Empty: another signer.
pub(crate) async fn signing_kinds(
    sdk: &Sdk,
    p: &crate::op::Prepared,
) -> Result<Vec<u16>, SdkError> {
    match (p.signer(), &p.t.signed) {
        (KeyRef::Msig { ua, slots }, _) => slot_kinds(sdk, &p.chain(), &ua, &slots).await,
        // an operation signed elsewhere: its signature names the slots
        (KeyRef::Signed { signer }, Some((sig, MSIG))) => {
            carried_kinds(sdk, &p.chain(), &signer, sig).await
        }
        _ => Ok(vec![]),
    }
}

/// The kind of every slot the signature `sig` (a `UASig`'s JSON) of the `msig` `ua` carries, as [`signing_kinds`] gives a signer's.
pub(crate) async fn carried_kinds(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    sig: &Value,
) -> Result<Vec<u16>, SdkError> {
    let members = sig.get("members").and_then(Value::as_array);
    let slot = |m: &Value| {
        let member = m.to_string();
        let index = member_of(&member)?.index;
        Ok(MsigSlot::Signed { index, member })
    };
    let slots = members.ok_or(SdkError::Argument)?.iter().map(slot);
    let slots = slots.collect::<Result<Vec<_>, SdkError>>()?;
    slot_kinds(sdk, chain, ua, &slots).await
}

/// The kinds of `slots` of the `msig` `ua` in the current structures, an inner `msig`'s own slots after them all.
pub(crate) async fn slot_kinds(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
) -> Result<Vec<u16>, SdkError> {
    let ua = id32(ua)?;
    let (views, _) = views(sdk, chain, &[ua]).await?;
    kinds_in(&views, views.get(&ua).ok_or(SdkError::Internal)?, slots)
}

/// [`slot_kinds`] of the `msig` `v` by the `views` it was read with.
fn kinds_in(
    views: &HashMap<[u8; 32], View>,
    v: &View,
    slots: &[MsigSlot],
) -> Result<Vec<u16>, SdkError> {
    let kind = |s: &MsigStructure, i: u16| {
        let m = s.members.get(usize::from(i)).ok_or(SdkError::Argument)?;
        Ok::<_, SdkError>(m.kind)
    };
    let outer = structure(&v.current)?;
    let own = slots.iter().map(|s| kind(&outer, s.index()));
    let mut kinds = own.collect::<Result<Vec<_>, _>>()?;
    for (v, named) in leaves(views, &outer, slots)? {
        let inner = structure(&v.current)?;
        for i in named {
            kinds.push(kind(&inner, i)?);
        }
    }
    Ok(kinds)
}

/// Each `msig` slot's leaves enabled and accepted in that inner `msig`, `structure` the outer's (CTR-UA-0037: an inner names
/// no signer until then). `Argument` before anything is signed.
fn leaves_active(
    views: &HashMap<[u8; 32], View>,
    structure: &MsigStructure,
    slots: &[MsigSlot],
) -> Result<(), SdkError> {
    for (v, leaves) in leaves(views, structure, slots)? {
        if leaves.iter().any(|i| !v.active(*i)) {
            return Err(SdkError::MsigSlotInactive);
        }
    }
    Ok(())
}

/// `slots` reach the threshold of `v` with none to spare, each once, and so do the leaves named of each inner `msig`: `UAPoP`
/// otherwise, before a key here is opened. [`msig_combine`] holds the outer set to the same afterwards, a repeated slot by
/// `Argument`.
fn slots_minimal(
    views: &HashMap<[u8; 32], View>,
    v: &View,
    slots: &[MsigSlot],
) -> Result<(), SdkError> {
    let mut sets = leaves(views, &structure(&v.current)?, slots)?;
    sets.push((v, slots.iter().map(MsigSlot::index).collect()));
    for (v, mut set) in sets {
        set.sort_unstable();
        if !msig_slots_minimal(&v.current, &set).map_err(ua_err)? {
            return Err(ua_err(scaas_ua::UAError::Pop));
        }
    }
    Ok(())
}

/// Every slot enabled and accepted in `v` (the outer `msig`), and every leaf in its inner one: `MsigSlotInactive` otherwise
/// (M2).
fn slots_active(
    views: &HashMap<[u8; 32], View>,
    v: &View,
    slots: &[MsigSlot],
) -> Result<(), SdkError> {
    for s in slots {
        if !v.active(s.index()) {
            return Err(SdkError::MsigSlotInactive);
        }
    }
    leaves_active(views, &structure(&v.current)?, slots)
}

/// The most slots an inner `msig` has under the `msig-inner` rows: they are measured at this count, every slot signing.
const INNER_SLOTS: usize = 16;

/// What the signatures `members`, of the slots of `s` (its inner structures in `views`), bring to the write `entry`: its gas
/// rows by the structure's `count` of members, and each signature's place, `place(i)` that of `members[i]`, at the longest its
/// signer makes. An `msig` slot's own `sig` is its version's public tag and stays. An inner `msig` above [`INNER_SLOTS`] has no
/// row: no figure, so no quote.
fn held_by(
    entry: &str,
    s: &MsigStructure,
    count: usize,
    views: &HashMap<[u8; 32], View>,
    members: &[MemberSig],
    place: impl Fn(usize) -> String,
) -> Result<(GasShape, Blanks), SdkError> {
    let mut g = GasShape {
        rows: vec![(entry.into(), "msig".into())],
        members: count as u64,
        signers: vec![],
    };
    let mut at = vec![];
    let longest = |kind: u16, sig: &[u8]| {
        let l = scaas_ua::verify::signature_len(kind).unwrap_or(0);
        l.max(sig.len())
    };
    let slot = |s: &MsigStructure, i: u16| {
        let m = s.members.get(usize::from(i)).ok_or(SdkError::Argument)?;
        Ok::<_, SdkError>((m.kind, m.id))
    };
    for (i, m) in members.iter().enumerate() {
        let (kind, id) = slot(s, m.index)?;
        let p = place(i);
        if kind != MSIG {
            g.signers.push(slot_signer(kind));
            at.push((format!("{p}/sig"), longest(kind, &m.sig)));
            continue;
        }
        let inner = structure(&views.get(&id).ok_or(SdkError::Argument)?.current)?;
        g.rows.push((entry.into(), "msig-inner".into()));
        if inner.members.len() > INNER_SLOTS {
            g.signers.push(u16::MAX);
        }
        for (j, l) in m.members.iter().enumerate() {
            let (kind, _) = slot(&inner, l.index)?;
            g.signers.push(slot_signer(kind));
            at.push((format!("{p}/members/{j}/sig"), longest(kind, &l.sig)));
        }
    }
    Ok((g, at))
}

fn ua_err(e: scaas_ua::UAError) -> SdkError {
    SdkError::Ua(e.into())
}

fn structure(kd: &[u8]) -> Result<MsigStructure, SdkError> {
    MsigStructure::from_key_data(kd).map_err(ua_err)
}

/// The domain a native member of the `msig` `v` signs `UAAuth` in (F2, CTR-UA-0060): the generation that holds it, at its
/// generation on `line`.
fn domain(sdk: &Sdk, chain: &str, line: &Line, v: &View) -> Result<scaas_ua::Domain, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, chain)?;
    Ok(line.domain(Some(v.holder), chain_id, id32(&chain_profile.chain_uid)?))
}

/// A `MemberSig` from its JSON (`{index, members: [{index, sig}], sig}`, `0x` hex), as [`members_json`] writes one: bounded
/// (64 KiB, 256 inner signatures), else `Argument`.
fn member_of(s: &str) -> Result<MemberSig, SdkError> {
    if s.len() > 64 << 10 {
        return Err(SdkError::Argument);
    }
    let v: Value = serde_json::from_str(s).map_err(|_| SdkError::Argument)?;
    let index = |v: &Value| -> Result<u16, SdkError> {
        let n = match v.get("index") {
            Some(Value::Number(n)) => n.as_u64(),
            Some(Value::String(s)) => s.parse().ok(),
            _ => None,
        };
        n.and_then(|n| u16::try_from(n).ok())
            .ok_or(SdkError::Argument)
    };
    let sig = |v: &Value| {
        v.get("sig")
            .and_then(Value::as_str)
            .ok_or(SdkError::Argument)
            .and_then(unhex)
    };
    let inner = v
        .get("members")
        .and_then(Value::as_array)
        .ok_or(SdkError::Argument)?;
    if inner.len() > 256 {
        return Err(SdkError::Argument);
    }
    Ok(MemberSig {
        index: index(&v)?,
        members: inner
            .iter()
            .map(|m| {
                Ok(InnerSig {
                    index: index(m)?,
                    sig: sig(m)?,
                })
            })
            .collect::<Result<_, SdkError>>()?,
        sig: sig(&v)?,
    })
}

/// F1 (review 2026-11-20): a slot signed on another device names what it signed (`ua`, `purpose`, `digest`, as
/// [`crate::op::Op::member_sign`] writes them); the submitting device combines it only over its own prepared operation:
/// `PreparedStale` when it names another (that device prepared another nonce or `validUntil`, or the JSON is of another
/// operation), `Argument` when it names none. The signatures themselves stay the registry's to check (PLANNED: a
/// `scaas-ua` verifier of a `MemberSig`).
fn bound_to(
    member: &str,
    ua: &[u8; 32],
    purpose: &[u8; 32],
    digest: &[u8; 32],
) -> Result<(), SdkError> {
    let v: Value = serde_json::from_str(member).map_err(|_| SdkError::Argument)?;
    let got = |k: &str| -> Result<[u8; 32], SdkError> {
        id32(v.get(k).and_then(Value::as_str).ok_or(SdkError::Argument)?)
    };
    if got("ua")? != *ua || got("purpose")? != *purpose || got("digest")? != *digest {
        return Err(SdkError::PreparedStale);
    }
    Ok(())
}

/// What the slots of an `msig` sign and what approves it before any of them does.
pub(crate) enum Check<'a> {
    /// an entry's struct by its [`Expect`], through `scaas-ua`'s generic calls (they refuse every pool struct)
    Entry(&'a TypedData, &'a Expect),
    /// an exclusion from a pool, whose checks its family's `check_exclude` has already made
    #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
    Exclusion(Box<scaas_ua::wallet::CheckedExclusion>),
    /// a public deposit of the `msig` into a Zether pool, over its building member's attestation, checked at a final block
    #[cfg(feature = "zether-anon")]
    PoolDeposit(
        &'a TypedData,
        Box<crate::confidential::pool_deposit::Cosign>,
    ),
    /// a ragequit of the `msig`'s deposit, its proof checked when it was prepared
    #[cfg(feature = "zether-anon")]
    PoolRagequit(
        &'a TypedData,
        Box<crate::confidential::pool_ragequit::Cosign>,
    ),
    /// one signature of an entry of the PQZ pool, by the pool's own signing call
    #[cfg(feature = "pqz")]
    Pqz(Box<crate::confidential::pqz_pool::cosign::Cosign>),
}

impl<'a> Check<'a> {
    /// Of the prepared operation `p`.
    pub(crate) async fn of(sdk: &Sdk, p: &'a crate::op::Prepared) -> Result<Self, SdkError> {
        #[cfg(feature = "zether-anon")]
        if p.t.name == crate::confidential::pool_deposit::PUBLIC {
            let c = crate::confidential::pool_deposit::Cosign::of(sdk, p).await?;
            return Ok(Check::PoolDeposit(&p.t.td, Box::new(c)));
        }
        #[cfg(feature = "zether-anon")]
        if p.t.name == crate::confidential::pool_ragequit::STRUCT {
            let c = crate::confidential::pool_ragequit::Cosign::of(sdk, p)?;
            return Ok(Check::PoolRagequit(&p.t.td, Box::new(c)));
        }
        #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
        if let Some(x) = crate::admin::exclusion::checked(sdk, p)? {
            return Ok(Check::Exclusion(Box::new(x)));
        }
        let _ = sdk;
        Ok(Check::Entry(&p.t.td, &p.t.expect))
    }

    fn td(&self) -> &TypedData {
        match self {
            Check::Entry(td, _) => td,
            #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
            Check::Exclusion(x) => x.typed_data(),
            #[cfg(feature = "zether-anon")]
            Check::PoolDeposit(td, _) | Check::PoolRagequit(td, _) => td,
            #[cfg(feature = "pqz")]
            Check::Pqz(c) => c.td(),
        }
    }

    /// Every signature an `msig` gives the prepared `p`, the entry's own first ([`Self::of`]); a hidden deposit into the PQZ
    /// pool has two.
    async fn all(sdk: &Sdk, p: &'a crate::op::Prepared) -> Result<Vec<Self>, SdkError> {
        #[cfg(feature = "pqz")]
        if let Some(all) = crate::confidential::pqz_pool::cosign::Cosign::of(sdk, p).await? {
            return Ok(all.into_iter().map(|c| Check::Pqz(Box::new(c))).collect());
        }
        Ok(vec![Self::of(sdk, p).await?])
    }

    /// The statement signed beside the entry, whose `MemberSig` stands under that name in the entry's.
    fn beside(&self) -> Option<&'static str> {
        match self {
            #[cfg(feature = "pqz")]
            Check::Pqz(c) => c.beside(),
            _ => None,
        }
    }

    /// `slots` with each one signed elsewhere at its `MemberSig` of this very statement. `Argument`: it holds none.
    fn slots(&self, slots: &[MsigSlot]) -> Result<Vec<MsigSlot>, SdkError> {
        let Some(k) = self.beside() else {
            return Ok(slots.to_vec());
        };
        let own = |s: &MsigSlot| {
            let MsigSlot::Signed { index, member } = s else {
                return Ok(s.clone());
            };
            let v: Value = serde_json::from_str(member).map_err(|_| SdkError::Argument)?;
            let member = v.get(k).ok_or(SdkError::Argument)?.to_string();
            Ok(MsigSlot::Signed {
                index: *index,
                member,
            })
        };
        slots.iter().map(own).collect()
    }

    /// Whether a slot's `MemberSig` names the structure's version it was made over, and is refused over another.
    fn versioned(&self) -> bool {
        #[cfg(feature = "pqz")]
        {
            matches!(self, Check::Pqz(_))
        }
        #[cfg(not(feature = "pqz"))]
        {
            false
        }
    }
}

/// The operation the slots of one `msig` sign, and, for a shield to the `msig`'s own UA, what this wallet read of the token.
/// Every slot is signed by `scaas-ua`'s checked member calls (CLI-SGN-0088; `CheckedExclusion::sign_slot`), which take the
/// typed struct or what was made of it by its own check: no digest reaches a member's key from here.
struct Asked<'a> {
    check: &'a Check<'a>,
    own_shield: Option<OwnShield>,
}

impl<'a> Asked<'a> {
    /// `ua`'s operation on `chain`; a shield to `ua` itself asks its token's opening of a strict majority of the chain's nodes
    /// (the pool's codes where the list has none), and on a token with the opening it is `PqzOpeningUnsupported` before any slot
    /// signs.
    async fn of(
        sdk: &Sdk,
        chain: &str,
        ua: &[u8; 32],
        check: &'a Check<'a>,
    ) -> Result<Self, SdkError> {
        let td = check.td();
        let v = td.to_value();
        let named = |p: &str| v.pointer(p).and_then(Value::as_str);
        let to = named("/message/toUA");
        let own = td.primary_type() == "UAShield" && to.map(id32).transpose()? == Some(*ua);
        let own_shield = match own {
            false => None,
            true => {
                let (chain_profile, _, pool) = evm(sdk, chain)?;
                let token = named("/domain/verifyingContract").ok_or(SdkError::Argument)?;
                let token = crate::op::addr20(&token.to_ascii_lowercase())?;
                let (p, slot) = (&pool, U256::from_be_bytes(crate::line::pqz_root()));
                let read =
                    |at: At| async move { p.storage_at(&at, Address::from(token), slot).await };
                let word = pool
                    .read_at_block_agreed(BlockChoice::Depth(1), Purpose::FeedsDecryption, read)
                    .await?;
                let token_slot0: [u8; 32] = word.value.to_be_bytes();
                // the opening flag, the byte at offset 25 of the slot
                if token_slot0[31 - 25] != 0 {
                    return Err(SdkError::PqzOpeningUnsupported);
                }
                Some(OwnShield::NoOpening {
                    chain_uid: id32(&chain_profile.chain_uid)?,
                    token,
                    token_slot0,
                    strict_majority: true,
                })
            }
        };
        Ok(Self { check, own_shield })
    }
}

/// The `msig` `ua` as `scaas-ua`'s pool calls take it in their JSON, by the current `views`: `{first, structures, inner}`, and
/// the registry's domain where a native member signs.
#[cfg(feature = "pqz")]
fn told(
    ua: &[u8; 32],
    first: &[u8],
    views: &HashMap<[u8; 32], View>,
    d: Option<&scaas_ua::Domain>,
) -> Value {
    let now = |(id, v): (&[u8; 32], &View)| {
        json!({"id": hex(id), "keyData": hex(&v.current), "enabled": hex(&v.enabled),
        "tag": v.version})
    };
    let inner = views.iter().filter(|(id, _)| *id != ua);
    let inner = inner.map(|(id, v)| json!({"id": hex(id), "keyData": hex(&v.first)}));
    let mut out = json!({"first": hex(first), "structures": views.iter().map(now).collect::<Vec<_>>(),
        "inner": inner.collect::<Vec<_>>()});
    if let (Some(d), Some(o)) = (d, out.as_object_mut()) {
        let of = json!({"generation": d.generation, "chainId": d.chain_id, "registry": hex(&d.registry),
            "chainUid": hex(&d.chain_uid)});
        o.insert("registry".into(), of);
    }
    out
}

/// The version of the `msig` `v` and, of an `msig` slot `i`, its member's own: what a slot's signature of a pool's entry was made
/// over, so that one whose structure changed since is refused before a send (PQP-0116).
fn versions(
    views: &HashMap<[u8; 32], View>,
    v: &View,
    i: u16,
) -> Result<[(&'static str, Option<u64>); 2], SdkError> {
    let s = structure(&v.current)?;
    let m = s.members.get(usize::from(i)).ok_or(SdkError::Argument)?;
    let inner = views.get(&m.id).filter(|_| m.kind == MSIG);
    Ok([
        ("version", Some(v.version)),
        ("innerVersion", inner.map(|v| v.version)),
    ])
}

/// `PreparedStale`: the slot `i` signed `member` over another structure than the current one; `Argument`: it names none.
fn same_versions(
    views: &HashMap<[u8; 32], View>,
    v: &View,
    i: u16,
    member: &str,
) -> Result<(), SdkError> {
    let m: Value = serde_json::from_str(member).map_err(|_| SdkError::Argument)?;
    for (k, now) in versions(views, v, i)? {
        let signed = m.get(k).map(|n| n.as_u64().ok_or(SdkError::Argument));
        let signed = signed.transpose()?;
        if signed.is_none() && now.is_some() {
            return Err(SdkError::Argument);
        }
        if signed != now {
            return Err(SdkError::PreparedStale);
        }
    }
    Ok(())
}

/// One local slot's `MemberSig` (M1) of `asked`; a passkey or secure-element member through the external flow (M5: a dry run that
/// only refuses, then the device, then `scaas-ua` verifies its answer).
async fn slot_sig(
    sdk: &Sdk,
    views: &HashMap<[u8; 32], View>,
    first: &[u8],
    ua: &[u8; 32],
    s: &MsigSlot,
    asked: &Asked<'_>,
    d: Option<&scaas_ua::Domain>,
) -> Result<MemberSig, SdkError> {
    let keys = open(sdk, std::slice::from_ref(s)).await?;
    let current = |id: [u8; 32], _: Option<u64>| {
        views
            .get(&id)
            .map(|v| (v.current.clone(), v.enabled, v.version))
    }; // CTR-UA-0074: the current version's tag
    let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
    let own = asked.own_shield.as_ref();
    let sign = |slot: &Slot| -> Result<MemberSig, SdkError> {
        Ok(match asked.check {
            Check::Entry(td, expect) => {
                sign_scaas_member(first, &current, &inner, d, slot, td, expect, own)?
            }
            #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
            Check::Exclusion(x) => x.sign_slot(first, &current, &inner, d, slot)?,
            #[cfg(feature = "zether-anon")]
            Check::PoolDeposit(_, c) => c.sign_slot(first, &current, &inner, d, slot)?,
            #[cfg(feature = "zether-anon")]
            Check::PoolRagequit(_, c) => c.sign_slot(first, &current, &inner, d, slot)?,
            #[cfg(feature = "pqz")]
            Check::Pqz(c) => c.sign_slot(&told(ua, first, views, d), slot, &keys)?,
        })
    };
    if let (MsigSlot::Member { index, .. }, Some(Key::External(row, _))) = (s, keys.first()) {
        let reached = AtomicBool::new(false);
        let refuse = ExternalKey::new(row.key_ref(), |_| {
            reached.store(true, Ordering::SeqCst);
            Err(scaas_ua::wallet::Error::ExternalSignature)
        });
        let dry = sign(&Slot::Member {
            index: *index,
            key: &refuse,
        });
        if !reached.load(Ordering::SeqCst) {
            return Err(dry.err().unwrap_or(SdkError::Internal));
        }
        let td = asked.check.td();
        let message = scaas_ua::ua_message(MSIG, &scaas_purpose(td)?, &td.digest()?);
        let md = scaas_ua::member_digest(ua, &message.map_err(ua_err)?);
        let tag = scaas_ua::purpose_tag("member").map_err(ua_err)?;
        let answer = crate::op::external::answer(sdk, row, &tag, &md).await?;
        let device = ExternalKey::new(row.key_ref(), move |_| Ok(answer.clone()));
        return sign(&Slot::Member {
            index: *index,
            key: &device,
        });
    }
    let slots = ua_slots(std::slice::from_ref(s), &keys)?;
    sign(slots.first().ok_or(SdkError::Internal)?)
}

/// The `UASig` of the `msig` `ua` for the operation of `check`, by `slots` ([`uasigs`]).
async fn uasig(
    sdk: &Sdk,
    chain: &str,
    ua: &[u8; 32],
    slots: &[MsigSlot],
    check: &Check<'_>,
) -> Result<UASig, SdkError> {
    let one = uasigs(sdk, chain, ua, slots, std::slice::from_ref(check)).await?;
    one.into_iter().next().ok_or(SdkError::Internal)
}

/// The `UASig` of the `msig` `ua` for each of `checks`, by `slots` and the structures of one read (module doc): each slot signed
/// elsewhere checked to name this operation and every set to be minimal before a key here is opened, then each local slot by
/// [`slot_sig`], then `msig_combine`.
async fn uasigs(
    sdk: &Sdk,
    chain: &str,
    ua: &[u8; 32],
    slots: &[MsigSlot],
    checks: &[Check<'_>],
) -> Result<Vec<UASig>, SdkError> {
    let (views, line) = views(sdk, chain, &[*ua]).await?;
    let v = views.get(ua).ok_or(SdkError::Internal)?;
    let mut sets = Vec::with_capacity(checks.len());
    for check in checks {
        let slots = check.slots(slots)?;
        slots_active(&views, v, &slots)?;
        let td = check.td();
        // F1: every slot signed elsewhere is checked before a key here is opened
        for s in &slots {
            if let MsigSlot::Signed { index, member } = s {
                if member_of(member)?.index != *index {
                    return Err(SdkError::Argument);
                }
                bound_to(member, ua, &scaas_purpose(td)?, &td.digest()?)?;
                if check.versioned() {
                    same_versions(&views, v, *index, member)?;
                }
            }
        }
        slots_minimal(&views, v, &slots)?;
        sets.push(slots);
    }
    let native = open(sdk, slots)
        .await?
        .iter()
        .any(|k| matches!(k, Key::Native(..)));
    let d = match native {
        true => Some(domain(sdk, chain, &line, v)?),
        false => None,
    };
    let current = |id: [u8; 32], _: Option<u64>| {
        views
            .get(&id)
            .map(|v| (v.current.clone(), v.enabled, v.version))
    }; // CTR-UA-0074: the current version's tag
    let mut out = Vec::with_capacity(checks.len());
    for (check, slots) in checks.iter().zip(&sets) {
        let asked = Asked::of(sdk, chain, ua, check).await?;
        let mut members = Vec::with_capacity(slots.len());
        for s in slots {
            members.push(match s {
                MsigSlot::Signed { member, .. } => member_of(member)?,
                _ => slot_sig(sdk, &views, &v.first, ua, s, &asked, d.as_ref()).await?,
            });
        }
        out.push(msig_combine(&v.first, &current, &members)?);
    }
    Ok(out)
}

/// Every signature an `msig` gives the prepared entry `p` of the PQZ pool, each a `UASig`'s JSON, the entry's own first: its checks,
/// then its slots by one read of its structures.
#[cfg(feature = "pqz")]
pub(crate) async fn pool_sigs(
    sdk: &Sdk,
    p: &crate::op::Prepared,
    ua: &str,
    slots: &[MsigSlot],
) -> Result<Vec<Value>, SdkError> {
    let checks = Check::all(sdk, p).await?;
    #[cfg(test)]
    sdk.signs.fetch_add(1, Ordering::SeqCst);
    let sigs = uasigs(sdk, &p.chain(), &id32(ua)?, slots, &checks).await?;
    let json = |s: &UASig| {
        serde_json::from_str(&scaas_ua::json::uasig_json(s)).map_err(|_| SdkError::Internal)
    };
    sigs.iter().map(json).collect()
}

/// The kinds of the `slots` of the `msig` `ua`, an inner `msig`'s own slots after them all, once it may hold a PQZ key as it stands
/// now: `UAPqzHolder` for one that may not (CTR-PQZ-0012), before anything is proved or signed.
#[cfg(feature = "pqz")]
pub(crate) async fn pool_holder(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
) -> Result<([u8; 32], Vec<u16>), SdkError> {
    let ua = id32(ua)?;
    let (views, _) = views(sdk, chain, &[ua]).await?;
    let v = views.get(&ua).ok_or(SdkError::Internal)?;
    let current = |id: [u8; 32], _: Option<u64>| {
        views
            .get(&id)
            .map(|v| (v.current.clone(), v.enabled, v.version))
    };
    let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
    if !scaas_ua::wallet::msig_holds_pqz(&v.first, &current, &inner)? {
        return Err(ua_err(scaas_ua::UAError::PqzHolder(MSIG)));
    }
    Ok((ua, kinds_in(&views, v, slots)?))
}

/// An app record's `UASig` by the `msig` `ua` (PqVault's dedicated path, owner 2026-11-22): the records read as [`uasig`]
/// reads them, the slots checked enabled and accepted, their keys opened (local keys only: a slot signed elsewhere or a
/// stored key row `Argument`), the registry generation's domain when a member is native; `sign` builds the `UASig`.
#[cfg(feature = "app-core")]
pub(crate) async fn app_msig(
    sdk: &Sdk,
    chain: &str,
    ua: &[u8; 32],
    slots: &[MsigSlot],
    sign: impl FnOnce(
        &[u8],
        &scaas_ua::ua_portable::MsigAt,
        &scaas_ua::ua_portable::Inner,
        Option<&scaas_ua::Domain>,
        &[Slot],
    ) -> scaas_ua::wallet::Result<UASig>,
) -> Result<UASig, SdkError> {
    if slots.is_empty() || slots.iter().any(|s| matches!(s, MsigSlot::Signed { .. })) {
        return Err(SdkError::Argument);
    }
    let (views, line) = views(sdk, chain, &[*ua]).await?;
    let v = views.get(ua).ok_or(SdkError::Internal)?;
    slots_active(&views, v, slots)?;
    let keys = open(sdk, slots).await?;
    if keys.iter().any(|k| matches!(k, Key::External(..))) {
        return Err(SdkError::Argument);
    }
    let d = match keys.iter().any(|k| matches!(k, Key::Native(..))) {
        true => Some(domain(sdk, chain, &line, v)?),
        false => None,
    };
    let current = |id: [u8; 32], _: Option<u64>| {
        views
            .get(&id)
            .map(|v| (v.current.clone(), v.enabled, v.version))
    }; // CTR-UA-0074: the current version's tag
    let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
    Ok(sign(
        &v.first,
        &current,
        &inner,
        d.as_ref(),
        &ua_slots(slots, &keys)?,
    )?)
}

/// The `msig` `ua` authorizes on `chain` now (CTR-UA-0037; CLI-SDK-0041 (3)): `MsigSlotInactive` when its enabled and accepted
/// slots do not reach its threshold together, the name a signature by them would get; `Argument` when it is no `msig`.
#[cfg(feature = "dex")]
pub(crate) async fn authorizes(sdk: &Sdk, chain: &str, ua: &str) -> Result<(), SdkError> {
    let ua = id32(ua)?;
    let (views, _) = views(sdk, chain, &[ua]).await?;
    let v = views.get(&ua).ok_or(SdkError::Internal)?;
    let s = structure(&v.current)?;
    if v.active_weight(&s) < u32::from(s.threshold) {
        return Err(SdkError::MsigSlotInactive);
    }
    Ok(())
}

/// An operation's `UASig` by the `msig` `ua` (`KeyRef::Msig`, spec §13.4): its check first ([`check_first`]: `PolicyRefused`
/// before any member key signs), then [`uasig`] under the entry's purpose.
pub(crate) async fn sign_typed(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
    check: &Check<'_>,
) -> Result<UASig, SdkError> {
    let ua = id32(ua)?;
    check_first(sdk, slots, check).await?;
    uasig(sdk, chain, &ua, slots, check).await
}

/// The entry's check through the first local slot's key, a key that only refuses: `PolicyRefused` (or the typed data's own
/// error) before any member key signs; `Argument` when no slot is local. An exclusion's and a pool entry's checks take
/// no key and are done ([`Check::of`]).
async fn check_first(sdk: &Sdk, slots: &[MsigSlot], check: &Check<'_>) -> Result<(), SdkError> {
    let (td, expect) = match check {
        Check::Entry(td, expect) => (*td, *expect),
        #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
        Check::Exclusion(_) => return Ok(()),
        #[cfg(feature = "zether-anon")]
        Check::PoolDeposit(..) | Check::PoolRagequit(..) => return Ok(()),
        #[cfg(feature = "pqz")]
        Check::Pqz(_) => return Ok(()),
    };
    let probe = slots
        .iter()
        .find_map(|s| match s {
            MsigSlot::Member { key, .. } => Some(key),
            MsigSlot::Msig { members, .. } => members.first().map(|l| &l.key),
            MsigSlot::Signed { .. } => None,
        })
        .ok_or(SdkError::Argument)?;
    let k = key_opened(sdk, probe).await?;
    let asked = AtomicBool::new(false);
    let refuse = ExternalKey::new(k.signer().key_ref(), |_| {
        asked.store(true, Ordering::SeqCst);
        Err(scaas_ua::wallet::Error::ExternalSignature)
    });
    let dry = sign_scaas(&refuse, td, expect.clone());
    if !asked.load(Ordering::SeqCst) {
        return Err(dry.err().map_or(SdkError::Internal, SdkError::from));
    }
    Ok(())
}

/// The one local slot of a member's call: `Argument` for several slots or one signed elsewhere.
fn own_slot(slots: &[MsigSlot]) -> Result<&MsigSlot, SdkError> {
    match slots {
        [slot] if !matches!(slot, MsigSlot::Signed { .. }) => Ok(slot),
        _ => Err(SdkError::Argument),
    }
}

/// The `MemberSig` JSON of the one local slot in `slots` of the `msig` `ua` over what `check` holds (M1): its check first, then
/// the slot signs, its keys enabled and accepted. It names what it signed (`ua`, `purpose`, `digest`), for the submitting
/// device's check (F1). Nothing is sent.
#[cfg(feature = "dex")]
pub(crate) async fn member_typed(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
    check: &Check<'_>,
) -> Result<String, SdkError> {
    members_typed(sdk, chain, ua, slots, std::slice::from_ref(check)).await
}

/// [`member_typed`] of each of `checks`, the entry's own first, by one read of the structures: the others stand in the entry's under
/// their own names ([`Check::beside`]).
async fn members_typed(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
    checks: &[Check<'_>],
) -> Result<String, SdkError> {
    let slot = own_slot(slots)?;
    for check in checks {
        check_first(sdk, slots, check).await?;
    }
    let ua = id32(ua)?;
    let (views, line) = views(sdk, chain, &[ua]).await?;
    let v = views.get(&ua).ok_or(SdkError::Internal)?;
    slots_active(&views, v, slots)?;
    let d = match has_native(sdk, slot).await? {
        true => Some(domain(sdk, chain, &line, v)?),
        false => None,
    };
    let mut out = json!({});
    for check in checks {
        let asked = Asked::of(sdk, chain, &ua, check).await?;
        let m = slot_sig(sdk, &views, &v.first, &ua, slot, &asked, d.as_ref()).await?;
        let td = check.td();
        let (purpose, digest) = (scaas_purpose(td)?, td.digest()?);
        let j = members_json(&UASig {
            members: vec![m],
            ..Default::default()
        })?;
        let mut j = j.get(0).cloned().ok_or(SdkError::Internal)?;
        let o = j.as_object_mut().ok_or(SdkError::Internal)?;
        o.insert("ua".into(), Value::from(hex(&ua)));
        o.insert("purpose".into(), Value::from(hex(&purpose)));
        o.insert("digest".into(), Value::from(hex(&digest)));
        if check.versioned() {
            for (k, n) in versions(&views, v, slot.index())? {
                if let Some(n) = n {
                    o.insert(k.into(), Value::from(n));
                }
            }
        }
        match check.beside() {
            None => out = j,
            Some(k) => {
                let o = out.as_object_mut().ok_or(SdkError::Internal)?;
                o.insert(k.into(), j);
            }
        }
    }
    serde_json::to_string(&out).map_err(|_| SdkError::Internal)
}

impl crate::op::Op {
    /// One member's signature of a prepared operation signed by an `msig` (M1, owner 2026-11-19: members on different
    /// devices): `prepared`'s signer is `KeyRef::Msig` with exactly one local slot; the entry's check runs first, then that slot
    /// signs (its keys enabled and accepted, `MsigSlotInactive` otherwise). The `MemberSig` JSON the submitting device names as
    /// `MsigSlot::Signed`. Nothing is sent. `PreparedUnknown`, `PolicyRefused`, `Argument` (another signer, several slots).
    pub async fn member_sign(
        &self,
        prepared: Arc<crate::op::Prepared>,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                crate::op::Op::known(&sdk, &prepared)?;
                let KeyRef::Msig { ua, slots } = prepared.signer() else {
                    return Err(SdkError::Argument);
                };
                own_slot(&slots)?;
                let checks = Check::all(&sdk, &prepared).await?;
                // a path gone stale since the prepare: a signature of it could only be thrown away
                #[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
                crate::admin::exclusion::fresh(&sdk, &prepared).await?;
                members_typed(&sdk, &prepared.chain(), &ua, &slots, &checks).await
            })
            .await
    }
}

/// Whether `slot` holds a native member, by its opened keys as `uasig` decides (F7: an imported EVM key is a native member too).
async fn has_native(sdk: &Sdk, slot: &MsigSlot) -> Result<bool, SdkError> {
    Ok(open(sdk, std::slice::from_ref(slot))
        .await?
        .iter()
        .any(|k| matches!(k, Key::Native(..))))
}

/// `MemberSig[]` as the registry calls take them.
fn members_json(s: &UASig) -> Result<Value, SdkError> {
    let v: Value =
        serde_json::from_str(&scaas_ua::json::uasig_json(s)).map_err(|_| SdkError::Internal)?;
    v.get("members").cloned().ok_or(SdkError::Internal)
}

impl Account {
    /// The `msig` `ua` (`0x` + 64 hex) on `chain`'s registry: its first and current structures, each slot enabled and accepted
    /// apart, its update counter, whether it can authorize (CTR-UA-0037). `Argument`: no `msig` of that id there.
    pub async fn msig_state(&self, chain: String, ua: String) -> Result<MsigState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let id = id32(&ua)?;
                // one read (F2, A2-2): the view at its holder and each accepted slot's signature hash there
                let ((v, hashes), _) = read_line(
                    &sdk,
                    &chain,
                    BlockChoice::Latest,
                    Purpose::Plain,
                    |pool, at, line| async move {
                        let Some(v) = view_at(&pool, &at, &line, &id).await? else {
                            return Ok((None, vec![]));
                        };
                        let n =
                            MsigStructure::from_key_data(&v.current).map_or(0, |s| s.members.len());
                        let mut hashes = vec![];
                        for i in 0..n {
                            let i = u16::try_from(i).unwrap_or(u16::MAX);
                            hashes.push(match bit(&v.accepted, i) {
                                true => {
                                    let out = call_at(
                                        &pool,
                                        &at,
                                        v.holder,
                                        "memberSigHashOf(bytes32,uint256)",
                                        &[id, U256::from(i).to_be_bytes()],
                                    )
                                    .await?;
                                    Some(
                                        out.get(..32)
                                            .filter(|_| out.len() == 32)
                                            .ok_or_else(|| {
                                                crate::line::malformed(&at, "memberSigHashOf")
                                            })?
                                            .to_vec(),
                                    )
                                }
                                false => None,
                            });
                        }
                        Ok((Some(v), hashes))
                    },
                )
                .await?;
                let v = v.ok_or(SdkError::Argument)?;
                let current = structure(&v.current)?;
                let mut slots = vec![];
                let active_weight = v.active_weight(&current);
                for (i, m) in current.members.iter().enumerate() {
                    let i = u16::try_from(i).map_err(|_| SdkError::Internal)?;
                    let accepted = bit(&v.accepted, i);
                    let sig_hash = match hashes.get(usize::from(i)) {
                        Some(Some(h)) => hex(h),
                        _ => hex(&[0; 32]),
                    };
                    slots.push(MsigSlotState {
                        kind: m.kind,
                        id: hex(&m.id),
                        weight: m.weight,
                        enabled: bit(&v.enabled, i),
                        accepted,
                        sig_hash,
                    });
                }
                Ok(MsigState {
                    ua: hex(&id),
                    first: MsigStructureArgs::of(&structure(&v.first)?),
                    threshold: current.threshold,
                    slots,
                    version: v.version,
                    active: active_weight >= u32::from(current.threshold),
                    active_weight,
                })
            })
            .await
    }

    /// `registerMsig` of `req.structure` (spec §7): its `pop` by `req.slots` over the registration digest (`pop` v2; a native
    /// member's slot is not built here: `Argument`), the arguments by `scaas-ua` (`registration_args`), skipped when the UA is
    /// registered. An `msig` member must be registered first (its structures are read).
    pub async fn prepare_msig_register(
        &self,
        req: MsigRegister,
    ) -> Result<Vec<Arc<RegistryWrite>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let s = req.structure.typed()?;
                let kd = s.key_data();
                let ua = scaas_ua::derive_ua(MSIG, &kd, false).map_err(ua_err)?;
                let inners: Vec<[u8; 32]> = s.members.iter().filter(|m| m.kind == MSIG).map(|m| m.id).collect();
                let (views, _) = views(&sdk, &req.chain, &inners).await?;
                let mut signed = None;
                let pop = match req.slots.is_empty() {
                    true => json!([]),
                    false => {
                        leaves_active(&views, &s, &req.slots)?;
                        let hp = scaas_ua::holder_pop_message(MSIG, &ua, &kd, None, None, None, None)
                            .map_err(|_| SdkError::Argument)?;
                        let keys = open(&sdk, &req.slots).await?;
                        let current = |id: [u8; 32], _: Option<u64>| views.get(&id).map(|v| (v.current.clone(), v.enabled, v.version)); // CTR-UA-0074: the current version's tag
                        let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
                        // a native member signs the registration's typed data itself (M1)
                        let record = registration_typed_data(&ua, MSIG, &hp.pqz_key_hash, &hp.pqz_pop_hash)?;
                        let sig = msig_sig_current(
                            &kd,
                            &current,
                            &inner,
                            &scaas_ua::ua_portable::pop_v2_tag(),
                            &hp.registration_digest,
                            None,
                            Some(&record),
                            &ua_slots(&req.slots, &keys)?,
                        )?;
                        let place = |i| format!("/pop/{i}");
                        signed = Some(held_by("registerMsig", &s, s.members.len(), &views, &sig.members, place)?);
                        members_json(&sig)?
                    }
                };
                let inner: serde_json::Map<String, Value> =
                    views.iter().map(|(id, v)| (hex(id), json!(hex(&v.first)))).collect();
                let input = json!({"kind": MSIG, "keyData": hex(&kd), "pqzKey": "0x", "pqzPopHash": "0x", "pqzPop": "0x",
                    "kemPk": "0x", "pop": pop, "inner": inner});
                let r: Value = serde_json::from_str(
                    &scaas_ua::json::registration_args_json(&input.to_string()).map_err(|_| SdkError::Argument)?,
                )
                .map_err(|_| SdkError::Internal)?;
                let args = r.get("args").ok_or(SdkError::Internal)?;
                match signed {
                    None => writes(&sdk, &req.chain, &req.payer, ua, args, None).await,
                    // no member's signature leaves the device before the send is confirmed (CLI-SDK-0030)
                    s => writes_by(&sdk, &req.chain, &req.payer, ua, args, None, s).await,
                }
            })
            .await
    }

    /// `acceptMembership(ua, memberSig)` of `req.slot` (CTR-UA-0037), signed over typed `UAMembership{ua, member}` by
    /// `scaas-ua` (`membership_sig_current`, the current structure: an appended slot accepts too); landed when the slot's
    /// accepted bit is set. `None`: the slot accepted already.
    pub async fn prepare_accept_membership(
        &self,
        req: AcceptMembership,
    ) -> Result<Option<Arc<RegistryWrite>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let ua = id32(&req.ua)?;
                let (views, _) = views(&sdk, &req.chain, &[ua]).await?;
                let v = views.get(&ua).ok_or(SdkError::Internal)?;
                let index = req.slot.index();
                if bit(&v.accepted, index) {
                    return Ok(None);
                }
                // the slot itself accepts now; an inner `msig`'s leaves must count there
                let slots = [req.slot.clone()];
                let cur = structure(&v.current)?;
                leaves_active(&views, &cur, &slots)?;
                let keys = open(&sdk, &slots).await?;
                let current = |id: [u8; 32], _: Option<u64>| {
                    views
                        .get(&id)
                        .map(|v| (v.current.clone(), v.enabled, v.version))
                }; // CTR-UA-0074: the current version's tag
                let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
                let s = ua_slots(&slots, &keys)?;
                let m = membership_sig_current(
                    &v.first,
                    &current,
                    &inner,
                    s.first().ok_or(SdkError::Internal)?,
                )?;
                let entry = "acceptMembership";
                let one = std::slice::from_ref(&m);
                // its gas rows (controller call, owner auto-run 2026-11-19): by the current structure's members, the slot's
                // verify row
                let held = held_by(entry, &cur, cur.members.len(), &views, one, |_| {
                    "/memberSig".into()
                })?;
                let ms = members_json(&UASig {
                    members: vec![m],
                    ..Default::default()
                })?;
                let args =
                    json!({"ua": hex(&ua), "memberSig": ms.get(0).ok_or(SdkError::Internal)?});
                Ok(Some(
                    keep_signed(
                        &sdk,
                        &req.chain,
                        entry,
                        ua,
                        &args,
                        &req.payer,
                        Landed::Accepted(index),
                        held,
                    )
                    .await?,
                ))
            })
            .await
    }

    /// `updateMsig` (CTR-UA-0044): the stored structure, version and bits read from the registry, the update planned by
    /// `scaas-ua` (`plan_msig_update`: version = stored + 1, the target's own refusals, `Ua(KeyData)`; its warnings returned),
    /// signed by `req.slots` of the stored structure (enabled and accepted, minimal) over typed `UAMsigUpdate` for this one
    /// registry and chain; landed when the registry's version reaches it.
    pub async fn prepare_update_msig(&self, req: UpdateMsig) -> Result<MsigUpdatePlan, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let ua = id32(&req.ua)?;
                let (chain_profile, _, _) = evm(&sdk, &req.chain)?;
                // one read (F2, A2-2): the views and whether the `msig` holds a PQZ key, at its holder
                let ((views, key), _) = read_line(&sdk, &req.chain, BlockChoice::Latest, Purpose::Plain, |pool, at, line| async move {
                    let Some(views) = views_at(&pool, &at, &line, &[ua]).await? else {
                        return Ok((None, vec![]));
                    };
                    let h = views.get(&ua).map_or(line.bound(), |v| v.holder);
                    // M4: `pqzKeyAt(ua, 0)`: a key at version 0 once any is set
                    let key = call_at(&pool, &at, h, "pqzKeyAt(bytes32,uint64)", &[ua, [0; 32]]).await?;
                    Ok((Some(views), key))
                })
                .await?;
                let views = views.ok_or(SdkError::Argument)?;
                let v = views.get(&ua).ok_or(SdkError::Internal)?;
                // the update is signed for the generation that holds the `msig`, where it is written (`write_target`)
                let registry = v.holder;
                slots_active(&views, v, &req.slots)?;
                let mut enabled = [0u8; 32];
                for i in &req.enabled {
                    let i = usize::from(*i);
                    let b = enabled.get_mut(31usize.checked_sub(i / 8).ok_or(SdkError::Argument)?);
                    *b.ok_or(SdkError::Argument)? |= 1 << (i % 8);
                }
                // M4: the verifier and family facts are the caller's
                let state = MsigUpdateState {
                    current: structure(&v.current)?,
                    version: v.version,
                    enabled: v.enabled,
                    accepted: v.accepted,
                    holds_pqz_key: word(&key, 0).ok_or(SdkError::Argument)? != U256::ZERO,
                    verifier: req.verifier,
                    family_without_update: req.family_without_update,
                };
                let chain_uid = id32(&chain_profile.chain_uid)?;
                let (u, warnings) = plan_msig_update(
                    &state,
                    &ua,
                    &chain_uid,
                    &registry.into_array(),
                    &req.structure.typed()?,
                    &enabled,
                    req.valid_until_block,
                    false,
                )
                .map_err(ua_err)?;
                let keys = open(&sdk, &req.slots).await?;
                let current = |id: [u8; 32], _: Option<u64>| views.get(&id).map(|v| (v.current.clone(), v.enabled, v.version)); // CTR-UA-0074: the current version's tag
                let inner = |id: [u8; 32]| views.get(&id).map(|v| v.first.clone());
                let record = msig_update_typed_data(&u)?;
                let sig = msig_sig_current(
                    &v.first,
                    &current,
                    &inner,
                    &scaas_ua::purpose_tag("msig-update").map_err(ua_err)?,
                    &msig_update_digest(&u),
                    None,
                    Some(&record),
                    &ua_slots(&req.slots, &keys)?,
                )?;
                let s = MsigStructureArgs::of(&u.structure);
                let members: Vec<Value> = s
                    .members
                    .iter()
                    .map(|m| json!({"kind": m.kind, "id": m.id, "weight": m.weight}))
                    .collect();
                let input = json!({"ua": hex(&ua), "chainUid": hex(&chain_uid), "registry": format!("{registry:#x}"),
                    "version": u.version, "threshold": s.threshold, "members": members,
                    "enabled": U256::from_be_bytes(u.enabled).to_string(), "validUntilBlock": u.valid_until_block,
                    "sigs": members_json(&sig)?});
                let out: Value = serde_json::from_str(
                    &scaas_ua::json::msig_update_json(&input.to_string()).map_err(|_| SdkError::Argument)?,
                )
                .map_err(|_| SdkError::Internal)?;
                let args = out.get("args").ok_or(SdkError::Internal)?;
                // M3: landed when the registry's version reached it and its current structure is this update's
                let hash = scaas_ua::keccak256(&u.structure.key_data());
                // its gas rows (controller call, owner auto-run 2026-11-19): by the new structure's members, each signing slot of
                // the stored one by its verify row
                let (n, place) = (u.structure.members.len(), |i| format!("/sigs/{i}"));
                let held = held_by("updateMsig", &state.current, n, &views, &sig.members, place)?;
                let landed = Landed::MsigUpdate(u.version, hash);
                let write = keep_signed(&sdk, &req.chain, "updateMsig", ua, args, &req.payer, landed, held).await?;
                Ok(MsigUpdatePlan {
                    write,
                    warnings: warnings.iter().map(|w| format!("{w:?}")).collect(),
                })
            })
            .await
    }
}

#[cfg(test)]
#[path = "msig_tests.rs"]
pub(crate) mod tests;
