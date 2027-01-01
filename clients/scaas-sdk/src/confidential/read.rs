// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The SDK's reading layer for Zether (spec §9.4, CLI-SDK-0010; plan T15): the words `ua-rs`'s Zether facade decrypts and proves
//! over, read so that requirements 1 to 7 of [CLI-UAL-0031] to [CLI-UAL-0037] hold. Ported from zether-prover's
//! `zether-read-balance` (the factory record, the clone check, the account words) and its `state::LAYOUT`.
//!
//! - **R1** every request is `Purpose::FeedsDecryption` through the chain profile's list (`scaas-rpc`: no discovered endpoint alone;
//!   under `strict_majority` a named or default member in the agreeing group).
//! - **R2** the session's pool is pinned to the chain profile's `(chain_id, chain_uid)`; an endpoint of another pair is dropped; the
//!   token's `ChainEnv.chainUid` must be the chain profile's too.
//! - **R3** one block, the chain profile's final block ([`final_block`]: `Finalized` or `Depth(d)`, never the plain reads' `Depth(1)`),
//!   every request by number and hash (EIP-1898, `requireCanonical`).
//! - **R4** storage words (`eth_getStorageAt`) and code (`eth_getCode`) only, except the line's two address reads: this file
//!   makes no `eth_call` (a test reads it); the `eth_call`s reached are `words.rs`'s `holderOf` (`held_at`) and `kindHome`
//!   (`kind_home`) on the bound registry, at the same block under the same purpose, which choose the address the key records
//!   are read at (a test counts them; reviews A2-10, B-18). Each pointer's code is checked by what it must hold: the token's code is exactly a clone of a
//!   chain-neutral release with its `ChainEnv` (`scaas_ua::factory::clone_env`), a key pointer's code is `0x00 ‖ Y` with
//!   `UA(Y)` the UA it is the record of.
//! - **R5** the token is catalogued by the chain profile's factory: `_rec[token]` (slot 8, word 1) is class TOKEN and a Zether kind.
//! - **R6** the registry the token's `ChainEnv` names holds, for the holder's UA, the record of kind `0x0141` whose `Y` is the
//!   handle's (and for each recipient UA its own `Y`).
//! - **R7** [`zether`] fetches a **fixed set** of words, chosen by the token and the UAs only (every point's four data words
//!   whether the point is empty or not), and returns them; every check and the decryption run after the pool returned, so a
//!   failure never makes the pool ask another endpoint.
//!
//! UNAUDITED.
use super::words::{
    add, be, class_kind, code_within, held_at, kind_home, map_slot, rec_slot, word, CLASS_TOKEN,
    CODE_MAX, PURPOSE, W,
};
use super::zether_second::{RawSecond, Second};
use crate::op::{addr20, evm, final_block, hex, unhex};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{ReadAt, ReadError};
use serde_json::{json, Value};
use zether_prover::aud2_state::SECOND_LAYOUT;
use zether_prover::state::{LAYOUT, ROOT, TAX_LAYOUT};

/// The Zether kinds (`IOpenFactory.TokenKind`: NORMAL_ZETHER, WRAPPED_ZETHER, NORMAL_ZETHER_REGULATED,
/// WRAPPED_ZETHER_REGULATED) of the factory record (R5).
pub(super) const ZETHER_KINDS: [u16; 4] = [2, 3, 10, 11];
/// `UAStore.Layout.records` (registry slot 0): `kind(16) ‖ registeredAt(40) ‖ keyPtr(160) ‖ index(40)` from the low end.
const REG_RECORDS_SLOT: u64 = 0;
const ZETHER_UA_KIND: u16 = 0x0141;
/// A stored G1 point: 128 bytes, a long-form `bytes` of four data words (length word `2·128 + 1`).
const POINT_WORDS: u64 = 4;
const POINT_LEN_WORD: u64 = 2 * 128 + 1;

/// What one endpoint returned for the fixed set, unchecked (compared whole under `strict_majority`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    modes: W,
    /// `auditorKey`'s length word, then its four data words
    auditor: Vec<W>,
    /// the six slots of `acct[ua]`
    account: Vec<W>,
    /// the four data words of each of `accC`, `accD`, `pendC`, `pendD`, in that order
    data: Vec<(W, W)>,
    /// each UA's registry record word and the code at its key pointer (the holder's first)
    keys: Vec<(W, Vec<u8>)>,
    list: RawList,
    second: Option<RawSecond>,
}

/// A checked read: the facade's words of the holder's account, the token's modes and auditor key, the recipients' keys.
#[derive(Debug, Clone)]
pub(crate) struct Read {
    pub block: u64,
    /// `{family, chainId, chainUid, token, block, psid, ua, account, accountData}` (zether-prover `state`)
    pub words: Value,
    /// `auditorMode(8)` of the modes word
    pub auditor_mode: u8,
    /// `disclosureMode(8)` of the modes word (`ZetherTypes.DisclosureMode`: 0 BUNDLE, 1 COMPACT)
    pub disclosure_mode: u8,
    /// the account's six slots (`acct[ua]`: four length words, the counters word, `modeNonce ‖ mode`)
    pub account: Vec<W>,
    /// the token's shared auditor key of now (128 bytes) when it has one
    pub y_aud: Option<Vec<u8>>,
    /// the registered `Y` of each UA after the holder's, in order
    pub ys: Vec<Vec<u8>>,
    pub auditors: Auditors,
    /// the payment's second auditor, the one asked for (SAU-0004)
    pub second: Option<Second>,
}

/// What a payment asks of the token's auditor list (ABS-0012): the parties whose auditor is resolved, and one UA named itself.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asked {
    pub parties: Vec<W>,
    pub listed: Option<W>,
    /// a payment's second auditor, its key read with the others
    pub second: Option<W>,
}

/// The token's auditor list at the read's block, for what was [`Asked`]; empty on a token created without the list (bit 32).
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct RawList {
    /// the block's timestamp: an entry counts from its `eta` on
    now: u64,
    /// each party, its own auditor, its group's; 0 for none
    parties: Vec<(W, W, W)>,
    /// each auditor's UA, its entry's first word and its key's words
    entries: Vec<(W, W, Vec<W>)>,
}

impl RawList {
    /// The list's words for what `asked` names alone: what a batch read of another account's lines leaves with the answer.
    pub(super) fn only(mut self, asked: &Asked) -> Self {
        self.parties.retain(|(p, ..)| asked.parties.contains(p));
        let of: Vec<W> = self.parties.iter().flat_map(|p| [p.1, p.2]).collect();
        self.entries
            .retain(|(a, ..)| of.contains(a) || asked.listed == Some(*a));
        self
    }
}

/// Which line of ABS-0002 answers a party's auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Shared,
    Group,
    Own,
}

/// An auditor on the token's list: its UA and its key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Auditor {
    pub ua: W,
    pub y: Vec<u8>,
}

/// The auditors on the token's list at one block, for what was [`Asked`] (ABS-0002, ABS-0003); public data.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Auditors {
    shared: Option<Auditor>,
    /// the entries on the list now
    enabled: Vec<Auditor>,
    parties: Vec<(W, W, W)>,
}

impl Auditors {
    /// `LegKeyMismatch`: an entry on the list whose key is not its UA's.
    pub(super) fn new(y_aud: Option<&[u8]>, l: RawList) -> Result<Self, SdkError> {
        let ua_of = |y: &[u8]| scaas_ua::derive_ua(ZETHER_UA_KIND, y, false).ok();
        let shared = match y_aud {
            Some(y) => Some(Auditor {
                ua: ua_of(y).ok_or(SdkError::Argument)?,
                y: y.to_vec(),
            }),
            None => None,
        };
        let mut enabled = vec![];
        for (ua, word, key) in &l.entries {
            if field(word, "listedAuditors[V].enabled")? == 0
                || field(word, "listedAuditors[V].eta")? > l.now
            {
                continue;
            }
            let y = auditor_key(key)?
                .filter(|y| ua_of(y).as_ref() == Some(ua))
                .ok_or(SdkError::LegKeyMismatch)?;
            enabled.push(Auditor { ua: *ua, y });
        }
        Ok(Auditors {
            shared,
            enabled,
            parties: l.parties,
        })
    }

    /// The shared auditor's key.
    pub(super) fn key(&self) -> Option<&[u8]> {
        self.shared.as_ref().map(|a| a.y.as_slice())
    }

    pub(super) fn shared(&self) -> Option<&Auditor> {
        self.shared.as_ref()
    }

    /// The auditors by their UAs, the shared one first.
    pub(super) fn shown(&self) -> String {
        let one = |a: &Auditor| hex(&a.ua);
        let shared = self.shared.as_ref().map_or("-".into(), one);
        let mut list: Vec<String> = self.enabled.iter().map(one).collect();
        list.sort();
        format!("{shared} {}", list.join(" ")).trim_end().to_owned()
    }

    /// The auditor `ua` when it is on the list now: the shared one, or an entry.
    pub(crate) fn listed(&self, ua: &W) -> Option<&Auditor> {
        self.shared
            .iter()
            .chain(&self.enabled)
            .find(|a| a.ua == *ua)
    }

    /// `party`'s auditor now, as `ZetherAuditorLib.resolve` answers it: its own, else its group's, each only while on the
    /// list by its entry, else the shared one. `Internal`: a party that was not asked for on a token with a list.
    pub(crate) fn of(&self, party: &W) -> Result<(&Auditor, Level), SdkError> {
        let entry = |ua: &W| self.enabled.iter().find(|a| a.ua == *ua);
        if !self.parties.is_empty() {
            let (_, own, group) = self
                .parties
                .iter()
                .find(|p| p.0 == *party)
                .ok_or(SdkError::Internal)?;
            if let Some(a) = entry(own) {
                return Ok((a, Level::Own));
            }
            if let Some(a) = entry(group) {
                return Ok((a, Level::Group));
            }
        }
        let a = self.shared.as_ref().ok_or(SdkError::Argument)?;
        Ok((a, Level::Shared))
    }
}

fn lay(label: &str) -> Result<(u64, u64, usize, usize), SdkError> {
    LAYOUT
        .iter()
        .chain(TAX_LAYOUT)
        .chain(SECOND_LAYOUT)
        .find(|r| r.0 == label)
        .map(|r| (r.1, r.2, r.3, r.4))
        .ok_or(SdkError::Internal)
}

/// The namespace slot of `label` (`ROOT + slot`).
pub(super) fn ns(label: &str) -> Result<W, SdkError> {
    Ok(add(&ROOT, lay(label)?.0))
}

/// The byte field `label` of word `w` (its `width` bytes at `byte` from the low end).
pub(super) fn field(w: &W, label: &str) -> Result<u64, SdkError> {
    let (_, _, byte, width) = lay(label)?;
    let b = w
        .get(32 - byte - width..32 - byte)
        .ok_or(SdkError::Internal)?;
    Ok(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// The words of the fixed set's plan: the slots asked, chosen by the token and the UAs only (R7).
struct Plan {
    factory: Address,
    token: Address,
    rec: W,
    psid: W,
    modes: W,
    auditor: W,
    base: W,
    uas: Vec<W>,
    list: ListSlots,
    asked: Asked,
}

/// The slots of the token's auditor list (ABS-0003, ABS-0004): the bases of its four mappings.
pub(super) struct ListSlots {
    pub(super) entries: W,
    own: W,
    group: W,
    of_group: W,
}

impl ListSlots {
    pub(super) fn new() -> Result<Self, SdkError> {
        lay("auditorList")?;
        Ok(ListSlots {
            entries: ns("listedAuditors[V].enabled")?,
            own: ns("uaAuditors[U]")?,
            group: ns("uaGroups[U]")?,
            of_group: ns("groupAuditors[G]")?,
        })
    }
}

/// A stored point's length word at `slot` and its four data words, read whether it is empty or not.
pub(super) async fn point_words(
    pool: &EvmPool,
    at: &ReadAt<alloy::primitives::B256>,
    who: Address,
    slot: &W,
) -> Result<Vec<W>, ReadError> {
    let mut out = vec![word(pool, at, who, slot).await?];
    let d = scaas_ua::keccak256(slot);
    for k in 0..POINT_WORDS {
        out.push(word(pool, at, who, &add(&d, k)).await?);
    }
    Ok(out)
}

/// The words of ABS-0002's lines for `parties` and of the entries they name, `listed`'s too, at the read's block: public words,
/// each slot chosen by public ones. Empty on a token without the list.
pub(super) async fn auditor_list(
    pool: &EvmPool,
    at: &ReadAt<alloy::primitives::B256>,
    token: Address,
    modes: &W,
    slots: &ListSlots,
    asked: &Asked,
) -> Result<RawList, ReadError> {
    let has = field(modes, "auditorList").is_ok_and(|b| b != 0);
    if !has || (asked.parties.is_empty() && asked.listed.is_none()) {
        return Ok(RawList::default());
    }
    let mut out = RawList {
        now: pool.timestamp_at(at).await?,
        ..RawList::default()
    };
    let mut named: Vec<W> = asked.listed.into_iter().collect();
    for p in &asked.parties {
        let own = word(pool, at, token, &map_slot(p, &slots.own)).await?;
        let group = word(pool, at, token, &map_slot(p, &slots.group)).await?;
        let of_group = word(pool, at, token, &map_slot(&group, &slots.of_group)).await?;
        out.parties.push((*p, own, of_group));
        named.extend([own, of_group]);
    }
    let mut seen = std::collections::HashSet::from([[0; 32]]);
    for a in named {
        if seen.insert(a) {
            let e = map_slot(&a, &slots.entries);
            let first = word(pool, at, token, &e).await?;
            let key = point_words(pool, at, token, &add(&e, 1)).await?;
            out.entries.push((a, first, key));
        }
    }
    Ok(out)
}

/// The fixed set at the read's block, nothing checked; the registry and the key pointers are where the token's code and the
/// records (public values) name them, an unreadable one left empty for the checks to refuse.
async fn fetch(
    pool: &EvmPool,
    at: ReadAt<alloy::primitives::B256>,
    p: &Plan,
) -> Result<Raw, ReadError> {
    let at = &at;
    let w = |who: Address, slot: W| async move { word(pool, at, who, &slot).await };
    let rec = w(p.factory, p.rec).await?;
    let code = code_within(pool, at, p.token, CODE_MAX).await?;
    let psid = w(p.token, p.psid).await?;
    let modes = w(p.token, p.modes).await?;
    let auditor = point_words(pool, at, p.token, &p.auditor).await?;
    let list = auditor_list(pool, at, p.token, &modes, &p.list, &p.asked).await?;
    let mut account = Vec::with_capacity(6);
    for i in 0..6 {
        account.push(w(p.token, add(&p.base, i)).await?);
    }
    let mut data = Vec::with_capacity(16);
    for i in 0..4 {
        let d = scaas_ua::keccak256(&add(&p.base, i));
        for k in 0..POINT_WORDS {
            let s = add(&d, k);
            data.push((s, w(p.token, s).await?));
        }
    }
    let registry = scaas_ua::factory::clone_env(&code).map(|(_, e)| Address::from(e.registry));
    let mut keys = Vec::with_capacity(p.uas.len());
    for ua in &p.uas {
        let (r, c) = match registry {
            Some(reg) => {
                // CTR-UA-0070 (review F2): the record where it is held on the bound registry's line
                let (held, _) = held_at(pool, at, reg, ua).await?;
                let r = w(held, map_slot(ua, &be(REG_RECORDS_SLOT))).await?;
                let ptr = Address::from_slice(&r[5..25]);
                let c = if ptr.is_zero() {
                    vec![]
                } else {
                    code_within(pool, at, ptr, CODE_MAX).await?
                };
                (r, c)
            }
            None => ([0; 32], vec![]),
        };
        keys.push((r, c));
    }
    let second = match p.asked.second {
        Some(ua) => {
            let of = (p.token, registry);
            Some(RawSecond::fetch(pool, at, of, &p.list, ua).await?)
        }
        None => None,
    };
    Ok(Raw {
        rec,
        code,
        psid,
        modes,
        auditor,
        account,
        data,
        keys,
        list,
        second,
    })
}

/// The token's auditor key from `auditorKey`'s length word and its four data words (`None`: empty); `Argument`: another length.
pub(super) fn auditor_key(words: &[W]) -> Result<Option<Vec<u8>>, SdkError> {
    match words.split_first() {
        Some((len, _)) if *len == [0; 32] => Ok(None),
        Some((len, d)) if *len == be(POINT_LEN_WORD) && d.len() == POINT_WORDS as usize => {
            Ok(Some(d.concat()))
        }
        _ => Err(SdkError::Argument),
    }
}

/// R6: `rec` is a record of kind `0x0141` whose key pointer holds `0x00 ‖ Y` with `UA(Y) == ua`; its `Y`.
pub(super) fn registered(ua: &W, rec: &W, code: &[u8]) -> Result<Vec<u8>, SdkError> {
    let kind = u16::from_be_bytes([rec[30], rec[31]]);
    match code.split_first() {
        Some((0, y))
            if kind == ZETHER_UA_KIND
                && y.len() == 128
                && scaas_ua::derive_ua(ZETHER_UA_KIND, y, false).ok().as_ref() == Some(ua) =>
        {
            Ok(y.to_vec())
        }
        _ => Err(SdkError::LegKeyMismatch),
    }
}

/// The checks of a fetched set (R2, R5, R6) and the facade's words; public data only. `y`: the handle's key (`None`: no
/// handle, the watch loop's read of a keystore row's UA; R6 still binds the record's `Y` to the UA).
fn check(
    r: Raw,
    block: u64,
    chain_id: u64,
    chain_uid: &W,
    token: &[u8; 20],
    y: Option<&[u8]>,
    uas: &[W],
) -> Result<Read, SdkError> {
    // R5: catalogued by the chain profile's factory, a Zether kind
    let (class, kind) = class_kind(&r.rec);
    if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    // R4, R5: a clone of a chain-neutral release; R2: its chain is the chain profile's
    let (_, env) = scaas_ua::factory::clone_env(&r.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != *chain_uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    // R6: the holder's registered Y is the handle's; each recipient's Y is its UA's
    let mut ys = Vec::with_capacity(uas.len());
    for (i, (ua, (rec, code))) in uas.iter().zip(&r.keys).enumerate() {
        // a recipient with no registry record (kind 0; owner 2026-11-19, P2) and one of another kind (spec §7.1) have their own
        // names; the holder's stay R6's
        match u16::from_be_bytes([rec[30], rec[31]]) {
            _ if i == 0 => {}
            0 => return Err(SdkError::ReceiverUnregistered),
            ZETHER_UA_KIND => {}
            _ => return Err(SdkError::ReceiverKindNotAccepted),
        }
        ys.push(registered(ua, rec, code)?);
    }
    if y.is_some_and(|y| ys.first().map(Vec::as_slice) != Some(y)) {
        return Err(SdkError::LegKeyMismatch);
    }
    ys.remove(0);
    let y_aud = auditor_key(&r.auditor)?;
    let auditors = Auditors::new(y_aud.as_deref(), r.list)?;
    let second = r.second.map(|s| s.resolve(auditors.shared())).transpose()?;
    // the account words; a point's data words only when its length word is set (an empty point has none)
    let mut data = Vec::new();
    for (i, lw) in r.account.iter().take(4).enumerate() {
        if *lw != [0; 32] {
            let mine = r.data.get(i * 4..i * 4 + 4).ok_or(SdkError::Internal)?;
            data.extend(
                mine.iter()
                    .map(|(s, w)| json!({"slot": hex(s), "word": hex(w)})),
            );
        }
    }
    let words = json!({"family": "evm", "chainId": chain_id, "chainUid": hex(chain_uid), "token": hex(token),
        "block": block, "psid": hex(&r.psid), "ua": hex(uas.first().ok_or(SdkError::Internal)?),
        "account": r.account.iter().map(|w| hex(w)).collect::<Vec<_>>(), "accountData": data});
    Ok(Read {
        block,
        words,
        auditor_mode: u8::try_from(field(&r.modes, "auditorMode")?)
            .map_err(|_| SdkError::Internal)?,
        disclosure_mode: u8::try_from(field(&r.modes, "disclosureMode")?)
            .map_err(|_| SdkError::Internal)?,
        account: r.account,
        y_aud,
        ys,
        auditors,
        second,
    })
}

/// The words of Zether token `token` on `chain` for the handle `(y, ua)` and the recipient UAs `others`, at the chain profile's final
/// block (R1 to R7). `ChainUnknown`; `Argument`: no factory in the chain profile; `TokenUncatalogued`: a token not catalogued as Zether
/// or not a clone; `ReceiverUnregistered`: a recipient UA with no registry record (P2); `ReceiverKindNotAccepted`: its record of
/// another kind; `LegKeyMismatch`: the holder not registered or its record of another kind, a UA's record of another key, the holder's `Y` not the handle's; `ChainProfileMismatch`: the
/// token's `ChainEnv` of another chain; the pool's codes (`NoTrustedEndpoint`, `AgreementNeedsThree`, …).
pub(crate) async fn zether(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    y: Option<&[u8]>,
    ua: W,
    others: &[W],
) -> Result<Read, SdkError> {
    zether_asked(sdk, chain, token, y, ua, others, Asked::default()).await
}

/// [`zether`] with the token's auditor list for what is `asked`, its entries' keys with the other keys (ABS-0012).
/// `LegKeyMismatch` too: an entry on the list whose key is not its UA's.
pub(crate) async fn zether_asked(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    y: Option<&[u8]>,
    ua: W,
    others: &[W],
    asked: Asked,
) -> Result<Read, SdkError> {
    let (chain_profile, chain_id, pool) = evm(sdk, chain)?;
    let factory = addr20(
        &chain_profile
            .factory
            .clone()
            .ok_or(SdkError::Argument)?
            .to_ascii_lowercase(),
    )?;
    let t = addr20(&token.to_ascii_lowercase())?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let mut uas = vec![ua];
    uas.extend_from_slice(others);
    let plan = Plan {
        factory: Address::from(factory),
        token: Address::from(t),
        rec: rec_slot(&t),
        psid: ns("psid")?,
        modes: ns("disclosureMode")?,
        auditor: ns("auditorKey")?,
        base: map_slot(&ua, &ns("acct[U].accC")?),
        uas: uas.clone(),
        list: ListSlots::new()?,
        asked,
    };
    let (pool, plan) = (&pool, &plan);
    let a = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| {
            fetch(pool, at, plan)
        })
        .await?;
    check(a.value, a.number, chain_id, &uid, &t, y, &uas)
}

/// `UAStore.Layout` slots 4 and 5: `uaCount[kind]`, `uaAt[kind][i]` (CTR-UA-0029).
const REG_COUNT_SLOT: u64 = 4;
const REG_AT_SLOT: u64 = 5;
/// How many random draws a sample of `want` indexes takes from (F19): enough that fewer than `want` distinct values among
/// them, for a list longer than `2 * want`, does not happen in practice (it is `Internal` if it does).
fn draws(want: u64) -> u64 {
    want.saturating_mul(4).saturating_add(64)
}

/// The indexes of the `0x0141` list read for a sample of `want` (F19, review 2026-11-20): every index when the list holds at
/// most `2 * want`; else the first `want` distinct values of `r[i] % n`, the draws `r` made before the read (the same at
/// every endpoint, so a `strict_majority` read compares equal answers); `None`: too few distinct draws. A uniform subset
/// of the list (the `% n` bias below `n / 2^64`); the decoys are then drawn from it by the facade, so they stay uniform
/// over the whole list (CTR-UA-0029) and are chosen by public data only.
fn sample(n: u64, want: u64, r: &[u64]) -> Option<Vec<u64>> {
    if n <= want.saturating_mul(2) {
        return Some((0..n).collect());
    }
    let mut seen = std::collections::HashSet::new();
    let out: Vec<u64> = r
        .iter()
        .map(|x| x % n)
        .filter(|i| seen.insert(*i))
        .take(usize::try_from(want).ok()?)
        .collect();
    (out.len() as u64 == want).then_some(out)
}

/// The decoy candidates of a multi-recipient transfer on `token` (CTR-UA-0029, the default: uniform over the whole list): a
/// uniform sample of `want` entries of the registry's `0x0141` list as the token's `ChainEnv` names it (the whole list when
/// it holds at most `2 * want`), at the chain profile's final block, through the same sources as every read here (R1 to R3). A
/// fixed set too: the list's length, then the words at [`sample`]'s indexes, chosen by that public length and draws made
/// before the read, never by a decryption; `want` words read, whatever the list's length (F19). With them, at the same block,
/// the token's `auditorMode` and auditor key (public words, core-l0 CZT-8: the auditor's UA is kept out of the decoys when the
/// transfer carries its copies) and the auditor list for what is `asked`, with `resolve` for every entry of the sample too
/// (the check flag 2 holds for each leg, ABS-0015). `TokenUncatalogued`: the token's code is not a clone. Each picked decoy's record and key are
/// then checked by [`zether`] (R6).
pub(crate) async fn candidates(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    want: u64,
    asked: &Asked,
    resolve: bool,
) -> Result<Sample, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let t = Address::from(addr20(&token.to_ascii_lowercase())?);
    let kind = be(u64::from(ZETHER_UA_KIND));
    let count = map_slot(&kind, &be(REG_COUNT_SLOT));
    let list = map_slot(&kind, &be(REG_AT_SLOT));
    let mut r = vec![0u8; usize::try_from(draws(want)).map_err(|_| SdkError::Argument)? * 8];
    getrandom::getrandom(&mut r).map_err(|_| SdkError::Internal)?;
    let r: Vec<u64> = r
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect();
    let pool = &pool;
    let (modes, aud) = (ns("disclosureMode")?, ns("auditorKey")?);
    let slots = ListSlots::new()?;
    let (count, list, r, modes, aud, slots) = (&count, &list, &r, &modes, &aud, &slots);
    let a = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
            let code = code_within(pool, &at, t, CODE_MAX).await?;
            let Some((_, env)) = scaas_ua::factory::clone_env(&code) else {
                return Ok(None);
            };
            let m = word(pool, &at, t, modes).await?;
            let auditor = point_words(pool, &at, t, aud).await?;
            // the kind's list lives in its home generation (CTR-UA-0029; review F2)
            let reg = kind_home(pool, &at, Address::from(env.registry), ZETHER_UA_KIND).await?;
            let n = U256::from_be_bytes(word(pool, &at, reg, count).await?);
            let n = u64::try_from(n).unwrap_or(u64::MAX);
            let Some(idx) = sample(n, want, r) else {
                return Ok(Some(Err(n)));
            };
            let mut out = Vec::with_capacity(idx.len());
            for i in idx {
                out.push(word(pool, &at, reg, &map_slot(&be(i), list)).await?);
            }
            let mut asked = asked.clone();
            if resolve {
                asked.parties.extend(&out);
            }
            let named = auditor_list(pool, &at, t, &m, slots, &asked).await?;
            Ok(Some(Ok((out, m, auditor, named))))
        })
        .await?;
    match a.value {
        None => Err(SdkError::TokenUncatalogued),
        Some(Err(_)) => Err(SdkError::Internal),
        Some(Ok((mut l, m, auditor, named))) => {
            let mut seen = std::collections::HashSet::new();
            l.retain(|u| seen.insert(*u));
            let y_aud = auditor_key(&auditor)?;
            Ok(Sample {
                list: l,
                auditors: Auditors::new(y_aud.as_deref(), named)?,
                auditor_mode: u8::try_from(field(&m, "auditorMode")?)
                    .map_err(|_| SdkError::Internal)?,
                y_aud,
            })
        }
    }
}

/// [`candidates`]' answer: the sampled `0x0141` entries, and the token's `auditorMode`, auditor key and list at the same block.
pub(crate) struct Sample {
    pub list: Vec<W>,
    pub auditor_mode: u8,
    pub y_aud: Option<Vec<u8>>,
    pub auditors: Auditors,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{draws, sample};

    #[test]
    fn decoy_sample_reads_want_words() {
        // F19: a long list is sampled, `want` distinct indexes below `n`; a short one is read whole
        let r: Vec<u64> = (0..draws(5))
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .collect();
        let s = sample(1_000_000, 5, &r).unwrap();
        assert_eq!(s.len(), 5);
        assert!(s.iter().all(|i| *i < 1_000_000));
        assert_eq!(s.iter().collect::<std::collections::HashSet<_>>().len(), 5);
        assert_eq!(
            s,
            r.iter().take(5).map(|x| x % 1_000_000).collect::<Vec<_>>()
        );
        assert_eq!(sample(10, 5, &r).unwrap(), (0..10).collect::<Vec<_>>());
        assert_eq!(sample(11, 5, &r).unwrap().len(), 5);
        // a list past the old 50,000 bound is no refusal
        assert_eq!(sample(u64::MAX, 5, &r).unwrap().len(), 5);
        // too few distinct draws: None (never a short sample)
        assert_eq!(sample(1_000, 5, &[7; 100]), None);
    }
}
