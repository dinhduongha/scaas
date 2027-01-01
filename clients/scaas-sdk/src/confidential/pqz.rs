// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ (spec §9.2, §9.4; plan T16): the SDK's PQZ reading layer and the balance, ported from `ua-rs`'s reference reader
//! `pqz-read` (the account words of `STATE_LAYOUT`, the window, the blobs). The key stays in `ua-rs`'s PQZ facade
//! (`PqzKey::call`): every decryption runs there, over words this layer read at one final block. Zether is separate
//! ([`super::read`]).
//!
//! - **R1** every request is `Purpose::FeedsDecryption` through the chain profile's list; **R2** the session's pool is pinned to the
//!   chain profile's `(chain_id, chain_uid)` and the token's `ChainEnv.chainUid` must be the chain profile's; **R3** one final block
//!   (`Finalized` or the chain profile's `Depth(d)`), every request by number and hash.
//! - **R4** storage (`eth_getStorageAt`) and code (`eth_getCode`) only, except the line's two address reads: this file makes no
//!   `eth_call` (a test reads it); the `eth_call`s reached are `words.rs`'s `holderOf` (`held_at`) and `kindHome`
//!   (`kind_home`) on the bound registry, at the same block under the same purpose, which choose the address the key records
//!   are read at (a test counts them; reviews A2-10, B-18). `proofStore` is a storage word of slot 0 by `STATE_LAYOUT` (owner 2026-11-19, T16-b): NONE 0 or LOG 1, else the token
//!   is of a release before 3h, refused as R5.
//! - **R5** `_rec[token]` is class TOKEN and a PQZ kind (NORMAL_PQZ, WRAPPED_PQZ, NORMAL_PQZ_REGULATED, WRAPPED_PQZ_REGULATED),
//!   the token's code a clone of a chain-neutral release with its `ChainEnv`.
//! - **The set** (spec §9.2): the token's `psid` is this build's PQZL or PQZH id, else `PqzSetMismatch`, checked before any
//!   account word is parsed; a token of another set has none of them read.
//! - **R6** the registry the token's `ChainEnv` names: `pqzKey[ua][v]` proven, its SSTORE2 code `0x00 ‖ pk` with `pk` the
//!   handle's (`LegKeyMismatch` otherwise).
//! - **R7** the word set is fixed by the token, the UA, the key version and the operation's form (op 7 or not): the account's
//!   four slots, `sendCounter[ua]`, `pqzKey[ua][v]`, `pqzVersions[ua]`, `accWords` when the account is materialised, the
//!   pending window `[rolled, p)` with `p` the facade's (CTR-PQZ-0006), and the code of each pointer used (the key, `accBlob`,
//!   each pending credit's blob). The window and the pointers come from public counters and pointers, never from a decryption.
//!   Every check and the decryption run after the pool returned: a failure never makes the pool ask another endpoint, and a
//!   failed decryption goes back to the holder only.
//!
//! UNAUDITED.
use super::pqz_key::{AcceptPqzTokenKeyExposure, HolderKey, Opens};
use super::pqz_opening::Opening;
use super::pqz_pool::keys::KeySpace;
use super::pqz_tax_sent::Place;
use super::words::{
    add, be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX,
    PURPOSE, W,
};
use crate::op::{addr20, evm, final_block, hex, unhex, KeyRef};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{ReadAt, ReadError};
use scaas_ua::facade::pqz::{pqz_set, PqzKey, K_MAX, PQZL_SPLIT_ID, STATE_LAYOUT};
use scaas_ua::facade::pqz_pack::ACC_WORDS;
use serde_json::{json, Value};
use std::sync::Arc;

pub(crate) use crate::line::pqz_root as root;

/// The PQZ kinds of the factory record (`IOpenFactory.TokenKind`).
pub(crate) const PQZ_KINDS: [u16; 4] = [4, 5, 12, 13];
/// The registry's `pqzKey` (slot 2, keyed `(ua, version)`: `ptr(160) ‖ proven(8) ‖ added(8)`) and `pqzVersions` (slot 17),
/// held to `test/ua/UAStoreLayout.t.sol` by `pqz-read`.
const REG_PQZ_KEY_SLOT: u64 = 2;
const REG_PQZ_VERSIONS_SLOT: u64 = 17;
/// The registry's scoped keys (CTR-PQZ-0037; `UAStore.Layout` 20, 24): `scopedKey[ua][scope][v]`, `scopedVersions[ua][scope]`,
/// the records an `OFFCHAIN` token reads (`PqzCore._keyOf`).
const REG_SCOPED_KEY_SLOT: u64 = 20;
const REG_SCOPED_VERSIONS_SLOT: u64 = 24;
/// `scopedOpenKem[ua][scope][v]`: the pointer to a scoped record's opening KEM key.
const REG_SCOPED_OPEN_KEM_SLOT: u64 = 23;
/// `PqzCore.INLINE_MAX`, `INLINE_MAX_PQZH` (op 7 of a PQZH token): the facade's window (CTR-PQZ-0006).
const INLINE_MAX: u64 = 16;
const INLINE_MAX_PQZH: u64 = 10;
/// The account's `flags` bit: `acc` materialised in `accWords`.
const MAT: u64 = 1;

/// `STATE_LAYOUT`'s `(slot, inner, byte, width)` of `label`.
fn lay(label: &str) -> (u64, u64, usize, usize) {
    let row = STATE_LAYOUT.iter().find(|r| r.0 == label);
    // a label the table renamed would read slot 0
    debug_assert!(row.is_some(), "no field {label}");
    row.map_or((0, 0, 0, 0), |r| (r.1, r.2, r.3, r.4))
}

/// The namespace slot of `label`.
pub(crate) fn ns(label: &str) -> W {
    add(&root(), lay(label).0)
}

/// The field `label` (width ≤ 8) of word `w`, bytes counted from the low end.
pub(crate) fn field(w: &W, label: &str) -> u64 {
    let (_, _, byte, width) = lay(label);
    w.get(32 - byte - width..32 - byte)
        .unwrap_or_default()
        .iter()
        .fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

/// Whether the token was created with an auditor list (bit 32, ABS-0008): byte 30 of slot 0, which `STATE_LAYOUT` does not list. Each of
/// its audited entries has an `entryAuditorMeta` word.
pub(crate) fn auditor_list(slot0: &W) -> bool {
    slot0.get(31 - 30).is_some_and(|b| *b != 0)
}

/// CTR-PQZ-0082: whether the token takes a proof by its hash (`pqzProofCarry` is `HASH`): byte 31 of slot 0, written at its creation alone,
/// which `STATE_LAYOUT` does not list. `OFFCHAIN` tokens alone have it.
pub(crate) fn hash_carry(slot0: &W) -> bool {
    slot0[0] == 1
}

/// The address at byte `byte` (from the low end) of `w`.
pub(super) fn low_addr(w: &W, byte: usize) -> [u8; 20] {
    w.get(12 - byte..32 - byte)
        .and_then(|b| b.try_into().ok())
        .unwrap_or_default()
}

/// The 64-bit number at byte `byte` (from the low end) of `w`.
pub(super) fn u64_at(w: &W, byte: usize) -> u64 {
    let b = w.get(24 - byte..32 - byte).and_then(|b| b.try_into().ok());
    b.map_or(0, u64::from_be_bytes)
}

/// `acct[ua][v]`: `keccak256(v ‖ keccak256(ua ‖ root + 8))`.
pub(super) fn acct_base(ua: &W, v: u64) -> W {
    map_slot(&be(v), &map_slot(ua, &ns("acct[U][7].pendingCount")))
}

/// The facade's window end `p` (CTR-PQZ-0006): `min(pendingCount, rolled + min(inline, K_MAX − 1 − accUnits))` (saturating:
/// the facade refuses an account past `K_MAX` itself).
fn window_end(s0: &W, s1: &W, op7_pqzh: bool) -> (u64, u64) {
    let (count, rolled) = (
        field(s0, "acct[U][7].pendingCount"),
        field(s0, "acct[U][7].rolled"),
    );
    let room = (K_MAX as u64).saturating_sub(field(s1, "acct[U][7].accUnits").saturating_add(1));
    let inline = if op7_pqzh {
        INLINE_MAX_PQZH
    } else {
        INLINE_MAX
    };
    (rolled, count.min(rolled.saturating_add(inline.min(room))))
}

/// The most entries of one roll-over, and of its marks (`PqzSet.ROLL_MAX`, of every set).
const ROLL_MAX: u64 = 64;

/// The scope of an `OFFCHAIN` token's PQZ keys, as a word: the token, or 0.
fn scope_of(slot0: &W, token: &Address) -> W {
    match field(slot0, "pqzOwnKey") {
        1 => super::words::pad(&token.into_array()),
        _ => [0; 32],
    }
}

/// Where the pointer to `ua`'s opening KEM key of `version` stands, on an `OFFCHAIN` token.
pub(super) fn open_kem_slot(slot0: &W, token: &Address, ua: &W, version: u64) -> W {
    let of = map_slot(ua, &be(REG_SCOPED_OPEN_KEM_SLOT));
    map_slot(&be(version), &map_slot(&scope_of(slot0, token), &of))
}

/// The registry maps of `ua`'s key records and versions word under the token's key class (`PqzCore._keyOf`, slot 0
/// `pqzVerifyMode`, `pqzOwnKey`): `PRECOMPILE` the registry key (`pqzKey`, `pqzVersions`), `OFFCHAIN` the scoped record of
/// scope 0 (`offchain-shared`) or of the token (`offchain-token`). The record of version `v` is `map_slot(be(v), keys)`.
pub(super) fn key_maps(slot0: &W, token: &Address, ua: &W) -> (W, W) {
    if field(slot0, "pqzVerifyMode") == 1 {
        let scope = scope_of(slot0, token);
        (
            map_slot(&scope, &map_slot(ua, &be(REG_SCOPED_KEY_SLOT))),
            map_slot(&scope, &map_slot(ua, &be(REG_SCOPED_VERSIONS_SLOT))),
        )
    } else {
        (
            map_slot(ua, &be(REG_PQZ_KEY_SLOT)),
            map_slot(ua, &be(REG_PQZ_VERSIONS_SLOT)),
        )
    }
}

/// The current version of a versions word (`latest(64) ‖ current(64) ‖ …` from the low end).
fn current(versions: &W) -> u64 {
    versions
        .get(16..24)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes)
}

/// The ids of this build's set: PQZL, and PQZH where the set has it.
pub(super) fn set_ids() -> (W, Option<W>) {
    let s = pqz_set();
    (s.pqzl_id, s.pqzh_id)
}

/// What the read asks: chosen by the token, the UA, the key version and the form only (R7); a debit adds the second fixed
/// set, the current keys of the UAs it names (`others`: its recipients) and of the token's auditor.
struct Plan {
    factory: Address,
    token: Address,
    chain_id: u64,
    ua: W,
    version: u64,
    op7: bool,
    /// for a signed roll-over: an opening token's window from the account's own `rolled`
    rolling: bool,
    /// `None`: an operation without another party, whose auditor's key is not read
    others: Option<Vec<W>>,
}

/// The account's part of a read, fetched only for a catalogued clone of this build's set.
#[derive(Debug, Clone, PartialEq)]
struct Rest {
    registry: [u8; 20],
    slot0: W,
    key_record: W,
    key_versions: W,
    account: Vec<W>,
    send_counter: W,
    acc_words: Vec<W>,
    pending: Vec<(u64, W)>,
    blobs: Vec<([u8; 20], Vec<u8>)>,
    /// each of `others`, then the auditor (when the token has one): its UA, current key version, that key's record and the
    /// record's code
    keys: Vec<(W, u64, W, Vec<u8>)>,
    /// `verifierFee`'s word (read on an `OFFCHAIN` token only)
    verifier_fee: W,
    /// on a token with the opening, in place of `acc`, the pending entries and their blobs
    opening: Option<Opening>,
}

/// What one endpoint returned, unchecked (compared whole under `strict_majority`).
#[derive(Debug, Clone, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    rest: Option<Rest>,
}

/// A checked read of a PQZ account.
#[derive(Debug, Clone)]
pub(crate) struct PqzRead {
    pub block: u64,
    /// the facade's words command fields: `{chainUid, token, block, psid, keyRecord, pqzVerifyMode, ua, account, pending, accWords,
    /// sendCounterWord, keyVersion, keyVersions, forOp7, blobs}`
    pub words: Value,
    /// the token's slot 0 (`disclosureMode`, `auditorMode`, `pqzVerifyMode`, `proofStore`, `auditorEpoch`)
    pub slot0: W,
    /// the token's `proofSystemId` at the read's block
    pub psid: W,
    /// the registry the token's `ChainEnv` names
    pub registry: [u8; 20],
    /// the key of each of the plan's `others`, in order
    pub keys: Vec<Vec<u8>>,
    /// the auditor's UA, current key version and that key, when the token names one and its mode is not `NONE`
    pub auditor: Option<(W, u64, Vec<u8>)>,
    /// the token's `verifierFee` (`OFFCHAIN`), else 0
    pub verifier_fee: u64,
    /// on a token with the opening, each of the plan's `others` and the auditor as a debit's words name a reader
    pub readers: Option<(Vec<Value>, Option<Value>)>,
    /// the account's `rolled` and `rollSeq`
    pub rolled: u64,
    pub roll_seq: u64,
    /// the credits the words hold
    pub credits: u64,
    /// the account's word with its `accBlob` and `flags`, which a token with the opening has no place for in its words
    pub acc: W,
}

impl PqzRead {
    /// Whether a debit now is the UA's first and at another key version than 0: its record has a second word (`PqzCore._record`), a new
    /// slot that no later debit's makes up for (a later one finds the UA's counter written).
    pub(super) fn first_at_version(&self) -> bool {
        let word = |k: &str| {
            self.words
                .get(k)
                .and_then(Value::as_str)
                .and_then(|w| unhex(w).ok())
        };
        let num = |k: &str| self.words.get(k).and_then(Value::as_u64);
        // a token with the opening names the counter itself
        let first = match num("sendCounter") {
            Some(n) => n == 0,
            None => word("sendCounterWord").is_none_or(|w| w.iter().all(|b| *b == 0)),
        };
        num("keyVersion") != Some(0) && first
    }

    /// Whether `acc` is in state words.
    pub(super) fn materialised(&self) -> bool {
        field(&self.acc, "acct[U][7].flags") & MAT != 0
    }

    /// What the account's state and the token's settings add to the row of a debit ([`crate::op::gas::debit_sum`]): each entry of
    /// the window it folds, at a received payment's figure (a shield's costs less), and the blob of its last debit as one more;
    /// `acc` in state words, which the SDK's empty hint makes the token read; the word a token with an auditor list keeps of a
    /// copy's auditor (ABS-0008), where the payment has the copy; the proof a token of `proofStore` 1 logs; a first debit's second word
    /// ([`Self::first_at_version`]).
    pub(super) fn gas_parts(&self, audited: bool) -> [(&'static str, u64); 5] {
        let words = u64::from(self.materialised());
        let blob = low_addr(&self.acc, lay("acct[U][7].accBlob").2) != [0; 20];
        [
            ("pqz.credit", self.credits + u64::from(words == 0 && blob)),
            ("pqz.materialised", words),
            ("pqz.epoch", u64::from(audited && auditor_list(&self.slot0))),
            ("pqz.log", u64::from(field(&self.slot0, "proofStore") == 1)),
            ("pqz.version", u64::from(self.first_at_version())),
        ]
    }
}

/// `ua`'s current key as the token of `slot0` names it (its key class, as `_creditKey`), at its PQZ home on the line of `reg`:
/// the version, the record and the record's code (empty: no pointer).
async fn current_key(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    reg: Address,
    (slot0, token): (&W, &Address),
    ua: &W,
) -> Result<(u64, W, Vec<u8>), ReadError> {
    let (k, v) = key_maps(slot0, token, ua);
    let (_, home) = held_at(pool, at, reg, ua).await?;
    let cur = current(&word(pool, at, home, &v).await?);
    let record = word(pool, at, home, &map_slot(&be(cur), &k)).await?;
    let ptr = Address::from(low_addr(&record, 0));
    let code = match ptr.is_zero() {
        true => vec![],
        false => code_within(pool, at, ptr, super::pqz_pool::keys::KEY_CODE).await?,
    };
    Ok((cur, record, code))
}

/// Whether `ua`, of kind `kind`, is one the PQZ token `token` credits (`PqzCore._creditKey`): `None`, no key the token reads as usable;
/// `Some(false)`, a holder of a kind its value proofs do not take. A token of another set than this build's: the length its key must
/// have and the kinds it takes are not known here, the contract's own check stands.
pub(crate) async fn credits(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    (reg, token): (Address, Address),
    (ua, kind): (&W, u16),
) -> Result<Option<bool>, ReadError> {
    let slot0 = word(pool, at, token, &ns("disclosureMode")).await?;
    let psid = word(pool, at, token, &ns("psid")).await?;
    let (_, record, code) = current_key(pool, at, reg, (&slot0, &token), ua).await?;
    let (pqzl, pqzh) = set_ids();
    let own = [Some(pqzl), Some(PQZL_SPLIT_ID), pqzh].contains(&Some(psid));
    let usable = usable(&slot0, &record, &code, own.then(|| pqz_set().pk_len));
    Ok(usable.map(|_| Some(psid) != pqzh || scaas_ua::is_pqz_holder(kind)))
}

/// The key a record names, usable as the token of `slot0` reads it (`PqzCore._usable`): proven, or the token's an `OFFCHAIN` one, and
/// `0x00 ‖ pk` with a `pk` of `len` bytes (`None`: of any).
fn usable<'a>(slot0: &W, record: &W, code: &'a [u8], len: Option<usize>) -> Option<&'a [u8]> {
    let (stop, pk) = code.split_first()?;
    let held = record[11] == 1 || field(slot0, "pqzVerifyMode") == 1;
    let whole = *stop == 0 && len.is_none_or(|n| pk.len() == n);
    (held && whole).then_some(pk)
}

/// The fixed set at the read's block (R7), nothing checked: the factory record, the token's code and `psid`; for a
/// catalogued clone of this build's set, the account's words and the codes of the pointers they use. Public data only.
async fn fetch(pool: &EvmPool, at: ReadAt<B256>, p: &Plan) -> Result<Raw, ReadError> {
    let at = &at;
    let tok = |slot: W| async move { word(pool, at, p.token, &slot).await };
    let rec = word(pool, at, p.factory, &rec_slot(&p.token.into_array())).await?;
    let code = code_within(pool, at, p.token, CODE_MAX).await?;
    let psid = tok(ns("psid")).await?;
    let (pqzl, pqzh) = set_ids();
    let env = scaas_ua::factory::clone_env(&code);
    // the set first: a token of another set (or not a clone) has no account word read
    let ours = [Some(pqzl), Some(PQZL_SPLIT_ID), pqzh].contains(&Some(psid));
    let (true, Some((_, env))) = (ours, env) else {
        return Ok(Raw {
            rec,
            code,
            psid,
            rest: None,
        });
    };
    let reg = Address::from(env.registry);
    let slot0 = tok(ns("disclosureMode")).await?;
    let (keys_of, versions_of) = key_maps(&slot0, &p.token, &p.ua);
    // CTR-UA-0070 (review F2): the key records at the UA's PQZ home on the bound registry's line, never the bound registry alone
    let (_, home) = held_at(pool, at, reg, &p.ua).await?;
    let key_record = word(pool, at, home, &map_slot(&be(p.version), &keys_of)).await?;
    let key_versions = word(pool, at, home, &versions_of).await?;
    let base = acct_base(&p.ua, p.version);
    let mut account = Vec::with_capacity(4);
    for i in 0..4 {
        account.push(tok(add(&base, i)).await?);
    }
    let send_counter = tok(map_slot(&p.ua, &ns("sendCounter[U]"))).await?;
    let (s0, s1) = (
        account.first().copied().unwrap_or_default(),
        account.get(1).copied().unwrap_or_default(),
    );
    let mut acc_words = Vec::new();
    let mut ptrs = vec![low_addr(&key_record, 0)];
    let (rolled, mut end) = window_end(&s0, &s1, p.op7 && Some(psid) == pqzh);
    if p.rolling {
        end = field(&s0, "acct[U][7].pendingCount").min(rolled.saturating_add(ROLL_MAX));
    }
    let map = add(&base, lay("acct[U][7].pending[3]").1);
    let place = Place {
        pool,
        at,
        token: p.token,
        slot0,
        registry: reg,
    };
    let mut opening = match field(&slot0, "pqzOpening") {
        1 => {
            let on = (p.chain_id, &env.chain_uid);
            let of = (&account[..], &map);
            Some(place.opening(on, &p.ua, of, (p.rolling, end)).await?)
        }
        _ => None,
    };
    if opening.is_some() {
        // the account is its last debit's own part and the credits since, never `acc`
    } else if field(&s1, "acct[U][7].flags") & MAT != 0 {
        let first = add(&base, lay("acct[U][7].accWords[0]").1);
        for i in 0..ACC_WORDS as u64 {
            acc_words.push(tok(add(&first, i)).await?);
        }
    } else {
        ptrs.push(low_addr(&s1, lay("acct[U][7].accBlob").2));
    }
    let mut pending = Vec::new();
    for i in rolled..if opening.is_some() { rolled } else { end } {
        let e = tok(map_slot(&be(i), &map)).await?;
        // `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)`: a credit (`vOff ≠ 0`) has a blob, a TRIVIAL entry none
        if e[22..24] != [0, 0] {
            ptrs.push(low_addr(&e, 12));
        }
        pending.push((i, e));
    }
    // the second fixed set: each named UA's current key, then the auditor's (by the token's key class, as `_creditKey`)
    let mut names = p.others.clone().unwrap_or_default();
    if p.others.is_some() && field(&slot0, "auditorMode") != 0 {
        names.push(tok(ns("auditorUA")).await?);
    }
    let mut keys = Vec::with_capacity(names.len());
    if let Some(o) = &mut opening {
        o.kems.push(place.open_kem(home, &p.ua, p.version).await?);
    }
    for u in names {
        let (cur, record, code) = current_key(pool, at, reg, (&slot0, &p.token), &u).await?;
        if let Some(o) = &mut opening {
            let (_, home) = held_at(pool, at, reg, &u).await?;
            o.kems.push(place.open_kem(home, &u, cur).await?);
        }
        keys.push((u, cur, record, code));
    }
    let verifier_fee = if field(&slot0, "pqzVerifyMode") == 1 {
        tok(ns("verifierFee")).await?
    } else {
        [0; 32]
    };
    let mut blobs: Vec<([u8; 20], Vec<u8>)> = Vec::new();
    for a in ptrs {
        if a != [0; 20] && !blobs.iter().any(|b| b.0 == a) {
            blobs.push((a, code_within(pool, at, Address::from(a), CODE_MAX).await?));
        }
    }
    Ok(Raw {
        rec,
        code,
        psid,
        rest: Some(Rest {
            registry: env.registry,
            slot0,
            key_record,
            key_versions,
            account,
            send_counter,
            acc_words,
            pending,
            blobs,
            keys,
            verifier_fee,
            opening,
        }),
    })
}

/// The public halves of a holder's key: `pk`, and the opening KEM key of a key with the opening (empty: none).
#[derive(Clone, Debug)]
pub(crate) struct OwnPk {
    pub pk: Vec<u8>,
    pub open_kem: Vec<u8>,
}

/// The checks of a fetched set (R2, R5, the set, R6) and the facade's words. `own`: the handle's key; `agreed`: a strict majority of
/// nodes gave the set.
#[allow(clippy::too_many_arguments)]
fn check(
    r: Raw,
    block: u64,
    chain_uid: &W,
    token: &[u8; 20],
    ua: &W,
    version: u64,
    own: &OwnPk,
    (op7, others, agreed): (bool, usize, bool),
) -> Result<PqzRead, SdkError> {
    // R5: catalogued by the chain profile's factory as a PQZ token, a clone of a chain-neutral release; R2: of the chain profile's chain
    let (class, kind) = class_kind(&r.rec);
    if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&r.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != *chain_uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    // the set (spec §9.2), before any account word is parsed
    let mismatch = || SdkError::from(scaas_ua::wallet::Error::PqzSetMismatch);
    let (pqzl, pqzh) = set_ids();
    if ![Some(pqzl), Some(PQZL_SPLIT_ID), pqzh].contains(&Some(r.psid)) {
        return Err(mismatch());
    }
    let x = r.rest.ok_or(SdkError::Internal)?;
    // XPQZ2-2 (core-l0, CTR-PQZ-0037): the split relation goes with the opening and with nothing else, and the shared key with
    // both: a token whose words say otherwise is none of the factory's
    let class = super::pqz_audit::class_of(&x.slot0)?;
    if (r.psid == PQZL_SPLIT_ID) != class.opening() {
        return Err(mismatch());
    }
    // R5 (T16-b): a release of 3h or later stores `proofStore` NONE or LOG (PFS-0015)
    if field(&x.slot0, "proofStore") > 1 {
        return Err(SdkError::TokenUncatalogued);
    }
    // R6: the registry's key of (ua, v), usable as the token reads the holder's (`PqzCore._usable`: proven, or an `OFFCHAIN`
    // token), is the handle's
    let offchain = field(&x.slot0, "pqzVerifyMode") == 1;
    let ptr = low_addr(&x.key_record, 0);
    let proven = x.key_record[11] == 1;
    let code = x.blobs.iter().find(|b| b.0 == ptr).map(|b| b.1.as_slice());
    if !(proven || offchain)
        || ptr == [0; 20]
        || code.and_then(|c| c.split_first()) != Some((&0, &own.pk[..]))
        // a key whose opening KEM key is another would fail every credit's check (K3-0007)
        || x.opening.as_ref().and_then(|o| o.kems.first()).is_some_and(|k| *k != own.open_kem)
    {
        return Err(SdkError::LegKeyMismatch);
    }
    let mut words = json!({"chainUid": hex(chain_uid), "token": hex(token), "block": block, "psid": hex(&r.psid),
        "keyRecord": hex(&x.key_record), "pqzVerifyMode": u64::from(offchain), "ua": hex(ua),
        "account": x.account.iter().map(|w| hex(w)).collect::<Vec<_>>(),
        "pending": x.pending.iter().map(|(i, w)| json!({"index": i, "word": hex(w)})).collect::<Vec<_>>(),
        "accWords": x.acc_words.iter().map(|w| hex(w)).collect::<Vec<_>>(),
        "sendCounterWord": hex(&x.send_counter), "keyVersion": version, "keyVersions": hex(&x.key_versions),
        "forOp7": op7,
        "blobs": x.blobs.iter().map(|(a, c)| json!({"address": hex(a), "code": hex(c)})).collect::<Vec<_>>()});
    if let Some(o) = &x.opening {
        let on = |k: &str| field(&x.slot0, k);
        words = json!({"chainUid": hex(chain_uid), "token": hex(token), "block": block, "psid": hex(&r.psid),
            "pqzVerifyMode": 1, "pqzOwnKey": on("pqzOwnKey"), "pqzOpening": 1, "ua": hex(ua), "keyVersion": version,
            "keyVersions": hex(&x.key_versions), "sendCounter": field(&x.send_counter, "sendCounter[U]")});
        let set = o.words(&mut words, &x.account, agreed);
        set.ok_or(SdkError::Internal)?;
    }
    // the second set: each named UA's current key usable as the token reads it (`_creditKey`: proven, or an `OFFCHAIN` token,
    // and `0x00 ‖ pk` of the set's length), else the recipient is unregistered
    let mut keys = Vec::with_capacity(x.keys.len());
    let mut readers = vec![];
    for (i, (of, cur, record, code)) in x.keys.iter().enumerate() {
        let key = usable(&x.slot0, record, code, Some(pqz_set().pk_len));
        let key = key.ok_or(SdkError::ReceiverUnregistered)?;
        if let Some(o) = &x.opening {
            let kem = o.kems.get(i + 1).filter(|k| !k.is_empty());
            let kem = kem.ok_or(SdkError::ReceiverUnregistered)?;
            readers.push(
                json!({"ua": hex(of), "version": cur, "pqzKey": hex(key), "openKem": hex(kem)}),
            );
        }
        keys.push(key.to_vec());
    }
    let audited = x.keys.len() > others && field(&x.slot0, "auditorMode") != 0;
    let readers = x.opening.as_ref().map(|_| {
        let auditor = audited.then(|| readers.pop()).flatten();
        (readers, auditor)
    });
    let word = |i: usize| x.account.get(i).copied().unwrap_or_default();
    let auditor = audited
        .then(|| x.keys.last().zip(keys.pop()))
        .flatten()
        .map(|(a, k)| (a.0, a.1, k));
    Ok(PqzRead {
        block,
        words,
        slot0: x.slot0,
        psid: r.psid,
        registry: x.registry,
        keys,
        auditor,
        verifier_fee: field(&x.verifier_fee, "verifierFee"),
        readers,
        rolled: field(&word(0), "acct[U][7].rolled"),
        roll_seq: u64_at(&word(2), 8),
        credits: match &x.opening {
            Some(o) => o.len(),
            None => x.pending.len() as u64,
        },
        acc: word(1),
    })
}

/// The words of `ua`'s account of key version `version` on PQZ token `token`, at the chain profile's final block (R1 to R7), the
/// handle's key `pk` checked against the registry's; with `others` (none of them registered: an empty list), each one's current key and the auditor's (a debit's
/// second set). `ChainUnknown`; `Argument`: no factory in the chain profile; `TokenUncatalogued`, `ChainProfileMismatch`,
/// `PqzSetMismatch`, `LegKeyMismatch`, `ReceiverUnregistered`; the pool's codes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: W,
    version: u64,
    own: &OwnPk,
    op7: bool,
    others: Option<&[W]>,
) -> Result<PqzRead, SdkError> {
    let (choice, pool, uid, t, plan) = setup(sdk, chain, token, ua, version, op7, others)?;
    let (pool, plan) = (&pool, &plan);
    let a = pool
        .read_at_block(choice, PURPOSE, |at| fetch(pool, at, plan))
        .await?;
    let of = (op7, others.map_or(0, <[W]>::len), false);
    check(a.value, a.number, &uid, &t, &ua, version, own, of)
}

/// [`read`] of a token with the opening for its holder's roll-over: the window from the account's `rolled`. With three endpoints or
/// more a strict majority of them must agree on the whole of it, which a skip mark needs (K3-0007).
pub(crate) async fn read_rolling(
    sdk: &Sdk,
    (chain, token): (&str, &str),
    (ua, version): (W, u64),
    own: &OwnPk,
) -> Result<PqzRead, SdkError> {
    let (choice, pool, uid, t, plan) = setup(sdk, chain, token, ua, version, false, None)?;
    let plan = &Plan {
        rolling: true,
        ..plan
    };
    let (pool, agreed) = (&pool, pool.pool().len() >= 3);
    let read = |at| fetch(pool, at, plan);
    let a = match agreed {
        true => pool.read_at_block_agreed(choice, PURPOSE, read).await?,
        false => pool.read_at_block(choice, PURPOSE, read).await?,
    };
    let of = (false, 0, agreed);
    check(a.value, a.number, &uid, &t, &ua, version, own, of)
}

/// The token's auditor UA when its `auditorMode` is not `NONE` (the transfer then carries the auditor's copies), public
/// words at the chain profile's final block. core-l0 F-2 (CZT-8's PQZ twin): an op 7 never draws it as a decoy
/// (`PqzCore._noAuditorParty`: `AuditorAsParty`; the facade's `KeyReused` first).
pub(crate) async fn auditor_party(
    sdk: &Sdk,
    chain: &str,
    token: &str,
) -> Result<Option<W>, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let t = Address::from(addr20(&token.to_ascii_lowercase())?);
    let pool = &pool;
    let a = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
            let slot0 = word(pool, &at, t, &ns("disclosureMode")).await?;
            Ok(if field(&slot0, "auditorMode") != 0 {
                Some(word(pool, &at, t, &ns("auditorUA")).await?)
            } else {
                None
            })
        })
        .await?;
    Ok(a.value)
}

/// The chain profile's final block, pool, `chain_uid` and the token of a read, and its plan.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn setup(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: W,
    version: u64,
    op7: bool,
    others: Option<&[W]>,
) -> Result<
    (
        scaas_rpc::pool::BlockChoice,
        Arc<EvmPool>,
        W,
        [u8; 20],
        Plan,
    ),
    SdkError,
> {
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
    let plan = Plan {
        factory: Address::from(factory),
        token: Address::from(t),
        chain_id,
        ua,
        version,
        op7,
        rolling: false,
        others: others.map(<[W]>::to_vec),
    };
    Ok((final_block(&chain_profile), pool, uid, t, plan))
}

/// Whose key `token` reads a holder's from, by its own slot 0 at the chain profile's final block, with the chain's id and the token;
/// no word of a holder is asked. No registry is named in it.
pub(crate) async fn key_space(
    sdk: &Sdk,
    chain: &str,
    token: &str,
) -> Result<(KeySpace, W, [u8; 20]), SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let t = addr20(&token.to_ascii_lowercase())?;
    let (of, pool) = (Address::from(t), &pool);
    let slot0 = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
            word(pool, &at, of, &ns("disclosureMode")).await
        })
        .await?
        .value;
    space_of(&chain_profile, t, &slot0)
}

/// [`key_space`] of the token of a taxed payment, its first read: served as its build read is (PTX-0043), `majority` the caller's own word
/// for the agreement where there are nodes enough for one: that fewer are refused is the build read's to say. `Tax(ReadUnverified)`: no node that rule admits gave it.
pub(crate) async fn key_space_served(
    sdk: &Sdk,
    (chain, token): (&str, &str),
    majority: bool,
) -> Result<(KeySpace, W, [u8; 20]), SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let t = addr20(&token.to_ascii_lowercase())?;
    let (of, p) = (Address::from(t), &pool);
    let majority = majority && p.list().endpoints().len() >= 3;
    let read = |at| async move { word(p, &at, of, &ns("disclosureMode")).await };
    let (slot0, _) = super::tax_shared::serve(p, majority, read).await?;
    space_of(&chain_profile, t, &slot0)
}

fn space_of(
    chain_profile: &crate::ChainProfile,
    t: [u8; 20],
    slot0: &W,
) -> Result<(KeySpace, W, [u8; 20]), SdkError> {
    let uid = unhex(&chain_profile.chain_uid)?;
    let uid = uid.try_into().map_err(|_| SdkError::Argument)?;
    Ok((KeySpace::of(slot0, Address::from(t), Address::ZERO), uid, t))
}

/// The latest key version a `pqzVersions` word names.
pub(super) fn latest_of(versions: &W) -> u64 {
    versions
        .get(24..)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes)
}

/// [`read`] of every key version `0..=latest` of `ua` (`latest` from version 0's `pqzVersions` word) in one `read_at_block`:
/// one final block for the whole set (F3, review 2026-11-20), each version checked by its own `pk(version)`. `Argument`: a
/// `latest` of `max` or more (nothing past version 0 read); `pk`'s codes; [`read`]'s codes, each version apart.
pub(crate) async fn read_all(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: W,
    max: u64,
    pk: impl Fn(u64) -> Result<OwnPk, SdkError>,
) -> Result<Vec<Result<PqzRead, SdkError>>, SdkError> {
    let (choice, pool, uid, t, plan) = setup(sdk, chain, token, ua, 0, false, None)?;
    let (pool, plan) = (&pool, &plan);
    let a = pool
        .read_at_block(choice, PURPOSE, |at| async move {
            let first = fetch(pool, at.clone(), plan).await?;
            let latest = first
                .rest
                .as_ref()
                .map_or(0, |x| latest_of(&x.key_versions));
            let mut all = vec![first];
            if latest >= max {
                return Ok((all, false));
            }
            for v in 1..=latest {
                let p = Plan {
                    version: v,
                    others: None,
                    ..*plan
                };
                all.push(fetch(pool, at.clone(), &p).await?);
            }
            Ok((all, true))
        })
        .await?;
    let (raws, within) = a.value;
    if !within {
        return Err(SdkError::Argument);
    }
    let mut out = Vec::with_capacity(raws.len());
    for (v, r) in (0u64..).zip(raws) {
        out.push(pk(v).and_then(|k| check(r, a.number, &uid, &t, &ua, v, &k, (false, 0, false))));
    }
    Ok(out)
}

/// A PQZ balance read (spec §9.2, §9.4): the account of the UA key `signer` (a PQZ-capable kind, `KeyRef::Ua`) at key
/// version `key_version`, whose PQZ key is the wallet's of the same account, index and version (spec §7), of the class the token
/// reads (CTR-PQZ-0037).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzBalanceRequest {
    pub signer: KeyRef,
    pub chain: String,
    /// the token, `0x` + 40 hex
    pub token: String,
    pub key_version: u64,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

// CLI-SDK-0002: a log line never holds a balance
crate::text::name_only!(PqzBalance, PqzBalanceAll);

/// A decrypted PQZ balance, for the holder only.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzBalance {
    /// the smallest unit, decimal: what a debit at this block may spend (the account and the window `[rolled, p)`)
    pub amount: String,
    /// the final block the words were read at
    pub block: u64,
    /// the window's end and the UA's `sendCounter` at that block
    pub p: u64,
    pub send_counter: u64,
}

/// The holder's UA and its registry PQZ key of `signer` at `version` (`Argument`: not a `KeyRef::Ua` of a PQZ-capable kind).
pub(crate) fn holder(
    sdk: &Sdk,
    signer: &KeyRef,
    version: u64,
) -> Result<(W, (Arc<OpenSeed>, PqzKey)), SdkError> {
    let (ua, s, account, index) = holder_ua(sdk, signer)?;
    let k = s.wallet.pqz_key_version(account, index, version)?;
    Ok((ua, (s, k)))
}

/// The UA of the holder `signer` with its open seed, its account and its index.
pub(crate) fn holder_ua(
    sdk: &Sdk,
    signer: &KeyRef,
) -> Result<(W, Arc<OpenSeed>, u32, u32), SdkError> {
    let KeyRef::Ua {
        seed,
        kind,
        account,
        index,
    } = signer
    else {
        return Err(SdkError::Argument);
    };
    if !scaas_ua::is_pqz_holder(*kind) {
        return Err(SdkError::Argument);
    }
    let s = sdk.open_seed(seed)?;
    let ua = s
        .wallet
        .ua_key(*kind, *account, *index)?
        .ua()
        .ok_or(SdkError::Argument)?;
    Ok((ua, s, *account, *index))
}

/// `cmd` of the PQZ facade on `req`, off the async workers under `Limits::max_concurrent_heavy`, the seed kept open meanwhile.
pub(crate) async fn call(
    sdk: &Sdk,
    key: (Arc<OpenSeed>, PqzKey),
    cmd: &'static str,
    req: &Value,
) -> Result<Value, SdkError> {
    let body = super::json_bytes(req)?;
    let out = sdk
        .heavy(move || {
            let (_seed, k) = key;
            Ok(zeroize::Zeroizing::new(k.call(cmd, &body)?))
        })
        .await?;
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

impl super::Confidential {
    /// The holder's PQZ balance on `token` (spec §9.2, §9.4): the words read at the chain profile's final block under R1 to R7, then
    /// decrypted by the facade; the amount goes to the caller only. A word set the facade refuses is `Argument` and nothing is
    /// read again. `WalletLocked`, `ChainUnknown`, `ChainProfileMismatch`, `TokenUncatalogued`, `PqzSetMismatch`, `LegKeyMismatch`,
    /// `TokenKeyExposureNotAccepted` (before a word of the holder is read), the pool's codes.
    pub async fn pqz_balance(&self, r: PqzBalanceRequest) -> Result<PqzBalance, SdkError> {
        Ok(self.balance_of(r).await?.0)
    }

    /// [`Self::pqz_balance`] and the `latest` version of the `pqzVersions` word it read.
    async fn balance_of(&self, r: PqzBalanceRequest) -> Result<(PqzBalance, u64), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let on = (r.chain.as_str(), r.token.as_str());
                let accept = r.accept_token_key_exposure.as_ref();
                let opens = Opens::of(&sdk, &r.signer, on, accept).await?;
                let (ua, key) = opens.key(&sdk, (&r.signer, r.key_version))?;
                let pk = key.own_pk();
                let w = read(
                    &sdk,
                    &r.chain,
                    &r.token,
                    ua,
                    r.key_version,
                    &pk,
                    false,
                    None,
                )
                .await?;
                decrypt(&sdk, &key, w).await
            })
            .await
    }
}

/// The facade's balance of a checked read `w` by its key, and the `latest` version of the `pqzVersions` word it read.
async fn decrypt(sdk: &Sdk, key: &HolderKey, w: PqzRead) -> Result<(PqzBalance, u64), SdkError> {
    let out = key.balance(sdk, (w.slot0, w.psid), &w.words).await?;
    let n = |k: &str| out.get(k).and_then(Value::as_u64).ok_or(SdkError::Internal);
    let versions: W = w
        .words
        .get("keyVersions")
        .and_then(Value::as_str)
        .map(unhex)
        .transpose()?
        .and_then(|b| b.try_into().ok())
        .ok_or(SdkError::Internal)?;
    Ok((
        PqzBalance {
            amount: out
                .get("value")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .ok_or(SdkError::Internal)?,
            block: w.block,
            p: n("p")?,
            send_counter: n("sendCounter")?,
        },
        latest_of(&versions),
    ))
}

/// Every key version's balance of `signer` on `token` and their sum (P-T16-5): versions `0..=latest`, `latest` the registry's
/// `pqzVersions` word read with version 0's words; each version a [`super::Confidential::pqz_balance`] read of its own fixed
/// word set (R1 to R7), decrypted by its own key.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzBalanceAll {
    /// the sum, decimal
    pub amount: String,
    /// version `i`'s balance at index `i`
    pub versions: Vec<PqzBalance>,
}

/// At most this many key versions are summed (`Argument` above it): a bound on the reads one call makes.
pub(super) const VERSIONS_MAX: u64 = 64;

impl super::Confidential {
    /// The holder's PQZ balance over every key version up to `pqzVersions.latest` (P-T16-5). `key_version` of the request is
    /// ignored. The codes of [`Self::pqz_balance`]; `Argument`: more than 64 versions.
    pub async fn pqz_balance_all(&self, r: PqzBalanceRequest) -> Result<PqzBalanceAll, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                // every version's words at one final block (F3)
                let on = (r.chain.as_str(), r.token.as_str());
                let accept = r.accept_token_key_exposure.as_ref();
                let opens = Opens::of(&sdk, &r.signer, on, accept).await?;
                let (ua, _) = opens.key(&sdk, (&r.signer, 0))?;
                let key = |v: u64| opens.key(&sdk, (&r.signer, v)).map(|(_, k)| k);
                let pk = |v: u64| key(v).map(|k| k.own_pk());
                let reads = read_all(&sdk, &r.chain, &r.token, ua, VERSIONS_MAX, pk).await?;
                let mut versions = Vec::with_capacity(reads.len());
                for (v, w) in (0u64..).zip(reads) {
                    versions.push(decrypt(&sdk, &key(v)?, w?).await?.0);
                }
                let mut sum: u128 = 0;
                for b in &versions {
                    sum = sum
                        .checked_add(b.amount.parse::<u128>().map_err(|_| SdkError::Internal)?)
                        .ok_or(SdkError::Internal)?;
                }
                Ok(PqzBalanceAll {
                    amount: sum.to_string(),
                    versions,
                })
            })
            .await
    }
}

// --- the PQZ rows without a proof (spec §9.2, §21): `wallet`'s plain path, the contract's domain must be a PQZ token's ---

/// `pqz_shield` (`UAShield` on a PQZ token): `amount` of the signer's public balance into `to_ua`'s pending window.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzShield {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub to_ua: String,
    pub amount: String,
    pub envelope: crate::wallet::Envelope,
}

/// `pqz_wrap_shield` (`WrapShield` on a PQZ token): wrap `amount_in` of `underlying` and shield it to `to_ua`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzWrapShield {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub underlying: String,
    pub amount_in: String,
    pub to_ua: String,
    /// the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015): set, the request is
    /// refused `UnderlyingFeeOnTop` before anything is read, built or signed
    pub underlying_fee_on_top: bool,
    pub envelope: crate::wallet::Envelope,
}

/// `UAPrepareAcc` (`half` 0 or 1 of the materialisation) and `UAPqzRollOver` (`n` pending entries) of `ua`'s account at key
/// version `key_version`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAccountOp {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub ua: String,
    pub key_version: u64,
    /// `half` for `UAPrepareAcc`, `n` for `UAPqzRollOver`
    pub value: String,
    pub envelope: crate::wallet::Envelope,
}

/// The holder's own roll-over on a token with the opening (`mtxRollOverSigned`, CTR-PQZ-0041): the first `n` credits past the
/// account's `rolled` (0: none), at key version `key_version`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzOwnerRollOver {
    /// the UA's key (`KeyRef::Ua`), the one that signs
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub key_version: u64,
    pub n: u64,
    pub valid_until_block: u64,
}

impl super::Confidential {
    /// Prepares `PqzRollOver` (the direct `mtxRollOverSigned`): every credit among the first 64 past the account's `rolled` is put
    /// through the holder's check, and each that fails is marked with the call. **A mark is for good:** such a credit counts for
    /// nothing from then on, and the review names each before the signature. Without a mark a credit that fails ends every debit's
    /// sum before it. `Argument`: a token without the opening (its roll-over is anyone's: [`Self::prepare_pqz_roll_over`]), more
    /// than the pending credits, nothing to roll or mark; `PolicyRefused`: a credit to mark, and no strict majority of three nodes or
    /// more to say what it is; the reads' codes of [`Self::pqz_balance`].
    pub async fn prepare_pqz_owner_roll_over(
        &self,
        r: PqzOwnerRollOver,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { owner_roll_over(&sdk, r).await })
            .await
    }
}

async fn owner_roll_over(
    sdk: &Arc<Sdk>,
    r: PqzOwnerRollOver,
) -> Result<Arc<crate::op::Prepared>, SdkError> {
    use crate::op::{field as line, Draft, Op, Source};
    if r.n > ROLL_MAX {
        return Err(SdkError::Argument);
    }
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    crate::op::kind_enabled(&chain_profile, "pqz")?;
    let on = (r.chain.as_str(), r.token.as_str());
    let opens = Opens::of(sdk, &r.signer, on, None).await?;
    if !opens.opening() {
        return Err(SdkError::Argument);
    }
    let (ua, key) = opens.key(sdk, (&r.signer, r.key_version))?;
    let t = addr20(&r.token.to_ascii_lowercase())?;
    // OPL-0005: what keeps the roll-over back, before the counters it signs
    let held = super::hold::own_roll(sdk, &r.chain, (&t, "pqz"), &ua, None).await?;
    let w = read_rolling(sdk, on, (ua, r.key_version), &key.own_pk()).await?;
    let reads = Op::reads(sdk, &r.chain, "pqz", &r.signer, None).await?;
    let reads = reads.held_by(held.over(w.block));
    // --- nothing is asked of a node past this line ---
    let req = json!({"account": w.words, "chainId": chain_id, "tokenSlot0": hex(&w.slot0), "rollSeq": w.roll_seq,
        "rolled": w.rolled, "n": r.n, "validUntilBlock": r.valid_until_block});
    let out = key.call(sdk, (w.slot0, w.psid), "rollOver", &req).await?;
    let mut message = out.get("message").cloned().ok_or(SdkError::Internal)?;
    let text = |v: &Value| v.as_u64().map(|n| n.to_string());
    for k in ["keyVersion", "rollSeq", "rolled", "n", "validUntilBlock"] {
        let n = message.get(k).and_then(text).ok_or(SdkError::Internal)?;
        super::set(&mut message, k, n.into())?;
    }
    let skip = message.get("skip").and_then(Value::as_array);
    let skip: Option<Vec<String>> = skip
        .map(|s| s.iter().map(text).collect())
        .unwrap_or_default();
    let skip = skip.ok_or(SdkError::Internal)?;
    let marks = match skip.is_empty() {
        true => "none".to_owned(),
        false => format!(
            "{} (each fails your key's check: marked, it counts for nothing, for good)",
            skip.join(", ")
        ),
    };
    super::set(&mut message, "skip", json!(skip))?;
    let n = r.n.to_string();
    let review = vec![
        line("request.n", &n, &n, Source::Request),
        line("marked", &marks, &marks, Source::Derived),
    ];
    let d = Draft {
        chain: r.chain,
        name: "PqzRollOver",
        kind: "pqz",
        contract: t,
        message,
        extra: json!({}),
        signer: r.signer,
        expect: None,
        review,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    Op::build(sdk, d, None, reads, None)
}

impl super::Confidential {
    #[allow(clippy::too_many_arguments)]
    async fn pqz_plain(
        &self,
        name: &'static str,
        signer: KeyRef,
        chain: String,
        token: String,
        batch: String,
        fields: serde_json::Map<String, Value>,
        env: crate::wallet::Envelope,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        let wallet = self.sdk.wallet();
        let of = (name, Some("pqz"));
        wallet
            .plain(of, signer, chain, token, batch, fields, env)
            .await
    }

    /// Prepares `pqz_shield` (`UAShield` on a PQZ token; spec §9.2): `ChainProfileMismatch`, `Argument` (not a PQZ token).
    pub async fn prepare_pqz_shield(
        &self,
        r: PqzShield,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        let mut f = serde_json::Map::new();
        f.insert("toUA".into(), json!(r.to_ua));
        f.insert("amount".into(), json!(r.amount));
        self.pqz_plain(
            "UAShield", r.signer, r.chain, r.token, r.batch, f, r.envelope,
        )
        .await
    }

    /// Prepares `pqz_wrap_shield` (`WrapShield` on a PQZ token).
    pub async fn prepare_pqz_wrap_shield(
        &self,
        r: PqzWrapShield,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        if r.underlying_fee_on_top {
            return Err(SdkError::UnderlyingFeeOnTop);
        }
        let mut f = serde_json::Map::new();
        f.insert("underlying".into(), json!(r.underlying));
        f.insert("amountIn".into(), json!(r.amount_in));
        f.insert("toUA".into(), json!(r.to_ua));
        self.pqz_plain(
            "WrapShield",
            r.signer,
            r.chain,
            r.token,
            r.batch,
            f,
            r.envelope,
        )
        .await
    }

    /// Prepares `UAPrepareAcc` (`value`: the `half`).
    pub async fn prepare_pqz_prepare_acc(
        &self,
        r: PqzAccountOp,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        self.account_op("UAPrepareAcc", "half", r).await
    }

    /// Prepares `UAPqzRollOver` (`value`: the `n` entries rolled over).
    pub async fn prepare_pqz_roll_over(
        &self,
        r: PqzAccountOp,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        self.account_op("UAPqzRollOver", "n", r).await
    }

    async fn account_op(
        &self,
        name: &'static str,
        k: &str,
        r: PqzAccountOp,
    ) -> Result<Arc<crate::op::Prepared>, SdkError> {
        let mut f = serde_json::Map::new();
        f.insert("ua".into(), json!(r.ua));
        f.insert("keyVersion".into(), json!(r.key_version.to_string()));
        f.insert(k.into(), json!(r.value));
        self.pqz_plain(name, r.signer, r.chain, r.token, r.batch, f, r.envelope)
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    /// `auditorList` is where the contracts' layout pin has it, and no other byte is read.
    #[test]
    fn auditor_list_is_the_pinned_byte() {
        let pin = include_str!("../../../../smartcontracts/evm/test/v2/layout/namespaces.json");
        let pin: serde_json::Value = serde_json::from_str(pin).unwrap();
        let labels = pin["pqz"]["labels"].as_array().unwrap();
        let i = labels.iter().position(|l| l == "auditorList").unwrap();
        let at = |k: &str| pin["pqz"][k][i].as_u64().unwrap() as usize;
        assert_eq!((at("slots"), at("inner"), at("widths")), (0, 0, 1));
        for byte in 0..32 {
            let mut w = [0; 32];
            w[31 - byte] = 1;
            assert_eq!(super::auditor_list(&w), byte == at("bytes"), "{byte}");
        }
    }

    /// What an account's words add to a debit: its window's entries, the blob of its last debit as one more, or `acc` in state words
    /// in the blob's place; the auditor's word with a copy on a token with a list alone.
    #[test]
    fn a_debits_parts_are_its_accounts_words() {
        let hex = super::hex;
        let log = 31 - super::lay("proofStore").2;
        let read = |pending: u64, blob: bool, words: bool, list: bool| {
            let (mut s1, mut slot0) = ([0u8; 32], [0u8; 32]);
            s1[31] = u8::from(blob);
            s1[31 - super::lay("acct[U][7].flags").2] = u8::from(words);
            slot0[1] = u8::from(list);
            super::PqzRead {
                block: 1,
                words: super::json!({"keyVersion": 0, "sendCounterWord": hex(&[0; 32])}),
                slot0,
                psid: [0; 32],
                registry: [0; 20],
                keys: vec![],
                auditor: None,
                verifier_fee: 0,
                readers: None,
                rolled: 0,
                roll_seq: 0,
                credits: pending,
                acc: s1,
            }
        };
        let opening = |counter: u64| {
            let mut r = read(2, true, false, false);
            r.words = super::json!({"keyVersion": 3, "sendCounter": counter});
            r
        };
        let set = |store: Option<u8>, version: u64, counter: u8| {
            let mut r = read(0, false, false, false);
            r.slot0[log] = store.unwrap_or(0);
            let mut word = [0; 32];
            word[31] = counter;
            r.words["keyVersion"] = super::json!(version);
            r.words["sendCounterWord"] = super::json!(hex(&word));
            r
        };
        for (r, audited, want) in [
            (read(0, false, false, false), true, [0, 0, 0, 0, 0]),
            (read(2, false, false, true), false, [2, 0, 0, 0, 0]),
            (read(16, true, false, true), true, [17, 0, 1, 0, 0]),
            // a roll-over leaves the pointer: the words are what is read
            (read(1, true, true, false), true, [1, 1, 0, 0, 0]),
            (set(Some(1), 0, 0), true, [0, 0, 0, 1, 0]),
            // a first debit at another version; one after any other debit of the UA finds its counter written
            (set(None, 3, 0), true, [0, 0, 0, 0, 1]),
            (set(None, 3, 1), true, [0; 5]),
            (set(None, 0, 1), true, [0; 5]),
            // the words of a token with the opening
            (opening(0), true, [3, 0, 0, 0, 1]),
            (opening(1), true, [3, 0, 0, 0, 0]),
        ] {
            let got = r.gas_parts(audited);
            assert_eq!(got.map(|x| x.1), want);
            assert_eq!(
                got.map(|x| x.0),
                [
                    "pqz.credit",
                    "pqz.materialised",
                    "pqz.epoch",
                    "pqz.log",
                    "pqz.version"
                ]
            );
        }
    }
}
