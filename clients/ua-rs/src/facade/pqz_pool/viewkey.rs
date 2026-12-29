// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's view keys: export, import and the dedication entries they carry (pqz-pool L3 Task 3; ua-rs spec
//! PQP-0126, its two Changes of 2026-12-14; clientkeys `src/pqz-pool.js` `poolViewKey*`, rows
//! `smartcontracts/vectors/pqz-pool/viewkeys.json`, one file for every pool build):
//!
//! ```text
//! u8(tier: 1 incoming, 2 full) ‖ u8(scope: 0 shared, 1 one version; 1 only with tier 1) ‖ ua 32
//!   ‖ seed 32 (fvkSeed, ivkSeed or ivkSeed_v) ‖ keys 6 × (8 × u64be) (ak or o per hash instance, PQP-0010's order)
//!   ‖ scope 0: kemRoot 32 | scope 1: u64be(version) ‖ paymentKemSeed 96
//!   ‖ u16be(n ≤ 1,024) ‖ n × (chainUid 32 ‖ token 20 ‖ u64be(version))        the dedication entries
//!   ‖ scope 0 only: u16be(m ≤ 2,048) ‖ m × u64be(version), strictly ascending  knownVersions
//!   ‖ check = keccak256("SCAAS-PQZ-POOL-VIEWKEY-V2" ‖ every byte before it)
//! ```
//!
//! The secret fields are a view tier's slot as [`super::keys`] holds it, so an export copies a slot and an import makes
//! one. Every instance is computed in every pool build, so the bytes do not depend on the build's set (PQP-0126, owner
//! 2026-12-13); a build whose set has no pool (`n2816-kmax65536`) exports and imports nothing (`PqzSetMismatch`,
//! controller call 8). An export exists on the spend handle (any form), a full handle (either incoming key) and a shared
//! incoming handle (a per-version key): never a form of the handle's own tier and scope or above (`Argument`). It
//! returns PQP-0114's terms, `check` among them, and the bytes only once the caller hands back the terms the user
//! confirmed (other terms: `PolicyRefused`). [`crate::wallet::Wallet::pqz_pool_view_import`] makes a view
//! handle in the importing wallet's arena after PQP-0126's checks, each `Argument` with nothing kept: the caller's
//! statement that its registry reads agreed (ARCH-POS-0015's decryption-read rule, met by the caller); the length, fixed
//! by the scope and both counts, before any parse; `check`; the bytes' `ua` equal to the named one; every key word `< q`
//! of its set; the lists' form; the carried KEM key rebuilt against the registered `kemPkHash` (a per-version key its
//! version's, a shared or full key at least one listed version, the others returned as outside the key). The lists'
//! form is checked before the KEM rebuild on purpose: the cheap checks go first, and the outcome is the same either
//! way (`Argument`, nothing kept). `ua-rs`
//! decides of the entries and `knownVersions` only their count and form: every dedication refusal is the SDK's. UNAUDITED.
use super::derive::{q_of, Branch};
use super::keys::{export_allowed, slot_buf, INSTANCES};
use super::slot::{Held, Leased, PqzPoolUse, Slot};
use super::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
use crate::wallet::{copied, kem_pk_of, payment_kem_seed, Error, Result, SecretStore};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The most dedication entries a view key carries (PQP-0126, controller call 82).
pub const POOL_VIEW_DEDICATIONS_MAX: usize = 1_024;
/// The most `knownVersions` a shared or full view key carries (PQP-0126's second Change of 2026-12-14).
pub const POOL_VIEW_KNOWN_VERSIONS_MAX: usize = 2_048;
const SEED: usize = 32;
/// tier, scope, ua, seed, keys
const HEAD: usize = 2 + 32 + SEED + INSTANCES * 64;
const ENTRY: usize = 60;
/// The most bytes a view key has (a shared or full key at both caps).
pub const POOL_VIEW_KEY_MAX: usize =
    HEAD + 32 + 2 + ENTRY * POOL_VIEW_DEDICATIONS_MAX + 2 + 8 * POOL_VIEW_KNOWN_VERSIONS_MAX + 32;
const CHECK_TAG: &[u8] = b"SCAAS-PQZ-POOL-VIEWKEY-V2";
/// The step that publishes a family-2 version: a shared or full key imports only where one its root rebuilds is listed, a
/// per-version key only where its own is.
const PUBLISH_STEP: &str = "pqz_anon_publish_kem";

thread_local! {
    static PARSES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static VIEWS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many imports on this thread reached the parse, past the length.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_view_parses() -> usize {
    PARSES.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many view handles this thread's imports made (a refusal makes none).
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_views() -> usize {
    VIEWS.with(|n| n.get())
}

/// A dedication entry: pool `(chainUid, token)` dedicated to payment KEM version `version` (PQP-0126).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dedication {
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
    pub version: u64,
}

/// A registered family-2 payment KEM record of the named UA as the caller read it: `paymentKemAt(ua, 2, version)`'s
/// `kemPkHash`, for each version `paymentKemVersions(ua, 2)` lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolKemRecord {
    pub version: u64,
    pub kem_pk_hash: [u8; 32],
}

/// The registry read an import checks the carried KEM key against: the records, and the caller's statement that the
/// reads it made agreed (ARCH-POS-0015's decryption-read rule, which the caller meets; without it: `Argument`).
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolKemRead<'a> {
    pub records: &'a [PqzPoolKemRecord],
    pub reads_agreed: bool,
}

/// An export's terms (PQP-0114's view key row): the tier, scope and version, the UA, the entries and `knownVersions` the
/// bytes carry, their `check` (all 32 bytes shown), and, for every form, the step that makes the bytes importable (they import
/// on no chain whose registry lists no family-2 version their KEM material rebuilds; PQP-0126's Change of 2026-12-22). Whether
/// one is registered is not known here: the notice is the SDK's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolViewTerms {
    pub tier: u8,
    pub scope: u8,
    pub version: Option<u64>,
    pub ua: [u8; 32],
    pub dedications: Vec<Dedication>,
    pub known_versions: Option<Vec<u64>>,
    pub check: [u8; 32],
    pub publish_step: Option<&'static str>,
}

/// An export: its terms, and its bytes once the terms shown were confirmed (none before).
pub struct PqzPoolViewExport {
    pub terms: PqzPoolViewTerms,
    pub bytes: Option<Zeroizing<Vec<u8>>>,
}

/// An imported view handle, of the tier its bytes name.
pub enum PqzPoolViewHandle {
    Full(PqzPoolFull),
    Incoming(PqzPoolIncoming),
}

/// An import: the handle; its tier, scope and version; the chain it was checked on; the `check` recomputed (for the two
/// devices' comparison); the entries and `knownVersions` as carried; the listed versions the KEM key rebuilt and those
/// outside it.
pub struct PqzPoolViewImported {
    pub handle: PqzPoolViewHandle,
    pub tier: u8,
    pub scope: u8,
    pub version: Option<u64>,
    pub chain_uid: [u8; 32],
    pub check: [u8; 32],
    pub dedications: Vec<Dedication>,
    pub known_versions: Option<Vec<u64>>,
    pub rebuilt: Vec<u64>,
    pub outside: Vec<u64>,
}

/// `PqzSetMismatch` in a build whose set has no pool (controller call 8).
fn pool_build() -> Result<()> {
    pqz_ffi::stmt::pool::HAS_POOL
        .then_some(())
        .ok_or(Error::PqzSetMismatch)
}

/// The form named by `tier` (1 incoming, 2 full) and `version` (a per-version incoming key; none the shared or full one).
fn form(tier: u8, version: Option<u64>) -> Result<Branch> {
    match (tier, version) {
        (2, None) => Ok(Branch::Fvk),
        (1, None) => Ok(Branch::Ivk),
        (1, Some(v)) => Ok(Branch::IvkV(v)),
        _ => Err(Error::Argument),
    }
}

/// PQP-0126's lists: at most 1,024 entries, a scope-1 entry of its own version, at most one version per pool and, over
/// every chain together, one pool per version; `knownVersions` for scope 0 only, at most 2,048, strictly ascending.
fn lists(scope: u8, version: u64, entries: &[Dedication], known: Option<&[u64]>) -> Result<()> {
    if entries.len() > POOL_VIEW_DEDICATIONS_MAX {
        return Err(Error::Argument);
    }
    if scope == 1 && entries.iter().any(|e| e.version != version) {
        return Err(Error::Argument);
    }
    let (mut by_pool, mut by_version) = (HashMap::new(), HashMap::new());
    for e in entries {
        let pool = (e.chain_uid, e.token);
        if *by_pool.entry(pool).or_insert(e.version) != e.version
            || *by_version.entry(e.version).or_insert(pool) != pool
        {
            return Err(Error::Argument);
        }
    }
    match (scope, known) {
        (1, None) => Ok(()),
        (0, Some(kv))
            if kv.len() <= POOL_VIEW_KNOWN_VERSIONS_MAX && kv.is_sorted_by(|a, b| a < b) =>
        {
            Ok(())
        }
        _ => Err(Error::Argument),
    }
}

/// The bytes before `check`: `secret` is the form's slot, `seed ‖ keys ‖ KEM part`.
fn body(
    tier: u8,
    scope: u8,
    ua: &[u8; 32],
    version: u64,
    secret: &[u8],
    entries: &[Dedication],
    known: Option<&[u64]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let n = u16::try_from(entries.len()).map_err(|_| Error::Argument)?;
    let (head, kem) = secret
        .split_at_checked(SEED + INSTANCES * 64)
        .ok_or(Error::Argument)?;
    // room for all of it, the check included: a regrown buffer leaves an uncleared copy of the secrets
    let mut b = Zeroizing::new(Vec::with_capacity(
        HEAD + 104 + 2 + ENTRY * entries.len() + 2 + 8 * known.map_or(0, <[u64]>::len) + 32,
    ));
    b.extend_from_slice(&[tier, scope]);
    b.extend_from_slice(ua);
    b.extend_from_slice(head);
    if scope == 1 {
        b.extend_from_slice(&version.to_be_bytes());
    }
    b.extend_from_slice(kem);
    b.extend_from_slice(&n.to_be_bytes());
    for e in entries {
        b.extend_from_slice(&e.chain_uid);
        b.extend_from_slice(&e.token);
        b.extend_from_slice(&e.version.to_be_bytes());
    }
    if let Some(kv) = known {
        let m = u16::try_from(kv.len()).map_err(|_| Error::Argument)?;
        b.extend_from_slice(&m.to_be_bytes());
        kv.iter()
            .for_each(|v| b.extend_from_slice(&v.to_be_bytes()));
    }
    Ok(b)
}

fn check_of(body: &[u8]) -> [u8; 32] {
    crate::keccak(&[CHECK_TAG, body])
}

/// What an export takes beside the handle: the form, the entries and `knownVersions`, and the terms the user confirmed.
pub struct ViewKeyAsk<'a> {
    /// 1 incoming, 2 full
    pub tier: u8,
    /// a per-version incoming key's version; none the shared or the full key
    pub version: Option<u64>,
    pub dedications: &'a [Dedication],
    /// for a shared or full key only
    pub known_versions: Option<&'a [u64]>,
    /// the terms shown and confirmed; none: the terms only, no bytes
    pub confirmed: Option<&'a PqzPoolViewTerms>,
}

/// An export of form `ask` by a leased handle holding `held`: `slot` builds the form's slot once every check passed.
fn export(
    l: &Leased<'_>,
    held: Branch,
    ask: &ViewKeyAsk<'_>,
    slot: impl FnOnce(Branch) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<PqzPoolViewExport> {
    pool_build()?;
    let ua = l.ua();
    let want = form(ask.tier, ask.version)?;
    export_allowed(held, want)?;
    let scope = u8::from(ask.version.is_some());
    let version = ask.version.unwrap_or(0);
    lists(scope, version, ask.dedications, ask.known_versions)?;
    let secret = slot(want)?;
    l.at(PqzPoolUse::Export);
    let mut b = body(
        ask.tier,
        scope,
        &ua,
        version,
        &secret,
        ask.dedications,
        ask.known_versions,
    )?;
    let check = check_of(&b);
    let terms = PqzPoolViewTerms {
        tier: ask.tier,
        scope,
        version: ask.version,
        ua,
        dedications: ask.dedications.to_vec(),
        known_versions: ask.known_versions.map(<[u64]>::to_vec),
        check,
        publish_step: Some(PUBLISH_STEP),
    };
    let bytes = match ask.confirmed {
        None => None,
        Some(c) if *c == terms => {
            b.extend_from_slice(&check);
            Some(b)
        }
        Some(_) => return Err(Error::PolicyRefused),
    };
    Ok(PqzPoolViewExport { terms, bytes })
}

impl PqzPoolSpend {
    /// `poolViewKeyExport` of any view form (PQP-0126): the terms, and the bytes once `ask.confirmed` equals them
    /// (another: `PolicyRefused`). `Argument` for another tier, a full key of one version or lists PQP-0126 refuses, before
    /// any secret is read; `PqzSetMismatch` in a build without a pool.
    pub fn view_key_export(&self, ask: &ViewKeyAsk<'_>) -> Result<PqzPoolViewExport> {
        self.0
            .leased(|l| export(l, self.0.held, ask, |want| l.view_bytes(want)))
    }
}

impl PqzPoolFull {
    /// [`PqzPoolSpend::view_key_export`] of an incoming key (shared or per-version) from this full handle; the full key
    /// itself is `Argument`.
    pub fn view_key_export(&self, ask: &ViewKeyAsk<'_>) -> Result<PqzPoolViewExport> {
        self.0
            .leased(|l| export(l, self.0.held, ask, |want| l.view_form(want)))
    }
}

impl PqzPoolIncoming {
    /// [`PqzPoolSpend::view_key_export`] of a per-version key from this shared incoming handle; any other form, and any
    /// export of a per-version handle, is `Argument`.
    pub fn view_key_export(&self, ask: &ViewKeyAsk<'_>) -> Result<PqzPoolViewExport> {
        self.0
            .leased(|l| export(l, self.0.held, ask, |want| l.view_form(want)))
    }
}

/// The parsed bytes; `secret` is the form's slot.
pub(crate) struct Parsed {
    pub(super) tier: u8,
    pub(super) scope: u8,
    ua: [u8; 32],
    pub(super) version: u64,
    secret: Zeroizing<Vec<u8>>,
    pub(super) entries: Vec<Dedication>,
    pub(super) known: Option<Vec<u64>>,
    pub(super) check: [u8; 32],
}

/// The length a view key of these leading bytes has: fixed by the tier and scope and both counts, each count bounded
/// (`Argument` for a count above its cap or bytes too short to hold the counts). Reads the tier, the scope and the two
/// counts only.
fn length_of(b: &[u8]) -> Result<usize> {
    let byte = |i: usize| b.get(i).copied().ok_or(Error::Argument);
    let u16_at = |i: usize| -> Result<usize> {
        Ok(usize::from(u16::from_be_bytes([byte(i)?, byte(i + 1)?])))
    };
    let scope = match (byte(0)?, byte(1)?) {
        (1, s @ (0 | 1)) | (2, s @ 0) => s,
        _ => return Err(Error::Argument),
    };
    let at = HEAD + if scope == 0 { 32 } else { 104 };
    let n = u16_at(at)?;
    if n > POOL_VIEW_DEDICATIONS_MAX {
        return Err(Error::Argument);
    }
    let end = at + 2 + ENTRY * n;
    if scope == 1 {
        return Ok(end + 32);
    }
    let m = u16_at(end)?;
    if m > POOL_VIEW_KNOWN_VERSIONS_MAX {
        return Err(Error::Argument);
    }
    Ok(end + 2 + 8 * m + 32)
}

/// A reader over the bytes; every read bounded.
struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (h, t) = self.0.split_first_chunk::<N>().ok_or(Error::Argument)?;
        self.0 = t;
        Ok(*h)
    }
    fn bytes(&mut self, n: usize) -> Result<&[u8]> {
        let (h, t) = self.0.split_at_checked(n).ok_or(Error::Argument)?;
        self.0 = t;
        Ok(h)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take()?))
    }
    fn u16(&mut self) -> Result<usize> {
        Ok(usize::from(u16::from_be_bytes(self.take()?)))
    }
}

/// The length before any parse, then `check`, then the fields (`Argument` for each).
fn parse(b: &[u8]) -> Result<Parsed> {
    if b.len() != length_of(b)? {
        return Err(Error::Argument);
    }
    PARSES.with(|n| n.set(n.get() + 1));
    let (body, check) = b.split_last_chunk::<32>().ok_or(Error::Argument)?;
    if check_of(body) != *check {
        return Err(Error::Argument);
    }
    let mut r = Rd(body);
    let [tier, scope] = r.take()?;
    let ua = r.take()?;
    let mut secret = slot_buf(r.bytes(SEED + INSTANCES * 64)?);
    let version = if scope == 1 { r.u64()? } else { 0 };
    secret.extend_from_slice(r.bytes(if scope == 1 { 96 } else { 32 })?);
    let entries = (0..r.u16()?)
        .map(|_| {
            Ok(Dedication {
                chain_uid: r.take()?,
                token: r.take()?,
                version: r.u64()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let known = if scope == 0 {
        Some((0..r.u16()?).map(|_| r.u64()).collect::<Result<Vec<_>>>()?)
    } else {
        None
    };
    Ok(Parsed {
        tier,
        scope,
        ua,
        version,
        secret,
        entries,
        known,
        check: *check,
    })
}

/// Every key word `< q` of its instance's set.
fn words_canonical(secret: &[u8]) -> Result<()> {
    let mut i = 0;
    for set in PoolSet::ALL {
        for _ in PoolMatrix::BOTH {
            let at = SEED + i * 64;
            let e = secret.get(at..at + 64).ok_or(Error::Argument)?;
            if e.as_chunks::<8>()
                .0
                .iter()
                .any(|w| u64::from_be_bytes(*w) >= q_of(set))
            {
                return Err(Error::Argument);
            }
            i += 1;
        }
    }
    Ok(())
}

/// `poolViewKeyImport(bytes, ua, chainUid)` into `store` (the importing wallet's arena; `lock()` revokes the handle). The handle
/// serves the pools of `chain_uid` alone: another chain's token is `Argument` at each of its calls, and another import.
/// `fits` is asked of the checked key and the versions rebuilt and outside before the arena takes the secret; refused, `None`
/// and nothing kept (CLI-UAL-0005).
///
/// **What it does not prove.** The registry read holds the KEM part alone; the address fields are tied to nothing, so a key with
/// the genuine KEM part and another seed's address fields passes. PQP-0126's comparison of `check` on the two devices covers it.
/// And the handle lies in the importing wallet's own store, so `one_store` finds a key of that wallet equal whoever made the view
/// key: it protects no signing call on a view handle. There is none today; one that comes needs its own rule.
pub(crate) fn view_import(
    store: &Arc<SecretStore>,
    bytes: &[u8],
    ua: [u8; 32],
    chain_uid: [u8; 32],
    read: &PqzPoolKemRead<'_>,
    fits: impl FnOnce(&Parsed, &[u64], &[u64]) -> bool,
) -> Result<Option<PqzPoolViewImported>> {
    crate::facade::release_or_unlocked()?;
    pool_build()?;
    // PQP-0126: the registry bounds no count; the records are the caller's own reads, the bytes' length bounds the key
    if !read.reads_agreed {
        return Err(Error::Argument);
    }
    // the parsed key, a secret of the caller's until the arena holds it: `lock()` waits for its copy too
    let _lease = Held::new(store.lease());
    let p = parse(bytes)?;
    copied();
    if p.ua != ua {
        return Err(Error::Argument);
    }
    words_canonical(&p.secret)?;
    lists(p.scope, p.version, &p.entries, p.known.as_deref())?;
    let kem = p
        .secret
        .get(SEED + INSTANCES * 64..)
        .ok_or(Error::Argument)?;
    let (mut rebuilt, mut outside) = (Vec::new(), Vec::new());
    for r in read.records {
        let seed = match p.scope {
            0 => Some(payment_kem_seed(kem, r.version)?),
            _ => (r.version == p.version).then(|| Zeroizing::new(kem.to_vec())),
        };
        let ok = match seed {
            Some(s) => crate::keccak256(&kem_pk_of(&s)?) == r.kem_pk_hash,
            None => false,
        };
        if ok {
            rebuilt.push(r.version);
        } else {
            outside.push(r.version);
        }
    }
    let covered = if p.scope == 1 {
        rebuilt.contains(&p.version)
    } else {
        !rebuilt.is_empty()
    };
    if !covered {
        return Err(Error::Argument);
    }
    let held = match (p.tier, p.scope) {
        (2, _) => Branch::Fvk,
        (_, 0) => Branch::Ivk,
        _ => Branch::IvkV(p.version),
    };
    // a locked wallet is refused whatever fits
    store.with_arena(|_| Ok(()))?;
    if !fits(&p, &rebuilt, &outside) {
        return Ok(None);
    }
    let slot = Slot::of_bytes(store, ua, held, chain_uid, &p.secret)?;
    VIEWS.with(|n| n.set(n.get() + 1));
    let handle = match held {
        Branch::Fvk => PqzPoolViewHandle::Full(PqzPoolFull(slot)),
        _ => PqzPoolViewHandle::Incoming(PqzPoolIncoming(slot)),
    };
    Ok(Some(PqzPoolViewImported {
        handle,
        tier: p.tier,
        scope: p.scope,
        version: (p.scope == 1).then_some(p.version),
        chain_uid,
        check: p.check,
        dedications: p.entries,
        known_versions: p.known,
        rebuilt,
        outside,
    }))
}
