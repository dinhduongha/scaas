// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The view keys of one UA's pool keys on one `(chainUid, token)` (zether-pool L3 Task 14; ZAP-0087, ZAP-0074's box per
//! handle; clientkeys `zether-pool.js` `viewKeyExport` / `viewKeyParse` / `viewKeyImport`, rows `derivations.json`
//! `viewKeys`, `viewKeyMalformed`, `viewKeyImport`):
//!
//! ```text
//! u8(tier: 1 incoming, 2 full) ‖ u8(scope: 0 shared, 1 one version; 1 only with tier 1) ‖ ua 32 ‖ chainUid 32 ‖ token 20
//!   ‖ seed 32 (ivkSeed, ivkSeed_v or fvkSeed) ‖ key 32 (o or ak, Fr32be)
//!   ‖ scope 0: kemRoot 32 | scope 1: u64be(version) ‖ paymentKemSeed 96
//!   ‖ u16be(n ≤ 1,024) ‖ n × (chainUid 32 ‖ token 20 ‖ u64be(version))        the dedication entries
//!   ‖ scope 0 only: u16be(m ≤ 2,048) ‖ m × u64be(version), strictly ascending  knownVersions
//!   ‖ check = SHA-256("SCAAS-ZAP-VIEWKEY-V2" ‖ every byte before it)
//! ```
//!
//! An export ([`ZetherPoolSpend::view_key_export`], [`ZetherPoolView::view_key_export`]) exists on the spend handle (any
//! tier), on a full handle (an incoming key) and on a shared incoming handle (a per-version key): no handle exports its
//! own tier or above, the tiers a handle cannot name being absent from its call. It returns the terms ZAP-0075 shows,
//! `check` among them, and the bytes only when the caller passes back the `check` the user confirmed (another one:
//! `PolicyRefused`). [`zether_pool_view_import`] makes a view handle in a store of its own after five checks, each
//! `Argument` with nothing kept: the length (both lists counted) before any parse; `check`; the bytes' own fields equal
//! to the named ones; the key word `< r`; the carried KEM branch rebuilding a registered `kemPkHash` (a per-version key
//! its version's, a shared or full key at least one). `ua-rs` decides of the entries only their count and the list's
//! form; every dedication refusal is the SDK's. A view handle has, by type, no seal, no dummy, no proving and no signing
//! call; it opens deliveries of its reach and keeps its entries and records under its own box. UNAUDITED.
use super::delivery::{opening_inputs, Note, Opened, Rd};
use super::issue::Issuer;
use super::kept::{
    aad_of, key_of, record_aad_of, KeptRead, Pocket, BOX, POOL_MARK_REOPENABLE, RECORD,
};
use super::recover::{Recover, RecoverInput, RecoverOut};
use super::scan::{ImportOut, PoolPages, Reader, ScanOut};
use super::{canonical, diversifier_of, h2, ivk_of, ivk_v_of, nk_of, o_of, Word, ZetherPoolSpend};
use crate::ua_portable::PaymentRequestRecord;
use crate::wallet::kem::{kem_pk_of, payment_kem_root_of, payment_kem_seed, KemKeyPair};
use crate::wallet::store::{Handle, SecretStore};
use crate::wallet::{Error, Result, UaKey};
use ::zether_pool::poseidon::tag;
use core::marker::PhantomData;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// The most dedication entries a view key carries (ZAP-0087, controller call 82).
pub const POOL_DEDICATIONS_MAX: usize = 1_024;
/// The most `knownVersions` a shared or full view key carries (ZAP-0087's second Change of 2026-12-14); also the most
/// `kemRecords` pairs an import takes.
pub const POOL_KNOWN_VERSIONS_MAX: usize = 2_048;
const HEAD: usize = 150;
const ENTRY: usize = 60;
/// The most bytes a view key has (a shared or full key at [`POOL_DEDICATIONS_MAX`] entries and
/// [`POOL_KNOWN_VERSIONS_MAX`] versions): a binding's secret buffer for an export holds this many (review cx-F-7).
pub const POOL_VIEW_KEY_MAX: usize =
    HEAD + 32 + 2 + ENTRY * POOL_DEDICATIONS_MAX + 2 + 8 * POOL_KNOWN_VERSIONS_MAX + 32;
const CHECK_TAG: &[u8] = b"SCAAS-ZAP-VIEWKEY-V2";

thread_local! {
    static VIEWS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many view handles this thread's imports made (a refusal makes none).
#[cfg(feature = "vectors")]
pub fn vectors_pool_views() -> usize {
    VIEWS.with(|n| n.get())
}

/// Test-only (feature `vectors`): the import's parse alone (the length, `check`, the tier and scope, the key word, the
/// lists), on `derivations.json`'s malformed rows.
#[cfg(feature = "vectors")]
pub fn vectors_view_key_parse(bytes: &[u8]) -> Result<()> {
    parse(bytes).map(|_| ())
}

/// A dedication entry: token `token` on `chainUid` dedicated to payment KEM version `version` (ZAP-0087).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dedication {
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub version: u64,
}

/// A registered family-1 payment KEM record of the named UA, as the SDK read it: `(version, kemPkHash)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KemRecordPair {
    pub version: u64,
    pub kem_pk_hash: Word,
}

/// What the caller states it imports (ZAP-0087's third check): `version` names a per-version key (scope 1), none the
/// shared or the full key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewKeyNamed {
    pub ua: Word,
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub tier: u8,
    pub scope: u8,
    pub version: Option<u64>,
}

/// An export's terms (ZAP-0075's view key row): the tier, scope and version, the UA and the pool, the bytes' `check` (all
/// 32 bytes shown), and whether the exporting store holds the dedication point and the earlier versions (the spend
/// handle's) or not (an imported handle's: they are the spend wallet's to show; A-5); `issues`, whether the importing device
/// may issue payment requests (a per-version key only when an entry it carries dedicates its token to its version, ZAP-0087's
/// Change of 2026-12-14) or watches only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewKeyTerms {
    pub tier: u8,
    pub scope: u8,
    pub version: Option<u64>,
    pub ua: Word,
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub check: [u8; 32],
    pub point_and_versions_known: bool,
    pub issues: bool,
}

/// An export: its terms, and its bytes once the shown `check` was confirmed (none before).
pub struct ViewKeyExport {
    pub terms: ViewKeyTerms,
    pub bytes: Option<Zeroizing<Vec<u8>>>,
}

/// An import: the handle, the `check` recomputed (for the two devices' comparison), the entries and `knownVersions` as
/// carried, the versions of `kemRecords` the KEM branch rebuilt and those outside the key.
pub struct ViewKeyImported {
    pub handle: ZetherPoolViewHandle,
    pub check: [u8; 32],
    pub dedications: Vec<Dedication>,
    pub known_versions: Option<Vec<u64>>,
    pub rebuilt: Vec<u64>,
    pub outside: Vec<u64>,
}

/// The full tier: `fvkSeed`, `ak` and the KEM root.
pub struct ViewFull;
/// The incoming tier: shared (`ivkSeed`, `o`, the KEM root) or one version (`ivkSeed_v`, `o`, that version's KEM seed).
pub struct ViewIncoming;

/// An imported view handle, of the tier its bytes name.
pub enum ZetherPoolViewHandle {
    Full(ZetherPoolView<ViewFull>),
    Incoming(ZetherPoolView<ViewIncoming>),
}

/// A view handle of one UA on one `(chainUid, token)` (ZAP-0087): its secret fields in a store of its own, never
/// returned except by an export below its tier. No seal, no dummy, no clone:
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewFull>, r: &scaas_ua::facade::zether_pool::wire::PaymentRequest) {
///     let _ = v.seal_delivery(r, 1, &[0; 32], false, 1, 0, false);
/// }
/// ```
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewIncoming>, r: &scaas_ua::facade::zether_pool::wire::PaymentRequest) {
///     let _ = v.seal_delivery(r, 1, &[0; 32], false, 1, 0, false);
/// }
/// ```
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewFull>) {
///     let _ = v.dummy_delivery(&[0; 32], false);
/// }
/// ```
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewIncoming>>();
/// ```
/// The spend handle has both (the positive control):
/// ```no_run
/// fn f(h: &scaas_ua::wallet::ZetherPoolSpend, r: &scaas_ua::facade::zether_pool::wire::PaymentRequest) {
///     let _ = h.seal_delivery(r, 1, &[0; 32], false, 1, 0, false);
///     let _ = h.dummy_delivery(&[0; 32], false);
/// }
/// ```
pub struct ZetherPoolView<T> {
    ua: Word,
    chain_uid: Word,
    token: [u8; 20],
    tier: u8,
    scope: u8,
    version: u64,
    secret: Handle,
    _tier: PhantomData<T>,
}

/// A key's fields; `secret` is `seed ‖ key ‖ kemRoot` (scope 0) or `seed ‖ key ‖ paymentKemSeed` (scope 1).
struct Key {
    tier: u8,
    scope: u8,
    ua: Word,
    chain_uid: Word,
    token: [u8; 20],
    version: u64,
    secret: Zeroizing<Vec<u8>>,
}

fn tier_scope_ok(tier: u8, scope: u8) -> Result<()> {
    matches!((tier, scope), (1, 0) | (1, 1) | (2, 0))
        .then_some(())
        .ok_or(Error::Argument)
}

/// ZAP-0087's lists: at most 1,024 entries, a scope-1 entry of its own version, per chain one version per token and one
/// token per version; `knownVersions` for scope 0 only, at most 2,048, strictly ascending. `Argument` for each.
fn lists(scope: u8, version: u64, entries: &[Dedication], known: Option<&[u64]>) -> Result<()> {
    if entries.len() > POOL_DEDICATIONS_MAX {
        return Err(Error::Argument);
    }
    if scope == 1 && entries.iter().any(|e| e.version != version) {
        return Err(Error::Argument);
    }
    let (mut by_token, mut by_version) = (HashMap::new(), HashMap::new());
    for e in entries {
        if *by_token.entry((e.chain_uid, e.token)).or_insert(e.version) != e.version
            || *by_version
                .entry((e.chain_uid, e.version))
                .or_insert(e.token)
                != e.token
        {
            return Err(Error::Argument);
        }
    }
    match (scope, known) {
        (1, None) => Ok(()),
        (0, Some(kv)) if kv.len() <= POOL_KNOWN_VERSIONS_MAX && kv.is_sorted_by(|a, b| a < b) => {
            Ok(())
        }
        _ => Err(Error::Argument),
    }
}

fn key_word(secret: &[u8]) -> Result<Word> {
    secret
        .get(32..64)
        .and_then(|k| k.try_into().ok())
        .ok_or(Error::Argument)
}

/// The bytes before `check`.
fn body(k: &Key, entries: &[Dedication], known: Option<&[u64]>) -> Result<Zeroizing<Vec<u8>>> {
    let n = u16::try_from(entries.len()).map_err(|_| Error::Argument)?;
    // the whole wire form's size with its `check`: a buffer that grew would leave the keys uncleared on the heap
    let lists = 2 + 60 * entries.len() + known.map_or(0, |kv| 2 + 8 * kv.len());
    let mut b = Zeroizing::new(Vec::with_capacity(
        2 + 32 + 32 + 20 + 8 + k.secret.len() + lists + 32,
    ));
    b.extend_from_slice(&[k.tier, k.scope]);
    b.extend_from_slice(&k.ua);
    b.extend_from_slice(&k.chain_uid);
    b.extend_from_slice(&k.token);
    let (head, rest) = k.secret.split_at_checked(64).ok_or(Error::Argument)?;
    b.extend_from_slice(head);
    if k.scope == 1 {
        b.extend_from_slice(&k.version.to_be_bytes());
    }
    b.extend_from_slice(rest);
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
    Sha256::new()
        .chain_update(CHECK_TAG)
        .chain_update(body)
        .finalize()
        .into()
}

/// The export of `k` (its tier, scope and lists already checked by the caller): the terms, and the bytes only for
/// `confirmed` equal to the `check` shown; another value is `PolicyRefused`.
fn export(
    k: Key,
    entries: &[Dedication],
    known: Option<&[u64]>,
    confirmed: Option<&[u8; 32]>,
    point_and_versions_known: bool,
) -> Result<ViewKeyExport> {
    canonical(&key_word(&k.secret)?)?;
    let mut b = body(&k, entries, known)?;
    let check = check_of(&b);
    let terms = ViewKeyTerms {
        tier: k.tier,
        scope: k.scope,
        version: (k.scope == 1).then_some(k.version),
        ua: k.ua,
        chain_uid: k.chain_uid,
        token: k.token,
        check,
        point_and_versions_known,
        issues: k.scope == 0
            || entries
                .iter()
                .any(|e| (e.chain_uid, e.token, e.version) == (k.chain_uid, k.token, k.version)),
    };
    let bytes = match confirmed {
        None => None,
        Some(c) if *c == check => {
            b.extend_from_slice(&check);
            Some(b)
        }
        Some(_) => return Err(Error::PolicyRefused),
    };
    Ok(ViewKeyExport { terms, bytes })
}

/// An incoming key's secret: shared `ivkSeed ‖ o ‖ kemRoot`, version `v` `ivkSeed_v ‖ o ‖ paymentKemSeed_v`.
fn incoming_secret(
    ivk: &[u8],
    o: &Word,
    root: &[u8],
    version: Option<u64>,
) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(match version {
        None => [ivk, o, root].concat(),
        Some(v) => [&ivk_v_of(ivk, v)?[..], o, &payment_kem_seed(root, v)?].concat(),
    }))
}

impl ZetherPoolSpend {
    /// ZAP-0087's export of this handle's view key of `tier` (1 incoming, 2 full; `version` a per-version incoming key,
    /// none the shared or the full one), carrying `dedications` and, for a shared or full key, `known_versions`.
    /// `Argument` for another tier, a full key of one version, or lists ZAP-0087 refuses (before any secret is read). The
    /// terms; the bytes once `confirmed` is the `check` they show (another: `PolicyRefused`).
    pub fn view_key_export(
        &self,
        tier: u8,
        version: Option<u64>,
        dedications: &[Dedication],
        known_versions: Option<&[u64]>,
        confirmed: Option<&[u8; 32]>,
    ) -> Result<ViewKeyExport> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.secret.lease();
        let scope = u8::from(version.is_some());
        tier_scope_ok(tier, scope)?;
        lists(scope, version.unwrap_or(0), dedications, known_versions)?;
        let root = payment_kem_root_of(&self.secret, &self.ua, 1)?;
        let secret = self.with_seed(|ps| {
            if tier == 2 {
                return Ok(Zeroizing::new(
                    [&self.fvk(ps)?[..], &*self.ak(ps)?, &root].concat(),
                ));
            }
            incoming_secret(&self.ivk_seed(ps)?, &*self.o(ps)?, &root, version)
        })?;
        crate::wallet::store::copied();
        let k = Key {
            tier,
            scope,
            ua: self.ua,
            chain_uid: self.chain_uid,
            token: self.token,
            version: version.unwrap_or(0),
            secret,
        };
        export(k, dedications, known_versions, confirmed, true)
    }
}

/// The parsed bytes.
struct Parsed {
    key: Key,
    entries: Vec<Dedication>,
    known: Option<Vec<u64>>,
    check: [u8; 32],
}

/// The length (fixed by the scope and both counts, each count bounded first), `check`, then the fields and ZAP-0087's
/// rules of them; `Argument` for each.
fn parse(b: &[u8]) -> Result<Parsed> {
    let need = |n: usize| (b.len() >= n).then_some(()).ok_or(Error::Argument);
    let u16_at = |i: usize| -> Result<usize> {
        let w = b.get(i..i + 2).and_then(|w| w.try_into().ok());
        w.map(|w| usize::from(u16::from_be_bytes(w)))
            .ok_or(Error::Argument)
    };
    need(HEAD + 32 + 2 + 32)?;
    let scope = *b.get(1).ok_or(Error::Argument)?;
    if scope > 1 {
        return Err(Error::Argument);
    }
    let at = HEAD + if scope == 0 { 32 } else { 104 };
    need(at + 2 + 32)?;
    let count = u16_at(at)?;
    if count > POOL_DEDICATIONS_MAX {
        return Err(Error::Argument);
    }
    let end = at + 2 + ENTRY * count;
    let mut tail = 0;
    if scope == 0 {
        need(end + 2 + 32)?;
        let m = u16_at(end)?;
        if m > POOL_KNOWN_VERSIONS_MAX {
            return Err(Error::Argument);
        }
        tail = 2 + 8 * m;
    }
    if b.len() != end + tail + 32 {
        return Err(Error::Argument);
    }
    let (body, check) = b.split_at(b.len() - 32);
    if check_of(body) != check {
        return Err(Error::Argument);
    }
    let mut r = Rd(body);
    let [tier, scope] = r.take()?;
    let ua = r.take()?;
    let chain_uid = r.take()?;
    let token = r.take()?;
    let head = Zeroizing::new(r.take::<64>()?);
    let (version, rest) = if scope == 0 {
        (0, Zeroizing::new(r.take::<32>()?.to_vec()))
    } else {
        (
            u64::from_be_bytes(r.take()?),
            Zeroizing::new(r.take::<96>()?.to_vec()),
        )
    };
    let key = Key {
        tier,
        scope,
        ua,
        chain_uid,
        token,
        version,
        secret: Zeroizing::new([&head[..], &rest[..]].concat()),
    };
    let _ = r.take::<2>()?;
    let entries = (0..count)
        .map(|_| {
            Ok(Dedication {
                chain_uid: r.take()?,
                token: r.take()?,
                version: u64::from_be_bytes(r.take()?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let known = if scope == 0 {
        let _ = r.take::<2>()?;
        Some(
            (0..(tail - 2) / 8)
                .map(|_| Ok(u64::from_be_bytes(r.take()?)))
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    tier_scope_ok(tier, scope)?;
    canonical(&key_word(&key.secret)?)?;
    lists(scope, version, &entries, known.as_deref())?;
    Ok(Parsed {
        key,
        entries,
        known,
        check: check.try_into().map_err(|_| Error::Argument)?,
    })
}

/// `poolViewKeyImport` (ZAP-0087): the view handle of `bytes` after its five checks, each `Argument` with nothing kept:
/// the length before any parse, `check`, the bytes' `ua`, `chainUid`, `token`, `tier`, `scope` and `version` equal to
/// `named`'s, the key word `< r`, and the carried KEM branch rebuilding the registered `kemPkHash` of `kem_records` (at
/// most 2,048 pairs; a per-version key its version's, a shared or full key at least one, the others returned outside).
/// **This import does not compare the key's `check` with the exporting device's** (ZAP-0087's rule): the import returns
/// `check`, and the caller (the SDK, `ViewKeyCheckUnconfirmed`) compares it after the import, before the handle issues a
/// request or exports. The address fields are tied to nothing here; a published request
/// signed through the handle states it when its address is not the signing wallet's own (`RequestShown::not_own_seed`).
pub fn zether_pool_view_import(
    bytes: &[u8],
    named: &ViewKeyNamed,
    kem_records: &[KemRecordPair],
) -> Result<ViewKeyImported> {
    crate::facade::release_or_unlocked()?;
    if (named.scope == 1) != named.version.is_some() || kem_records.len() > POOL_KNOWN_VERSIONS_MAX
    {
        return Err(Error::Argument);
    }
    let p = parse(bytes)?;
    let k = &p.key;
    if named.ua != k.ua {
        return Err(Error::Argument);
    }
    if named.chain_uid != k.chain_uid {
        return Err(Error::Argument);
    }
    if named.token != k.token {
        return Err(Error::Argument);
    }
    if named.tier != k.tier {
        return Err(Error::Argument);
    }
    if named.scope != k.scope {
        return Err(Error::Argument);
    }
    if k.scope == 1 && named.version != Some(k.version) {
        return Err(Error::Argument);
    }
    let rest = k.secret.get(64..).ok_or(Error::Argument)?;
    let (mut rebuilt, mut outside) = (Vec::new(), Vec::new());
    for r in kem_records {
        let seed = match k.scope {
            0 => Some(payment_kem_seed(rest, r.version)?),
            _ => (r.version == k.version).then(|| Zeroizing::new(rest.to_vec())),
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
    let covered = if k.scope == 1 {
        rebuilt.contains(&k.version)
    } else {
        !rebuilt.is_empty()
    };
    if !covered {
        return Err(Error::Argument);
    }
    let Parsed {
        key,
        entries,
        known,
        check,
    } = p;
    let secret = SecretStore::single(&key.secret)?;
    VIEWS.with(|n| n.set(n.get() + 1));
    let handle = match key.tier {
        2 => ZetherPoolViewHandle::Full(ZetherPoolView::of(&key, secret)),
        _ => ZetherPoolViewHandle::Incoming(ZetherPoolView::of(&key, secret)),
    };
    Ok(ViewKeyImported {
        handle,
        check,
        dedications: entries,
        known_versions: known,
        rebuilt,
        outside,
    })
}

impl<T> ZetherPoolView<T> {
    fn of(k: &Key, secret: Handle) -> Self {
        ZetherPoolView {
            ua: k.ua,
            chain_uid: k.chain_uid,
            token: k.token,
            tier: k.tier,
            scope: k.scope,
            version: k.version,
            secret,
            _tier: PhantomData,
        }
    }
    pub fn ua(&self) -> Word {
        self.ua
    }
    pub fn chain_uid(&self) -> Word {
        self.chain_uid
    }
    pub fn token(&self) -> [u8; 20] {
        self.token
    }
    pub fn tier(&self) -> u8 {
        self.tier
    }
    pub fn scope(&self) -> u8 {
        self.scope
    }
    /// The payment KEM version of a per-version key; none for a shared or full one.
    pub fn version(&self) -> Option<u64> {
        (self.scope == 1).then_some(self.version)
    }

    fn with_secret<R>(&self, f: impl FnOnce(&[u8]) -> Result<R>) -> Result<R> {
        self.secret.with(f)?
    }

    /// `ivkSeed`: a full handle's from `fvkSeed`, a shared one's held; a per-version handle has none (`Argument`).
    fn ivk(&self, s: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let seed = s.get(..32).ok_or(Error::Argument)?;
        match (self.tier, self.scope) {
            (2, _) => ivk_of(seed),
            (_, 0) => Ok(Zeroizing::new(seed.to_vec())),
            _ => Err(Error::Argument),
        }
    }

    /// `ivkSeed_v`: a per-version handle's own version only (another: `Argument`).
    fn ivk_v(&self, s: &[u8], version: u64) -> Result<Zeroizing<Vec<u8>>> {
        if self.scope == 1 {
            return match s.get(..32) {
                Some(seed) if version == self.version => Ok(Zeroizing::new(seed.to_vec())),
                _ => Err(Error::Argument),
            };
        }
        ivk_v_of(&self.ivk(s)?, version)
    }

    /// `o`: an incoming handle's held, a full handle's `hash2(IVK, ak, nk)`.
    fn o(&self, s: &[u8]) -> Result<Zeroizing<Word>> {
        let key = Zeroizing::new(key_word(s)?);
        if self.tier == 1 {
            return Ok(key);
        }
        o_of(&key, &*nk_of(s.get(..32).ok_or(Error::Argument)?)?)
    }

    /// The payment KEM seed of `version`: from the root (scope 0), or a per-version handle's own (another: `Argument`).
    fn kem_seed(&self, s: &[u8], version: u64) -> Result<Zeroizing<Vec<u8>>> {
        let rest = s.get(64..).ok_or(Error::Argument)?;
        if self.scope == 0 {
            return payment_kem_seed(rest, version);
        }
        (version == self.version)
            .then(|| Zeroizing::new(rest.to_vec()))
            .ok_or(Error::Argument)
    }

    /// The UA's address `a_0` (`k = 0`) or `a_k` of payment KEM version `version`, within this handle's reach (a
    /// per-version handle: its version's `k ≥ 1` only, else `Argument`).
    pub fn address(&self, version: u64, k: u32) -> Result<Word> {
        self.with_secret(|s| {
            let branch = if k == 0 {
                self.ivk(s)?
            } else {
                self.ivk_v(s, version)?
            };
            h2(tag::OWNER, &*self.o(s)?, &*diversifier_of(&branch, k)?)
        })
    }

    /// [`ZetherPoolSpend::open_delivery`] with this handle's KEM key of `version` (a per-version handle: its own only,
    /// another `Argument` before the key); the kept entry under this handle's box.
    pub fn open_delivery(
        &self,
        version: u64,
        leaf_index: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<Opened> {
        // re-review RR2-2: the opened note (its `ρ`) is kept after the key's guard, leased as the spend handle's open
        let _lease = self.secret.lease();
        let (note, owner) = self.open_raw(version, leaf, kem_ct, sealed_note)?;
        let entry = self.keep(POOL_MARK_REOPENABLE, leaf_index, &note, &owner)?;
        Ok(Opened {
            position: leaf_index,
            v: note.v,
            label: note.label,
            passed: note.passed,
            k: note.k,
            entry,
        })
    }

    /// [`ZetherPoolSpend::kept_read`] under this handle's box.
    pub fn kept_read(
        &self,
        positions: &[u64],
        entries: &[String],
        start: u64,
        leaves: &[Word],
        next_index: Option<u64>,
    ) -> Result<KeptRead> {
        Pocket::kept_read(self, positions, entries, start, leaves, next_index)
    }

    /// A record of this handle's pool (`ua_scope`, the UA's, is the spend handle's only: `Argument`).
    pub fn seal_record(&self, record_type: u8, ua_scope: bool, plaintext: &[u8]) -> Result<String> {
        if ua_scope {
            return Err(Error::Argument);
        }
        Pocket::seal_record(self, record_type, false, plaintext)
    }

    /// The plaintext of a record of this handle's pool (`ua_scope`: `Argument`).
    pub fn open_record(
        &self,
        record_type: u8,
        ua_scope: bool,
        record: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if ua_scope {
            return Err(Error::Argument);
        }
        Pocket::open_record(self, record_type, false, record)
    }

    /// Test-only (feature `vectors`): the key and AAD this handle seals its entries with.
    #[cfg(feature = "vectors")]
    pub fn vectors_box_key_aad(&self) -> Result<(Word, Vec<u8>)> {
        self.with_branch(|b| Ok((*self.box_key(b)?, self.box_aad())))
    }
}

impl ZetherPoolView<ViewFull> {
    /// ZAP-0087's export of this full handle's incoming key (`version` a per-version one, none the shared one; the full
    /// tier cannot be named), as [`ZetherPoolSpend::view_key_export`]; its terms say the dedication point and the earlier
    /// versions are not known on this device.
    pub fn view_key_export(
        &self,
        version: Option<u64>,
        dedications: &[Dedication],
        known_versions: Option<&[u64]>,
        confirmed: Option<&[u8; 32]>,
    ) -> Result<ViewKeyExport> {
        let _lease = self.secret.lease();
        let scope = u8::from(version.is_some());
        lists(scope, version.unwrap_or(0), dedications, known_versions)?;
        let secret = self.with_secret(|s| {
            let root = s.get(64..96).ok_or(Error::Argument)?;
            incoming_secret(&self.ivk(s)?, &*self.o(s)?, root, version)
        })?;
        let k = self.incoming(scope, version.unwrap_or(0), secret);
        export(k, dedications, known_versions, confirmed, false)
    }
}

impl ZetherPoolView<ViewIncoming> {
    /// ZAP-0087's export of a per-version key of `version` from this shared incoming handle (a per-version handle exports
    /// nothing: `Argument`), as [`ZetherPoolSpend::view_key_export`].
    pub fn view_key_export(
        &self,
        version: u64,
        dedications: &[Dedication],
        confirmed: Option<&[u8; 32]>,
    ) -> Result<ViewKeyExport> {
        if self.scope != 0 {
            return Err(Error::Argument);
        }
        let _lease = self.secret.lease();
        lists(1, version, dedications, None)?;
        let secret = self.with_secret(|s| {
            let root = s.get(64..96).ok_or(Error::Argument)?;
            let ivk = s.get(..32).ok_or(Error::Argument)?;
            incoming_secret(ivk, &*self.o(s)?, root, Some(version))
        })?;
        let k = self.incoming(1, version, secret);
        export(k, dedications, None, confirmed, false)
    }
}

impl<T> ZetherPoolView<T> {
    fn incoming(&self, scope: u8, version: u64, secret: Zeroizing<Vec<u8>>) -> Key {
        Key {
            tier: 1,
            scope,
            ua: self.ua,
            chain_uid: self.chain_uid,
            token: self.token,
            version,
            secret,
        }
    }
}

impl<T> Issuer for ZetherPoolView<T> {
    fn pool(&self) -> (Word, Word, [u8; 20]) {
        (self.ua, self.chain_uid, self.token)
    }
    fn family(&self) -> u8 {
        1
    }
    fn kem_pk(&self, version: u64) -> Result<Vec<u8>> {
        let _lease = self.secret.lease();
        kem_pk_of(&self.with_secret(|s| self.kem_seed(s, version))?)
    }
    fn addr(&self, version: u64, k: u32) -> Result<Vec<u8>> {
        Ok(self.address(version, k)?.to_vec())
    }
    /// A view handle has a store of its own (`SecretStore::single`), so no key's store equals it and nothing can be compared here.
    /// Nor did the import: it holds the KEM part alone to the UA's registered hash. The address fields are tied to nothing, so a
    /// view key with the genuine KEM part and another seed's address fields, or an `msig` version of another member's seed, passes,
    /// and `key` would then publish an address its own seed cannot spend from. What covers it is ZAP-0087's comparison of
    /// `check` on the exporting and the importing device, the caller's to have made.
    fn one_wallet(&self, _: &UaKey) -> Result<()> {
        Ok(())
    }
    /// What the import cannot check (the address fields are tied to nothing), compared where the signature is made: the
    /// address `key`'s own wallet derives for this UA and pool, the statement due when it is another or there is none
    /// (owner ruling 2026-12-23).
    fn own_seed_address(&self, key: &UaKey, version: u64, k: u32) -> Result<Option<Vec<u8>>> {
        super::own_seed_address(key, (self.ua, self.chain_uid, self.token), version, k)
    }
}

impl<T> ZetherPoolView<T> {
    /// `keccak256(kemPk)` of the payment KEM key this handle holds for `version` (a per-version handle: its own, another
    /// `Argument`): what the registry's `payKemHash` of that version is when the key published is this seed's (ZAP-0053).
    pub fn kem_pk_hash(&self, version: u64) -> Result<Word> {
        Ok(crate::keccak256(
            &Reader::kem_key(self, version)?.0.kem_pk(),
        ))
    }

    /// [`ZetherPoolSpend::issue_request`] with this handle's KEM key of `version` (the export's) and its `a_k` (a
    /// per-version handle: its own version only, another `Argument`).
    pub fn issue_request(&self, version: u64, k: u32, registered: &Word) -> Result<Value> {
        self.issue(version, k, registered)
    }

    /// [`ZetherPoolSpend::sign_payment_request`] with this handle's KEM key and `a_k`: the check unchanged.
    pub fn sign_payment_request(
        &self,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &super::issue::RequestShown,
        count: u32,
    ) -> Result<Vec<u8>> {
        self.sign_current(key, r, registered, shown, count)
    }
}

impl<T> Reader for ZetherPoolView<T> {
    fn pool(&self) -> (Word, [u8; 20]) {
        (self.chain_uid, self.token)
    }
    fn open_raw(
        &self,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)> {
        opening_inputs(kem_ct, sealed_note, leaf)?;
        let (key, _) = self.kem_key(version)?;
        self.open_with(&key, version, leaf, kem_ct, sealed_note)
    }
    fn owner(&self, version: u64, k: u32) -> Result<Word> {
        self.address(version, k)
    }
    /// A full handle's `nk` (from its `fvkSeed`); an incoming handle holds none (ZAP-0087).
    fn nk(&self) -> Result<Option<Zeroizing<Word>>> {
        if self.tier != 2 {
            return Ok(None);
        }
        self.with_secret(|s| Ok(Some(nk_of(s.get(..32).ok_or(Error::Argument)?)?)))
    }
    fn kem_key(&self, version: u64) -> Result<(KemKeyPair, bool)> {
        let seed = self.with_secret(|s| self.kem_seed(s, version))?;
        Ok((KemKeyPair::ephemeral(&seed)?, true))
    }
    fn kem_kept(&self, _version: u64) -> Result<()> {
        Ok(())
    }
}

impl<T> ZetherPoolView<T> {
    /// `poolScan` on this view handle ([`ZetherPoolSpend::pool_scan`]; the nullifiers on a full handle only).
    pub fn pool_scan(
        &self,
        versions: &[u64],
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ScanOut> {
        Reader::scan(self, versions, creator, pages, entries)
    }

    /// `poolImport` on this view handle ([`ZetherPoolSpend::pool_import`]; the nullifier on a full handle only).
    pub fn pool_import(
        &self,
        resend: &Value,
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ImportOut> {
        Reader::import(self, resend, creator, pages, entries)
    }
}

impl ZetherPoolView<ViewFull> {
    /// `poolRecover` on a full view handle ([`ZetherPoolSpend::pool_recover`]'s computation) with no Zether key: ZAP-0087
    /// gives a full handle no own hidden deposit's `v`, so each is `unknown` (under `LINEAGE` its deposit `Undetermined`
    /// until its nullifier is in the spend pages), a `wMemo` amount on that line `unverified`; the transfers parse with
    /// `input.zether_y`. It takes no Zether key:
    /// ```compile_fail,E0061
    /// fn f(
    ///     v: &scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewFull>,
    ///     i: &scaas_ua::wallet::RecoverInput<'_>,
    ///     k: &scaas_ua::facade::zether::ZetherKey,
    /// ) {
    ///     let _ = v.pool_recover(i, Some(k));
    /// }
    /// ```
    /// An incoming handle has none (it holds no `nk`):
    /// ```compile_fail,E0599
    /// fn f(v: &scaas_ua::wallet::ZetherPoolView<scaas_ua::wallet::ViewIncoming>, i: &scaas_ua::wallet::RecoverInput<'_>) {
    ///     let _ = v.pool_recover(i);
    /// }
    /// ```
    /// The spend handle takes one (the positive control):
    /// ```no_run
    /// fn f(
    ///     h: &scaas_ua::wallet::ZetherPoolSpend,
    ///     i: &scaas_ua::wallet::RecoverInput<'_>,
    ///     k: &scaas_ua::facade::zether::ZetherKey,
    /// ) {
    ///     let _ = h.pool_recover(i, Some(k));
    /// }
    /// ```
    pub fn pool_recover(&self, input: &RecoverInput<'_>) -> Result<RecoverOut> {
        Recover::recover(self, input, None)
    }
}

impl Recover for ZetherPoolView<ViewFull> {
    fn holder(&self) -> Word {
        self.ua
    }
    fn fvk_seed(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.with_secret(|s| Ok(Zeroizing::new(s.get(..32).ok_or(Error::Argument)?.to_vec())))
    }
}

impl<T> Pocket for ZetherPoolView<T> {
    fn with_branch<R>(&self, f: impl FnOnce(&[u8]) -> Result<R>) -> Result<R> {
        self.with_secret(|s| f(s.get(..32).ok_or(Error::Argument)?))
    }

    // a view handle's store is its own (`SecretStore::single`), which no `lock()` reaches: leased as the class asks
    fn lease(&self) -> crate::wallet::store::Lease<'_> {
        self.secret.lease()
    }

    fn box_key(&self, branch: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        key_of(
            BOX,
            branch,
            self.tier,
            self.scope,
            &self.chain_uid,
            &self.token,
            self.version,
        )
    }

    fn box_aad(&self) -> Vec<u8> {
        aad_of(
            BOX,
            &self.ua,
            &self.chain_uid,
            &self.token,
            self.tier,
            self.scope,
            self.version,
        )
    }

    fn record_key(&self, branch: &[u8], _: bool) -> Result<Zeroizing<[u8; 32]>> {
        key_of(
            RECORD,
            branch,
            self.tier,
            self.scope,
            &self.chain_uid,
            &self.token,
            self.version,
        )
    }

    fn record_aad(&self, record_type: u8, _: bool) -> Vec<u8> {
        record_aad_of(
            &self.ua,
            &self.chain_uid,
            &self.token,
            self.tier,
            self.scope,
            self.version,
            record_type,
            0,
        )
    }
}
