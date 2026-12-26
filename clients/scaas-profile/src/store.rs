// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The sealed store of one open profile (spec §5, §7.1 "Refusals by state", §7.2, §7.3 step 1; plan pinned formats 6 to 8):
//! one synchronous [`Core`] (file I/O and AEAD are blocking work) holding the store write lock, the manifests of every part
//! and the anchor; the SDK puts its `SecureStore` face over it (on `spawn_blocking`).
//!
//! - A protected profile's generation `g<N>/` holds `<64 hex>` (an item or a manifest: `{"rev":N,"sealed":"<base64>"}`,
//!   sealed in `scaas-ua` under `K_item`, AD over (part, name, rev); the name `hex(HMAC(K_name, lp(part) ‖ lp(name)))`),
//!   `<64 hex>.lock` and `<64 hex>.tmp.<pid>.<n>` (removed at open); any other file is `VaultFormat`.
//! - Each part's manifest is the item `manifest:<part>` of the reserved part `profile`: every `(name, rev)` and a tombstone
//!   per deleted name. The stored rev is the tombstone's plus the caller's revision (the plaintext's JSON `rev`, which the
//!   face shows), so a re-created item is never a false rollback. The raw face ([`Core::put_raw`], [`RawPart`]; review E-1)
//!   takes the revision as a parameter and stores it as is: part `pqchat`'s only face (review A-6: the other faces refuse
//!   that part, the raw face every other part). Its delete keeps no tombstone; instead (controller 2026-11-28 call 3) the
//!   part's manifest keeps one pruned-epoch watermark per session: [`Core::prune_raw`] removes every epoch item
//!   (`e/<session>/<epoch>/<rest>`) at or below it, and those names are refused from then on. The one raw delete that keeps a
//!   tombstone is [`Core::delete_raw_unread`] (controller 2026-11-29 call 5): it opens nothing, so it removes a rolled-back
//!   item the caller rebuilds from other data, and its tombstone refuses the old bytes put back; never an epoch item.
//! - A write takes the store write lock (at most 120 s, then `ProfileBusy`, nothing written), writes the item (`put_if`), the
//!   manifest (`put_if` at its read rev, three tries, then `StoreConflict`), then the anchor; a delete writes the tombstone
//!   first, then removes the file.
//! - A read below its manifest, or at or below its tombstone, is rolled back: it reads, `ProfileRollback` is reported, and
//!   writes to it are `ProfileRollback` until [`Core::accept_rollback`]; above it, a crash between the two writes, and the
//!   manifest is brought forward; listed but missing is `ProfileDamaged` (reported) for reads and writes until a delete. A
//!   file left at its tombstone's rev (a delete cut short) is removed at open. At open the anchor (`profile.head`, and the keychain's `scaas.profile.<id>.head`) is compared with
//!   what is stored: `follow` rewrites it, `rollback` refuses the open (`ProfileRollback`).
//! - The unprotected `g0/` has no key: plain names, part `sdk`, `settings` only (`keystore`, `keystore.prev`, `sdk.state` as
//!   well under `migration: pending`), no manifest; a sealed item in it is `ProfileFormat`, a write of anything else
//!   `ProfilePassphraseRequired`.
//! - A re-seal (spec §7.3, `reseal.rs`) holds the store write lock for its whole run (it is not re-entrant: the new
//!   generation's files and manifests are written directly, not through `put_if`), and its commit swaps the generation and
//!   its keys behind an `RwLock`: a writer that waited then writes into `g<N+1>/` under the new keys; a reader holds the
//!   generation for its whole call, so none reads from a `g<N>/` being removed.
//!
//! The core's codes are [`Error`]s, each the SDK's code of the same name; the SDK's face gives the store's (CLI-UPR-0022).
use crate::anchor::{Anchor, Head, Verdict};
use crate::file::{self, lock_file, rev_of, sealed_form, MAX_BYTES, REV_MAX, SEALED_MAX};
use crate::{keychain_name, Error, ProfileEvent, ProfileKeychain};
use base64::Engine;
use scaas_ua::wallet::ProfileKeys;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::time::Duration;
use zeroize::Zeroizing;

mod pool;
pub(crate) use pool::POOL_RESERVE;
pub use pool::{PoolPage, PoolTree};

/// An item's plaintext, wiped at drop.
pub type Plain = Zeroizing<Vec<u8>>;
/// An item's plaintext and the caller's revision of it (its JSON `rev`).
pub type Item = (Plain, u64);

/// The reserved part of the manifests; no store may use it.
const PROFILE: &str = "profile";
/// Entries of one part's manifest, tombstones and pruned-epoch watermarks included (`ProfilePartFull` above).
pub const PART_MAX: usize = 65_536;
const TRIES: usize = 3;
/// A writer's wait for the store write lock (spec §7.3 step 1).
const WAIT: Duration = Duration::from_secs(120);
pub(crate) const ANCHOR_FILE: &str = "profile.head";
const MANIFEST_FORMAT: &str = "scaas.profile-manifest";
/// The items of an unprotected `g0` outside `settings`: a migrated "default" only (spec §5, §12).
const LEGACY: [&str; 3] = ["keystore", "keystore.prev", "sdk.state"];
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A store part (spec §7.2): `profile`, the manifests' part, is none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilePart {
    Sdk,
    PqChat,
    PqVault,
}

impl ProfilePart {
    pub const ALL: [ProfilePart; 3] = [ProfilePart::Sdk, ProfilePart::PqChat, ProfilePart::PqVault];

    pub fn name(self) -> &'static str {
        match self {
            ProfilePart::Sdk => "sdk",
            ProfilePart::PqChat => "pqchat",
            ProfilePart::PqVault => "pqvault",
        }
    }
}

/// A part's manifest (pinned format 7): every item's stored rev and every deleted name's last rev; a name in one list at most;
/// part `pqchat`'s per-session pruned-epoch watermarks (controller 2026-11-28 call 3); part `sdk`'s pool roots (CLI-UPR-0019).
/// No `Debug`: the names are private.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub rev: u64,
    pub items: BTreeMap<String, u64>,
    pub tombstones: BTreeMap<String, u64>,
    /// session → the epoch at or below which its epoch items are pruned (only rises)
    pub pruned: BTreeMap<String, u64>,
    /// part `sdk` only: each pool tree's root page ([`PoolTree::name`] → its rev and hash; CLI-UPR-0019), outside the
    /// entries: no slot of the 65,536
    pub pool: BTreeMap<String, Head>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestJson {
    format: String,
    v: u64,
    part: String,
    rev: u64,
    items: Vec<(String, u64)>,
    tombstones: Vec<(String, u64)>,
    /// absent when empty (the manifests written before it are byte-identical)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pruned: Vec<(String, u64)>,
    /// part `sdk`'s pool roots (CLI-UPR-0019), absent when there is none (the manifests without roots byte-identical)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pool: BTreeMap<String, Head>,
}

/// An epoch item's session and epoch number (pinned name form, controller 2026-11-28 call 3): `e/<session>/<epoch>/<rest>`,
/// `<session>` 1 to 128 bytes without `/`, `<epoch>` decimal without a leading zero and below 2^53, `<rest>` not empty;
/// `None` for a name not starting `e/`; one starting so in no such form `Argument`.
fn epoch_scope(name: &str) -> Result<Option<(&str, u64)>, Error> {
    let Some(rest) = name.strip_prefix("e/") else {
        return Ok(None);
    };
    let mut it = rest.splitn(3, '/');
    let (Some(session), Some(n), Some(r)) = (it.next(), it.next(), it.next()) else {
        return Err(Error::Argument);
    };
    match n.parse::<u64>() {
        Ok(e) if e.to_string() == n && e < REV_MAX && session_ok(session) && !r.is_empty() => {
            Ok(Some((session, e)))
        }
        _ => Err(Error::Argument),
    }
}

fn session_ok(s: &str) -> bool {
    (1..=128).contains(&s.len()) && !s.contains('/')
}

impl Manifest {
    /// From its lists: a name twice is `ProfileFormat`, more than 65,536 entries `ProfilePartFull`.
    pub fn from_lists(
        rev: u64,
        items: Vec<(String, u64)>,
        tombstones: Vec<(String, u64)>,
    ) -> Result<Manifest, Error> {
        if items.len() + tombstones.len() > PART_MAX {
            return Err(Error::ProfilePartFull);
        }
        let mut m = Manifest {
            rev,
            ..Manifest::default()
        };
        for (n, r) in items {
            if m.items.insert(n, r).is_some() {
                return Err(Error::ProfileFormat);
            }
        }
        for (n, r) in tombstones {
            if m.items.contains_key(&n) || m.tombstones.insert(n, r).is_some() {
                return Err(Error::ProfileFormat);
            }
        }
        Ok(m)
    }

    /// With part `pqchat`'s watermarks (each session once, else `ProfileFormat`; the bound counts them, `ProfilePartFull`).
    pub fn with_pruned(mut self, pruned: Vec<(String, u64)>) -> Result<Manifest, Error> {
        for (s, w) in pruned {
            if self.pruned.insert(s, w).is_some() {
                return Err(Error::ProfileFormat);
            }
        }
        match self.len() > PART_MAX {
            true => Err(Error::ProfilePartFull),
            false => Ok(self),
        }
    }

    fn len(&self) -> usize {
        self.items.len() + self.tombstones.len() + self.pruned.len()
    }

    /// Whether `name` is an epoch item at or below its session's watermark.
    fn pruned_name(&self, name: &str) -> bool {
        matches!(epoch_scope(name), Ok(Some((s, e))) if self.pruned.get(s).is_some_and(|w| e <= *w))
    }

    /// The canonical plaintext of part `part`'s manifest; each list sorted by the name's UTF-8 bytes. In a wiped buffer
    /// reserved at its largest form (every name escaped), so no reallocation leaves a copy of the names (review A-11). Within
    /// the 16 MiB item bound with room for both pool roots (CLI-UPR-0019), else `ProfilePartFull`.
    // ponytail: the list's name copies (`String` clones for serde) are freed unwiped
    pub fn json(&self, part: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.len() > PART_MAX {
            return Err(Error::ProfilePartFull);
        }
        let list = |m: &BTreeMap<String, u64>| m.iter().map(|(n, r)| (n.clone(), *r)).collect();
        let names: usize = [&self.items, &self.tombstones, &self.pruned]
            .iter()
            .flat_map(|m| m.keys())
            .map(|n| 6 * n.len() + 32)
            .sum();
        let mut out = Zeroizing::new(Vec::with_capacity(128 + POOL_RESERVE + part.len() + names));
        serde_json::to_writer(
            &mut *out,
            &ManifestJson {
                format: MANIFEST_FORMAT.into(),
                v: 1,
                part: part.into(),
                rev: self.rev,
                items: list(&self.items),
                tombstones: list(&self.tombstones),
                pruned: list(&self.pruned),
                pool: self.pool.clone(),
            },
        )
        .map_err(|_| Error::Argument)?;
        if out.len() + POOL_RESERVE > MAX_BYTES {
            return Err(Error::ProfilePartFull);
        }
        Ok(out)
    }

    /// The opened plaintext of part `part`'s manifest item at stored rev `rev`: anything else is `VaultFormat`.
    pub fn parse(part: &str, rev: u64, pt: &[u8]) -> Result<Manifest, Error> {
        if scaas_ua::json::depth_within(pt, 3).is_err() {
            return Err(Error::VaultFormat);
        }
        let j: ManifestJson = serde_json::from_slice(pt).map_err(|_| Error::VaultFormat)?;
        if j.format != MANIFEST_FORMAT
            || j.v != 1
            || j.part != part
            || j.rev != rev
            || rev > REV_MAX
        {
            return Err(Error::VaultFormat);
        }
        if !j.pruned.is_empty() && part != ProfilePart::PqChat.name() {
            return Err(Error::VaultFormat);
        }
        let roots_ok = j
            .pool
            .iter()
            .all(|(t, h)| PoolTree::ALL.iter().any(|p| p.name() == t) && pool::head_ok(h));
        if !roots_ok || (!j.pool.is_empty() && part != ProfilePart::Sdk.name()) {
            return Err(Error::VaultFormat);
        }
        let mut m = Manifest::from_lists(rev, j.items, j.tombstones)
            .and_then(|m| m.with_pruned(j.pruned))
            .map_err(|_| Error::VaultFormat)?;
        m.pool = j.pool;
        Ok(m)
    }
}

/// An item file (pinned format 6).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemJson {
    rev: u64,
    sealed: String,
}

fn item_json(rev: u64, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&ItemJson {
        rev,
        sealed: B64.encode(sealed),
    })
    .map_err(|_| Error::Argument)
}

/// A sealed item file's rev and `sealed` bytes; `None` when absent; a file of any other form `VaultFormat`.
fn read_sealed(p: &Path) -> Result<Option<(u64, Vec<u8>)>, Error> {
    match file::read(p)? {
        Some((_, bytes)) => sealed_of(&bytes).map(Some),
        None => Ok(None),
    }
}

/// A sealed item file's rev and `sealed` bytes from its bytes; any other form `VaultFormat`.
fn sealed_of(bytes: &[u8]) -> Result<(u64, Vec<u8>), Error> {
    if bytes.len() > SEALED_MAX || scaas_ua::json::depth_within(bytes, 1).is_err() {
        return Err(Error::VaultFormat);
    }
    let j: ItemJson = serde_json::from_slice(bytes).map_err(|_| Error::VaultFormat)?;
    let sealed = B64.decode(j.sealed).map_err(|_| Error::VaultFormat)?;
    Ok((j.rev, sealed))
}

/// The SDK FileStore's `put_if` on one file: replaced only at the expected rev (`None`: absent), else `StoreConflict`.
fn put_file_if(dir: &Path, p: &Path, prev: Option<u64>, bytes: &[u8]) -> Result<(), Error> {
    if file::read(p)?.map(|(rev, _)| rev) != prev {
        return Err(Error::StoreConflict);
    }
    file::write(dir, p, bytes)
}

/// The profile arena's refusal: locked is `ProfileLocked`, a seal that does not open `VaultFormat`.
fn ua(e: scaas_ua::wallet::Error) -> Error {
    match e {
        scaas_ua::wallet::Error::WalletLocked => Error::ProfileLocked,
        scaas_ua::wallet::Error::Argument => Error::Argument,
        _ => Error::VaultFormat,
    }
}

fn manifest_name(part: ProfilePart) -> String {
    format!("manifest:{}", part.name())
}

/// What a protected generation may hold (spec §5).
enum Kind {
    Item,
    Lock,
    Temp,
}

fn kind(name: &str) -> Option<Kind> {
    let (hex, rest) = (name.get(..64)?, name.get(64..)?);
    if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match rest {
        "" => Some(Kind::Item),
        ".lock" => Some(Kind::Lock),
        _ => {
            let (pid, n) = rest.strip_prefix(".tmp.")?.split_once('.')?;
            (digits(pid) && digits(n)).then_some(Kind::Temp)
        }
    }
}

/// Open-time check of a protected generation (under the instance lock): temporaries removed, any other name `VaultFormat`.
fn scan(gdir: &Path) -> Result<(), Error> {
    for e in std::fs::read_dir(gdir).map_err(|_| Error::VaultIo)? {
        let e = e.map_err(|_| Error::VaultIo)?;
        let file = e.file_type().map_err(|_| Error::VaultIo)?.is_file();
        match e.file_name().to_str().and_then(kind) {
            Some(Kind::Temp) if file => {
                std::fs::remove_file(e.path()).map_err(|_| Error::VaultIo)?
            }
            Some(Kind::Item | Kind::Lock) if file => {}
            _ => return Err(Error::VaultFormat),
        }
    }
    Ok(())
}

struct WriteLock {
    held: Mutex<bool>,
    free: Condvar,
    wait_ms: AtomicU64,
}

/// The store write lock, held until drop (spec §7.3 step 1: a re-seal holds it for its whole run).
pub struct WriteGuard(Arc<WriteLock>);

impl Drop for WriteGuard {
    fn drop(&mut self) {
        *self.0.held.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.0.free.notify_one();
    }
}

/// What [`Core::open`] takes: the profile's directory (`p/<id>/`, under its instance lock), its id (the keychain's names
/// only), the envelope's `gen`, rev and hash, the profile arena (`None`: unprotected, `g0`), the keychain, and whether the
/// envelope says `migration: pending`.
pub struct CoreOpen {
    pub dir: PathBuf,
    pub id: String,
    pub gen: u64,
    pub keys: Option<Arc<ProfileKeys>>,
    pub keychain: Option<Arc<dyn ProfileKeychain>>,
    pub envelope: Head,
    pub migration_pending: bool,
}

/// The generation the store reads and writes: its number, directory and keys (`None`: the unprotected `g0`). A re-seal's
/// commit swaps it under the store write lock (spec §7.3 step 4), so a writer that waited on that lock writes into the new
/// generation under the new keys; a reader holds it for its whole call, so no read meets a generation being removed.
pub(crate) struct Gen {
    pub(crate) gen: u64,
    pub(crate) gdir: PathBuf,
    pub(crate) keys: Option<Arc<ProfileKeys>>,
}

impl Gen {
    fn file(&self, keys: &ProfileKeys, part: &str, name: &str) -> Result<PathBuf, Error> {
        Ok(self.gdir.join(keys.item_file(part, name).map_err(ua)?))
    }
}

/// The sealed store core of one open profile. Every call is blocking work (files, AEAD, the keychain): run it on a blocking
/// thread. No `Debug`.
pub struct Core {
    dir: PathBuf,
    cur: RwLock<Gen>,
    keychain: Option<(Arc<dyn ProfileKeychain>, String)>,
    envelope: Mutex<Head>,
    migration_pending: bool,
    lock: Arc<WriteLock>,
    /// set at the profile's lock: every later call is `ProfileLocked`
    closed: AtomicBool,
    /// where a read's rollback and damage go (the profiles' events, set by `Profiles` at open)
    pub(crate) events: Arc<Mutex<Vec<ProfileEvent>>>,
    #[cfg(feature = "test-hooks")]
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(feature = "test-hooks")]
    calls: AtomicU64,
    /// a pool page's byte bound (16 MiB), lowered by a test (`set_pool_page_bytes`)
    #[cfg(feature = "test-hooks")]
    page_bytes: AtomicU64,
    /// the next anchor write fails before writing (a test's crash between a manifest's publication and its anchor)
    #[cfg(feature = "test-hooks")]
    anchor_fails: AtomicBool,
}

impl Core {
    /// Opens the generation (created, `0700`, if missing), checks a protected one's files, and compares the anchor: `follow`
    /// rewrites it, `rollback` is `ProfileRollback`. An unprotected profile with a generation other than `g0`, or a protected
    /// one with `g0`, is `ProfileFormat`.
    pub fn open(o: CoreOpen) -> Result<Core, Error> {
        if o.keys.is_some() == (o.gen == 0) {
            return Err(Error::ProfileFormat);
        }
        let gdir = o.dir.join(format!("g{}", o.gen));
        file::mkdir(&gdir)?;
        if o.keys.is_some() {
            scan(&gdir)?;
        }
        let core = Core {
            cur: RwLock::new(Gen {
                gen: o.gen,
                gdir,
                keys: o.keys,
            }),
            keychain: o.keychain.map(|k| (k, keychain_name(&o.id, "head"))),
            envelope: Mutex::new(o.envelope),
            migration_pending: o.migration_pending,
            dir: o.dir,
            lock: Arc::new(WriteLock {
                held: Mutex::new(false),
                free: Condvar::new(),
                wait_ms: AtomicU64::new(WAIT.as_secs() * 1000),
            }),
            closed: AtomicBool::new(false),
            events: Arc::default(),
            #[cfg(feature = "test-hooks")]
            hook: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            calls: AtomicU64::new(0),
            #[cfg(feature = "test-hooks")]
            page_bytes: AtomicU64::new(MAX_BYTES as u64),
            #[cfg(feature = "test-hooks")]
            anchor_fails: AtomicBool::new(false),
        };
        core.check_anchor()?;
        core.finish_deletes()?;
        Ok(core)
    }

    fn cur(&self) -> RwLockReadGuard<'_, Gen> {
        self.cur.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The profile's directory (`p/<id>/`).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether the profile is protected now (a sealed generation): an unprotected one becomes so at `set_passphrase`'s commit.
    pub fn protected(&self) -> bool {
        self.cur().keys.is_some()
    }

    /// Whether the profile was opened with `migration: pending` (spec §12: a migrated "default" until its seal).
    pub fn migration_pending(&self) -> bool {
        self.migration_pending
    }

    /// The current generation's number.
    pub(crate) fn gen(&self) -> u64 {
        self.cur().gen
    }

    /// The profile arena of the current generation; `None` while unprotected.
    pub fn keys(&self) -> Option<Arc<ProfileKeys>> {
        self.cur().keys.clone()
    }

    /// Closes the store for good (the profile's lock, spec §10): every later call is `ProfileLocked`.
    pub fn close(&self) {
        self.closed.store(true, SeqCst);
    }

    /// `ProfileLocked` once the store is closed (the SDK's face checks it on the `keystore.head` it passes through).
    pub fn live(&self) -> Result<(), Error> {
        #[cfg(feature = "test-hooks")]
        self.calls.fetch_add(1, SeqCst);
        match self.closed.load(SeqCst) {
            true => Err(Error::ProfileLocked),
            false => Ok(()),
        }
    }

    /// The store write lock, which every writer of every part takes: waits at most 120 s, then `ProfileBusy`.
    pub fn write_lock(&self) -> Result<WriteGuard, Error> {
        self.live()?;
        self.wait_lock()
    }

    /// The store write lock whether the store is closed or not (the lock's wait for a write in flight, review H-5): at most
    /// 120 s, then `ProfileBusy`.
    pub(crate) fn wait_lock(&self) -> Result<WriteGuard, Error> {
        let l = &self.lock;
        let wait = Duration::from_millis(l.wait_ms.load(SeqCst));
        let held = l.held.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut held, _) = l
            .free
            .wait_timeout_while(held, wait, |h| *h)
            .unwrap_or_else(PoisonError::into_inner);
        if *held {
            return Err(Error::ProfileBusy);
        }
        *held = true;
        Ok(WriteGuard(l.clone()))
    }

    /// The item `name` of `part` and the caller's revision (its JSON `rev`), `None` when absent.
    pub fn get(&self, part: ProfilePart, name: &str) -> Result<Option<Item>, Error> {
        self.live()?;
        {
            let g = self.cur();
            if g.keys.is_none() {
                return self.plain_get(&g, part, name);
            }
        }
        Ok(self.sealed_get(part, name)?.map(|(pt, _, _)| {
            let caller = rev_of(&pt);
            (pt, caller)
        }))
    }

    /// The raw face (review E-1, plan W1): the item `name` of part `pqchat` (another part `Argument`: review A-6) and its
    /// stored rev, which is the caller's revision ([`Core::put_raw`]), `None` when absent. A rolled-back item is
    /// `ProfileRollback` (reported as well; review F-3: its reader holds no other source of truth, so it fails closed on read
    /// as on write). An unprotected profile holds no raw item: `ProfilePassphraseRequired`.
    pub fn get_raw(&self, part: ProfilePart, name: &str) -> Result<Option<Item>, Error> {
        raw_part(part)?;
        self.live()?;
        match self.sealed_get(part, name)? {
            Some((_, _, true)) => Err(Error::ProfileRollback),
            x => Ok(x.map(|(pt, rev, _)| (pt, rev))),
        }
    }

    /// A sealed item, its stored rev and whether it is rolled back, after the read rules.
    fn sealed_get(
        &self,
        part: ProfilePart,
        name: &str,
    ) -> Result<Option<(Plain, u64, bool)>, Error> {
        {
            let g = self.cur();
            let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
            let m = self.read_manifest(&g, keys, part)?.0;
            match self.item(&g, keys, part.name(), name, &m)? {
                None => return Ok(None),
                // a rolled-back item reads (spec §7.2: shown, not fatal; the event is reported)
                Some((rev, pt, rolled)) if rolled || m.items.get(name) == Some(&rev) => {
                    return Ok(Some((pt, rev, rolled)));
                }
                Some(_) => {}
            }
        }
        // above its manifest: a crash between the item's write and the manifest's; the manifest brought forward under the
        // write lock (the generation read again there: a re-seal may have committed meanwhile)
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfileFormat)?;
        let m = self.read_manifest(&g, keys, part)?.0;
        let Some((rev, pt, rolled)) = self.item(&g, keys, part.name(), name, &m)? else {
            return Ok(None);
        };
        if !rolled && m.items.get(name) != Some(&rev) {
            self.update_manifest(&g, keys, part, |m| {
                m.tombstones.remove(name);
                let r = m.items.entry(name.to_string()).or_insert(rev);
                *r = (*r).max(rev);
            })?;
            self.write_anchor(&g)?;
        }
        Ok(Some((pt, rev, rolled)))
    }

    /// Replaces (or creates) the item only when the caller's revision of it is `prev` (`None`: absent), else
    /// `StoreConflict`. `bytes` carry their own JSON `rev` (else, or above 16 MiB, `Argument`). Part `pqchat` is the raw
    /// face's alone (review A-6): `Argument`.
    pub fn put_if(
        &self,
        part: ProfilePart,
        name: &str,
        prev: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let caller = rev_of(bytes);
        if part == ProfilePart::PqChat || bytes.len() > MAX_BYTES || caller == u64::MAX {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let Some(keys) = &g.keys else {
            return self.plain_put(&g, part, name, prev, bytes);
        };
        self.put_sealed(&g, keys, part, name, bytes, |m, cur| {
            if cur.map(|(_, pt)| rev_of(pt)) != prev {
                return Err(Error::StoreConflict);
            }
            let base = match cur {
                Some((rev, pt)) => rev.checked_sub(rev_of(pt)).ok_or(Error::VaultFormat)?,
                None => m.tombstones.get(name).copied().unwrap_or(0),
            };
            base.checked_add(caller).ok_or(Error::Argument)
        })
    }

    /// The raw face (review E-1, plan W1): replaces (or creates) the item only when its stored rev is `expected` (0: absent),
    /// then its stored rev is `expected + 1`, the revision a parameter and never read from `bytes` (pqchat-core's values
    /// carry none). Else `StoreConflict`, nothing written. Above 16 MiB, or a revision above 2^53, `Argument`; an unprotected
    /// profile `ProfilePassphraseRequired`. The raw face is part `pqchat`'s only writer and the part's only face (review A-6:
    /// another part `Argument`; `put_if`, `delete` and `accept_rollback` refuse part `pqchat`); its delete
    /// ([`Core::delete_raw`]) keeps no tombstone, so the stored rev stays the caller's across a re-seal, which keeps stored
    /// revs. A name with a tombstone (left by [`Core::delete_raw_unread`]) is absent: its first write (`expected` 0) is
    /// stored at the tombstone's rev + 1, which replaces the tombstone. An epoch item's name out of its form, or at or below
    /// its session's watermark ([`Core::prune_raw`]), is `Argument`.
    pub fn put_raw(
        &self,
        part: ProfilePart,
        name: &str,
        expected: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        raw_part(part)?;
        epoch_scope(name)?;
        if bytes.len() > MAX_BYTES || expected >= REV_MAX {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        self.put_sealed(&g, keys, part, name, bytes, |m, cur| {
            if cur.map_or(0, |(rev, _)| rev) != expected {
                return Err(Error::StoreConflict);
            }
            // the first write after an unread delete: above its tombstone (controller 2026-11-29 call 5)
            match (cur, m.tombstones.get(name)) {
                (None, Some(t)) => t
                    .checked_add(1)
                    .filter(|r| *r <= REV_MAX)
                    .ok_or(Error::Argument),
                _ => Ok(expected + 1),
            }
        })
    }

    /// The raw face's delete (controller 2026-11-28 call 3): removes the item only when its stored rev is `expected` (0: absent,
    /// nothing to remove), else `StoreConflict`, nothing removed; the manifest first (no tombstone: the name leaves it), the
    /// anchor, then the file. A name written again starts at 1. No tombstone means an old copy of a deleted item put back
    /// reads as present again: pqchat-core deletes only what has no meaning to an attacker (a cleared draft) and prunes the
    /// rest by epoch. A rolled-back item `ProfileRollback`; a pruned name `Argument`; another part `Argument`.
    pub fn delete_raw(&self, part: ProfilePart, name: &str, expected: u64) -> Result<(), Error> {
        raw_part(part)?;
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let (m, _) = self.read_manifest(&g, keys, part)?;
        match self.item(&g, keys, part.name(), name, &m)? {
            Some((.., true)) => Err(Error::ProfileRollback),
            cur if cur.as_ref().map_or(0, |(rev, _, _)| *rev) != expected => {
                Err(Error::StoreConflict)
            }
            None => Ok(()),
            Some(_) => {
                self.update_manifest(&g, keys, part, |m| {
                    m.items.remove(name);
                })?;
                self.write_anchor(&g)?;
                remove(&g.file(keys, part.name(), name)?)
            }
        }
    }

    /// The raw face's unread delete (controller 2026-11-29 call 5, spec §7.2): removes the item `name` of part `pqchat`
    /// without opening it, so a rolled-back or damaged item goes too, and moves the store forward: a tombstone at the name's
    /// last rev (its manifest entry's, an earlier tombstone's, or its file's when higher: the file's rev read, the file not
    /// opened) in the manifest first, the anchor, then the file. Its old bytes put back then read as rolled back
    /// (`ProfileRollback`), and its next raw write (`expected` 0) is stored above the tombstone. The tombstone takes the name's
    /// place in the manifest (an entry only for a name that had only a file), so the part holds one at most per name the caller
    /// deletes so: pqchat-core's closed list (`sessions`, `prefs/…`) bounds them, and the store learns no more of its names. An
    /// epoch item's name (`e/…`) `Argument` (an epoch's items are pruned, never deleted unread); another part `Argument`; an
    /// unprotected profile `ProfilePassphraseRequired`. A name neither listed nor on disk: nothing.
    pub fn delete_raw_unread(&self, part: ProfilePart, name: &str) -> Result<(), Error> {
        raw_part(part)?;
        if name.starts_with("e/") {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        self.tombstone(&g, keys, part, name, REV_MAX)
    }

    /// Part `pqchat`'s pruned-epoch watermark of `session` raised to `epoch` (controller 2026-11-28 call 3; a lower one changes
    /// nothing): every item `e/<session>/<n>/<rest>` with `n` at or below it leaves the manifest in the same write that raises
    /// the watermark (one entry per session in the sealed manifest, under its rev and the anchor), then its file is removed;
    /// from then on those names are `Argument` on read, write and delete, so a pruned item put back is never read. A file a
    /// stop left behind is never read and goes at the next re-seal. `session` empty, above 128 bytes or holding `/`, or
    /// `epoch` from 2^53: `Argument`; another part `Argument`.
    pub fn prune_raw(&self, part: ProfilePart, session: &str, epoch: u64) -> Result<(), Error> {
        raw_part(part)?;
        if !session_ok(session) || epoch >= REV_MAX {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let (m, _) = self.read_manifest(&g, keys, part)?;
        if m.pruned.get(session).is_some_and(|w| *w >= epoch) {
            return Ok(());
        }
        let mut gone = vec![];
        self.update_manifest(&g, keys, part, |m| {
            m.pruned.insert(session.to_string(), epoch);
            gone = m
                .items
                .keys()
                .filter(|n| m.pruned_name(n))
                .cloned()
                .collect();
            for n in &gone {
                m.items.remove(n);
            }
        })?;
        self.write_anchor(&g)?;
        for n in gone {
            remove(&g.file(keys, part.name(), &n)?)?;
        }
        Ok(())
    }

    /// Part `pqchat`'s pruned-epoch watermark of `session`, `None` before its first prune.
    pub fn pruned_raw(&self, part: ProfilePart, session: &str) -> Result<Option<u64>, Error> {
        raw_part(part)?;
        self.live()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        Ok(self
            .read_manifest(&g, keys, part)?
            .0
            .pruned
            .get(session)
            .copied())
    }

    /// A sealed write under the store write lock the caller holds: `rev_for` gives the stored rev from the manifest and the
    /// item as stored (its rev and plaintext; a rolled-back item is `ProfileRollback` first), then the item, the manifest and
    /// the anchor are written.
    fn put_sealed(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        part: ProfilePart,
        name: &str,
        bytes: &[u8],
        rev_for: impl FnOnce(&Manifest, Option<(u64, &Plain)>) -> Result<u64, Error>,
    ) -> Result<(), Error> {
        let (m, _) = self.read_manifest(g, keys, part)?;
        let cur = self.item(g, keys, part.name(), name, &m)?;
        // spec §7.2: writes to a rolled-back item are refused until it is accepted
        if cur.as_ref().is_some_and(|(_, _, rolled)| *rolled) {
            return Err(Error::ProfileRollback);
        }
        let rev = rev_for(&m, cur.as_ref().map(|(r, pt, _)| (*r, pt)))?;
        if !m.items.contains_key(name) && !m.tombstones.contains_key(name) && m.len() >= PART_MAX {
            return Err(Error::ProfilePartFull);
        }
        let p = g.file(keys, part.name(), name)?;
        let sealed = keys.seal_item(part.name(), name, rev, bytes).map_err(ua)?;
        put_file_if(
            &g.gdir,
            &p,
            cur.map(|(r, _, _)| r),
            &item_json(rev, &sealed)?,
        )?;
        self.update_manifest(g, keys, part, |m| {
            m.tombstones.remove(name);
            m.items.insert(name.to_string(), rev);
        })?;
        self.write_anchor(g)
    }

    /// Deletes the item: its tombstone in the manifest first, then the file. Part `pqchat` (the raw face's alone, review
    /// A-6): `Argument`.
    pub fn delete(&self, part: ProfilePart, name: &str) -> Result<(), Error> {
        if part == ProfilePart::PqChat {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let Some(keys) = &g.keys else {
            let p = self.plain_writable(&g, part, name)?;
            return remove(&p);
        };
        self.tombstone(&g, keys, part, name, u64::MAX - 1)
    }

    /// A delete under the store write lock the caller holds: the tombstone at the name's last rev (its manifest entry, its
    /// tombstone, its file's rev up to `cap`; the file not opened) in the manifest first, the anchor, then the file.
    fn tombstone(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        part: ProfilePart,
        name: &str,
        cap: u64,
    ) -> Result<(), Error> {
        let p = g.file(keys, part.name(), name)?;
        let on_disk = file::read(&p)?.map(|(rev, _)| rev).filter(|r| *r <= cap);
        let (m, _) = self.read_manifest(g, keys, part)?;
        if on_disk.is_some() || m.items.contains_key(name) {
            self.update_manifest(g, keys, part, |m| {
                let last = [
                    m.items.remove(name),
                    m.tombstones.get(name).copied(),
                    on_disk,
                ]
                .into_iter()
                .flatten()
                .max();
                if let Some(last) = last {
                    m.tombstones.insert(name.to_string(), last);
                }
            })?;
            self.write_anchor(g)?;
        }
        remove(&p)
    }

    /// Accepts the item `name` of `part` as it is stored after a rollback (spec §7.2: writes to it are refused until the user
    /// accepts, as the keystore's `accept_rollback`): its manifest entry re-anchored at its current rev, its tombstone
    /// dropped, the anchor written. An item not rolled back (or an unprotected profile): nothing. Part `pqchat`: `Argument`
    /// (review H-2: a counter re-anchored below what was used would be used twice, CTR-CHAT-0012; the remedy is pqchat-core's,
    /// a new device id).
    pub fn accept_rollback(&self, part: ProfilePart, name: &str) -> Result<(), Error> {
        if part == ProfilePart::PqChat {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let Some(keys) = &g.keys else {
            return Ok(());
        };
        let m = self.read_manifest(&g, keys, part)?.0;
        let Some((rev, _, true)) = self.item(&g, keys, part.name(), name, &m)? else {
            return Ok(());
        };
        self.update_manifest(&g, keys, part, |m| {
            m.tombstones.remove(name);
            m.items.insert(name.to_string(), rev);
        })?;
        self.write_anchor(&g)
    }

    /// Part `part`'s manifest as stored (an unprotected profile has none: empty).
    pub fn manifest(&self, part: ProfilePart) -> Result<Manifest, Error> {
        self.live()?;
        let g = self.cur();
        match &g.keys {
            Some(keys) => Ok(self.read_manifest(&g, keys, part)?.0),
            None => Ok(Manifest::default()),
        }
    }

    /// After an envelope write (UP6: rename, `hide`, `show`, platform unlock): its new rev and hash; the anchor follows.
    pub fn set_envelope(&self, envelope: Head) -> Result<(), Error> {
        let w = self.write_lock()?;
        self.envelope_written(&w, envelope)
    }

    /// The same, for a caller that holds the store write lock `_w` (a rename, `hide`, `show`: spec §8, §10).
    pub(crate) fn envelope_written(&self, _w: &WriteGuard, envelope: Head) -> Result<(), Error> {
        *self.envelope.lock().unwrap_or_else(PoisonError::into_inner) = envelope;
        self.write_anchor(&self.cur())
    }

    /// The item's lock (`<its file>.lock`), held while the returned file lives (defence in depth beside the store
    /// write lock).
    pub fn lock_item(&self, part: ProfilePart, name: &str) -> Result<std::fs::File, Error> {
        self.live()?;
        let g = self.cur();
        let p = match &g.keys {
            Some(keys) => g.file(keys, part.name(), name)?,
            None => self.plain_writable(&g, part, name)?,
        };
        let mut l = p.into_os_string();
        l.push(".lock");
        lock_file(Path::new(&l))
    }

    /// Re-seal step 3 (spec §7.3), under the store write lock the caller holds: every item of the current generation sealed
    /// under `keys` into `g<gen>/` (made by the caller), with new manifests and no tombstone (spec §7.2: the new key opens no
    /// item of the old generation, so nothing deleted can be put back). A protected generation's items are the ones its
    /// manifests list, opened under the old keys by the read rules (stored revs kept, each manifest's rev raised by one, so
    /// the anchor follows); the unprotected `g0`'s are `settings` (the caller's `settings` instead of the stored one: `None`
    /// drops it) and, under `migration: pending`, the legacy items, read in plain form, in part `sdk`. Each file `fsync`ed and
    /// renamed, the directory `fsync`ed.
    pub(crate) fn reseal_into(
        &self,
        gen: u64,
        keys: &ProfileKeys,
        settings: Option<&[u8]>,
    ) -> Result<(), Error> {
        let g = self.cur();
        let new = Gen {
            gen,
            gdir: self.dir.join(format!("g{gen}")),
            keys: None,
        };
        let put = |part: &str, name: &str, rev: u64, pt: &[u8]| -> Result<(), Error> {
            let sealed = keys.seal_item(part, name, rev, pt).map_err(ua)?;
            file::write(
                &new.gdir,
                &new.file(keys, part, name)?,
                &item_json(rev, &sealed)?,
            )
        };
        let mut parts: Vec<(ProfilePart, Manifest)> = Vec::new();
        match &g.keys {
            None => {
                let mut m = Manifest {
                    rev: 1,
                    ..Manifest::default()
                };
                let legacy = LEGACY.iter().filter(|_| self.migration_pending);
                for name in std::iter::once(&"settings").chain(legacy) {
                    let pt = match (*name, settings) {
                        ("settings", Some(b)) => Some(Zeroizing::new(b.to_vec())),
                        ("settings", None) => None,
                        _ => self
                            .plain_get(&g, ProfilePart::Sdk, name)?
                            .map(|(pt, _)| pt),
                    };
                    if let Some(pt) = pt {
                        let rev = rev_of(&pt);
                        if pt.len() > MAX_BYTES || rev == u64::MAX {
                            return Err(Error::Argument);
                        }
                        put("sdk", name, rev, &pt)?;
                        m.items.insert(name.to_string(), rev);
                    }
                }
                if !m.items.is_empty() {
                    parts.push((ProfilePart::Sdk, m));
                }
            }
            Some(old) => {
                for part in ProfilePart::ALL {
                    let (m, at) = self.read_manifest(&g, old, part)?;
                    let Some(at) = at else { continue };
                    // the pruned-epoch watermarks only rise: carried (controller 2026-11-28 call 3)
                    let mut n = Manifest {
                        rev: at.checked_add(1).ok_or(Error::Argument)?,
                        pruned: m.pruned.clone(),
                        ..Manifest::default()
                    };
                    for name in m.items.keys() {
                        let (rev, pt, rolled) = self
                            .item(&g, old, part.name(), name, &m)?
                            .ok_or(Error::ProfileDamaged)?;
                        // a rolled-back item is never sealed into the new generation as if accepted
                        if rolled {
                            return Err(Error::ProfileRollback);
                        }
                        put(part.name(), name, rev, &pt)?;
                        n.items.insert(name.clone(), rev);
                    }
                    if part == ProfilePart::Sdk {
                        self.reseal_pools(&g, old, &m, keys, &new.gdir, &mut n, &put)?;
                    }
                    parts.push((part, n));
                }
            }
        }
        for (part, m) in parts {
            let pt = m.json(part.name())?;
            put(PROFILE, &manifest_name(part), m.rev, &pt)?;
        }
        Ok(())
    }

    /// Re-seal step 4's swap (spec §7.3), under the store write lock the caller holds, after the envelope's rename: the store
    /// moves to generation `gen` under `keys` with the envelope `envelope`, the old keys are wiped, and the anchor is written
    /// for the new generation.
    pub(crate) fn commit(
        &self,
        gen: u64,
        keys: Arc<ProfileKeys>,
        envelope: Head,
    ) -> Result<(), Error> {
        let old = std::mem::replace(
            &mut *self.cur.write().unwrap_or_else(PoisonError::into_inner),
            Gen {
                gen,
                gdir: self.dir.join(format!("g{gen}")),
                keys: Some(keys),
            },
        );
        if let Some(k) = old.keys {
            k.lock();
        }
        *self.envelope.lock().unwrap_or_else(PoisonError::into_inner) = envelope;
        self.write_anchor(&self.cur())
    }

    /// The item as stored (its rev, its plaintext, whether it is rolled back) after spec §7.2's read rules against its
    /// manifest `m`: below its manifest's rev, or at or below its tombstone, it is rolled back (`ProfileRollback` reported);
    /// listed but missing is `ProfileDamaged` (reported).
    fn item(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        part: &str,
        name: &str,
        m: &Manifest,
    ) -> Result<Option<(u64, Plain, bool)>, Error> {
        // a pruned epoch's item is no item: its file (a stop's leftover, or one put back) is never read
        if m.pruned_name(name) {
            return Err(Error::Argument);
        }
        let Some((rev, sealed)) = read_sealed(&g.file(keys, part, name)?)? else {
            return match m.items.contains_key(name) {
                true => {
                    self.event(ProfileEvent::ProfileDamaged);
                    Err(Error::ProfileDamaged)
                }
                false => Ok(None),
            };
        };
        let below = m.items.get(name).is_some_and(|l| rev < *l);
        let rolled = below || m.tombstones.get(name).is_some_and(|t| rev <= *t);
        let pt = keys.open_item(part, name, rev, &sealed).map_err(ua)?;
        if rolled {
            self.event(ProfileEvent::ProfileRollback);
        }
        Ok(Some((rev, pt, rolled)))
    }

    pub(crate) fn event(&self, e: ProfileEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(e);
    }

    /// Open-time, after the anchor check (review A-9): a file at its tombstone's rev is a delete cut between its manifest
    /// and its unlink (the anchor is current, so the manifest is), removed.
    fn finish_deletes(&self) -> Result<(), Error> {
        let g = self.cur();
        let Some(keys) = &g.keys else {
            return Ok(());
        };
        for part in ProfilePart::ALL {
            let (m, _) = self.read_manifest(&g, keys, part)?;
            for (name, t) in &m.tombstones {
                let p = g.file(keys, part.name(), name)?;
                if file::read(&p)?.is_some_and(|(rev, _)| rev == *t) {
                    remove(&p)?;
                }
            }
        }
        self.finish_pool_deletes(&g, keys)
    }

    /// Part `part`'s manifest and its stored rev (`None`: no manifest yet, an empty one).
    fn read_manifest(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        part: ProfilePart,
    ) -> Result<(Manifest, Option<u64>), Error> {
        let name = manifest_name(part);
        let Some((rev, sealed)) = read_sealed(&g.file(keys, PROFILE, &name)?)? else {
            return Ok((Manifest::default(), None));
        };
        let pt = keys.open_item(PROFILE, &name, rev, &sealed).map_err(ua)?;
        Ok((Manifest::parse(part.name(), rev, &pt)?, Some(rev)))
    }

    /// `change` applied to the manifest as read and written at its read rev + 1 (`put_if`); a conflict reads it again, three
    /// tries, then `StoreConflict`.
    fn update_manifest(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        part: ProfilePart,
        mut change: impl FnMut(&mut Manifest),
    ) -> Result<(), Error> {
        let name = manifest_name(part);
        let p = g.file(keys, PROFILE, &name)?;
        for _ in 0..TRIES {
            let (mut m, at) = self.read_manifest(g, keys, part)?;
            change(&mut m);
            m.rev = at.unwrap_or(0).checked_add(1).ok_or(Error::Argument)?;
            let pt = m.json(part.name())?;
            let sealed = keys.seal_item(PROFILE, &name, m.rev, &pt).map_err(ua)?;
            let bytes = item_json(m.rev, &sealed)?;
            #[cfg(feature = "test-hooks")]
            {
                let hook = self
                    .hook
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(f) = hook {
                    f();
                }
            }
            match put_file_if(&g.gdir, &p, at, &bytes) {
                Err(Error::StoreConflict) => continue,
                r => return r,
            }
        }
        Err(Error::StoreConflict)
    }

    /// What is stored, in the anchor's form: `gen`, the envelope, each part's manifest file.
    fn stored(&self, g: &Gen) -> Result<Anchor, Error> {
        let mut parts = BTreeMap::new();
        if let Some(keys) = &g.keys {
            for part in ProfilePart::ALL {
                let p = g.file(keys, PROFILE, &manifest_name(part))?;
                if let Some((rev, bytes)) = file::read(&p)? {
                    parts.insert(part.name().to_string(), Head::of(rev, &bytes));
                }
            }
        }
        let envelope = self
            .envelope
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Ok(Anchor {
            gen: g.gen,
            envelope,
            parts,
        })
    }

    /// The anchor of what is stored, to `profile.head` and the keychain.
    fn write_anchor(&self, g: &Gen) -> Result<(), Error> {
        #[cfg(feature = "test-hooks")]
        if self.anchor_fails.swap(false, SeqCst) {
            return Err(Error::VaultIo);
        }
        let a = self.stored(g)?.json()?;
        file::write(&self.dir, &self.dir.join(ANCHOR_FILE), &a)?;
        if let Some((kc, name)) = &self.keychain {
            kc.put(name, &a)?;
        }
        Ok(())
    }

    /// The open-time anchor comparison run again in a live session (ARCH-POS-0031 "Storage failure": before a retry after
    /// a failed write, the stored revision is read under the anchor rule, CLI-UPR-0028): an anchor behind what is stored
    /// follows it; one ahead, or another hash at the same revision, is `ProfileRollback`.
    pub fn settle_anchor(&self) -> Result<(), Error> {
        self.live()?;
        let _w = self.write_lock()?;
        self.check_anchor()
    }

    /// Open-time: each anchor present against what is stored (one rule); one that does not parse is `ProfileRollback`; a
    /// missing or followed one rewritten.
    fn check_anchor(&self) -> Result<(), Error> {
        let g = self.cur();
        let stored = self.stored(&g)?;
        // read bounded at the anchor's size: a larger file is an anchor that does not parse
        let in_file = file::read_bounded(&self.dir.join(ANCHOR_FILE), crate::anchor::MAX)?
            .map(Option::unwrap_or_default);
        let kept = match &self.keychain {
            Some((kc, name)) => Some(kc.get(name)?),
            None => None,
        };
        let mut write = in_file.is_none() || matches!(kept, Some(None));
        for a in [in_file, kept.flatten()].into_iter().flatten() {
            match Anchor::parse(&a).map(|a| stored.compare(&a)) {
                Some(Verdict::Same) => {}
                Some(Verdict::Follow) => write = true,
                None | Some(Verdict::Rollback) => return Err(Error::ProfileRollback),
            }
        }
        if write {
            self.write_anchor(&g)?;
        }
        Ok(())
    }

    /// An unprotected profile's item path: part `sdk`, `settings` or a legacy item; else `ProfilePassphraseRequired`.
    fn plain_path(&self, g: &Gen, part: ProfilePart, name: &str) -> Result<PathBuf, Error> {
        match part == ProfilePart::Sdk && (name == "settings" || LEGACY.contains(&name)) {
            true => Ok(g.gdir.join(name)),
            false => Err(Error::ProfilePassphraseRequired),
        }
    }

    /// The same, for a write: a legacy item only under `migration: pending`.
    fn plain_writable(&self, g: &Gen, part: ProfilePart, name: &str) -> Result<PathBuf, Error> {
        match name == "settings" || self.migration_pending {
            true => self.plain_path(g, part, name),
            false => Err(Error::ProfilePassphraseRequired),
        }
    }

    fn plain_get(&self, g: &Gen, part: ProfilePart, name: &str) -> Result<Option<Item>, Error> {
        let Some((rev, bytes)) = file::read(&self.plain_path(g, part, name)?)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_BYTES {
            return Err(Error::VaultFormat);
        }
        // a sealed item, or a legacy item without `migration: pending` (spec §7.1)
        if sealed_form(&bytes) || (name != "settings" && !self.migration_pending) {
            return Err(Error::ProfileFormat);
        }
        Ok(Some((Zeroizing::new(bytes), rev)))
    }

    fn plain_put(
        &self,
        g: &Gen,
        part: ProfilePart,
        name: &str,
        prev: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let p = self.plain_writable(g, part, name)?;
        if sealed_form(bytes) {
            return Err(Error::ProfileFormat);
        }
        put_file_if(&g.gdir, &p, prev, bytes)
    }
}

/// The raw face's part (review A-6): `pqchat` only, else `Argument`.
fn raw_part(part: ProfilePart) -> Result<(), Error> {
    match part {
        ProfilePart::PqChat => Ok(()),
        _ => Err(Error::Argument),
    }
}

fn remove(p: &Path) -> Result<(), Error> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::VaultIo),
    }
}

/// One part of the store through the raw face ([`Core::get_raw`], [`Core::put_raw`], [`Core::delete_raw`],
/// [`Core::delete_raw_unread`], [`Core::prune_raw`], [`Core::pruned_raw`]): what pqchat-core's adapter holds
/// (plan W1). Only part `pqchat` answers (another part's calls are `Argument`, review A-6). Its calls are blocking work. No
/// `Debug`.
#[derive(Clone)]
pub struct RawPart {
    core: Arc<Core>,
    part: ProfilePart,
}

impl RawPart {
    pub fn new(core: Arc<Core>, part: ProfilePart) -> RawPart {
        RawPart { core, part }
    }

    pub fn part(&self) -> ProfilePart {
        self.part
    }

    /// [`Core::get_raw`] in this part.
    pub fn get(&self, name: &str) -> Result<Option<Item>, Error> {
        self.core.get_raw(self.part, name)
    }

    /// [`Core::put_raw`] in this part.
    pub fn put(&self, name: &str, expected: u64, bytes: &[u8]) -> Result<(), Error> {
        self.core.put_raw(self.part, name, expected, bytes)
    }

    /// [`Core::delete_raw`] in this part.
    pub fn delete(&self, name: &str, expected: u64) -> Result<(), Error> {
        self.core.delete_raw(self.part, name, expected)
    }

    /// [`Core::delete_raw_unread`] in this part.
    pub fn delete_unread(&self, name: &str) -> Result<(), Error> {
        self.core.delete_raw_unread(self.part, name)
    }

    /// [`Core::prune_raw`] in this part.
    pub fn prune(&self, session: &str, epoch: u64) -> Result<(), Error> {
        self.core.prune_raw(self.part, session, epoch)
    }

    /// [`Core::pruned_raw`] in this part.
    pub fn pruned(&self, session: &str) -> Result<Option<u64>, Error> {
        self.core.pruned_raw(self.part, session)
    }
}

/// Test-only hooks (feature `test-hooks`, never in a release build).
#[cfg(feature = "test-hooks")]
impl Core {
    /// A writer's wait for the store write lock (120 s), shortened.
    pub fn set_write_wait(&self, wait: Duration) {
        let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        self.lock.wait_ms.store(ms, SeqCst);
    }

    /// `f` runs once, between the next manifest write's read and its `put_if` (another writer landing in between).
    pub fn before_manifest_write(&self, f: Box<dyn FnOnce() + Send>) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    /// A pool page's byte bound (16 MiB) lowered to `n` for this core (CLI-UPR-0019's splits at a test's size).
    pub fn set_pool_page_bytes(&self, n: usize) {
        self.page_bytes
            .store(u64::try_from(n).unwrap_or(u64::MAX), SeqCst);
    }

    /// The next anchor write fails before it writes (`VaultIo`): what was published before it stays.
    pub fn fail_next_anchor(&self) {
        self.anchor_fails.store(true, SeqCst);
    }

    /// The store calls so far (each check of [`Core::live`]): a test's proof that a refused call did no store work.
    pub fn calls(&self) -> u64 {
        self.calls.load(SeqCst)
    }
}
