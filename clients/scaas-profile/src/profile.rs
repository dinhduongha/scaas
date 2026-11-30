// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The profile root and the lifecycle of spec §5, §6, §9, §10 (start, first run, create, open, list, lock): [`Profiles`] over
//! one root directory, [`OpenProfile`] holding a profile's store core, its arena and its instance lock.
//!
//! - **Root** (`ProfileRoot::Dir` on every platform): a symlink or a non-directory is `ProfileRootUnsafe`; a mode wider than
//!   `0700` is tightened only when the root holds `profiles.json` or `p/` (or this crate made it), else `ProfileRootUnsafe`.
//! - **Root lock** `profiles.json.lock`: held only around short root steps (the journal, a rename, an index write, the start's
//!   clean-up), never across a KDF run.
//! - **Instance lock** `p/<id>/instance.lock`: `File::try_lock` before the envelope is read (`ProfileInUse` when held), kept
//!   until [`OpenProfile::lock`] or the process ends; nothing written into it. Start takes no live profile's lock.
//! - Every Argon2id run goes through the profiles' heavy limiter (`max_concurrent_heavy`, 1 by default).
//!
//! Events ([`ProfileEvent`]) carry no id and no name; the caller drains them ([`Profiles::drain_events`]).
use crate::envelope::{self, Envelope, KdfParams, Label, State, B64};
use crate::file::{self, lock_file, mkdir, read_bounded, try_lock_file};
use crate::index::{self, Index, Journal, Row};
use crate::names::{check_name, is_id, new_id, random, random_vec, same_name};
use crate::reseal;
use crate::store::{Core, CoreOpen, ProfilePart};
use crate::{keychain_name, Error, Head, ProfileKeychain};
use base64::Engine;
use scaas_ua::wallet::ProfileKeys;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use zeroize::Zeroizing;

const ROOT_LOCK: &str = "profiles.json.lock";
pub(crate) const INSTANCE_LOCK: &str = "instance.lock";
pub(crate) const BUILD_LOCK: &str = "build.lock";
pub(crate) const TOMBSTONE: &str = ".deleted";
/// `p/.tombstones/<id>`: an empty file per deleted id, kept until [`Profiles::purge_tombstones`] (owner 2026-11-28, review G-1).
pub(crate) const MARKS: &str = ".tombstones";
/// At most 32 profile directories under `p/` (spec §6).
pub(crate) const DIRS_MAX: usize = 32;
/// The keychain items of a profile (spec §5, §7.1, §7.2, §7.6), removed with its tombstone.
const KEYCHAIN_ITEMS: [&str; 4] = ["head", "protected", "keystore.head", "unlock"];
/// The Matrix store key's item in part `sdk` (spec §7.2, CLI-UPR-29).
const MATRIX_KEY: &str = "matrix.store-key";

/// What [`Profiles::new`] takes.
pub struct ProfilesConfig {
    /// the profile root (a directory on every platform; on mobile the app's private directory)
    pub root: PathBuf,
    /// the app's keychain: anchors and the `protected` marker; `None`: files beside the profile
    pub keychain: Option<Arc<dyn ProfileKeychain>>,
    /// this device's largest Argon2id memory in KiB (spec §7.5): 1 GiB on desktop, a lower value on mobile
    pub kdf_max_kib: u32,
    /// Argon2id runs at once (the heavy limiter of the profiles)
    pub max_concurrent_heavy: usize,
    /// the CLI's data directory of today's single store (spec §12), migrated into "default" at start; the caller computes it
    /// (`--data-dir`, `$XDG_DATA_HOME/scaas`, `$HOME/.local/share/scaas`): this crate reads no environment
    pub legacy: Option<PathBuf>,
    /// the CLI's overlay of today (`$XDG_CONFIG_HOME/scaas/overlay.json`, spec §12), moved into "default"'s `settings` by the
    /// migration; the caller computes it
    pub legacy_overlay: Option<PathBuf>,
    /// whether an open writes the index's `last` (spec §6, §13): an app or a TUI instance, yes; the CLI, never
    pub write_last: bool,
    /// test-only (feature `test-hooks`): called after each step of a delete and a migration; `true` stops there as if the
    /// process died (`VaultIo`, the files left as they are)
    #[cfg(feature = "test-hooks")]
    pub hook: Option<Box<dyn FnMut(crate::Step) -> bool + Send>>,
}

impl ProfilesConfig {
    pub fn new(root: PathBuf) -> ProfilesConfig {
        ProfilesConfig {
            root,
            keychain: None,
            kdf_max_kib: KdfParams::MAX_KIB,
            max_concurrent_heavy: 1,
            legacy: None,
            legacy_overlay: None,
            write_last: true,
            #[cfg(feature = "test-hooks")]
            hook: None,
        }
    }
}

/// A visible profile as listed. Its `Debug` shows neither the id nor the name.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub protected: bool,
    /// a hidden profile (its sealed label's flag; spec §8: its name is never drawn); `false` in a list
    pub hidden: bool,
}

impl std::fmt::Debug for ProfileInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileInfo")
            .field("id", &"<redacted>")
            .field("name", &"<redacted>")
            .field("protected", &self.protected)
            .finish()
    }
}

/// What the profiles report (spec §6, §7.2, §10); no id, no name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileEvent {
    /// a row or a name hint differed from the label (rewritten), or two envelopes share one visible name
    ProfileIndexMismatch,
    ProfileRollback,
    /// a UUID-named directory without a usable envelope (never removed)
    ProfileDamaged,
    /// a keychain item the profile no longer uses (a platform key a re-seal dropped) could not be removed; each later protected
    /// open retries the removal and says this again while it fails (reviews A-7, wave-2 F-8). `hide()` reports the same state
    /// as its own error (`VaultIo`, after its envelope write: the profile is hidden; review A-2), not as this event (wave-2 A-1)
    ProfileKeychainStale,
}

/// The heavy limiter: at most `max` Argon2id runs at once.
pub(crate) struct Heavy {
    running: Mutex<usize>,
    free: Condvar,
    max: usize,
}

pub(crate) struct HeavyGuard<'a>(&'a Heavy);

impl Heavy {
    pub(crate) fn acquire(&self) -> HeavyGuard<'_> {
        let n = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let mut n = self
            .free
            .wait_while(n, |n| *n >= self.max)
            .unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        HeavyGuard(self)
    }
}

impl Drop for HeavyGuard<'_> {
    fn drop(&mut self) {
        let mut n = self
            .0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *n = n.saturating_sub(1);
        self.0.free.notify_one();
    }
}

/// The profiles of one root. Every call is blocking work (files, Argon2id): run it on a blocking thread. No `Debug`.
pub struct Profiles {
    root: PathBuf,
    pub(crate) p: PathBuf,
    pub(crate) keychain: Option<Arc<dyn ProfileKeychain>>,
    pub(crate) kdf_max_kib: u32,
    pub(crate) heavy: Arc<Heavy>,
    write_last: bool,
    events: Arc<Mutex<Vec<ProfileEvent>>>,
    /// the last refused import preview's local reason (spec §10.1: a log line's)
    pub(crate) refusal: Mutex<Option<&'static str>>,
    #[cfg(feature = "test-hooks")]
    before_kdf: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(feature = "test-hooks")]
    hook: Mutex<Option<crate::reseal::Hook>>,
}

/// The root's own checks (spec §5 "Modes"): made `0700` when missing; a symlink or not a directory refused; a wider mode
/// tightened only when it holds `profiles.json` or `p/`, else `ProfileRootUnsafe`; on Unix a root another user owns
/// `ProfileRootUnsafe` (its owner against the process's uid: `/proc/self`'s owner on Linux, else a probe file's).
fn prepare_root(root: &Path) -> Result<(), Error> {
    // trailing separators dropped: `lstat("link/")` follows the link (review H-10)
    let root = &root.components().collect::<PathBuf>();
    let m = match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = root.parent() {
                std::fs::create_dir_all(parent).map_err(|_| Error::VaultIo)?;
            }
            return mkdir(root);
        }
        Err(_) => return Err(Error::VaultIo),
        Ok(m) => m,
    };
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(Error::ProfileRootUnsafe);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            let ours = root.join(index::FILE).exists() || root.join("p").exists();
            if !ours {
                return Err(Error::ProfileRootUnsafe);
            }
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::ProfileRootUnsafe)?;
        }
        // a root another user owns is refused (review Q5)
        use std::os::unix::fs::MetadataExt;
        same_owner(m.uid(), process_uid(root)?)?;
    }
    Ok(())
}

/// The root's owner against the process's uid (spec §5: a root that is not the user's is refused): another is
/// `ProfileRootUnsafe`.
#[cfg_attr(not(unix), allow(dead_code))]
fn same_owner(root: u32, process: u32) -> Result<(), Error> {
    match root == process {
        true => Ok(()),
        false => Err(Error::ProfileRootUnsafe),
    }
}

/// The process's uid, without `unsafe` (review Q5; owner 2026-11-28): `/proc/self`'s owner where it exists (Linux), else a
/// probe file's in `root`.
#[cfg(unix)]
fn process_uid(root: &Path) -> Result<u32, Error> {
    uid_of(proc_uid(), root)
}

/// `/proc/self`'s owner: the process's effective uid (a process the kernel marks not dumpable reads as root's, so its root
/// is refused: fail closed); `None` when it cannot be read.
#[cfg(target_os = "linux")]
fn proc_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn proc_uid() -> Option<u32> {
    None
}

/// The shortcut's uid when given, else the probe file's in `root`.
#[cfg(unix)]
fn uid_of(proc: Option<u32>, root: &Path) -> Result<u32, Error> {
    match proc {
        Some(uid) => Ok(uid),
        None => probe_uid(root),
    }
}

/// The owner of a file the process creates in `root` (`O_CREAT | O_EXCL`, mode `0600`, read through its handle), removed
/// again. A root it cannot write in is `ProfileRootUnsafe` (permission) or `VaultIo`.
#[cfg(unix)]
fn probe_uid(root: &Path) -> Result<u32, Error> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let tag: String = random::<8>()?.iter().map(|b| format!("{b:02x}")).collect();
    let probe = root.join(format!(".owner-{tag}"));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => Error::ProfileRootUnsafe,
            _ => Error::VaultIo,
        })?;
    let uid = f.metadata().map(|m| m.uid());
    drop(f);
    let _ = std::fs::remove_file(&probe);
    uid.map_err(|_| Error::VaultIo)
}

pub(crate) fn remove_dir(p: &Path) -> Result<(), Error> {
    match std::fs::remove_dir_all(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::VaultIo),
        _ => Ok(()),
    }
}

pub(crate) fn remove_file(p: &Path) -> Result<(), Error> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::VaultIo),
        _ => Ok(()),
    }
}

pub(crate) fn sync_dir(p: &Path) -> Result<(), Error> {
    File::open(p)
        .and_then(|d| d.sync_all())
        .map_err(|_| Error::VaultIo)
}

/// The envelope of directory `dir` (named `id`), read bounded: `Ok(None)` when absent.
pub(crate) fn read_envelope(dir: &Path, id: &str) -> Result<Option<(Envelope, Vec<u8>)>, Error> {
    match read_bounded(&dir.join(envelope::FILE), envelope::MAX)? {
        None => Ok(None),
        Some(None) => Err(Error::ProfileFormat),
        Some(Some(bytes)) => Ok(Some((Envelope::parse(&bytes, id)?, bytes))),
    }
}

/// The index file's rev for `put_if` (`u64::MAX` for one above its bound).
fn rev_at(bytes: &Option<Option<Vec<u8>>>) -> Option<u64> {
    bytes
        .as_ref()
        .map(|b| b.as_deref().map_or(u64::MAX, file::rev_of))
}

/// The UUID-named directories of `p/` by id, each with its envelope and its bytes (`None`: missing or not usable).
pub(crate) type Scan = Vec<(String, Option<(Envelope, Vec<u8>)>)>;

/// Whether id `id` of `p` carries a tombstone marker (owner 2026-11-28, review G-1): its directory is never opened.
pub(crate) fn marked(p: &Path, id: &str) -> bool {
    std::fs::symlink_metadata(p.join(MARKS).join(id)).is_ok()
}

/// Every UUID-named directory of `p` without a tombstone marker and its envelope and bytes, sorted by id.
pub(crate) fn scan(p: &Path) -> Result<Scan, Error> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).map_err(|_| Error::VaultIo)? {
        let e = e.map_err(|_| Error::VaultIo)?;
        let Some(id) = e
            .file_name()
            .to_str()
            .filter(|n| is_id(n))
            .map(str::to_string)
        else {
            continue;
        };
        if !e.file_type().map_err(|_| Error::VaultIo)?.is_dir() || marked(p, &id) {
            continue;
        }
        let env = read_envelope(&e.path(), &id).ok().flatten();
        out.push((id, env));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// A profile arena's refusal at open: a wrong passphrase or an altered wrap `ProfileOpen`, argon2's allocation failure
/// `ProfileKdfOutOfMemory`.
pub(crate) fn open_code(e: scaas_ua::wallet::Error) -> Error {
    match e {
        scaas_ua::wallet::Error::KdfOutOfMemory => Error::ProfileKdfOutOfMemory,
        scaas_ua::wallet::Error::WalletLocked => Error::ProfileLocked,
        _ => Error::ProfileOpen,
    }
}

impl Profiles {
    /// Start (spec §10): the root checked, then under the root lock the journal finished or undone, each `p/.tmp-*` whose
    /// `build.lock` exists and is free removed, each tombstone whose instance lock is free removed after its keychain items
    /// (beside a live `p/<id>/` the tombstone alone, `ProfileDamaged`), each UUID-named directory without a usable envelope
    /// reported (`ProfileDamaged`, never removed), the index rebuilt when it is missing or does not parse while `p/` holds a
    /// profile, then the migration from `legacy` (spec §12, `migrate.rs`). An entry that cannot be cleaned is reported
    /// (`ProfileDamaged`) and left. No live profile's lock is taken. First run (no profile directory, nothing migrated):
    /// "default" created unprotected.
    pub fn new(config: ProfilesConfig) -> Result<Profiles, Error> {
        prepare_root(&config.root)?;
        let pr = Profiles {
            p: config.root.join("p"),
            root: config.root,
            keychain: config.keychain,
            kdf_max_kib: config.kdf_max_kib,
            heavy: Arc::new(Heavy {
                running: Mutex::new(0),
                free: Condvar::new(),
                max: config.max_concurrent_heavy.max(1),
            }),
            write_last: config.write_last,
            events: Arc::default(),
            refusal: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            before_kdf: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            hook: Mutex::new(config.hook),
        };
        mkdir(&pr.p)?;
        let first_run = {
            let _root = pr.root_lock()?;
            let first_run = pr.start()?;
            match &config.legacy {
                Some(src) => pr.migrate(src, config.legacy_overlay.as_deref(), first_run)?,
                None => first_run,
            }
        };
        if first_run {
            // a second instance's first run at once: its commit finds the name taken
            match pr.create("default") {
                Ok(_) | Err(Error::ProfileNameTaken) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(pr)
    }

    /// The events since the last call.
    pub fn drain_events(&self) -> Vec<ProfileEvent> {
        std::mem::take(&mut *self.events.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn event(&self, e: ProfileEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(e);
    }

    pub(crate) fn root_lock(&self) -> Result<File, Error> {
        lock_file(&self.root.join(ROOT_LOCK))
    }

    /// The permanent tombstone marker of `id` written (`p/.tombstones/<id>`, empty; owner 2026-11-28, review G-1), before its
    /// tombstone's rename or its keychain items' removal.
    pub(crate) fn mark(&self, id: &str) -> Result<(), Error> {
        let marks = self.p.join(MARKS);
        mkdir(&marks)?;
        file::write(&marks, &marks.join(id), b"")
    }

    /// The keychain items of profile `id` removed (spec §10: a tombstone's).
    pub(crate) fn remove_keychain(&self, id: &str) -> Result<(), Error> {
        if let Some(kc) = &self.keychain {
            for what in KEYCHAIN_ITEMS {
                kc.delete(&keychain_name(id, what))?;
            }
        }
        Ok(())
    }

    /// The index file's path.
    pub(crate) fn index_file(&self) -> PathBuf {
        self.root.join(index::FILE)
    }

    /// The start's steps under the root lock; whether this is a first run.
    fn start(&self) -> Result<bool, Error> {
        self.finish_journal()?;
        for e in std::fs::read_dir(&self.p).map_err(|_| Error::VaultIo)? {
            let e = e.map_err(|_| Error::VaultIo)?;
            let (path, name) = (e.path(), e.file_name());
            let Some(name) = name.to_str() else { continue };
            if !e.file_type().map_err(|_| Error::VaultIo)?.is_dir() {
                continue;
            }
            // each lock is held across its removal; an entry start cannot clean is reported and left, never fatal
            let cleaned = if name.starts_with(".tmp-") {
                // only a build directory whose `build.lock` exists and is free: one whose builder has not locked it yet is left
                let lock = path.join(BUILD_LOCK);
                match lock.is_file() {
                    true => try_lock_file(&lock).and_then(|l| match l {
                        Some(_held) => remove_dir(&path),
                        None => Ok(()),
                    }),
                    false => Ok(()),
                }
            } else if let Some(id) = name.strip_suffix(TOMBSTONE).filter(|id| is_id(id)) {
                try_lock_file(&path.join(INSTANCE_LOCK)).and_then(|l| match l {
                    // a tombstone beside a live `p/<id>/` (planted, or a copy): removed alone, the live profile's keychain
                    // items (its anchor, its marker) kept
                    Some(_held) if std::fs::symlink_metadata(self.p.join(id)).is_ok() => {
                        self.event(ProfileEvent::ProfileDamaged);
                        remove_dir(&path)
                    }
                    // the id marked first (an old copy put back later is refused, review G-1), then the keychain items, as a
                    // delete removes them: a failure keeps the tombstone for the next start
                    Some(_held) => self
                        .mark(id)
                        .and_then(|()| self.remove_keychain(id))
                        .and_then(|()| remove_dir(&path)),
                    None => Ok(()),
                })
            } else if is_id(name) && marked(&self.p, name) {
                // a copy put back under a deleted id: never opened (review G-1)
                self.event(ProfileEvent::ProfileRollback);
                Ok(())
            } else {
                Ok(())
            };
            if cleaned.is_err() {
                self.event(ProfileEvent::ProfileDamaged);
            }
        }
        let scan = self.scan()?;
        for (_, env) in &scan {
            if env.is_none() {
                self.event(ProfileEvent::ProfileDamaged);
            }
        }
        if scan.is_empty() {
            return Ok(true);
        }
        self.index_locked()?;
        Ok(false)
    }

    /// `p/.journal` at start: a create whose directory is in place gets its row; then the journal goes.
    fn finish_journal(&self) -> Result<(), Error> {
        let path = self.p.join(index::JOURNAL);
        let Some(bytes) = read_bounded(&path, 256)? else {
            return Ok(());
        };
        let j = bytes.and_then(|b| serde_json::from_slice::<Journal>(&b).ok());
        if let Some(j) = j.filter(|j| j.op == "create" && is_id(&j.id)) {
            let dir = self.p.join(&j.id);
            // the row added to the index as it is (an index that does not parse is rebuilt from the envelopes next)
            if let (Ok(Some((env, _))), (Some(mut ix), at)) =
                (read_envelope(&dir, &j.id), self.parsed_index()?)
            {
                if let Some(name) = env.name {
                    if !ix.profiles.iter().any(|r| r.id == j.id) && ix.profiles.len() < index::ROWS
                    {
                        ix.profiles.push(Row { id: j.id, name });
                        self.write_index(&mut ix, at)?;
                    }
                }
            }
        }
        remove_file(&path)?;
        sync_dir(&self.p)
    }

    /// Every UUID-named directory of `p/` and its envelope (`None`: missing or not usable), by id.
    pub(crate) fn scan(&self) -> Result<Vec<(String, Option<Envelope>)>, Error> {
        Ok(scan(&self.p)?
            .into_iter()
            .map(|(id, e)| (id, e.map(|(e, _)| e)))
            .collect())
    }

    /// The index file parsed (`None`: missing or not an index) and its rev for `put_if`.
    fn parsed_index(&self) -> Result<(Option<Index>, Option<u64>), Error> {
        let bytes = read_bounded(&self.root.join(index::FILE), index::MAX)?;
        let at = rev_at(&bytes);
        Ok((bytes.flatten().and_then(|b| Index::parse(&b)), at))
    }

    /// The index under the root lock and its file's rev for `put_if`, its rows those of the envelopes (spec §6: a cache,
    /// never the truth; review G-10, A-7): one row per envelope with a public name, protected or not, by id. An index that
    /// does not hold exactly these rows (missing, not parsing, a row for a hidden or a missing profile, a visible profile
    /// without its row) is rewritten with them, its `last` kept while it names one; none is written while `p/` holds no
    /// profile. Two rows of one `name_key` are both listed, with `ProfileIndexMismatch` at each read.
    pub(crate) fn index_locked(&self) -> Result<(Index, Option<u64>), Error> {
        let (parsed, at) = self.parsed_index()?;
        let scan = self.scan()?;
        if parsed.is_none() && scan.is_empty() {
            return Ok((Index::new(Vec::new()), at));
        }
        let mut rows: Vec<Row> = scan
            .into_iter()
            .filter_map(|(id, env)| {
                Some(Row {
                    id,
                    name: env?.name?,
                })
            })
            .collect();
        rows.truncate(index::ROWS);
        let twins = rows
            .iter()
            .enumerate()
            .any(|(i, a)| rows.iter().take(i).any(|b| same_name(&a.name, &b.name)));
        if twins {
            self.event(ProfileEvent::ProfileIndexMismatch);
        }
        let key = |r: &Row| (r.id.clone(), r.name.clone());
        let mut ix = match parsed {
            Some(ix) => {
                let mut held: Vec<_> = ix.profiles.iter().map(key).collect();
                held.sort();
                if held == rows.iter().map(key).collect::<Vec<_>>() {
                    return Ok((ix, at));
                }
                let mut ix = ix;
                ix.profiles = rows;
                if !ix.profiles.iter().any(|r| ix.last.as_ref() == Some(&r.id)) {
                    ix.last = None;
                }
                ix
            }
            None => Index::new(rows),
        };
        let at = self.write_index(&mut ix, at)?;
        Ok((ix, at))
    }

    /// `ix` written at the file's read rev `at` (`put_if`; under the root lock), its rev raised; the new rev.
    pub(crate) fn write_index(
        &self,
        ix: &mut Index,
        at: Option<u64>,
    ) -> Result<Option<u64>, Error> {
        let path = self.root.join(index::FILE);
        if rev_at(&read_bounded(&path, index::MAX)?) != at {
            return Err(Error::StoreConflict);
        }
        ix.rev = ix.rev.checked_add(1).ok_or(Error::Argument)?;
        file::write(&self.root, &path, &ix.json()?)?;
        Ok(Some(ix.rev))
    }

    /// `change` applied to the index under the root lock; written when it says so.
    pub(crate) fn update_index(
        &self,
        change: impl FnOnce(&mut Index) -> bool,
    ) -> Result<(), Error> {
        let _root = self.root_lock()?;
        let (mut ix, at) = self.index_locked()?;
        if change(&mut ix) {
            self.write_index(&mut ix, at)?;
        }
        Ok(())
    }

    /// The visible profiles: `{id, name, protected}` (reads no instance lock).
    pub fn list(&self) -> Result<Vec<ProfileInfo>, Error> {
        let ix = {
            let _root = self.root_lock()?;
            self.index_locked()?.0
        };
        Ok(ix
            .profiles
            .into_iter()
            .filter_map(|r| {
                let (env, _) = read_envelope(&self.p.join(&r.id), &r.id).ok()??;
                env.name.as_ref()?;
                Some(ProfileInfo {
                    protected: env.state == State::Protected,
                    id: r.id,
                    name: r.name,
                    hidden: false,
                })
            })
            .collect())
    }

    /// A new unprotected profile named `name` (spec §10 "create"): built in `p/.tmp-<random>/` under its `build.lock`, then
    /// under the root lock the journal, the rename, the row, the journal removed. `ProfileNameInvalid`, `ProfileNameTaken`
    /// (a visible name of one `name_key`), `ProfileLimit` (32 directories).
    pub fn create(&self, name: &str) -> Result<ProfileInfo, Error> {
        let name = check_name(name)?;
        let id = new_id()?;
        let tmp = self.new_tmp()?;
        let r = (|| {
            let _build = lock_file(&tmp.join(BUILD_LOCK))?;
            let env = Envelope::unprotected(&id, &name).json()?;
            file::write(&tmp, &tmp.join(envelope::FILE), &env)?;
            mkdir(&tmp.join("g0"))?;
            let _root = self.root_lock()?;
            self.commit_create(&tmp, &id, Some(&name))
        })();
        if r.is_err() {
            let _ = remove_dir(&tmp);
        }
        r?;
        Ok(ProfileInfo {
            id,
            name,
            protected: false,
            hidden: false,
        })
    }

    /// Under the root lock: room checked, the journal, `tmp` renamed to `p/<id>/`, its row added (`row`: the visible name;
    /// `None` for a hidden profile, which reads and writes no index byte), the journal removed. A failure after the rename
    /// (the commit) is no failure: the journal is left for the next start.
    pub(crate) fn commit_create(
        &self,
        tmp: &Path,
        id: &str,
        row: Option<&str>,
    ) -> Result<(), Error> {
        self.room(true, row.is_none())?;
        let ix = match row {
            Some(name) => {
                let (ix, at) = self.index_locked()?;
                if ix.profiles.iter().any(|r| same_name(&r.name, name)) {
                    return Err(Error::ProfileNameTaken);
                }
                Some((ix, at, name))
            }
            None => None,
        };
        let journal = Journal {
            op: "create".into(),
            id: id.into(),
        };
        let jpath = self.p.join(index::JOURNAL);
        let jbytes = serde_json::to_vec(&journal).map_err(|_| Error::Argument)?;
        file::write(&self.p, &jpath, &jbytes)?;
        let dir = self.p.join(id);
        std::fs::rename(tmp, &dir).map_err(|_| Error::VaultIo)?;
        // the rename is the commit (review A-3): the profile exists, so what follows is best-effort and the create succeeds;
        // the journal stays until the row is written, and the next start adds a row a failure here left out
        let _ = sync_dir(&self.p);
        let _ = remove_file(&dir.join(BUILD_LOCK));
        let row = match ix {
            Some((mut ix, at, name)) => {
                ix.profiles.push(Row {
                    id: id.into(),
                    name: name.into(),
                });
                self.write_index(&mut ix, at).is_ok()
            }
            None => true,
        };
        if row && remove_file(&jpath).is_ok() {
            let _ = sync_dir(&self.p);
        }
        Ok(())
    }

    /// A new `p/.tmp-<random>/` to build a profile in (spec §5, §10).
    pub(crate) fn new_tmp(&self) -> Result<PathBuf, Error> {
        let tag: String = random::<8>()?.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = self.p.join(format!(".tmp-{tag}"));
        mkdir(&tmp)?;
        Ok(tmp)
    }

    /// Room for one more profile directory (`new_dir`; `ProfileLimit` at 32) and one more hidden profile (`hidden`;
    /// `ProfileHiddenLimit` at 16, spec §8: an envelope without a public name).
    pub(crate) fn room(&self, new_dir: bool, hidden: bool) -> Result<(), Error> {
        let scan = self.scan()?;
        if new_dir && scan.len() >= DIRS_MAX {
            return Err(Error::ProfileLimit);
        }
        let n = scan
            .iter()
            .filter(|(_, e)| e.as_ref().is_some_and(|e| e.name.is_none()))
            .count();
        match hidden && n >= crate::hidden::HIDDEN_MAX {
            true => Err(Error::ProfileHiddenLimit),
            false => Ok(()),
        }
    }

    /// Opens profile `id` (spec §10 "open"): its instance lock (`ProfileInUse` when held) before its envelope is read; the
    /// envelope refused by state (§7.1) and by the keychain marker; a protected one's KDF bounds (`ProfileFormat`,
    /// `ProfileKdfTooLarge`) before its Argon2id run through the heavy limiter (never under the root lock), its wrap opened
    /// (`ProfileOpen` for a wrong passphrase or an altered wrap; `ProfileKdfOutOfMemory`), its label compared with the hint and
    /// the row (`ProfileIndexMismatch`, both rewritten); the store core opened against the anchor; `last` written when it
    /// changes. `passphrase` (UTF-8, typed) is needed for a protected profile (`Argument` without it), ignored for an
    /// unprotected one. A profile with no public name (hidden) is not opened by id: `ProfileOpen`, its row dropped, and a
    /// planted hint on it removed.
    pub fn open(&self, id: &str, passphrase: Option<&[u8]>) -> Result<OpenProfile, Error> {
        self.open_by(id, Wrap::Pass(passphrase))
    }

    /// [`Profiles::open`] by the profile's `platform` wrap (spec §7.1 `K_plat`, §7.6; plan W3b): `secret` the platform secret of
    /// handle `scaas.profile.<id>.unlock` and the envelope's `platform.salt` ([`Profiles::platform_salt`]). `ProfileOpen` for a
    /// profile with no platform wrap (an unprotected one, a hidden one), a wrong or all-zero secret or an altered wrap; no KDF
    /// runs.
    pub fn open_platform(&self, id: &str, secret: &[u8]) -> Result<OpenProfile, Error> {
        self.open_by(id, Wrap::Platform(secret))
    }

    fn open_by(&self, id: &str, how: Wrap<'_>) -> Result<OpenProfile, Error> {
        let dir = self.p.join(id);
        let is_dir = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
        if !is_id(id) || !is_dir {
            return Err(Error::ProfileUnknown);
        }
        // a directory under a deleted id (a copy put back): never opened, its keychain items never read (review G-1)
        if marked(&self.p, id) {
            self.event(ProfileEvent::ProfileRollback);
            return Err(Error::ProfileRollback);
        }
        let instance = try_lock_file(&dir.join(INSTANCE_LOCK))?.ok_or(Error::ProfileInUse)?;
        let (env, bytes) = read_envelope(&dir, id)?.ok_or(Error::ProfileFormat)?;
        let lower = self.generations(&dir, id, env.gen)?;
        self.check_marker(id, env.state)?;
        let Some(hint) = env.name.clone() else {
            self.drop_row(id)?;
            return Err(Error::ProfileOpen);
        };
        let keys = match (env.state, how) {
            (State::Protected, Wrap::Pass(p)) => {
                Some(self.unwrap(&env, p.ok_or(Error::Argument)?)?)
            }
            (State::Protected, Wrap::Platform(s)) => Some(crate::platform::unwrap(&env, s)?),
            (State::Unprotected, Wrap::Pass(_)) => None,
            (State::Unprotected, Wrap::Platform(_)) => return Err(Error::ProfileOpen),
        };
        let mut name = hint.clone();
        if let Some(keys) = &keys {
            let label = open_label(keys, &env).inspect_err(|e| {
                keys.lock();
                if *e == Error::ProfileRollback {
                    self.event(ProfileEvent::ProfileRollback);
                }
            })?;
            if label.hidden {
                // a planted hint on a hidden profile: removed (the label re-sealed at the raised rev, review F-2), its row
                // dropped, nothing else written (spec §6)
                let mut e = env.clone();
                e.name = None;
                e.rev = e.rev.checked_add(1).ok_or(Error::ProfileFormat)?;
                let sealed = crate::hidden::seal_label(keys, id, e.rev, &label.name, true, None);
                keys.lock();
                e.label = Some(sealed?);
                file::write(&dir, &dir.join(envelope::FILE), &e.json()?)?;
                self.drop_row(id)?;
                return Err(Error::ProfileOpen);
            }
            name = label.name.to_string();
        }
        let opened = self.finish(instance, &env, &bytes, keys, &name, false, &lower)?;
        if name != hint {
            self.rewrite_hint(&opened, env, &name)?;
        }
        if self.after_open(id, &name)? || name != hint {
            self.event(ProfileEvent::ProfileIndexMismatch);
        }
        Ok(opened)
    }

    /// The hint of the open profile `opened` rewritten from its label's `name` (spec §6), the envelope's rev raised and its
    /// (visible) label re-sealed at it (review F-2); the anchor follows.
    pub(crate) fn rewrite_hint(
        &self,
        opened: &OpenProfile,
        mut env: Envelope,
        name: &str,
    ) -> Result<(), Error> {
        let dir = self.p.join(&env.id);
        env.name = Some(name.into());
        env.rev = env.rev.checked_add(1).ok_or(Error::ProfileFormat)?;
        if let Some(keys) = opened.core.keys() {
            let platform = env.platform.as_ref().map(|p| p.id.as_str());
            env.label = Some(crate::hidden::seal_label(
                &keys, &env.id, env.rev, name, false, platform,
            )?);
        }
        let b = env.json()?;
        file::write(&dir, &dir.join(envelope::FILE), &b)?;
        opened.core.set_envelope(Head::of(env.rev, &b))
    }

    /// An open's end, under the instance lock `instance` of `p/<env.id>/`, after the envelope's checks and its wrap and label opened: the store
    /// core opened against the anchor, a lower generation removed (spec §7.3), the keychain's `protected` marker written when
    /// missing and, without a `platform` wrap, its `unlock` item removed (best-effort). `name` and `hidden` are the sealed label's (an unprotected profile: its hint, visible). `keys` are locked on a
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish(
        &self,
        instance: File,
        env: &Envelope,
        bytes: &[u8],
        keys: Option<Arc<ProfileKeys>>,
        name: &str,
        hidden: bool,
        lower: &[PathBuf],
    ) -> Result<OpenProfile, Error> {
        let core = Core::open(CoreOpen {
            dir: self.p.join(&env.id),
            id: env.id.clone(),
            gen: env.gen,
            keys: keys.clone(),
            keychain: self.keychain.clone(),
            envelope: Head::of(env.rev, bytes),
            migration_pending: env.migration.is_some(),
        });
        let mut core = core.inspect_err(|_| {
            if let Some(k) = &keys {
                k.lock()
            }
        })?;
        // a read's rollback or damage is a profile event (spec §7.2)
        core.events = self.events.clone();
        let core = Arc::new(core);
        let opened = OpenProfile {
            info: Mutex::new(ProfileInfo {
                id: env.id.clone(),
                name: name.into(),
                protected: keys.is_some(),
                hidden,
            }),
            core,
            instance: Mutex::new(Some(instance)),
            heavy: self.heavy.clone(),
            kdf_max_kib: self.kdf_max_kib,
            keychain: self.keychain.clone(),
            #[cfg(feature = "test-hooks")]
            hook: Mutex::new(None),
        };
        // spec §7.3: a lower generation (a crash between a re-seal's commit and its clean-up) only now, after the wrap opened
        // and the anchor check, beside the live `g<gen>/`
        for g in lower {
            remove_dir(g)?;
        }
        if let (Some(kc), true) = (&self.keychain, opened.core.protected()) {
            let marker = keychain_name(&env.id, "protected");
            if kc.get(&marker)?.is_none() {
                kc.put(&marker, b"1")?;
            }
            // a platform key no wrap names (a re-seal's or `hide()`'s delete that failed, review A-7): removed best-effort, the
            // event said again while it fails (wave-2 review F-8); only an item that is there (review R2-C-1: a keychain may
            // answer the delete of an absent item with an error), a read that fails counted as there
            let unlock = keychain_name(&env.id, "unlock");
            if env.platform.is_none()
                && !matches!(kc.get(&unlock).map(|v| v.map(Zeroizing::new)), Ok(None))
                && kc.delete(&unlock).is_err()
            {
                opened.core.event(ProfileEvent::ProfileKeychainStale);
            }
        }
        Ok(opened)
    }

    /// Spec §7.3 at the profile's own open, under its instance lock: a journal (`profile.envelope.next`) rolls the re-seal back,
    /// `g<gen+1>/` removed first, then the journal (`ProfileRollback` and nothing removed where an anchor names a higher `gen`);
    /// then a generation above `gen` is `ProfileDamaged` (`ProfileRollback` where an anchor names a higher `gen`: the envelope is
    /// old), never removed; a protected profile without `g<gen>/` is `ProfileDamaged`; a generation below `gen` is returned, to
    /// be removed once the wrap has opened.
    pub(crate) fn generations(
        &self,
        dir: &Path,
        id: &str,
        gen: u64,
    ) -> Result<Vec<PathBuf>, Error> {
        let next = gen.checked_add(1).ok_or(Error::ProfileFormat)?;
        if std::fs::symlink_metadata(dir.join(reseal::NEXT)).is_ok() {
            // a re-seal's journal never sits beside an anchor of a higher `gen` (the anchor follows the commit's rename): the
            // envelope is old, and the live generation stays
            if self.anchor_gen(dir, id)? > gen {
                self.event(ProfileEvent::ProfileRollback);
                return Err(Error::ProfileRollback);
            }
            remove_dir(&dir.join(format!("g{next}")))?;
            remove_file(&dir.join(reseal::NEXT))?;
            sync_dir(dir)?;
        }
        let (mut lower, mut higher) = (Vec::new(), false);
        for e in std::fs::read_dir(dir).map_err(|_| Error::VaultIo)? {
            let e = e.map_err(|_| Error::VaultIo)?;
            let k = e.file_name().to_str().and_then(|n| {
                let k = n.strip_prefix('g')?.parse::<u64>().ok()?;
                (n == format!("g{k}")).then_some(k)
            });
            match k {
                Some(k) if k > gen => higher = true,
                Some(k) if k < gen => lower.push(e.path()),
                _ => {}
            }
        }
        if higher {
            let anchored = self.anchor_gen(dir, id)?;
            let e = match anchored > gen {
                true => (ProfileEvent::ProfileRollback, Error::ProfileRollback),
                false => (ProfileEvent::ProfileDamaged, Error::ProfileDamaged),
            };
            self.event(e.0);
            return Err(e.1);
        }
        // a protected profile without its `g<gen>/` is damaged, never given an empty one
        if gen > 0 && !dir.join(format!("g{gen}")).is_dir() {
            self.event(ProfileEvent::ProfileDamaged);
            return Err(Error::ProfileDamaged);
        }
        Ok(lower)
    }

    /// The highest `gen` an anchor of the profile names (`profile.head`, the keychain's), 0 without one.
    fn anchor_gen(&self, dir: &Path, id: &str) -> Result<u64, Error> {
        let in_file = read_bounded(&dir.join(crate::store::ANCHOR_FILE), 2560)?.flatten();
        let kept = match &self.keychain {
            Some(kc) => kc.get(&keychain_name(id, "head"))?,
            None => None,
        };
        Ok([in_file, kept]
            .into_iter()
            .flatten()
            .filter_map(|a| crate::Anchor::parse(&a))
            .map(|a| a.gen)
            .max()
            .unwrap_or(0))
    }

    /// The keychain marker's rules (spec §7.1): an unprotected envelope beside it `ProfileFormat`; a protected one beside it
    /// without its keychain anchor `ProfileRollback`.
    pub(crate) fn check_marker(&self, id: &str, state: State) -> Result<(), Error> {
        let Some(kc) = &self.keychain else {
            return Ok(());
        };
        if kc.get(&keychain_name(id, "protected"))?.is_none() {
            return Ok(());
        }
        match state {
            State::Unprotected => Err(Error::ProfileFormat),
            State::Protected if kc.get(&keychain_name(id, "head"))?.is_none() => {
                Err(Error::ProfileRollback)
            }
            State::Protected => Ok(()),
        }
    }

    /// The protected envelope's `pass` opened with `passphrase`: the bounds first, then one Argon2id run in the heavy limiter.
    fn unwrap(&self, env: &Envelope, passphrase: &[u8]) -> Result<Arc<ProfileKeys>, Error> {
        let kdf = env.kdf.as_ref().ok_or(Error::ProfileFormat)?;
        let (params, salt) = kdf.check(self.kdf_max_kib)?;
        let wrap = B64
            .decode(env.pass.as_deref().unwrap_or_default())
            .map_err(|_| Error::ProfileFormat)?;
        if wrap.len() != 60 {
            return Err(Error::ProfileFormat);
        }
        let public = env.public_json()?;
        let _heavy = self.heavy.acquire();
        #[cfg(feature = "test-hooks")]
        {
            let hook = self
                .before_kdf
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(f) = hook {
                f();
            }
        }
        let keys = ProfileKeys::new();
        keys.open_pass(passphrase, &salt, params, &public, &wrap)
            .map_err(open_code)?;
        Ok(Arc::new(keys))
    }
}

/// How [`Profiles::open`] opens a protected envelope: its `pass` wrap by a typed passphrase, or its `platform` wrap by a
/// platform secret.
#[derive(Clone, Copy)]
enum Wrap<'a> {
    Pass(Option<&'a [u8]>),
    Platform(&'a [u8]),
}

/// The sealed label of a protected envelope at its `rev`: `{name, hidden}`, the name as stored. A label whose tag fails at the
/// envelope's id and rev (the wrap opened, so `DEK_p` is right) is `ProfileRollback` (owner 2026-11-28, review F-2: an older
/// envelope written back with its rev raised; a label damaged in place reads the same); anything else (not base64, a
/// plaintext of no label form, a hidden label beside a platform wrap, a `platform` that is not the envelope's `platform.id`:
/// a wrap put back after a disable, or one the label does not name, controller 2026-11-28, review H-8) `ProfileFormat`.
pub(crate) fn open_label(keys: &ProfileKeys, env: &Envelope) -> Result<OpenLabel, Error> {
    let sealed = B64
        .decode(env.label.as_deref().unwrap_or_default())
        .map_err(|_| Error::ProfileFormat)?;
    let pt = keys
        .open_label(&env.id, env.rev, &sealed)
        .map_err(|e| match e {
            scaas_ua::wallet::Error::Aead => Error::ProfileRollback,
            _ => Error::ProfileFormat,
        })?;
    let l: Label = serde_json::from_slice(&pt).map_err(|_| Error::ProfileFormat)?;
    let name = Zeroizing::new(l.name);
    if check_name(&name).ok().as_deref() != Some(name.as_str())
        || (l.hidden && env.platform.is_some())
        || l.platform.as_deref() != env.platform.as_ref().map(|p| p.id.as_str())
    {
        return Err(Error::ProfileFormat);
    }
    Ok(OpenLabel {
        name,
        hidden: l.hidden,
    })
}

impl Profiles {
    /// After an open: the row checked against the name (rewritten; whether it differed), `last` written when it changes (an
    /// instance with `write_last` off never writes it).
    fn after_open(&self, id: &str, name: &str) -> Result<bool, Error> {
        let mut mismatch = false;
        self.update_index(|ix| {
            // the CLI never writes `last` (spec §6, §13; review E-5)
            let mut changed = self.write_last && ix.last.as_deref() != Some(id);
            if changed {
                ix.last = Some(id.into());
            }
            let room = ix.profiles.len() < index::ROWS;
            match ix.profiles.iter_mut().find(|r| r.id == id) {
                Some(r) if r.name == name => {}
                Some(r) => {
                    r.name = name.into();
                    (changed, mismatch) = (true, true);
                }
                None if room => {
                    ix.profiles.push(Row {
                        id: id.into(),
                        name: name.into(),
                    });
                    (changed, mismatch) = (true, true);
                }
                None => {}
            }
            changed
        })?;
        Ok(mismatch)
    }

    pub(crate) fn drop_row(&self, id: &str) -> Result<(), Error> {
        self.update_index(|ix| without(ix, id))
    }
}

/// `ix` without the row of `id` and without `last` naming it; whether it changed.
pub(crate) fn without(ix: &mut Index, id: &str) -> bool {
    let n = ix.profiles.len();
    ix.profiles.retain(|r| r.id != id);
    let last = ix.last.as_deref() == Some(id);
    if last {
        ix.last = None;
    }
    last || n != ix.profiles.len()
}

pub(crate) struct OpenLabel {
    pub(crate) name: Zeroizing<String>,
    pub(crate) hidden: bool,
}

/// The profile's Matrix store (spec §5, §7.2; CLI-UPR-29): its directory `p/<id>/matrix/` and its store key, the one key that
/// leaves the arena (matrix-rust-sdk needs its bytes): `scaas_matrix::StoreKey::from_bytes(&mut store.key)` takes it and wipes
/// this copy. The key sits in one heap buffer from the item's read to that call (review A-8: a `[u8; 32]` moved by value
/// may leave stack copies no wipe sees). No `Debug`.
pub struct MatrixStore {
    pub dir: PathBuf,
    pub key: Box<Zeroizing<[u8; 32]>>,
}

/// An open profile: its store core, its arena and its instance lock, until [`OpenProfile::lock`] or drop. No `Debug`.
pub struct OpenProfile {
    info: Mutex<ProfileInfo>,
    pub(crate) core: Arc<Core>,
    instance: Mutex<Option<File>>,
    /// the profiles' heavy limiter, this device's KDF maximum and the keychain: a re-seal's (spec §7.3)
    pub(crate) heavy: Arc<Heavy>,
    pub(crate) kdf_max_kib: u32,
    pub(crate) keychain: Option<Arc<dyn ProfileKeychain>>,
    #[cfg(feature = "test-hooks")]
    pub(crate) hook: Mutex<Option<crate::reseal::Hook>>,
}

impl OpenProfile {
    /// The profile's id, name and whether it is protected now.
    pub fn info(&self) -> ProfileInfo {
        ProfileInfo {
            protected: self.core.protected(),
            ..self
                .info
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    /// A rename's new name (spec §10).
    pub(crate) fn set_name(&self, name: &str) {
        self.info
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .name = name.into();
    }

    /// `hide()` / `show()`'s new flag (spec §8).
    pub(crate) fn set_hidden(&self, hidden: bool) {
        self.info
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hidden = hidden;
    }

    /// The store core (the SDK's faces go over it).
    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// The profile arena of the current generation; `None` for an unprotected profile.
    pub fn keys(&self) -> Option<Arc<ProfileKeys>> {
        self.core.keys()
    }

    /// The Matrix store's directory and key: the key a sealed item of part `sdk`, made with 32 random bytes on the first
    /// request. An unprotected profile has none (`ProfilePassphraseRequired`).
    pub fn matrix_store(&self) -> Result<MatrixStore, Error> {
        const HEAD: &[u8] = br#"{"rev":1,"key":""#;
        const TAIL: &[u8] = br#""}"#;
        for _ in 0..2 {
            if let Some((pt, _)) = self.core.get(ProfilePart::Sdk, MATRIX_KEY)? {
                let b64 = pt
                    .strip_prefix(HEAD)
                    .and_then(|r| r.strip_suffix(TAIL))
                    .ok_or(Error::VaultFormat)?;
                let mut key = Box::new(Zeroizing::new([0u8; 32]));
                match B64.decode_slice(b64, &mut key[..]) {
                    Ok(32) => return self.matrix_dir(key),
                    _ => return Err(Error::VaultFormat),
                }
            }
            let mut key = Box::new(Zeroizing::new([0u8; 32]));
            key.copy_from_slice(&random_vec(32)?);
            let b64 = Zeroizing::new(B64.encode(&key[..]));
            let pt = Zeroizing::new([HEAD, b64.as_bytes(), TAIL].concat());
            match self.core.put_if(ProfilePart::Sdk, MATRIX_KEY, None, &pt) {
                Ok(()) => return self.matrix_dir(key),
                Err(Error::StoreConflict) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::StoreConflict)
    }

    /// `p/<id>/matrix/` made when missing; anything there but a real directory (a planted symlink, a file) is `ProfileFormat`
    /// (review H-11: a link would put the store and its lock elsewhere, outside the profile's delete).
    fn matrix_dir(&self, key: Box<Zeroizing<[u8; 32]>>) -> Result<MatrixStore, Error> {
        let dir = self.core.dir().join("matrix");
        mkdir(&dir)?;
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => Ok(MatrixStore { dir, key }),
            _ => Err(Error::ProfileFormat),
        }
    }

    /// Locks the profile (spec §10 "lock"): the stores refuse every later call (`ProfileLocked`), the arena is destroyed, the
    /// instance lock released. Again: nothing.
    pub fn lock(&self) {
        drop(self.release());
    }

    /// The lock's steps but the instance lock, which is returned (`None` when already locked): a delete keeps it across the
    /// tombstone's rename. A write in flight (a re-seal's commit, a detached raw write) is waited for, its store write lock
    /// at most 120 s, before the current generation's keys are locked and the instance lock goes (review H-5).
    pub(crate) fn release(&self) -> Option<File> {
        self.core.close();
        let _w = self.core.wait_lock();
        if let Some(k) = self.core.keys() {
            k.lock();
        }
        // the name too (a hidden profile's is a secret input, review A-11)
        let name = std::mem::take(
            &mut self
                .info
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .name,
        );
        drop(Zeroizing::new(name));
        self.instance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl Drop for OpenProfile {
    fn drop(&mut self) {
        self.lock();
    }
}

impl Profiles {
    /// Whether the test hook stops a delete or a migration after `step` (as if the process died there: `VaultIo`).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn died(&self, step: crate::Step) -> Result<(), Error> {
        // out of its lock while it runs: a hook may call into these profiles again (its nested steps see no hook)
        let mut h = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let stop = h.as_mut().is_some_and(|f| f(step));
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = h;
        match stop {
            true => Err(Error::VaultIo),
            false => Ok(()),
        }
    }

    #[cfg(not(feature = "test-hooks"))]
    pub(crate) fn died(&self, _: crate::Step) -> Result<(), Error> {
        Ok(())
    }
}

/// Test-only hooks (feature `test-hooks`, never in a release build).
#[cfg(feature = "test-hooks")]
impl Profiles {
    /// `f` runs once, inside the heavy limiter just before the next Argon2id run of an open (a KDF held there).
    pub fn before_kdf(&self, f: Box<dyn FnOnce() + Send>) {
        *self
            .before_kdf
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(f);
    }
}

#[cfg(test)]
mod tests {
    /// Owner 2026-11-28 (review Q5): the process's uid from `/proc/self` where it exists (Linux), else the probe file. The
    /// shortcut's uid is taken as given (a root no probe can be made in: an injected uid, no probe run); without it the probe
    /// runs (that root refuses it). On Linux the shortcut and the probe agree.
    #[cfg(unix)]
    #[test]
    fn q5_proc_self_shortcut() {
        let none = std::env::temp_dir().join("scaas-profile-q5-no-such-root");
        assert_eq!(super::uid_of(Some(4242), &none), Ok(4242));
        assert!(
            super::uid_of(None, &none).is_err(),
            "control: the probe ran"
        );
        #[cfg(target_os = "linux")]
        {
            let root = std::env::temp_dir();
            assert_eq!(super::proc_uid(), super::uid_of(None, &root).ok());
            assert!(
                super::process_uid(&none).is_ok(),
                "the shortcut used: no probe"
            );
        }
    }

    /// Q5: the root's owner against the process's uid: another owner is `ProfileRootUnsafe`. Control: the same uid passes. (A
    /// test cannot make a directory another uid owns without root, so the comparison is tested with given uids.)
    #[test]
    fn q5_root_owner_compared() {
        assert_eq!(super::same_owner(1000, 1000), Ok(()));
        assert_eq!(
            super::same_owner(0, 1000),
            Err(crate::Error::ProfileRootUnsafe)
        );
        assert_eq!(
            super::same_owner(1001, 1000),
            Err(crate::Error::ProfileRootUnsafe)
        );
    }
}
