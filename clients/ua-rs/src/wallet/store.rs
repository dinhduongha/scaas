// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wallet's secret store (spec §8.2, C-02, C-09): one per wallet, shared by `Arc`, a read-write lock over the generation
//! and the arena. The arena is page-aligned chunks that never move or grow (a new chunk when one is full); every secret lives
//! in it as bytes. A handle holds the `Arc`, the generation at its creation and its slot: no secret bytes. Every secret
//! operation runs under the read guard and refuses `KeyRevoked` when its generation is not the store's; `lock` takes the
//! write lock (it waits for every operation in flight), wipes the arena and raises the generation, so no earlier handle works
//! again; `open` builds a new arena at the raised generation. An operation that copies a secret out of the arena and uses the
//! copy after the guard is gone (a vault's scrypt and AEAD, a seal's KDF and AEAD after decapsulation, a backup's split and
//! seals, a group round 2) holds a read lease ([`Lease`]) for the copy's whole use: leases never wait for each other, and
//! `lock` waits until none is in flight before it wipes (T21 L82, owner 2026-11-16). Lock order: a lease is
//! taken before any guard of its store, never while one is held; `lock` holds the lease count from the moment it is zero
//! until the arena is wiped, then the write lock. The store also holds the wallet's public manifest (spec §8.3),
//! outside the arena: `lock` keeps it. The stack an operation ran on is cleared as it ends ([`cleared`]), under its guard or lease,
//! after each way into a wallet (the words, a vault, a restore), refused or not, and by `lock` once more. Memory protection (T10, feature `mlock`, best effort): each chunk is locked in RAM
//! (`mlock`) and, on Linux and Android, excluded from core dumps (`MADV_DONTDUMP`) at allocation; at release it is wiped,
//! unmarked and unlocked. A refused call is counted in [`MemoryProtection`], never an error. Outside that coverage: the crates'
//! key types rebuilt per operation and their temporaries, the scrypt work buffer, the caller's buffers, every target without
//! `mlock` (wasm32: compiled out, nothing is locked; Windows: no `VirtualLock` in this build, reported as not locked). The
//! process-wide `PR_SET_DUMPABLE` is never set: a host app that wants it sets it itself. UNAUDITED.
// the readers of secrets (`Handle::with`, the entropy for the vault) are the signers (T3a–T3d) and the vault (T9)
#![cfg_attr(not(feature = "vectors"), allow(dead_code))]
#[cfg(feature = "wallet")]
use super::manifest::{entry_ua, Manifest};
use super::{Error, Result};
#[cfg(feature = "wallet")]
use super::{KeyId, Vault};
#[cfg(feature = "wallet")]
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use zeroize::{zeroize_stack, Zeroize, Zeroizing};

/// The chunk size and alignment: the largest page of a listed target (16 KiB on Apple aarch64 and 16 KiB Android), so a
/// chunk never shares a page with other data. A secret is at most one chunk (the largest planned: an ML-DSA-87 expanded key,
/// 4,896 B).
pub(crate) const PAGE: usize = 16384;

#[repr(C, align(16384))]
struct Page([u8; PAGE]);

/// What protection a wallet's arena has now (spec §8.2): counts of its chunks. All zero while the wallet is locked; `locked`
/// and `no_dump` zero without feature `mlock` (and on wasm32). Best effort: a refused lock lowers a count and fails nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryProtection {
    /// The arena's chunks (16 KiB each).
    pub chunks: usize,
    /// Chunks locked in RAM (`mlock`): never written to swap.
    pub locked: usize,
    /// Chunks excluded from core dumps (`MADV_DONTDUMP`, Linux and Android).
    pub no_dump: usize,
}

/// `mlock` and `MADV_DONTDUMP` of a chunk (feature `mlock`, Unix); public for a binding's own secret buffers (ua-dart-frb),
/// which keep the same rule: whole pages of their own, wiped before `off`.
#[cfg(all(feature = "mlock", unix))]
pub mod protect {
    use libc::c_void;

    /// Whether `[p, p + len)` is whole pages of this system (a 64 KiB-page kernel: no, so nothing is locked or marked; an
    /// unlock there would also release a neighbouring chunk sharing the page).
    fn whole_pages(p: *mut u8, len: usize) -> bool {
        // SAFETY: sysconf reads a constant of the system
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(ps)
            .is_ok_and(|ps| ps > 0 && (p as usize).is_multiple_of(ps) && len.is_multiple_of(ps))
    }

    /// `(locked, no_dump)`: whether `mlock` and `MADV_DONTDUMP` took on the chunk at `p`.
    pub fn on(p: *mut u8, len: usize) -> (bool, bool) {
        if !whole_pages(p, len) {
            return (false, false);
        }
        // SAFETY: `[p, p + len)` is one live allocation (a chunk) of whole pages; neither call reads or writes its bytes
        let locked = unsafe { libc::mlock(p as *const c_void, len) } == 0;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: as above; MADV_DONTDUMP changes only the mapping's dump flag
        let no_dump = unsafe { libc::madvise(p as *mut c_void, len, libc::MADV_DONTDUMP) } == 0;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let no_dump = false;
        (locked, no_dump)
    }

    /// Undoes `on` for the chunk at `p` (already wiped).
    pub fn off(p: *mut u8, len: usize, locked: bool, no_dump: bool) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if no_dump {
            // SAFETY: as in `on`; the chunk is still allocated
            unsafe { libc::madvise(p as *mut c_void, len, libc::MADV_DODUMP) };
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = no_dump;
        if locked {
            // SAFETY: as in `on`
            unsafe { libc::munlock(p as *const c_void, len) };
        }
    }
}

/// Without feature `mlock`, or off Unix (wasm32, Windows): nothing is locked or marked.
#[cfg(not(all(feature = "mlock", unix)))]
pub mod protect {
    /// `(false, false)`: nothing taken.
    pub fn on(_: *mut u8, _: usize) -> (bool, bool) {
        (false, false)
    }
    /// Nothing to undo.
    pub fn off(_: *mut u8, _: usize, _: bool, _: bool) {}
}

/// One arena chunk: a page-aligned block that never moves, locked and marked no-dump from allocation (feature `mlock`), and at
/// release wiped first, then unmarked and unlocked.
struct Chunk {
    page: Box<Page>,
    locked: bool,
    no_dump: bool,
}

impl Chunk {
    fn new() -> Chunk {
        let mut page = Box::new(Page([0; PAGE]));
        let (locked, no_dump) = protect::on(page.0.as_mut_ptr(), PAGE);
        Chunk {
            page,
            locked,
            no_dump,
        }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.page.0.zeroize();
        #[cfg(feature = "vectors")]
        vectors::released(&self.page.0);
        protect::off(self.page.0.as_mut_ptr(), PAGE, self.locked, self.no_dump);
    }
}

/// Test-only (feature `vectors`): every chunk released on this thread, and those released with a non-zero byte. Counted per
/// thread, so a test measures only its own releases, never another test's running beside it (review B-6).
#[cfg(feature = "vectors")]
pub(crate) mod vectors {
    use std::cell::Cell;

    std::thread_local! {
        static RELEASED: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        static CLEARS: Cell<usize> = const { Cell::new(0) };
        static PAUSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
        static WAITS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    }

    pub(super) fn released(bytes: &[u8]) {
        let nonzero = usize::from(bytes.iter().any(|b| *b != 0));
        RELEASED.with(|r| r.set((r.get().0 + 1, r.get().1 + nonzero)));
    }

    pub(super) fn cleared() {
        CLEARS.with(|n| n.set(n.get() + 1));
    }

    /// How often this thread cleared its stack after a use of a secret, at a lease's end or in `lock()`.
    pub fn stack_clears() -> usize {
        CLEARS.with(Cell::get)
    }

    /// `(released, released non-zero)` on this thread.
    pub fn chunks_released() -> (usize, usize) {
        RELEASED.with(Cell::get)
    }

    /// `f` runs once, on this thread, at the next point where a leased operation holds its copy of a store secret (T21 L82).
    pub fn pause_after_copy(f: impl FnOnce() + 'static) {
        PAUSE.with(|p| *p.borrow_mut() = Some(Box::new(f)));
    }

    /// `f` runs once, on this thread, when its next `lock()` finds a lease in flight, just before it waits: a test then knows
    /// that `lock()` waits, with no clock.
    pub fn before_lock_waits(f: impl FnOnce() + 'static) {
        WAITS.with(|p| *p.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn lock_waits() {
        if let Some(f) = WAITS.with(|p| p.borrow_mut().take()) {
            f();
        }
    }

    pub(super) fn copied() {
        if let Some(f) = PAUSE.with(|p| p.borrow_mut().take()) {
            f();
        }
    }
}

/// The stack cleared after a use of a secret and at a lease's end: enough for a wallet's opening, a vault's, the KDFs and the
/// classical signers. ML-KEM, ML-DSA, FN-DSA and SLH-DSA go deeper (CLI-UAL-0010 has the figures).
const AT_USE: usize = 32 * 1024;
/// The stack `lock` clears on wasm32, whose one stack every call ran on: half of the 1 MiB Rust links it with.
const AT_LOCK: usize = 512 * 1024;
/// Left free under a clear: its own calls.
const SPARE: usize = 4 * 1024;

/// How much a clear takes with `room` bytes of stack left: less, or nothing, where it would not fit.
const fn clear_size(lock: bool, room: usize) -> usize {
    if lock && room >= AT_LOCK + SPARE {
        AT_LOCK
    } else if room >= AT_USE + SPARE {
        AT_USE
    } else {
        0
    }
}

/// The stack left. wasm32's lies first in the memory and grows down to address 0 (`rustc` links with `--stack-first`), so a local's
/// address is it. Elsewhere no safe call tells: taken as what a clear at a use needs, 36 KiB, of the 512 KiB of the smallest thread
/// we ship to (an iOS secondary one; a JVM's has about 1 MiB, Rust's own 2 MiB) and of musl's default 128 KiB. It runs where the
/// use itself just ran, never deeper, so it adds nothing to a use that went 36 KiB down.
#[inline(always)]
fn room() -> usize {
    if cfg!(target_arch = "wasm32") {
        let here = 0u8;
        std::ptr::from_ref(std::hint::black_box(&here)) as usize
    } else {
        AT_USE + SPARE
    }
}

/// Clears the stack below the caller's frame ([`clear_size`]): `zeroize_stack`, never inlined, whose writes its barrier keeps. Inlined
/// itself: a frame of its own would lie over what it has to clear.
#[inline(always)]
fn clear_stack(lock: bool) {
    match clear_size(lock, room()) {
        AT_LOCK => zeroize_stack::<AT_LOCK>(),
        AT_USE => zeroize_stack::<AT_USE>(),
        _ => {}
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    #[cfg(feature = "vectors")]
    vectors::cleared();
}

/// `f` in a frame of its own below the caller's, where [`clear_stack`] reaches it.
#[inline(never)]
pub(crate) fn below<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// `f` over a secret, then the stack it ran on cleared. The crates below pass secrets by value and leave them in their dead
/// frames (`hkdf` 0.13's `expand`: its last two blocks, the whole of a 32-byte output), which `Zeroizing` does not reach. Nor
/// does it end there: a larger value boxed over such a frame (an async call's state) takes it to the heap, where no `lock()` finds
/// it. So each use clears, not its lease's end alone: from its own depth it reaches frames the lease's end would not, and before
/// the next note of a scan can box over them. A scan's trial open builds an ML-KEM key; its clears are two.
// ponytail: best effort, as `zeroize_stack` says. Left: registers, holes in the frame the clear is called from, a frame deeper
// than `AT_USE` (on wasm32 until `lock`), a copy moved to the heap while `f` runs.
pub(crate) fn cleared<R>(f: impl FnOnce() -> R) -> R {
    let r = below(f);
    clear_stack(false);
    r
}

/// The point where a leased operation holds its copy of a store secret: the test-only pause (feature `vectors`), else nothing.
pub(crate) fn copied() {
    #[cfg(feature = "vectors")]
    vectors::copied();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Slot {
    chunk: usize,
    start: usize,
    len: usize,
}

pub(crate) struct Arena {
    chunks: Vec<Chunk>,
    used: usize,  // bytes used in the last chunk
    total: usize, // bytes written, every chunk
    #[cfg(feature = "wallet")]
    entropy: Slot,
    #[cfg(feature = "wallet")]
    seed: Slot,
    /// The `substrate-bip39` mini-secret, computed at open from the entropy and the passphrase (ua-rs-native spec §4.3).
    #[cfg(feature = "wallet")]
    mini: Slot,
    #[cfg(feature = "wallet")]
    keys: HashMap<KeyId, (Slot, Vec<u8>)>, // a derived key: its slot and its public key data
    #[cfg(feature = "wallet")]
    tested: HashSet<KeyId>, // the keys whose self-test ran in this store (a KEM key: FIPS 203 §7.3)
    #[cfg(feature = "wallet")]
    self_tests: usize, // self-tests run in this store
    /// The DEK of each label vault opened or sealed while this arena is open, and that vault as it stands (its public
    /// envelopes): what `Wallet::reseal_label_vault` re-seals under the same DEK (scaas-sdk spec §6.10). Wiped with the arena.
    #[cfg(feature = "wallet")]
    deks: HashMap<String, (Slot, Vault)>,
    /// The PRF key-encryption key retained at a passkey or platform unlock (scaas-sdk spec §6.10, owner 2026-11-18 (b)): label
    /// vaults open with it on first use. In the arena's locked pages, so `lock` and drop zero it with them.
    #[cfg(feature = "wallet")]
    prf_kek: Option<Slot>,
    /// Slots of destroyed app-core key handles, wiped, reused by a secret of the same length (scaas-sdk spec §12.2: a ratchet
    /// makes and destroys a key per message), and the app-core handles live in this arena (feature `key-handles`).
    free: Vec<Slot>,
    /// Slots dropped by [`Arena::forget_import`] and [`Handle::forget`]: wiped, never reused ([`KeyId::PaymentKemIn`] names a key
    /// by its slot), and `KeyRevoked` to a handle taken before (review A-1: an ed25519 handle would otherwise sign under the
    /// all-zero seed).
    #[cfg(feature = "wallet")]
    revoked: HashSet<Slot>,
    #[cfg(feature = "key-handles")]
    app_live: usize,
}

impl Arena {
    /// An arena with no entropy and no seed (an ephemeral key's store).
    fn empty() -> Arena {
        #[cfg(feature = "wallet")]
        let empty = Slot {
            chunk: 0,
            start: 0,
            len: 0,
        };
        Arena {
            chunks: Vec::new(),
            used: 0,
            total: 0,
            #[cfg(feature = "wallet")]
            entropy: empty,
            #[cfg(feature = "wallet")]
            seed: empty,
            #[cfg(feature = "wallet")]
            mini: empty,
            #[cfg(feature = "wallet")]
            keys: HashMap::new(),
            #[cfg(feature = "wallet")]
            tested: HashSet::new(),
            #[cfg(feature = "wallet")]
            self_tests: 0,
            #[cfg(feature = "wallet")]
            deks: HashMap::new(),
            #[cfg(feature = "wallet")]
            prf_kek: None,
            free: Vec::new(),
            #[cfg(feature = "wallet")]
            revoked: HashSet::new(),
            #[cfg(feature = "key-handles")]
            app_live: 0,
        }
    }

    #[cfg(feature = "wallet")]
    fn new(entropy: &[u8], seed: &[u8; 64], mini: &[u8; 32]) -> Result<Arena> {
        let mut a = Arena::empty();
        a.entropy = a.put(entropy)?;
        a.seed = a.put(seed)?;
        a.mini = a.put(mini)?;
        Ok(a)
    }

    fn put(&mut self, bytes: &[u8]) -> Result<Slot> {
        if bytes.len() > PAGE {
            return Err(Error::Argument);
        }
        if let Some(i) = self.free.iter().position(|f| f.len == bytes.len()) {
            let slot = self.free.swap_remove(i);
            self.get_mut(slot)?.copy_from_slice(bytes);
            return Ok(slot);
        }
        if self.chunks.is_empty() || PAGE - self.used < bytes.len() {
            self.chunks.push(Chunk::new());
            self.used = 0;
        }
        let slot = Slot {
            chunk: self.chunks.len() - 1,
            start: self.used,
            len: bytes.len(),
        };
        let dst = self
            .chunks
            .last_mut()
            .and_then(|c| c.page.0.get_mut(slot.start..slot.start + slot.len))
            .ok_or(Error::Argument)?;
        dst.copy_from_slice(bytes);
        self.used += bytes.len();
        self.total += bytes.len();
        Ok(slot)
    }

    fn get(&self, s: Slot) -> Result<&[u8]> {
        #[cfg(feature = "wallet")]
        if self.revoked.contains(&s) {
            return Err(Error::KeyRevoked);
        }
        self.chunks
            .get(s.chunk)
            .and_then(|c| c.page.0.get(s.start..s.start + s.len))
            .ok_or(Error::KeyRevoked)
    }

    fn get_mut(&mut self, s: Slot) -> Result<&mut [u8]> {
        #[cfg(feature = "wallet")]
        if self.revoked.contains(&s) {
            return Err(Error::KeyRevoked);
        }
        self.chunks
            .get_mut(s.chunk)
            .and_then(|c| c.page.0.get_mut(s.start..s.start + s.len))
            .ok_or(Error::KeyRevoked)
    }

    #[cfg(feature = "wallet")]
    pub(crate) fn entropy(&self) -> Result<&[u8]> {
        self.get(self.entropy)
    }

    #[cfg(feature = "wallet")]
    pub(crate) fn seed_bytes(&self) -> Result<&[u8]> {
        self.get(self.seed)
    }

    #[cfg(feature = "wallet")]
    pub(crate) fn mini(&self) -> Result<&[u8]> {
        self.get(self.mini)
    }

    #[cfg(feature = "wallet")]
    /// The secret of key `id`, if the arena holds it.
    pub(crate) fn secret(&self, id: KeyId) -> Option<&[u8]> {
        self.get(self.keys.get(&id)?.0).ok()
    }

    #[cfg(feature = "wallet")]
    /// Holds `dek` as the DEK of label vault `vault` (opened or sealed anew), replacing what the label held.
    // ponytail: a replaced DEK's slot stays in the arena (wiped with it at `lock`); 32 bytes per vault opened again.
    pub(crate) fn hold_dek(&mut self, dek: &[u8; 32], vault: Vault) -> Result<()> {
        let slot = self.put(dek)?;
        self.deks.insert(vault.label().to_owned(), (slot, vault));
        Ok(())
    }

    #[cfg(feature = "wallet")]
    /// Records `vault` (re-sealed under the DEK its label holds) as the label's vault; `Argument` if the label holds none.
    pub(crate) fn resealed(&mut self, vault: Vault) -> Result<()> {
        let (_, v) = self.deks.get_mut(vault.label()).ok_or(Error::Argument)?;
        *v = vault;
        Ok(())
    }

    #[cfg(feature = "wallet")]
    /// Retains `kek` as the PRF key-encryption key (replacing one retained before).
    pub(crate) fn hold_prf_kek(&mut self, kek: &[u8; 32]) -> Result<()> {
        self.prf_kek = Some(self.put(kek)?);
        Ok(())
    }

    #[cfg(feature = "wallet")]
    /// The retained PRF key-encryption key, if any.
    pub(crate) fn prf_kek(&self) -> Option<Zeroizing<[u8; 32]>> {
        Some(Zeroizing::new(
            self.get(self.prf_kek?).ok()?.try_into().ok()?,
        ))
    }

    #[cfg(feature = "wallet")]
    /// Whether label vault `label` is open in this arena (its DEK held).
    pub(crate) fn holds_label(&self, label: &str) -> bool {
        self.deks.contains_key(label)
    }

    #[cfg(feature = "wallet")]
    /// The DEK held for label vault `label` and that vault, if any.
    pub(crate) fn dek(&self, label: &str) -> Option<(Zeroizing<[u8; 32]>, Vault)> {
        let (slot, v) = self.deks.get(label)?;
        let dek: [u8; 32] = self.get(*slot).ok()?.try_into().ok()?;
        Some((Zeroizing::new(dek), v.clone()))
    }

    #[cfg(feature = "wallet")]
    /// Drops import `e` from this arena (plan W3: `Wallet::forget_import`, a key-locked key locked again, review B-1's reverse
    /// order): its secret and the DEKs of its two labels wiped and forgotten, the manifest untouched.
    // ponytail: the wiped slots are revoked and not reused (a handle taken before is `KeyRevoked`) until `lock`.
    pub(crate) fn forget_import(&mut self, e: &super::manifest::ImportEntry) {
        let n = e.network.name();
        let labels = [
            format!("native-import:{n}:{}", e.n),
            format!("{}{n}:{}", super::vault::KEY_LOCKED, e.n),
        ];
        let id = KeyId::Import(e.n);
        let mut slots: Vec<Slot> = self.keys.remove(&id).map(|k| k.0).into_iter().collect();
        slots.extend(
            labels
                .iter()
                .filter_map(|l| self.deks.remove(l))
                .map(|d| d.0),
        );
        self.tested.remove(&id);
        self.end(slots);
    }

    #[cfg(feature = "wallet")]
    /// Wipes `slots` and revokes them.
    fn end(&mut self, slots: Vec<Slot>) {
        for s in slots {
            if let Ok(b) = self.get_mut(s) {
                b.zeroize();
            }
            self.revoked.insert(s);
        }
    }

    #[cfg(feature = "wallet")]
    /// `secret` (and its public key data) as key `id`, a key not derived from the seed (an imported key).
    pub(crate) fn insert(&mut self, id: KeyId, secret: &[u8], public: Vec<u8>) -> Result<()> {
        let slot = self.put(secret)?;
        self.keys.insert(id, (slot, public));
        Ok(())
    }
}

struct Inner {
    generation: u64,
    arena: Option<Arena>,
    #[cfg(feature = "wallet")]
    manifest: Manifest,
}

pub(crate) struct SecretStore {
    inner: RwLock<Inner>,
    leases: Mutex<usize>, // leases in flight
    ended: Condvar,       // signalled when the last lease ends
}

/// A read lease of a store (T21 L82): held by an operation for the whole use of a secret it copied out of the arena. Leases
/// do not wait for each other (a lease begun while `lock` waits is let in: no lease waits for another, so nested leases
/// cannot deadlock); `lock` waits until none is in flight. A lease checks nothing itself: the store access inside it refuses
/// after `lock` (`WalletLocked`, `KeyRevoked`). `lock` on a thread that holds a lease of the same store never returns.
/// So no lease is held across caller-provided code (a `Signer`, a hook, a closure): it may call `lock` (RR2-1).
// ponytail: reader-preferring, so a stream of overlapping leases delays `lock` until a gap; a writer-preferring count if a
// wallet ever runs leased operations back to back on many threads.
pub(crate) struct Lease<'a>(&'a SecretStore);

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        // before the count falls: `lock()` may return right after
        clear_stack(false);
        let mut n = self.0.leases.lock().unwrap_or_else(PoisonError::into_inner);
        *n -= 1;
        if *n == 0 {
            self.0.ended.notify_all();
        }
    }
}

/// A secret's place in a store: what a key handle holds instead of its bytes.
pub(crate) struct Handle {
    store: Arc<SecretStore>,
    generation: u64,
    slot: Slot,
}

#[cfg(feature = "wallet")]
/// Whether `old` and `new` give every secret the arena holds outside the derivations the same entry: none left out, none
/// listed under another entry (T21 L29, L74); `new` keeps the key-lock mark of every held import `old` marks (an older
/// manifest would put the key back into the backup and the link; CLI-UPR-0024, review B-4), and every backup record and
/// kept share of `old` (MOK-0005).
fn keeps_held(a: &Arena, old: &Manifest, new: &Manifest) -> bool {
    fn same<E: PartialEq>(a: &Arena, old: &[E], new: &[E], id: impl Fn(&E) -> KeyId) -> bool {
        let held = |e: &&E| a.secret(id(e)).is_some();
        old.iter().filter(held).all(|e| new.contains(e))
            && new.iter().filter(held).all(|e| old.contains(e))
    }
    let imports = same(a, &old.imports, &new.imports, |e| KeyId::Import(e.n))
        && old
            .key_locked
            .iter()
            .filter(|e| a.secret(KeyId::Import(e.n)).is_some())
            .all(|e| new.key_locked.contains(e));
    #[cfg(feature = "pqz")]
    let imports = imports && same(a, &old.pqz_held, &new.pqz_held, |p| p.key_id());
    // a backup record or an accepted share leaves only by the person's own choice (MOK-0005)
    imports
        && old.pqz_backups.iter().all(|b| new.pqz_backups.contains(b))
        && old.pqz_shares.iter().all(|s| new.pqz_shares.contains(s))
}

#[cfg(feature = "wallet")]
/// `WalletMismatch` if `m` has a first entry and `seed` does not derive its UA; an empty manifest has nothing to compare.
fn seed_matches(seed: &[u8; 64], m: &Manifest) -> Result<()> {
    match m.entries.first() {
        Some(e) if entry_ua(seed, e)? != e.ua => Err(Error::WalletMismatch),
        _ => Ok(()),
    }
}

impl SecretStore {
    #[cfg(feature = "wallet")]
    pub(crate) fn new() -> Arc<SecretStore> {
        Self::of(Inner {
            generation: 0,
            arena: None,
            manifest: Manifest::default(),
        })
    }

    fn of(inner: Inner) -> Arc<SecretStore> {
        Arc::new(SecretStore {
            inner: RwLock::new(inner),
            leases: Mutex::new(0),
            ended: Condvar::new(),
        })
    }

    /// A read lease of this store (taken before any of its guards, never while one is held).
    pub(crate) fn lease(&self) -> Lease<'_> {
        *self.leases.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        Lease(self)
    }

    // a panic under the lock cannot leave a half-written arena that a reader would trust: every write path below either
    // completes or returns before it touches the arena, so a poisoned lock is taken as it is
    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }
    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(feature = "wallet")]
    /// The arena from the entropy and its seed, at the current generation; `Argument` while one is open (a second arena would
    /// move the slots of live handles); `WalletMismatch` if the manifest kept by `lock()` has a first entry and `seed` does not
    /// derive its UA (another wallet's seed), checked under the same write lock before the arena is built. An empty manifest
    /// (a new wallet, or one locked before any UA key was derived) has nothing to compare: any seed opens it.
    pub(crate) fn open(&self, entropy: &[u8], seed: &[u8; 64], mini: &[u8; 32]) -> Result<()> {
        let mut g = self.write();
        if g.arena.is_some() {
            return Err(Error::Argument);
        }
        seed_matches(seed, &g.manifest)?;
        g.arena = Some(Arena::new(entropy, seed, mini)?);
        Ok(())
    }

    #[cfg(feature = "wallet")]
    /// Replaces the manifest (a `manifest` vault opened). While unlocked, under the write lock and before it moves:
    /// `WalletMismatch` if the open seed does not derive the UA of `m`'s first entry (as [`SecretStore::open`]), or if the
    /// entries of the secrets the arena holds outside the derivations (imports, rebuilt PQZ keys) differ between `m` and the
    /// current manifest, in either direction: `m` lists a held key under another entry (CLI-SGN-0011: the held key keeps its
    /// network), or leaves a held key out (it would drop out of every later backup; T21 L74), or drops a held import's
    /// key-lock mark (CLI-UPR-0024). Locked, `m` is kept and
    /// [`SecretStore::open`] checks it at the next unlock.
    pub(crate) fn set_manifest(&self, m: Manifest) -> Result<()> {
        let mut g = self.write();
        if let Some(a) = &g.arena {
            seed_matches(
                &Zeroizing::new(a.get(a.seed)?.try_into().map_err(|_| Error::Argument)?),
                &m,
            )?;
            if !keeps_held(a, &g.manifest, &m) {
                return Err(Error::WalletMismatch);
            }
        }
        // review B-1's reverse order (plan W3): a held import `m` newly marks key-locked was opened from its plain vault; it
        // opens again only by its own passphrase, so it is dropped here
        let marked: Vec<_> = m
            .key_locked
            .iter()
            .filter(|e| !g.manifest.key_locked.contains(e))
            .copied()
            .collect();
        if let Some(a) = g.arena.as_mut() {
            marked.iter().for_each(|e| a.forget_import(e));
        }
        g.manifest = m;
        Ok(())
    }

    /// Waits for every lease in flight, then for every operation under the guard (the write lock), wipes the arena, raises
    /// the generation. The lease count stays held until the wipe, so no lease begins in between.
    pub(crate) fn lock(&self) {
        let n = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(feature = "vectors")]
        if *n > 0 {
            vectors::lock_waits();
        }
        let _n = self
            .ended
            .wait_while(n, |n| *n > 0)
            .unwrap_or_else(PoisonError::into_inner);
        let mut g = self.write();
        g.arena = None;
        g.generation += 1;
        clear_stack(true);
    }

    #[cfg(feature = "wallet")]
    /// The handle of key `id`: its slot if the store has it, else `derive(seed)` → (secret, public key data), the secret
    /// copied into the arena. `WalletLocked` while locked. Derivation runs under the write lock.
    // ponytail: one write lock per derivation (an SLH-DSA keygen blocks signing for its milliseconds); a per-key lock if
    // that shows up in T17's numbers.
    pub(crate) fn key(
        self: &Arc<Self>,
        id: KeyId,
        derive: impl FnOnce(&[u8; 64]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    ) -> Result<(Handle, Vec<u8>)> {
        let mut g = self.write();
        let generation = g.generation;
        let arena = g.arena.as_mut().ok_or(Error::WalletLocked)?;
        self.key_in(arena, generation, id, derive)
    }

    #[cfg(feature = "wallet")]
    /// [`SecretStore::key`] with `derive` over the `substrate-bip39` mini-secret in place of the seed (a Polkadot key).
    pub(crate) fn key_from_mini(
        self: &Arc<Self>,
        id: KeyId,
        derive: impl FnOnce(&[u8; 32]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    ) -> Result<(Handle, Vec<u8>)> {
        let mut g = self.write();
        let generation = g.generation;
        let arena = g.arena.as_mut().ok_or(Error::WalletLocked)?;
        cleared(|| {
            let mini: Zeroizing<[u8; 32]> =
                Zeroizing::new(arena.mini()?.try_into().map_err(|_| Error::Argument)?);
            self.key_in(arena, generation, id, |_| derive(&mini))
        })
    }

    #[cfg(feature = "wallet")]
    fn key_in(
        self: &Arc<Self>,
        arena: &mut Arena,
        generation: u64,
        id: KeyId,
        derive: impl FnOnce(&[u8; 64]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    ) -> Result<(Handle, Vec<u8>)> {
        let (slot, public) = match arena.keys.get(&id) {
            Some((slot, public)) => (*slot, public.clone()),
            None => {
                let (secret, public) = cleared(|| {
                    let seed: Zeroizing<[u8; 64]> = Zeroizing::new(
                        arena
                            .get(arena.seed)?
                            .try_into()
                            .map_err(|_| Error::Argument)?,
                    );
                    derive(&seed)
                })?;
                let slot = arena.put(&secret)?;
                arena.keys.insert(id, (slot, public.clone()));
                (slot, public)
            }
        };
        Ok((
            Handle {
                store: self.clone(),
                generation,
                slot,
            },
            public,
        ))
    }

    #[cfg(feature = "wallet")]
    /// A one-use secret put into the open arena at the store's generation (a FROST session's nonces, spec §8.2), under the
    /// write lock: its handle, revoked by `lock()` as every other. `WalletLocked` while locked.
    pub(crate) fn put(self: &Arc<Self>, bytes: &[u8]) -> Result<Handle> {
        let mut g = self.write();
        let generation = g.generation;
        let slot = g.arena.as_mut().ok_or(Error::WalletLocked)?.put(bytes)?;
        Ok(Handle {
            store: self.clone(),
            generation,
            slot,
        })
    }

    /// An app-core key handle's secret put into the open arena (scaas-sdk spec §12.2, feature `key-handles`): `AppArenaFull` when
    /// `max` handles are live, `WalletLocked` while locked.
    #[cfg(feature = "key-handles")]
    pub(crate) fn put_app(self: &Arc<Self>, bytes: &[u8], max: usize) -> Result<Handle> {
        let mut g = self.write();
        let generation = g.generation;
        let a = g.arena.as_mut().ok_or(Error::WalletLocked)?;
        if a.app_live >= max {
            return Err(Error::AppArenaFull);
        }
        let slot = a.put(bytes)?;
        a.app_live += 1;
        Ok(Handle {
            store: self.clone(),
            generation,
            slot,
        })
    }

    /// A store of its own with an open, empty arena (no entropy, no seed): the profile arena (user-profiles spec §7.1).
    #[cfg(feature = "key-handles")]
    pub(crate) fn empty_open() -> Arc<SecretStore> {
        Self::of(Inner {
            generation: 0,
            arena: Some(Arena::empty()),
            #[cfg(feature = "wallet")]
            manifest: Manifest::default(),
        })
    }

    #[cfg(feature = "wallet")]
    /// A store of its own holding only `secret` (an ephemeral KEM key, spec §8.2), and the secret's handle.
    pub(crate) fn single(secret: &[u8]) -> Result<Handle> {
        let mut arena = Arena::empty();
        let slot = arena.put(secret)?;
        let inner = Inner {
            generation: 0,
            arena: Some(arena),
            manifest: Manifest::default(),
        };
        Ok(Handle {
            store: Self::of(inner),
            generation: 0,
            slot,
        })
    }

    /// `f` over the open arena under the read guard; `WalletLocked` while locked.
    pub(crate) fn with_arena<R>(&self, f: impl FnOnce(&Arena) -> Result<R>) -> Result<R> {
        let g = self.read();
        let a = g.arena.as_ref().ok_or(Error::WalletLocked)?;
        cleared(|| f(a))
    }

    /// Whether the open arena holds a BIP-39 seed (a store of an ephemeral or profile arena holds none); `WalletLocked`
    /// while locked.
    #[cfg(any(feature = "zether", feature = "pqz"))]
    pub(crate) fn has_seed(&self) -> Result<bool> {
        self.with_arena(|a| Ok(a.seed.len == 64))
    }

    #[cfg(feature = "wallet")]
    /// `f` over the seed under the read guard (a derivation that stores nothing: discovery); `WalletLocked` while locked.
    pub(crate) fn with_seed<R>(&self, f: impl FnOnce(&[u8; 64]) -> Result<R>) -> Result<R> {
        self.with_arena(|a| {
            f(&Zeroizing::new(
                a.get(a.seed)?.try_into().map_err(|_| Error::Argument)?,
            ))
        })
    }

    #[cfg(feature = "wallet")]
    /// `f` over the open arena and the manifest under the write lock; `WalletLocked` while locked.
    pub(crate) fn with_all<R>(
        &self,
        f: impl FnOnce(&mut Arena, &mut Manifest) -> Result<R>,
    ) -> Result<R> {
        let mut g = self.write();
        let Inner {
            arena, manifest, ..
        } = &mut *g;
        let arena = arena.as_mut().ok_or(Error::WalletLocked)?;
        cleared(|| f(arena, manifest))
    }

    /// The open arena's protection; all zero while locked.
    pub(crate) fn memory_protection(&self) -> MemoryProtection {
        self.read()
            .arena
            .as_ref()
            .map_or_else(MemoryProtection::default, |a| MemoryProtection {
                chunks: a.chunks.len(),
                locked: a.chunks.iter().filter(|c| c.locked).count(),
                no_dump: a.chunks.iter().filter(|c| c.no_dump).count(),
            })
    }

    #[cfg(feature = "wallet")]
    /// The manifest (public; kept by `lock`).
    pub(crate) fn manifest(&self) -> Manifest {
        self.read().manifest.clone()
    }

    #[cfg(feature = "wallet")]
    /// `f` over the manifest under the write lock, locked or not.
    pub(crate) fn note(&self, f: impl FnOnce(&mut Manifest)) {
        f(&mut self.write().manifest);
    }

    #[cfg(feature = "vectors")]
    pub(crate) fn seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        self.with_arena(|a| {
            Ok(Zeroizing::new(
                a.get(a.seed)?.try_into().map_err(|_| Error::Argument)?,
            ))
        })
    }

    #[cfg(feature = "vectors")]
    pub(crate) fn used(&self) -> Result<usize> {
        self.with_arena(|a| Ok(a.total))
    }

    /// Whether `bytes` stand somewhere in the open arena.
    #[cfg(feature = "vectors")]
    pub(crate) fn stands(&self, bytes: &[u8]) -> Result<bool> {
        self.with_arena(|a| {
            let stands = |c: &Chunk| c.page.0.windows(bytes.len()).any(|w| w == bytes);
            Ok(a.chunks.iter().any(stands))
        })
    }

    #[cfg(feature = "vectors")]
    pub(crate) fn self_tests(&self) -> Result<usize> {
        self.with_arena(|a| Ok(a.self_tests))
    }
}

impl Handle {
    /// A second handle of the same secret (a session keeps its key's), for the crate only: handles are not `Clone`.
    pub(crate) fn dup(&self) -> Handle {
        Handle {
            store: self.store.clone(),
            generation: self.generation,
            slot: self.slot,
        }
    }

    /// This handle's store: a call that derives from the store's own seed (a pool address from a signing key's wallet,
    /// ZAP-0087's comparison of a published request's address).
    #[cfg(any(feature = "zether", feature = "pqz"))]
    pub(crate) fn store(&self) -> &Arc<SecretStore> {
        &self.store
    }

    /// Whether this handle is of store `s` (a backup's sender key of the wallet that seals).
    pub(crate) fn of_store(&self, s: &Arc<SecretStore>) -> bool {
        Arc::ptr_eq(&self.store, s)
    }

    #[cfg(feature = "wallet")]
    /// This handle's store as an identity only ([`super::signer::StoreId`]).
    pub(crate) fn store_id(&self) -> super::signer::StoreId {
        super::signer::StoreId(Arc::as_ptr(&self.store) as usize)
    }

    /// A read lease of this handle's store ([`Lease`]).
    pub(crate) fn lease(&self) -> Lease<'_> {
        self.store.lease()
    }

    /// The slot this handle names: a derived key's origin within its store (pqz-pool L3 Task 3).
    #[cfg(feature = "pqz")]
    pub(crate) fn origin(&self) -> Slot {
        self.slot
    }

    #[cfg(feature = "wallet")]
    /// `f` over this handle's store's manifest (a KEM key written at its first use).
    pub(crate) fn note(&self, f: impl FnOnce(&mut Manifest)) {
        self.store.note(f);
    }

    /// Locks this handle's store (wipes it, revokes every handle of it): an ephemeral key's own store only.
    pub(crate) fn revoke_store(&self) {
        self.store.lock();
    }

    #[cfg(feature = "wallet")]
    /// The handle of key `id` derived from this handle's own store's seed, as [`SecretStore::key`]: `KeyRevoked` once the
    /// store's generation moved (a KEM key of a UA key, spec §6.1: no other wallet can be named).
    pub(crate) fn derive(
        &self,
        id: KeyId,
        derive: impl FnOnce(&[u8; 64]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    ) -> Result<(Handle, Vec<u8>)> {
        let mut g = self.store.write();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        let arena = g.arena.as_mut().ok_or(Error::KeyRevoked)?;
        self.store.key_in(arena, self.generation, id, derive)
    }

    #[cfg(any(feature = "zether", feature = "pqz"))]
    /// Whether this handle's own store holds key `id`, nothing derived (review A-6): `KeyRevoked` once the store's
    /// generation moved.
    pub(crate) fn holds(&self, id: KeyId) -> Result<bool> {
        let g = self.store.read();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        Ok(g.arena
            .as_ref()
            .ok_or(Error::KeyRevoked)?
            .keys
            .contains_key(&id))
    }

    #[cfg(any(feature = "zether", feature = "pqz"))]
    /// `f` over this handle's own store's seed under the read guard, storing nothing (a pool view key's payment KEM root,
    /// zether-pool L3 Task 14; the PQZ pool's whole view key for its export): `KeyRevoked` once the store's generation moved.
    pub(crate) fn with_store_seed<R>(&self, f: impl FnOnce(&[u8; 64]) -> Result<R>) -> Result<R> {
        let g = self.store.read();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        let a = g.arena.as_ref().ok_or(Error::KeyRevoked)?;
        cleared(|| {
            f(&Zeroizing::new(
                a.get(a.seed)?.try_into().map_err(|_| Error::Argument)?,
            ))
        })
    }

    #[cfg(feature = "pqz")]
    /// Ends the secret this handle alone names (an imported view key's): its bytes and those of the payment KEM keys made from it
    /// ([`KeyId::PaymentKemIn`]) wiped, every slot of them `KeyRevoked`. Nothing once the store's generation moved (the arena was
    /// wiped with it). Takes the write guard and no lease, so a drop beside a lease in flight, or a `lock()` that waits for one,
    /// waits for neither; never inside a closure that runs under a guard of this store.
    // ponytail: the wiped slots stay unused until `lock` (some 0.5 KB an import); reuse would need `PaymentKemIn` keyed otherwise.
    pub(crate) fn forget(&self) {
        let mut g = self.store.write();
        if g.generation != self.generation {
            return;
        }
        if let Some(a) = g.arena.as_mut() {
            let from = |id: &&KeyId| matches!(id, KeyId::PaymentKemIn(s, ..) if *s == self.slot);
            let ids: Vec<KeyId> = a.keys.keys().filter(from).copied().collect();
            let mut slots = vec![self.slot];
            for id in ids {
                slots.extend(a.keys.remove(&id).map(|k| k.0));
                a.tested.remove(&id);
            }
            a.end(slots);
        }
    }

    #[cfg(feature = "wallet")]
    /// `test` over the secret once per store for key `id`, under the write lock; the record is the store's (wiped with its
    /// arena). A failed test records nothing and is returned.
    pub(crate) fn self_test(
        &self,
        id: KeyId,
        test: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut g = self.store.write();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        let arena = g.arena.as_mut().ok_or(Error::KeyRevoked)?;
        if !arena.tested.contains(&id) {
            cleared(|| test(arena.get(self.slot)?))?;
            arena.tested.insert(id);
            arena.self_tests += 1;
        }
        Ok(())
    }

    /// A one-use secret (a group session's secret nonce, spec §8.2) put into this handle's store, under the write lock:
    /// `KeyRevoked` once the generation moved.
    // ponytail: a taken slot is wiped, not reused; the arena grows by one nonce per session until `lock()`.
    pub(crate) fn put(&self, bytes: &[u8]) -> Result<Handle> {
        let mut g = self.store.write();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        let slot = g.arena.as_mut().ok_or(Error::KeyRevoked)?.put(bytes)?;
        Ok(Handle {
            store: self.store.clone(),
            generation: self.generation,
            slot,
        })
    }

    /// Wipes an app-core key handle's secret and frees its slot for reuse (feature `key-handles`); nothing once the store's
    /// generation moved (the arena was wiped with it).
    #[cfg(feature = "key-handles")]
    pub(crate) fn free_app(&self) {
        let mut g = self.store.write();
        if g.generation != self.generation {
            return;
        }
        if let Some(a) = g.arena.as_mut() {
            if let Ok(s) = a.get_mut(self.slot) {
                s.zeroize();
                a.free.push(self.slot);
                a.app_live = a.app_live.saturating_sub(1);
            }
        }
    }

    /// Whether two handles name the same store.
    #[cfg(feature = "key-handles")]
    pub(crate) fn same_store(&self, store: &Arc<SecretStore>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }

    /// The secret's bytes, wiped in the arena as they are read (under the write lock): a one-use secret's only read.
    pub(crate) fn take(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.take_with(|s| Zeroizing::new(s.to_vec()))
    }

    /// `f` over the secret's bytes, wiped in the arena as they are read (under the write lock), with a read lease held until
    /// `f` returns: a one-use secret's whole use, so `lock()` waits for it while other signers run (spec §8.2, T21 L73, L82).
    /// `f` may read this store; it must not `lock()` it.
    pub(crate) fn take_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        let _lease = self.lease();
        let out = {
            let mut g = self.store.write();
            if g.generation != self.generation {
                return Err(Error::KeyRevoked);
            }
            let s = g
                .arena
                .as_mut()
                .ok_or(Error::KeyRevoked)?
                .get_mut(self.slot)?;
            let out = Zeroizing::new(s.to_vec());
            s.zeroize();
            out
        };
        copied();
        Ok(below(|| f(&out))) // the lease's end clears
    }

    /// `f` over the secret's bytes, under the store's read guard: `KeyRevoked` once the store's generation moved.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        let g = self.store.read();
        if g.generation != self.generation {
            return Err(Error::KeyRevoked);
        }
        let s = g.arena.as_ref().ok_or(Error::KeyRevoked)?.get(self.slot)?;
        Ok(cleared(|| f(s)))
    }

    /// Whether the bytes [`Handle::with`] gives lie inside one of the arena's chunks and outside `owner` (the handle's own
    /// allocation, address and size).
    #[cfg(feature = "vectors")]
    pub(crate) fn in_arena(&self, owner: (usize, usize)) -> Result<bool> {
        let p = self.with(|s| s.as_ptr() as usize)?;
        let g = self.store.read();
        let a = g.arena.as_ref().ok_or(Error::KeyRevoked)?;
        let in_chunk = a
            .chunks
            .iter()
            .any(|c| (c.page.0.as_ptr() as usize..c.page.0.as_ptr() as usize + PAGE).contains(&p));
        Ok(in_chunk && !(owner.0..owner.0 + owner.1).contains(&p))
    }
}

#[cfg(all(test, feature = "pqz"))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn open() -> Arc<SecretStore> {
        let s = SecretStore::new();
        s.open(&[1; 16], &[2; 64], &[3; 32]).unwrap();
        s
    }
    /// The bytes at the slot of `h`, whatever its state.
    fn at(h: &Handle) -> Vec<u8> {
        let g = h.store.read();
        let c = &g.arena.as_ref().unwrap().chunks[h.slot.chunk];
        c.page.0[h.slot.start..h.slot.start + h.slot.len].to_vec()
    }

    #[test]
    fn a_forgotten_secret_is_zero_dead_and_its_slot_unused() {
        let s = open();
        let (h, other) = (s.put(&[7; 448]).unwrap(), s.put(&[9; 448]).unwrap());
        // two KEM keys made from it, one made from the other
        let kem = |h: &Handle, v: u64| {
            let id = KeyId::PaymentKemIn(h.origin(), 2, v);
            h.derive(id, |_| Ok((Zeroizing::new(vec![v as u8; 96]), vec![])))
                .unwrap()
                .0
        };
        let (one, two, theirs) = (kem(&h, 1), kem(&h, 2), kem(&other, 3));
        let before = h.dup();
        assert_eq!((at(&h), at(&one)), (vec![7; 448], vec![1; 96]));
        h.forget();
        for (x, n) in [(&before, 448), (&one, 96), (&two, 96)] {
            assert_eq!(at(x), vec![0; n], "wiped");
            assert!(matches!(x.with(<[u8]>::len), Err(Error::KeyRevoked)));
        }
        // the controls: another handle's secret and key are as they were
        assert_eq!(other.with(<[u8]>::to_vec).unwrap(), vec![9; 448]);
        assert_eq!(theirs.with(<[u8]>::to_vec).unwrap(), vec![3; 96]);
        // a slot used again would give the next import this one's KEM keys
        assert_ne!(s.put(&[8; 448]).unwrap().origin(), h.origin());
        h.forget(); // twice changes nothing
        s.lock();
        h.forget(); // nor after the lock, which the next generation's secret at this place shows
        s.open(&[1; 16], &[2; 64], &[3; 32]).unwrap();
        let next = s.put(&[5; 448]).unwrap();
        assert_eq!(next.origin(), h.origin(), "the same place");
        h.forget();
        assert_eq!(next.with(<[u8]>::to_vec).unwrap(), vec![5; 448]);
    }

    #[test]
    fn a_clear_that_would_not_fit_takes_less() {
        let k = 1024;
        for (lock, room, takes) in [
            (true, 1024 * k, 512 * k),
            (true, 516 * k, 512 * k),
            (true, 516 * k - 1, 32 * k),
            (false, 1024 * k, 32 * k),
            (false, 36 * k, 32 * k),
            (false, 36 * k - 1, 0),
            (true, 36 * k - 1, 0),
            (true, 0, 0),
        ] {
            assert_eq!(clear_size(lock, room), takes, "{lock} {room}");
        }
        assert_eq!(clear_size(true, room()), AT_USE, "off wasm32");
    }

    #[cfg(target_os = "linux")]
    const MARK: u8 = 0xa7;

    /// Leaves a dead frame of 24 KiB, all but its top 4 KiB [`MARK`]: a clear starts below its caller's frame, whose holes it leaves.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn leave() -> Result<()> {
        let mut b = [0u8; 24 * 1024];
        b[..20 * 1024].fill(MARK);
        std::hint::black_box(&b);
        Ok(())
    }

    /// `test` on a thread of 128 KiB (musl's default, the smallest), given how many marks lie in the 64 KiB below it: the dead stack as
    /// the kernel sees it. It means something in a release build alone, where the compiler may drop a write nothing reads.
    #[cfg(target_os = "linux")]
    fn on_a_small_stack(test: impl FnOnce(&mut dyn FnMut() -> usize) + Send + 'static) {
        use std::os::unix::fs::FileExt;
        let test = move || {
            let mem = std::fs::File::open("/proc/self/mem").unwrap();
            let mut below = vec![0u8; 64 * 1024];
            test(&mut || {
                let here = 0u8;
                let here = std::ptr::from_ref(std::hint::black_box(&here)) as usize;
                mem.read_exact_at(&mut below, (here - (64 * 1024)) as u64)
                    .unwrap();
                // byte by byte: a copy of the pattern here would be a mark of its own
                let mark = |w: &&[u8]| w.iter().all(|b| *b == MARK);
                below.windows(16).filter(mark).count()
            });
        };
        let small = std::thread::Builder::new().stack_size(128 * 1024);
        small.spawn(test).unwrap().join().unwrap();
    }

    /// Each place clears by itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_dead_stack_is_cleared_at_a_use_a_leases_end_and_lock() {
        on_a_small_stack(|left| {
            let s = open();
            let h = s.put(&[7; 448]).unwrap();
            let id = KeyId::PaymentKemIn;
            leave().unwrap();
            assert!(left() > 16 * 1024, "the control: a dead frame is seen");
            let made = || {
                leave()?;
                Ok((Zeroizing::new(vec![1; 32]), vec![]))
            };
            let uses: [(&str, &dyn Fn() -> Result<()>); 9] = [
                ("with", &|| h.with(|_| leave())?),
                ("with_store_seed", &|| h.with_store_seed(|_| leave())),
                ("with_arena", &|| s.with_arena(|_| leave())),
                ("with_all", &|| s.with_all(|_, _| leave())),
                ("derive", &|| {
                    h.derive(id(h.slot, 2, 1), |_| made()).map(drop)
                }),
                ("key", &|| s.key(id(h.slot, 2, 2), |_| made()).map(drop)),
                ("key_from_mini", &|| {
                    s.key_from_mini(id(h.slot, 2, 3), |_| made()).map(drop)
                }),
                ("self_test", &|| h.self_test(id(h.slot, 2, 1), |_| leave())),
                ("take_with", &|| h.take_with(|_| leave())?),
            ];
            for (name, of) in uses {
                of().unwrap();
                assert_eq!(left(), 0, "after a use: {name}");
            }
            let lease = s.lease();
            leave().unwrap();
            assert!(left() > 16 * 1024, "the control: under a lease");
            drop(lease);
            assert_eq!(left(), 0, "after a lease");
            leave().unwrap();
            assert!(left() > 16 * 1024, "the control: before lock");
            s.lock();
            assert_eq!(left(), 0, "after lock");
        });
    }

    /// Every way into a wallet clears what it ran on, refused or not: the words, the entropy, the backup screens, the vault under a
    /// wrong passphrase, a link's payload.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_dead_stack_is_cleared_after_each_way_into_a_wallet() {
        use super::super::{manifest::install_link, PrfEnvelope, Unlock, Vault, Wallet};
        const ID: &str = "3f2b8c1e-5a4d-4e6f-8a9b-0c1d2e3f4a5b";
        const PASS: &str = "a test passphrase of no value";
        const WORDS: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        on_a_small_stack(|left| {
            let (w, mut backup) = Wallet::generate().unwrap();
            let prf = PrfEnvelope {
                output: &[1; 32],
                credential_id: "c",
                salt: &[2; 32],
            };
            let seal = || Vault::seal(ID, "seed", &[1; 16], PASS, Some(&prf));
            let v = seal().unwrap();
            let wrong = Unlock::VaultPassphrase("another passphrase");
            let refused = |r: Result<()>, e: Error| assert_eq!(r.err(), Some(e));
            let ways: [(&str, &dyn Fn()); 12] = [
                ("words", &|| drop(Wallet::from_mnemonic(WORDS, "").unwrap())),
                ("refused words", &|| {
                    let r = Wallet::from_mnemonic("legal winner thank", "");
                    refused(r.map(drop), Error::Argument)
                }),
                ("refused entropy", &|| {
                    refused(
                        Wallet::from_entropy(&[1; 15], "").map(drop),
                        Error::Argument,
                    )
                }),
                ("an open wallet unlocked", &|| {
                    refused(w.unlock_entropy(&[1; 16], ""), Error::Argument)
                }),
                ("seal", &|| drop(seal().unwrap())),
                ("a wrong passphrase", &|| {
                    refused(v.open(wrong).map(drop), Error::VaultOpen)
                }),
                ("open", &|| {
                    drop(v.open(Unlock::VaultPassphrase(PASS)).unwrap())
                }),
                ("a wrong kept key", &|| {
                    refused(v.open_dek_prf_kek(&[9; 32]).map(drop), Error::VaultOpen)
                }),
                ("rewrap", &|| {
                    let r = v.rewrap_pin("another passphrase", PASS);
                    refused(r.map(drop), Error::VaultOpen)
                }),
                ("enable the PRF", &|| {
                    let r = v.enable_prf("another passphrase", &prf);
                    refused(r.map(drop), Error::VaultOpen)
                }),
                ("reseal", &|| {
                    refused(v.reseal_data(wrong, &[1; 16]).map(drop), Error::VaultOpen)
                }),
                ("a link's payload", &|| {
                    let r = install_link(b"{}", &[0; 32], "");
                    refused(r.map(drop), Error::Argument)
                }),
            ];
            for (name, way) in ways {
                leave().unwrap();
                assert!(left() > 16 * 1024, "the control: {name}");
                way();
                assert_eq!(left(), 0, "after {name}");
            }
            // the backup screens, in their order
            leave().unwrap();
            drop(backup.reveal().unwrap());
            assert_eq!(left(), 0, "after the words shown");
            leave().unwrap();
            backup.challenge().unwrap();
            assert_eq!(left(), 0, "after the words asked");
            leave().unwrap();
            assert!(!backup.verify(&["no", "no", "no"]).unwrap());
            assert_eq!(left(), 0, "after the words answered");
        });
    }

    /// `forget` and `lock()` started together, many times: both return, whichever is first, and beside a lease of this thread.
    #[test]
    fn forget_and_lock_wait_for_neither() {
        for _ in 0..200 {
            let s = open();
            let h = s.put(&[7; 448]).unwrap();
            let lease = s.lease();
            let start = std::sync::Barrier::new(3);
            std::thread::scope(|t| {
                t.spawn(|| {
                    start.wait();
                    s.lock();
                });
                let dropped = t.spawn(|| {
                    start.wait();
                    h.forget();
                });
                start.wait();
                // the lease is still held here: a `forget` that waited for it would never join
                dropped.join().unwrap();
                drop(lease);
            });
            assert!(matches!(h.with(<[u8]>::len), Err(Error::KeyRevoked)));
        }
    }
}
