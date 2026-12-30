// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool verifier's cached circuits (the pool circuit cache, owner 2026-12-07): per variant (relation, flags, matrix) the terms of its
//! circuit's linear constraints and ring forms ([`CachedCircuit`]), so a verify runs only the constants-only pass of its statement
//! and combines over them, never building its circuit from a zero witness. One interface, [`shape`], and one provider
//! per build, chosen by a compile-time feature (never a runtime flag; at most one, on native and wasm32 alike):
//!
//! | feature | provider | shapes held |
//! |---|---|---|
//! | no feature, or `circuit-cache-preload` | **preload**: all (two matrices of the 31 pool variants, op 17's and those of ops 20 to 22) built once by [`init`] (the node precompile's and a verifier service's load) | all |
//! | `circuit-cache-on-demand` | **on-demand**: a variant's shape built and cached at its first use | the variants used |
//! | `circuit-cache-file` | **file**: all loaded by [`load`] from the bytes of [`serialise`], their keccak256 pinned per set ([`FILE_DIGEST`]) | all |
//! | `circuit-cache-off` | **off**: no shape; every verify builds its circuit (the reference path) | none |
//!
//! Errors are [`CircuitCacheError`], each named; a provider never answers with another variant's shape or a shape of another
//! `ell` (a file of another digest, length or `ell` is refused, never used in part). Under preload and file a pool
//! verify before [`init`] / [`load`] has no shape ([`CircuitCacheError::NotBuilt`]): pqz-ffi refuses it (`NodeFault`); under on-demand the
//! first verify of a variant also builds its shape (its cost, so on-demand is for clients, never for a priced precompile).
//! UNAUDITED.

use super::cs::{intern, interned, CachedCircuit, Form, B};
use super::hash::PoolMatrix;
use super::rel::{build_factored, scales_mut, zero_stmt, SCALES};
use crate::fq::Fq;
use pqz_stmt::pool::{variants, Flags, PoolName};

#[cfg(any(
    all(
        feature = "circuit-cache-preload",
        any(
            feature = "circuit-cache-on-demand",
            feature = "circuit-cache-file",
            feature = "circuit-cache-off"
        )
    ),
    all(
        feature = "circuit-cache-on-demand",
        any(feature = "circuit-cache-file", feature = "circuit-cache-off")
    ),
    all(feature = "circuit-cache-file", feature = "circuit-cache-off")
))]
compile_error!("pqzh-ligero: at most one of circuit-cache-preload, circuit-cache-on-demand, circuit-cache-file, circuit-cache-off");

/// the provider of this build
pub const MODE: &str = if cfg!(feature = "circuit-cache-on-demand") {
    "on-demand"
} else if cfg!(feature = "circuit-cache-file") {
    "file"
} else if cfg!(feature = "circuit-cache-off") {
    "off"
} else {
    "preload"
};

/// Why a cached circuit is not there
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitCacheError {
    /// preload / file: [`init`] / [`load`] has not run (or failed) in this process
    NotBuilt,
    /// the shapes' memory could not be reserved
    Reserve,
    /// a shape could not be built (a panic, or a variant of a set with a pool without a circuit)
    Build,
    /// the shapes were made at another `ell` than the verifier's
    Ell,
    /// file: this set has no pinned digest ([`FILE_DIGEST`])
    FileUnpinned,
    /// file: the bytes end before their declared contents, or run past them
    FileLength,
    /// file: the bytes are not of the format (magic, counts, a slot or a value out of range)
    FileFormat,
    /// file: the keccak256 of the bytes is not this set's pinned digest
    FileDigest,
    /// this build's provider has no such entry point (e.g. [`load`] under preload)
    Mode,
}

/// The variant's cached circuit at `ell`: `Ok(None)` under off (the caller builds its circuit), `Err` when the provider
/// has no shape ([`CircuitCacheError`])
pub fn shape(
    n: PoolName,
    f: Flags,
    m: PoolMatrix,
    ell: usize,
) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
    let i = variants()
        .position(|x| x == (n, f))
        .ok_or(CircuitCacheError::Build)?;
    let j = (m == PoolMatrix::P2) as usize;
    provider::shape(i, j, (n, f, m), ell)
}

/// preload: builds every variant's shape at `ell` once per process; the resident bytes. On-demand and off: nothing to build
/// (`Ok(0)`); file: [`CircuitCacheError::Mode`] (use [`load`])
pub fn init(ell: usize) -> Result<usize, CircuitCacheError> {
    provider::init(ell)
}

/// file: the shapes from the bytes of [`serialise`] (the set's generator output), after their digest, length and
/// `ell`; the resident bytes. Other providers: [`CircuitCacheError::Mode`]
#[cfg_attr(
    all(feature = "circuit-cache-file", not(feature = "test-hooks")),
    doc = "A production file-mode build exports no load against a caller's pin (re-review X-6):",
    doc = "```compile_fail,E0425",
    doc = "let _ = pqzh_ligero::pool::circuit_cache::load_pinned;",
    doc = "```"
)]
pub fn load(bytes: &[u8], ell: usize) -> Result<usize, CircuitCacheError> {
    provider::load(bytes, ell)
}

/// the provider can answer every variant now (preload, file: built or loaded at `ell`; on-demand, off: always)
pub fn ready(ell: usize) -> bool {
    provider::ready(ell)
}

/// the cached circuit of the variant `(n, f)` over `m`: its zero statement's build and the build with each word that
/// scales a form 1 ([`CachedCircuit::new`])
pub fn build_shape(n: PoolName, f: Flags, m: PoolMatrix, ell: usize) -> Option<CachedCircuit> {
    let mut z = zero_stmt(n, f, m);
    let base = build_factored(&z, ell)?;
    let unit: Option<Vec<B>> = (0..scales_mut(&mut z).len())
        .map(|i| {
            let mut s = zero_stmt(n, f, m);
            *scales_mut(&mut s).swap_remove(i) = 1;
            build_factored(&s, ell)
        })
        .collect();
    CachedCircuit::new(&base, &unit?)
}

/// every variant's shape at `ell`, `variants()`' order, MDS then P2; a panic or a missing shape at a set with a pool is
/// [`CircuitCacheError::Build`]
pub fn build_all(ell: usize) -> Result<Vec<[Option<CachedCircuit>; 2]>, CircuitCacheError> {
    let all: Vec<[Option<CachedCircuit>; 2]> = std::panic::catch_unwind(|| {
        variants()
            .map(|(n, f)| [PoolMatrix::Mds, PoolMatrix::P2].map(|m| build_shape(n, f, m, ell)))
            .collect()
    })
    .map_err(|_| CircuitCacheError::Build)?;
    if pqz_stmt::pool::HAS_POOL && all.iter().flatten().any(Option::is_none) {
        return Err(CircuitCacheError::Build);
    }
    Ok(all)
}

/// the shapes' reserve, checked once before all are built or loaded (as `rel::BUILD_RESERVE`): 37 to 40 MiB resident
/// at the three sets with a pool after the exact dedup and the path factoring (56 to 58 MiB before it), measured
/// 2026-12-07 (`pqz-core/research/pool-gap --shapes`), plus one variant's build ([`rel::BUILD_RESERVE`](super::rel::BUILD_RESERVE)) while they are made
pub const ALL_RESERVE: usize = 96 << 20;

/// one shape's reserve (on-demand), checked before its build as [`rel::BUILD_RESERVE`](super::rel::BUILD_RESERVE): at least the bytes
/// [`build_shape`] holds live at its peak, a variant's base and its unit builds (two of a salt, three of op 17's rates) at once
/// (pqz-ffi's tests/pool_oom_cold.rs measures every variant: the largest is WITHDRAW-COMMIT A1C1L1U0 over P2, 36.0, 36.5
/// and 38.2 MB at n2048-kmax1024, n2304-kmax4096 and n2560-kmax16384)
pub const SHAPE_RESERVE: usize = 48 << 20;

// ---- the file format (circuit-cache-file's bytes; `src/bin/pool_circuit_file.rs` writes them per set) ----

/// the format's magic, its version in the last byte (2: the forms table, the exact dedup; 3: the virtual slots; 4: three words that scale a form)
pub const MAGIC: &[u8; 8] = b"PQZKEPT\x04";

/// keccak256 of this set's file (`pool_circuit_file <set>`), pinned in the library: `None` = no file pinned, a
/// circuit-cache-file build refuses ([`CircuitCacheError::FileUnpinned`]). A new file (a new shape, a format change) moves its pin
pub const FILE_DIGEST: Option<[u8; 32]> = None;

/// The exact bytes of `all` at `ell` (little-endian): `MAGIC ‖ u32 ell ‖ u32 count`, the forms table `u32 forms` then per
/// form (each distinct form once, in first use order) `u32 len` and `(u64 slot, u64 coefficient)` each, then per
/// variant and matrix `u8 present` and, if present, `u64 m ‖ triples (u32 count, 3 x u64 each) ‖ virt (u32 count, u32
/// form id each) ‖ lin (u32 count, u32 form id each) ‖ scaled (3 x (u32 count, (u64 constraint, u64 slot, u64 coefficient) each)) ‖ rings (u32 count, per
/// ring x ids ‖ extra ids, each a u32 count and u32 form ids)`. Forms are one when they are the same [`Form`] (one
/// [`intern`]ed form per content)
pub fn serialise(all: &[[Option<CachedCircuit>; 2]], ell: usize) -> Vec<u8> {
    use std::collections::HashMap;
    let key = |f: &Form| std::sync::Arc::as_ptr(f) as *const u8;
    let u32le = |o: &mut Vec<u8>, x: usize| o.extend((x as u32).to_le_bytes());
    let u64le = |o: &mut Vec<u8>, x: u64| o.extend(x.to_le_bytes());
    // the table in first use order
    let mut ids: HashMap<*const u8, usize> = HashMap::new();
    let mut table: Vec<&Form> = vec![];
    for k in all.iter().flatten().flatten() {
        for f in k
            .virt
            .iter()
            .chain(&k.lin)
            .chain(k.rings.iter().flat_map(|(x, e)| x.iter().chain(e)))
        {
            if let std::collections::hash_map::Entry::Vacant(e) = ids.entry(key(f)) {
                e.insert(table.len());
                table.push(f);
            }
        }
    }
    let mut o = MAGIC.to_vec();
    u32le(&mut o, ell);
    u32le(&mut o, all.len() * 2);
    u32le(&mut o, table.len());
    for f in &table {
        u32le(&mut o, f.len());
        for &(s, c) in f.iter() {
            u64le(&mut o, s as u64);
            u64le(&mut o, c.0);
        }
    }
    let list = |o: &mut Vec<u8>, fs: &[Form]| {
        u32le(o, fs.len());
        fs.iter().for_each(|f| u32le(o, ids[&key(f)]));
    };
    for k in all.iter().flatten() {
        let Some(k) = k else {
            o.push(0);
            continue;
        };
        o.push(1);
        u64le(&mut o, k.m as u64);
        u32le(&mut o, k.triples.len());
        for &(a, b, c) in &k.triples {
            [a, b, c].iter().for_each(|&x| u64le(&mut o, x as u64));
        }
        list(&mut o, &k.virt);
        list(&mut o, &k.lin);
        for s in &k.scaled {
            u32le(&mut o, s.len());
            for &(e, sl, c) in s {
                u64le(&mut o, e as u64);
                u64le(&mut o, sl as u64);
                u64le(&mut o, c.0);
            }
        }
        u32le(&mut o, k.rings.len());
        for (x, e) in &k.rings {
            list(&mut o, x);
            list(&mut o, e);
        }
    }
    o
}

/// keccak256 of the file bytes (the pinned [`FILE_DIGEST`])
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    crate::merkle::keccak(&[bytes])
}

/// [`serialise`]'s inverse at `ell`: every count and length checked against the bytes left, every form id in the
/// table, every slot below its variant's rows and virtual slots (a virtual slot's own form below itself) and every
/// coefficient below q; the variants' entries, nothing after
/// them. The forms are [`intern`]ed (shared with any equal form of the process) only once the whole file is valid: a
/// refused file leaves nothing in the process (final review E-3)
pub fn deserialise(
    bytes: &[u8],
    ell: usize,
) -> Result<Vec<[Option<CachedCircuit>; 2]>, CircuitCacheError> {
    drop(parse(bytes, ell, |t| t.into())?);
    parse(bytes, ell, intern)
}

/// [`deserialise`], each form made by `form`
fn parse(
    bytes: &[u8],
    ell: usize,
    form: impl Fn(&[(usize, Fq)]) -> Form,
) -> Result<Vec<[Option<CachedCircuit>; 2]>, CircuitCacheError> {
    struct R<'a>(&'a [u8]);
    impl R<'_> {
        fn take(&mut self, n: usize) -> Result<&[u8], CircuitCacheError> {
            if self.0.len() < n {
                return Err(CircuitCacheError::FileLength);
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn u32(&mut self) -> Result<usize, CircuitCacheError> {
            Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
        }
        fn u64(&mut self) -> Result<u64, CircuitCacheError> {
            Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
        }
        /// a count whose items take at least `min` bytes each: no count larger than the bytes left
        fn count(&mut self, min: usize) -> Result<usize, CircuitCacheError> {
            let n = self.u32()?;
            if n.saturating_mul(min) > self.0.len() {
                return Err(CircuitCacheError::FileLength);
            }
            Ok(n)
        }
        fn fq(&mut self) -> Result<Fq, CircuitCacheError> {
            let c = self.u64()?;
            if c >= crate::fq::Q {
                return Err(CircuitCacheError::FileFormat);
            }
            Ok(Fq(c))
        }
        fn slot(&mut self, below: usize) -> Result<usize, CircuitCacheError> {
            let s = self.u64()?;
            if s >= below as u64 {
                return Err(CircuitCacheError::FileFormat);
            }
            Ok(s as usize)
        }
        /// a list of form ids, each in `table` with every slot below `slots`
        fn list(
            &mut self,
            table: &[(Form, usize)],
            slots: usize,
        ) -> Result<Vec<Form>, CircuitCacheError> {
            let n = self.count(4)?;
            (0..n)
                .map(|_| {
                    let (f, top) = table
                        .get(self.u32()?)
                        .ok_or(CircuitCacheError::FileFormat)?;
                    if *top > slots {
                        return Err(CircuitCacheError::FileFormat);
                    }
                    Ok(f.clone())
                })
                .collect()
        }
    }
    let mut r = R(bytes);
    if r.take(8)? != MAGIC {
        return Err(CircuitCacheError::FileFormat);
    }
    if r.u32()? != ell {
        return Err(CircuitCacheError::Ell);
    }
    if r.u32()? != variants().count() * 2 {
        return Err(CircuitCacheError::FileFormat);
    }
    // the forms table, each form with its largest slot + 1 (checked against each variant that uses it)
    let nf = r.count(4)?;
    let mut table: Vec<(Form, usize)> = Vec::with_capacity(nf);
    for _ in 0..nf {
        let l = r.count(16)?;
        let t = (0..l)
            .map(|_| Ok((r.slot(usize::MAX)?, r.fq()?)))
            .collect::<Result<Vec<_>, CircuitCacheError>>()?;
        let top = t.iter().map(|x| x.0 + 1).max().unwrap_or(0);
        table.push((form(&t), top));
    }
    let mut all = Vec::with_capacity(variants().count());
    for _ in variants() {
        let mut pair: [Option<CachedCircuit>; 2] = [None, None];
        for p in &mut pair {
            match r.take(1)?[0] {
                0 => continue,
                1 => {}
                _ => return Err(CircuitCacheError::FileFormat),
            }
            // no conversion that drops bits (a wasm32 `usize`) and no sum that wraps (final review A-4)
            let m = usize::try_from(r.u64()?).map_err(|_| CircuitCacheError::FileFormat)?;
            let slots = m.checked_mul(ell).ok_or(CircuitCacheError::FileFormat)?;
            let nt = r.count(24)?;
            let triples = (0..nt)
                .map(|_| Ok((r.slot(m)?, r.slot(m)?, r.slot(m)?)))
                .collect::<Result<Vec<_>, CircuitCacheError>>()?;
            // the virtual slots: slot m l + x's form reaches real slots and virtual slots below it only
            let nv = r.count(4)?;
            let all_slots = slots.checked_add(nv).ok_or(CircuitCacheError::FileFormat)?;
            let mut virt = Vec::with_capacity(nv);
            for x in 0..nv {
                let (f, top) = table.get(r.u32()?).ok_or(CircuitCacheError::FileFormat)?;
                if *top > slots + x {
                    return Err(CircuitCacheError::FileFormat);
                }
                virt.push(f.clone());
            }
            let slots = all_slots;
            let lin = r.list(&table, slots)?;
            let mut scaled: [Vec<_>; SCALES] = Default::default();
            for s in &mut scaled {
                let n = r.count(24)?;
                *s = (0..n)
                    .map(|_| Ok((r.slot(lin.len())?, r.slot(slots)?, r.fq()?)))
                    .collect::<Result<Vec<_>, CircuitCacheError>>()?;
            }
            let nr = r.count(8)?;
            let rings = (0..nr)
                .map(|_| Ok((r.list(&table, slots)?, r.list(&table, slots)?)))
                .collect::<Result<Vec<_>, CircuitCacheError>>()?;
            *p = Some(CachedCircuit {
                m,
                triples,
                lin,
                scaled,
                rings,
                virt,
            });
        }
        all.push(pair);
    }
    if !r.0.is_empty() {
        return Err(CircuitCacheError::FileLength);
    }
    Ok(all)
}

/// the resident bytes of `all`: their references, triples and scaled terms, and the process' forms once ([`interned`])
#[cfg_attr(
    any(feature = "circuit-cache-on-demand", feature = "circuit-cache-off"),
    allow(dead_code)
)]
fn bytes_of(all: &[[Option<CachedCircuit>; 2]]) -> usize {
    all.iter()
        .flatten()
        .flatten()
        .map(CachedCircuit::bytes)
        .sum::<usize>()
        + interned().1
}

/// preload and file: the shapes held once per process at one `ell`
#[cfg(any(
    feature = "circuit-cache-file",
    not(any(feature = "circuit-cache-on-demand", feature = "circuit-cache-off"))
))]
mod held {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    pub static ALL: OnceLock<(usize, Vec<[Option<CachedCircuit>; 2]>)> = OnceLock::new();
    pub static LOCK: Mutex<()> = Mutex::new(());

    pub fn shape(
        i: usize,
        j: usize,
        ell: usize,
    ) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
        let (e, all) = ALL.get().ok_or(CircuitCacheError::NotBuilt)?;
        if *e != ell {
            return Err(CircuitCacheError::Ell);
        }
        all[i][j].as_ref().map(Some).ok_or(CircuitCacheError::Build)
    }

    /// `make` once per process (the reserve first); the resident bytes
    pub fn once(
        ell: usize,
        make: impl FnOnce() -> Result<Vec<[Option<CachedCircuit>; 2]>, CircuitCacheError>,
    ) -> Result<usize, CircuitCacheError> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if ALL.get().is_none() {
            drop(crate::try_vec::<u8>(ALL_RESERVE).map_err(|_| CircuitCacheError::Reserve)?);
            let _ = ALL.set((ell, make()?));
        }
        let (e, all) = ALL.get().ok_or(CircuitCacheError::NotBuilt)?;
        if *e != ell {
            return Err(CircuitCacheError::Ell);
        }
        Ok(bytes_of(all))
    }

    pub fn ready(ell: usize) -> bool {
        ALL.get().is_some_and(|(e, _)| *e == ell)
    }
}

/// preload (the default: no circuit-cache feature, or `circuit-cache-preload`)
#[cfg(not(any(
    feature = "circuit-cache-on-demand",
    feature = "circuit-cache-file",
    feature = "circuit-cache-off"
)))]
mod provider {
    use super::*;

    pub fn shape(
        i: usize,
        j: usize,
        _v: (PoolName, Flags, PoolMatrix),
        ell: usize,
    ) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
        held::shape(i, j, ell)
    }
    pub fn init(ell: usize) -> Result<usize, CircuitCacheError> {
        held::once(ell, || {
            let all = build_all(ell)?;
            super::super::rel::rows_record_all(&all, ell);
            Ok(all)
        })
    }
    pub fn load(_bytes: &[u8], _ell: usize) -> Result<usize, CircuitCacheError> {
        Err(CircuitCacheError::Mode)
    }
    pub fn ready(ell: usize) -> bool {
        held::ready(ell)
    }
}

/// file (`circuit-cache-file`): skeleton (owner 2026-12-07: the format, the digest and the load built and tested; no set pins a
/// file yet, so every load is [`CircuitCacheError::FileUnpinned`] until one does)
#[cfg(feature = "circuit-cache-file")]
mod provider {
    use super::*;

    pub fn shape(
        i: usize,
        j: usize,
        _v: (PoolName, Flags, PoolMatrix),
        ell: usize,
    ) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
        held::shape(i, j, ell)
    }
    pub fn init(_ell: usize) -> Result<usize, CircuitCacheError> {
        Err(CircuitCacheError::Mode)
    }
    pub fn load(bytes: &[u8], ell: usize) -> Result<usize, CircuitCacheError> {
        let pin = FILE_DIGEST.ok_or(CircuitCacheError::FileUnpinned)?;
        load_pinned(bytes, ell, &pin)
    }
    /// [`load`] against `pin` (a test's own digest while no set pins one)
    pub fn load_pinned(
        bytes: &[u8],
        ell: usize,
        pin: &[u8; 32],
    ) -> Result<usize, CircuitCacheError> {
        if digest(bytes) != *pin {
            return Err(CircuitCacheError::FileDigest);
        }
        held::once(ell, || deserialise(bytes, ell))
    }
    pub fn ready(ell: usize) -> bool {
        held::ready(ell)
    }
}

/// on-demand (`circuit-cache-on-demand`): skeleton (owner 2026-12-07): each variant's shape built and cached at its first
/// use, its memory reserved first; only a success is kept, so a failure is answered by name and the next use tries again
/// (final review A-1, A-2). Two first uses at once build the same shape twice and keep one
#[cfg(feature = "circuit-cache-on-demand")]
mod provider {
    use super::super::rel::VARIANTS;
    use super::*;
    use std::sync::OnceLock;

    /// per variant and matrix: `(ell, shape)` once built
    static SLOTS: [[OnceLock<(usize, CachedCircuit)>; 2]; VARIANTS] =
        [const { [const { OnceLock::new() }; 2] }; VARIANTS];

    pub fn shape(
        i: usize,
        j: usize,
        (n, f, m): (PoolName, Flags, PoolMatrix),
        ell: usize,
    ) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
        let slot = &SLOTS[i][j];
        if slot.get().is_none() {
            drop(crate::try_vec::<u8>(SHAPE_RESERVE).map_err(|_| CircuitCacheError::Reserve)?);
            let k = std::panic::catch_unwind(|| build_shape(n, f, m, ell))
                .ok()
                .flatten()
                .ok_or(CircuitCacheError::Build)?;
            let _ = slot.set((ell, k));
        }
        let (e, k) = slot.get().ok_or(CircuitCacheError::Build)?;
        if *e != ell {
            return Err(CircuitCacheError::Ell);
        }
        Ok(Some(k))
    }
    pub fn init(_ell: usize) -> Result<usize, CircuitCacheError> {
        Ok(0)
    }
    pub fn load(_bytes: &[u8], _ell: usize) -> Result<usize, CircuitCacheError> {
        Err(CircuitCacheError::Mode)
    }
    pub fn ready(_ell: usize) -> bool {
        true
    }
}

/// off (`circuit-cache-off`): no shape, every verify builds its circuit (the reference path)
#[cfg(feature = "circuit-cache-off")]
mod provider {
    use super::*;

    pub fn shape(
        _i: usize,
        _j: usize,
        _v: (PoolName, Flags, PoolMatrix),
        _ell: usize,
    ) -> Result<Option<&'static CachedCircuit>, CircuitCacheError> {
        Ok(None)
    }
    pub fn init(_ell: usize) -> Result<usize, CircuitCacheError> {
        Ok(0)
    }
    pub fn load(_bytes: &[u8], _ell: usize) -> Result<usize, CircuitCacheError> {
        Err(CircuitCacheError::Mode)
    }
    pub fn ready(_ell: usize) -> bool {
        true
    }
}

/// file: [`load`] against a caller's pin: tests only, while no set pins its file (final review A-3: a caller's pin is
/// no pin, so no production build exports it)
#[cfg_attr(
    all(feature = "circuit-cache-file", feature = "test-hooks"),
    doc = "With `test-hooks` it is nameable (the positive control of the `compile_fail` test without it):",
    doc = "```no_run",
    doc = "let _ = pqzh_ligero::pool::circuit_cache::load_pinned;",
    doc = "```"
)]
#[cfg(all(feature = "circuit-cache-file", feature = "test-hooks"))]
pub fn load_pinned(bytes: &[u8], ell: usize, pin: &[u8; 32]) -> Result<usize, CircuitCacheError> {
    provider::load_pinned(bytes, ell, pin)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a build whose real slots reach the virtual ones' base is refused; the last `m l` below it is not
    #[test]
    fn real_slots_stay_below_virt() {
        use crate::pool::cs::{Layout, VIRT};
        let mut b = B::new(1, Layout::L3);
        b.frees(&[Fq::ZERO, Fq::ZERO]);
        assert_eq!(b.m(), 2);
        b.ell = VIRT / 2;
        assert!(CachedCircuit::new(&b, &[]).is_some(), "m l = VIRT");
        b.ell += 1;
        assert!(CachedCircuit::new(&b, &[]).is_none(), "m l > VIRT");
    }

    /// the format round-trips a variant with a salt and ring blocks, and refuses a cut, a longer file and a bad slot
    #[test]
    fn serialise_round_trips_and_refuses() {
        let ell = crate::ligero::Params::proven().ell;
        if !pqz_stmt::pool::HAS_POOL {
            return;
        }
        let f = Flags {
            a: false,
            c: true,
            l: false,
            u: false,
        };
        let pick = [
            (PoolName::Withdraw, f),
            (PoolName::NoteIn, Flags { c: false, ..f }),
            (PoolName::NoteOutTaxFee, Flags { c: false, ..f }),
        ];
        let all: Vec<[Option<CachedCircuit>; 2]> = variants()
            .map(|(n, g)| {
                if pick.contains(&(n, g)) {
                    [build_shape(n, g, PoolMatrix::Mds, ell), None]
                } else {
                    [None, None]
                }
            })
            .collect();
        let b = serialise(&all, ell);
        let back = deserialise(&b, ell).expect("round trip");
        assert_eq!(serialise(&back, ell), b, "the same bytes again");
        assert!(
            back.iter()
                .flatten()
                .flatten()
                .any(|k| !k.scaled[2].is_empty()),
            "a shape with three words that scale a form"
        );
        assert!(
            back.iter().flatten().flatten().any(|k| !k.rings.is_empty()),
            "a ring shape"
        );
        assert_eq!(
            deserialise(&b[..b.len() - 1], ell).err(),
            Some(CircuitCacheError::FileLength)
        );
        let mut long = b.clone();
        long.push(0);
        assert_eq!(
            deserialise(&long, ell).err(),
            Some(CircuitCacheError::FileLength)
        );
        assert_eq!(deserialise(&b, ell + 1).err(), Some(CircuitCacheError::Ell));
        let mut bad = b.clone();
        bad[0] ^= 1;
        assert_eq!(
            deserialise(&bad, ell).err(),
            Some(CircuitCacheError::FileFormat)
        );
    }
}
