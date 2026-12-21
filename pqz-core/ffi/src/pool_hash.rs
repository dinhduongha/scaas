// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash of all three pool sets, in every build (PQP-0126 "Every build computes all six", owner 2026-12-13 Q1;
//! the PQZ L2 plan's Task 4b): the generated constants (`params/sets/<set>/rust/pool_hash_{mds,p2}.rs`,
//! gen_pool_hash.py: modulus, rounds, both matrices) of `n2304-kmax4096`, `n2560-kmax16384` and `n2048-kmax1024`, compiled
//! into every build of pqz-ffi, the `n2816-kmax65536` build without Ligero (feature `pqzh` off) included, and the hash
//! over F_q of the set the caller names: the permutation, the tree node `C(l, r)`, the sponge `H_tag(dom; m)` and the
//! tagged compression `C_tag(x, y; dom)` of PQP-0010 / PQP-0011, the same functions as pqzh-ligero's `pool::hash` (which
//! stays the one set the build links, for its prover and verifier). A Rust API only: no C ABI symbol (C-1).
//!
//! The operands may be secret (the key chain `H_13(ask)`, `C_14(ak, nk)`, `C_3(o, d_k)`, PQP-0090, in the key worker,
//! PQP-0112): every word is reduced by branch-free Barrett steps, no table is indexed by an operand, the loop bounds are
//! the set's public round counts; a non-canonical word (`>= q`) is masked to 0 through an opaque mask (`mask`, the
//! `ct::mask` idiom of pqzl and pqzh-ligero, so no word is kept for a later test and no test becomes a branch) and
//! refused only after the whole hash ran (`NotCanonical`: the one bit the result shows, the caller's own input fault;
//! the output words are then 0, cleared by the mask); the result goes into the caller's `out`, which also holds the
//! feed-forward word, so the export keeps no array of its own past return; its state and scratch are cleared
//! (`crate::pqzl::clear`) before return; no operand or intermediate goes to a log, a panic or an error. Tag and sponge
//! length are public (their refusals come first, with `out` cleared). Platform boundary: best effort, not guaranteed,
//! as `pqzl/rust/src/lib.rs` states it: plain stores plus `black_box`, so the compiler is not bound to keep them, and
//! copies it makes itself (register spills, stack temporaries) are not reached; the release code was read after the fix
//! (PQZ L2 Task 4b review E-1, the run record) and the constant-time check is `runs/ct-pool-hash.sh` (memcheck, x86-64).
//! UNAUDITED.

use crate::pqzl::clear;

/// a pool set, in PQP-0010's order
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolSet {
    N2304Kmax4096,
    N2560Kmax16384,
    N2048Kmax1024,
}

impl PoolSet {
    /// the three, in PQP-0010's order
    pub const ALL: [PoolSet; 3] = [
        PoolSet::N2304Kmax4096,
        PoolSet::N2560Kmax16384,
        PoolSet::N2048Kmax1024,
    ];

    /// the set's name (`params/sets/<name>`)
    pub const fn name(self) -> &'static str {
        match self {
            PoolSet::N2304Kmax4096 => "n2304-kmax4096",
            PoolSet::N2560Kmax16384 => "n2560-kmax16384",
            PoolSet::N2048Kmax1024 => "n2048-kmax1024",
        }
    }

    /// the pool set of a set name (`params/sets/<name>`, `pqz_stmt::SET`); `None` for any other name, the set without a
    /// pool (`n2816-kmax65536`) included: no default, no fallback (review E-3)
    pub fn from_name(name: &str) -> Option<PoolSet> {
        PoolSet::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// the token's `hashMatrix`: 0 the Cauchy MDS external layer, 1 Poseidon2's
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolMatrix {
    Mds,
    P2,
}

impl PoolMatrix {
    /// both, Cauchy first (PQP-0010's order)
    pub const BOTH: [PoolMatrix; 2] = [PoolMatrix::Mds, PoolMatrix::P2];

    /// the matrix of a token's `hashMatrix` byte: 0 Cauchy, 1 Poseidon2's; `None` for any other value (review E-3)
    pub const fn from_u8(m: u8) -> Option<PoolMatrix> {
        match m {
            0 => Some(PoolMatrix::Mds),
            1 => Some(PoolMatrix::P2),
            _ => None,
        }
    }
}

/// a refusal; it carries no operand
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashError {
    /// a sponge input outside `1..=MAX_SPONGE` words
    Length,
    /// a tag at or above q
    Tag,
    /// an operand word at or above q
    NotCanonical,
}

/// the longest sponge input (the leaf, 19 words)
pub const MAX_SPONGE: usize = 19;

/// the key chain's tags (PQP-0011's tag table, PQP-0090; pqzh-ligero's `pool::hash` has the same, tests/pool_hash.rs
/// `key_chain_tags_equal_ligero`): the spend image `ak = H_13(ask)`, a sponge of 8 words
pub const TAG_SPEND: u64 = 13;
/// the incoming viewing key `o = C_14(ak, nk)`, a tagged compression
pub const TAG_IVK: u64 = 14;
/// the address `a_k = C_3(o, d_k)`, a tagged compression
pub const TAG_ADDR: u64 = 3;

// the generator's files of the three pool sets, every build (never edited here: gen_pool_hash.py writes them)
#[path = "../../params/sets/n2304-kmax4096/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
mod n2304_mds;
#[path = "../../params/sets/n2304-kmax4096/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
mod n2304_p2;
#[path = "../../params/sets/n2560-kmax16384/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
mod n2560_mds;
#[path = "../../params/sets/n2560-kmax16384/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
mod n2560_p2;
#[path = "../../params/sets/n2048-kmax1024/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
mod n2048_mds;
#[path = "../../params/sets/n2048-kmax1024/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
mod n2048_p2;

/// one instance's generated constants (public), and its field's Barrett parameters
pub struct Consts {
    pub label: &'static str,
    pub q: u64,
    pub rf: usize,
    pub rc_full: &'static [[u64; 16]],
    pub rc_part: &'static [u64],
    pub me: &'static [[u64; 16]; 16],
    pub mu: &'static [u64; 16],
    pub iv: &'static [u64; 6],
    f: Field,
}

macro_rules! consts {
    ($m:ident) => {{
        assert!($m::HAS_POOL && $m::RC_FULL.len() == $m::RF && $m::RC_PART.len() == $m::RP);
        Consts {
            label: $m::LABEL,
            q: $m::Q,
            rf: $m::RF,
            rc_full: &$m::RC_FULL,
            rc_part: &$m::RC_PART,
            me: &$m::ME,
            mu: &$m::MU,
            iv: &$m::IV,
            f: Field::of($m::Q),
        }
    }};
}

// a set's two files are one field (review F-3; pqzh-ligero's pool/hash.rs asserts the same)
const _: () = assert!(
    n2304_mds::Q == n2304_p2::Q,
    "n2304-kmax4096: both files, one q"
);
const _: () = assert!(
    n2560_mds::Q == n2560_p2::Q,
    "n2560-kmax16384: both files, one q"
);
const _: () = assert!(
    n2048_mds::Q == n2048_p2::Q,
    "n2048-kmax1024: both files, one q"
);

static N2304_MDS: Consts = consts!(n2304_mds);
static N2304_P2: Consts = consts!(n2304_p2);
static N2560_MDS: Consts = consts!(n2560_mds);
static N2560_P2: Consts = consts!(n2560_p2);
static N2048_MDS: Consts = consts!(n2048_mds);
static N2048_P2: Consts = consts!(n2048_p2);

/// the generated constants of `set` and matrix `m`
pub fn constants(set: PoolSet, m: PoolMatrix) -> &'static Consts {
    match (set, m) {
        (PoolSet::N2304Kmax4096, PoolMatrix::Mds) => &N2304_MDS,
        (PoolSet::N2304Kmax4096, PoolMatrix::P2) => &N2304_P2,
        (PoolSet::N2560Kmax16384, PoolMatrix::Mds) => &N2560_MDS,
        (PoolSet::N2560Kmax16384, PoolMatrix::P2) => &N2560_P2,
        (PoolSet::N2048Kmax1024, PoolMatrix::Mds) => &N2048_MDS,
        (PoolSet::N2048Kmax1024, PoolMatrix::P2) => &N2048_P2,
    }
}

/// F_q of one set: canonical u64 words below q < 2^L, a product (< 2^(2L)) reduced by Barrett for x < 2^X = 2^(2L + 4),
/// as pqzh-ligero's `fq` (`csub`, `red3q`, `redx`), with q a value instead of the build's constant. Branch-free.
#[derive(Clone, Copy)]
struct Field {
    q: u64,
    l: u32,
    x: u32,
    mux: u64,
}

impl Field {
    const fn of(q: u64) -> Field {
        let l = 64 - q.leading_zeros();
        let x = 2 * l + 4;
        assert!(l <= 59 && (1u64 << (l - 1)) < q);
        // floor(2^X / q) < 2^(L + 5): the set.rs MUX of the set (gen_set.py)
        let mux = ((1u128 << x) / q as u128) as u64;
        Field { q, l, x, mux }
    }

    /// a - q if a >= q, else a (a < 2^63)
    #[inline(always)]
    fn csub(&self, a: u64) -> u64 {
        let y = a.wrapping_sub(self.q);
        y.wrapping_add(self.q & (y >> 63).wrapping_neg())
    }

    /// r < 3q -> r mod q
    #[inline(always)]
    fn red3q(&self, r: u64) -> u64 {
        let t = r.wrapping_sub(2 * self.q);
        self.csub(t.wrapping_add((2 * self.q) & (t >> 63).wrapping_neg()))
    }

    /// x < 2^X -> x mod q
    #[inline(always)]
    fn redx(&self, x: u128) -> u64 {
        let qh = (((x >> (self.l - 1)) * self.mux as u128) >> (self.x - self.l + 1)) as u64;
        self.red3q((x as u64).wrapping_sub(qh.wrapping_mul(self.q)))
    }

    #[inline(always)]
    fn add(&self, a: u64, b: u64) -> u64 {
        self.csub(a + b)
    }

    #[inline(always)]
    fn cube(&self, a: u64) -> u64 {
        let a2 = self.redx(a as u128 * a as u128);
        self.redx(a2 as u128 * a as u128)
    }

    /// `w` if canonical, else 0; the mask `ok` (all ones) cleared when it is not (no branch)
    #[inline(always)]
    fn canon(&self, w: u64, ok: &mut u64) -> u64 {
        let v = mask(((w as u128).wrapping_sub(self.q as u128) >> 127) as u64);
        *ok &= v;
        w & v
    }
}

/// all ones if `c == 1`, 0 if `c == 0`, through `black_box` (pqzl's and pqzh-ligero's `ct::mask`), a best-effort barrier:
/// LLVM cannot see through the mask to turn the select into a branch or to test the raw word again later (before the
/// fix the test was deferred to the end: every raw operand word kept on the stack and refused by per-word branches,
/// review E-1, E-2)
#[inline(always)]
fn mask(c: u64) -> u64 {
    core::hint::black_box(c.wrapping_neg())
}

/// the external layer: per output word one u128 sum of the 16 products (each < q^2), reduced once (< 2^(2L + 4)). The
/// state is read through `black_box` per row, so the compiler reads it from `s` each time instead of keeping a copy of
/// all 16 words for the loop (it kept one below the stack pointer, never cleared, review E-1: the permutation's state,
/// from which its input follows)
fn ext(k: &Consts, s: &mut [u64; 16]) {
    let mut o = [0u64; 16];
    for (oi, row) in o.iter_mut().zip(k.me) {
        let acc = row
            .iter()
            .zip(core::hint::black_box(&*s).iter())
            .fold(0u128, |a, (&m, &x)| a + m as u128 * x as u128);
        *oi = k.f.redx(acc);
    }
    *s = o;
    clear(&mut o);
}

fn full(k: &Consts, rc: &[u64; 16], s: &mut [u64; 16]) {
    for (x, &c) in s.iter_mut().zip(rc) {
        *x = k.f.cube(k.f.add(*x, c));
    }
    ext(k, s);
}

/// the permutation on F_q^16 in place (pqzh-ligero's `pool::hash::permute`)
fn permute(k: &Consts, s: &mut [u64; 16]) {
    ext(k, s);
    for rc in &k.rc_full[..k.rf / 2] {
        full(k, rc, s);
    }
    for &rc in k.rc_part {
        s[0] = k.f.cube(k.f.add(s[0], rc));
        // 16 words below 2^(L + 4)
        let sum = s.iter().sum::<u64>();
        for (x, &mu) in s.iter_mut().zip(k.mu) {
            *x = k.f.redx(mu as u128 * *x as u128 + sum as u128);
        }
    }
    for rc in &k.rc_full[k.rf / 2..] {
        full(k, rc, s);
    }
}

/// the result: `Ok` if every operand was canonical (the mask `ok` all ones), else `NotCanonical` with `out` cleared by
/// the mask (no branch)
fn done(ok: u64, out: &mut [u64; 8]) -> Result<(), HashError> {
    for w in out.iter_mut() {
        *w &= ok;
    }
    if ok != 0 {
        Ok(())
    } else {
        Err(HashError::NotCanonical)
    }
}

/// a public refusal (tag, length): `out` cleared
fn refuse(out: &mut [u64; 8], e: HashError) -> Result<(), HashError> {
    clear(out);
    Err(e)
}

/// the capacity of `H_tag` / `C_tag` into `c`: tag, input length, `IV + dom` (`tag < q` checked by the caller)
fn capacity(k: &Consts, tag: u64, len: usize, dom: &[u64; 6], ok: &mut u64, c: &mut [u64]) {
    c[0] = tag;
    c[1] = len as u64;
    for ((ci, &iv), &d) in c[2..8].iter_mut().zip(k.iv).zip(dom) {
        *ci = k.f.add(iv, k.f.canon(d, ok));
    }
}

/// `C(l, r) = first 8 of P(l ‖ r) + l` into `out`, on a state holding `l ‖ r` (canonical), cleared; `out` holds `l`
/// through the permutation (the feed-forward), so no other copy of it is made
fn node(k: &Consts, s: &mut [u64; 16], out: &mut [u64; 8]) {
    out.copy_from_slice(&s[..8]);
    permute(k, s);
    for (o, &x) in out.iter_mut().zip(s.iter()) {
        *o = k.f.add(x, *o);
    }
    clear(s);
}

/// the tree node `C(l, r)` of `set` and matrix `m`, into `out` (cleared on a refusal)
pub fn compress(
    set: PoolSet,
    m: PoolMatrix,
    l: &[u64; 8],
    r: &[u64; 8],
    out: &mut [u64; 8],
) -> Result<(), HashError> {
    let k = constants(set, m);
    let mut ok = u64::MAX;
    let mut s = [0u64; 16];
    for (x, &w) in s.iter_mut().zip(l.iter().chain(r)) {
        *x = k.f.canon(w, &mut ok);
    }
    node(k, &mut s, out);
    done(ok, out)
}

/// `C_tag(x, y; dom) = C(x, y + κ)`, `κ = (tag, 16, IV + dom)` (PQP-0011's shift on `y`), of `set` and matrix `m`, into
/// `out` (cleared on a refusal)
pub fn tcompress(
    set: PoolSet,
    m: PoolMatrix,
    tag: u64,
    dom: &[u64; 6],
    x: &[u64; 8],
    y: &[u64; 8],
    out: &mut [u64; 8],
) -> Result<(), HashError> {
    let k = constants(set, m);
    if tag >= k.q {
        return refuse(out, HashError::Tag);
    }
    let mut ok = u64::MAX;
    let mut s = [0u64; 16];
    capacity(k, tag, 16, dom, &mut ok, &mut s[8..]);
    for i in 0..8 {
        s[i] = k.f.canon(x[i], &mut ok);
        s[i + 8] = k.f.add(k.f.canon(y[i], &mut ok), s[i + 8]);
    }
    node(k, &mut s, out);
    done(ok, out)
}

/// `H_tag(dom; msg)`, `1 <= len(msg) <= 19`, of `set` and matrix `m`: rate 8, word 8 the tag, word 9 `len(msg)`, words
/// 10..16 `IV + dom`, absorbed by addition; into `out` (cleared on a refusal)
pub fn sponge(
    set: PoolSet,
    m: PoolMatrix,
    tag: u64,
    dom: &[u64; 6],
    msg: &[u64],
    out: &mut [u64; 8],
) -> Result<(), HashError> {
    let k = constants(set, m);
    if msg.is_empty() || msg.len() > MAX_SPONGE {
        return refuse(out, HashError::Length);
    }
    if tag >= k.q {
        return refuse(out, HashError::Tag);
    }
    let mut ok = u64::MAX;
    let mut s = [0u64; 16];
    capacity(k, tag, msg.len(), dom, &mut ok, &mut s[8..]);
    for c in msg.chunks(8) {
        for (x, &w) in s.iter_mut().zip(c) {
            *x = k.f.add(*x, k.f.canon(w, &mut ok));
        }
        permute(k, &mut s);
    }
    out.copy_from_slice(&s[..8]);
    clear(&mut s);
    done(ok, out)
}
