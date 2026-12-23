// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's constraint builder (PQP-0052; moved from the spike's `pool-spike/src/cs.rs` onto the crate's generic Ligero,
//! `ligero::Circuit`). UNAUDITED.
//!
//! Slots live in row groups whose rows are tied by product triples, so a value placed in a group's column gets that
//! group's quadratic relation: `Free` (none), `Bit` (`x x = x`), `Sq` (rows x, z: `x x = z`), `Mul` (rows x, y, z:
//! `x y = z`), `Cube` (rows a, b, c: `a a = b`, `b a = c`). Values are carried as linear forms over slots (`V`), so linear
//! layers cost nothing; a linear constraint is a sparse list of terms, weighted `rho^e` with distinct `e >= 1` in the
//! combination (as the crate's: review PQH-4), and dense ring rows (`u = A^T r + e1`, `v = pk^T r + e2 + Delta d`) are
//! written straight into the combination. Ranges and l2 norms are the crate's (`cs.rs`: `x + off` in bits with
//! `off = 2^blen(B)`, and `sum x^2 + slack = B^2` with the slack in `blen(B^2)` bits). The encryption's `N`-value short
//! vectors use layout L3 (big groups of full rows, the `N mod l` remaining values sparse, one norm over both); L0-L2
//! are measurement options behind the feature `pool-layouts` (controller call 8).

use super::hash::{consts, Dom, PoolMatrix, D8};
use super::rel::SCALES;
use crate::cs::Comb;
use crate::fq::{Acc4, Fq, F4};
use crate::ligero::Circuit;
use crate::ring::{Poly, D};
use crate::{try_vec, Oom, Wipe};

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::fq::Fq {}
    impl Sealed for super::NoVal {}
}

/// The value a builder keeps per slot and per linear form (owner 2026-12-09, research P1b,
/// docs/research/2026-12-09-pqzh-p2-verify-profile.md): `Fq` in every build that carries a witness (the prover's, the
/// reference build, the circuit cache's factored build), [`NoVal`] in the verifier's constants-only pass ([`Pass`]).
/// The verifier reads no value of that pass, so the pass has none: its builder stores no witness row and its forms
/// carry a [`NoVal`], which holds nothing and converts to nothing. No method here returns an `Fq` from a value, so
/// verifier code that tries to read a value from the pass does not compile. Sealed: `Fq` and [`NoVal`] only.
///
/// No method takes a closure (owner ruling 2026-12-12, code review round 2 A-6): generic builder code passes no code
/// to a value, so only `impl Val for Fq` computes on one (the pool's hashing included) and a value cannot leave
/// through a capture or a `static` written by such code. No method panics on a value either (round 3 D-5): a word out
/// of its range is recorded in a value ([`Val::range_word`]) that only the concrete `B<Fq>` reads. This is about
/// values: the gadgets also receive the witness's raw words, which this trait does not guard. Each operation is a
/// named method, computed by `Fq` and nothing on [`NoVal`]:
/// ```compile_fail,E0599
/// use pqzh_ligero::pool::cs::Val;
/// fn any<X: Val>(x: X) -> X {
///     x.map(|v| v)
/// }
/// ```
/// while the named operations compile (the control):
/// ```
/// use pqzh_ligero::{fq::Fq, pool::cs::Val};
/// fn square<X: Val>(x: X, c: Fq) -> X {
///     x.square().add_const(c)
/// }
/// ```
/// Nor can generic code format a value (code review round 2 A-6): `Val` has no `Debug` (the concrete `Fq` and
/// [`NoVal`] keep theirs),
/// ```compile_fail,E0277
/// use pqzh_ligero::pool::cs::Val;
/// fn show<X: Val>(x: X) -> String {
///     format!("{x:?}")
/// }
/// ```
/// tests/pool_channels.rs lists the unwind catchers and statics its text scan finds under `src/pool/`.
pub trait Val: sealed::Sealed + From<Fq> + Copy {
    /// the verifier's constants-only pass: no slot's form carries a term or a value
    const PASS: bool;
    /// the witness rows (`m x l` values), or only their count
    type Rows: Default;
    /// `self + c`
    fn add_const(self, c: Fq) -> Self;
    /// `a self + b o`
    fn lin(self, a: Fq, o: Self, b: Fq) -> Self;
    /// `self o`
    fn mul(self, o: Self) -> Self;
    /// `self^2`
    fn square(self) -> Self;
    /// `self^3`
    fn cube(self) -> Self;
    /// the word `w = self + off` that [`B::range`] decomposes into `bits` bits; `over` becomes 1 when `w >= 2^bits`
    /// (`bits < 64`), and nothing panics
    fn range_word(self, off: i64, bits: usize, over: &mut Self) -> Self;
    /// bit `j` of this word
    fn bit(self, j: usize) -> Self;
    /// `(self mod 16, floor(self / 16))` of a small signed value, `|self| < 2^40` (a position of the tax bound rows is below
    /// 2^27): the digit in `[0, 16)` and the carry, by shifts alone. Any other value gives two words that no row accepts
    fn split16(self) -> (Self, Self);
    /// a conservation's carry: `floor(sum(lows) / 2^32)` of the low limbs `lows`
    fn carry(lows: &[Self]) -> Self;
    /// `d` when `c` is 1, else this value, by mask (`ct::mask`)
    fn select(self, c: u64, d: Fq) -> Self;
    /// a creator change's ρ′ word: `d` when `beta` is 0 and `passed` is 0 (`passed ^ 1` masks), else this value (the
    /// hash's), by mask
    fn select_kept(self, beta: Self, passed: u64, d: Fq) -> Self;
    /// `C_tag(a, r; dom)` ([`super::hash::tcompress`])
    fn tcompress(m: PoolMatrix, tag: u64, dom: &Dom, a: &[Self; 8], r: &[Self; 8]) -> [Self; 8];
    /// `H_tag(r; dom)` ([`super::hash::sponge`]) of eight words
    fn sponge(m: PoolMatrix, tag: u64, dom: &Dom, r: &[Self; 8]) -> [Self; 8];
    /// one more row of `ell` columns
    fn push_row(rows: &mut Self::Rows, ell: usize);
    /// the number of rows
    fn nrows(rows: &Self::Rows) -> usize;
    /// row `r`, column `c` holds `v`
    fn set(rows: &mut Self::Rows, r: usize, c: usize, v: Self);
    /// review P-C: the rows cleared
    fn wipe_rows(rows: &mut Self::Rows);
    /// review P-C: this value cleared
    fn wipe_val(&mut self);
}

impl Val for Fq {
    const PASS: bool = false;
    type Rows = Vec<Vec<Fq>>;
    fn add_const(self, c: Fq) -> Fq {
        self + c
    }
    fn lin(self, a: Fq, o: Fq, b: Fq) -> Fq {
        a * self + b * o
    }
    fn mul(self, o: Fq) -> Fq {
        self * o
    }
    fn square(self) -> Fq {
        self * self
    }
    fn cube(self) -> Fq {
        self * self * self
    }
    fn range_word(self, off: i64, bits: usize, over: &mut Fq) -> Fq {
        let w = (self + Fq::from_i64(off)).0;
        if bits < 64 {
            let z = w >> bits;
            over.0 |= (z | z.wrapping_neg()) >> 63;
        }
        Fq(w)
    }
    fn bit(self, j: usize) -> Fq {
        Fq((self.0 >> j) & 1)
    }
    fn split16(self) -> (Fq, Fq) {
        // q > 2^41 at every set with a pool: self + 2^40 does not wrap for |self| < 2^40
        let w = (self + Fq(1 << 40)).0;
        (Fq(w & 15), Fq(w >> 4) - Fq(1 << 36))
    }
    fn carry(lows: &[Fq]) -> Fq {
        let low: u128 = lows.iter().map(|x| u128::from(x.0)).sum();
        Fq((low >> 32) as u64)
    }
    fn select(self, c: u64, d: Fq) -> Fq {
        let k = crate::ct::mask(c);
        Fq((d.0 & k) | (self.0 & !k))
    }
    fn select_kept(self, beta: Fq, passed: u64, d: Fq) -> Fq {
        let z = 1 ^ ((beta.0 | beta.0.wrapping_neg()) >> 63);
        self.select(z & (passed ^ 1), d)
    }
    fn tcompress(m: PoolMatrix, tag: u64, dom: &Dom, a: &D8, r: &D8) -> D8 {
        super::hash::tcompress(m, tag, dom, a, r)
    }
    fn sponge(m: PoolMatrix, tag: u64, dom: &Dom, r: &D8) -> D8 {
        super::hash::sponge(m, tag, dom, r)
    }
    fn push_row(rows: &mut Vec<Vec<Fq>>, ell: usize) {
        rows.push(vec![Fq::ZERO; ell]);
    }
    fn nrows(rows: &Vec<Vec<Fq>>) -> usize {
        rows.len()
    }
    fn set(rows: &mut Vec<Vec<Fq>>, r: usize, c: usize, v: Fq) {
        rows[r][c] = v;
    }
    fn wipe_rows(rows: &mut Vec<Vec<Fq>>) {
        rows.wipe();
    }
    fn wipe_val(&mut self) {
        self.wipe();
    }
}

/// No value: what a slot of the verifier's constants-only pass holds ([`Val`]). It carries no data and yields no
/// `Fq`; every value computed from it is again `NoVal`, and nothing is computed
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoVal;

impl From<Fq> for NoVal {
    fn from(_: Fq) -> NoVal {
        NoVal
    }
}

impl Val for NoVal {
    const PASS: bool = true;
    /// the row count only
    type Rows = usize;
    fn add_const(self, _: Fq) -> NoVal {
        NoVal
    }
    fn lin(self, _: Fq, _: NoVal, _: Fq) -> NoVal {
        NoVal
    }
    fn mul(self, _: NoVal) -> NoVal {
        NoVal
    }
    fn square(self) -> NoVal {
        NoVal
    }
    fn cube(self) -> NoVal {
        NoVal
    }
    fn range_word(self, _: i64, _: usize, _: &mut NoVal) -> NoVal {
        NoVal
    }
    fn bit(self, _: usize) -> NoVal {
        NoVal
    }
    fn split16(self) -> (NoVal, NoVal) {
        (NoVal, NoVal)
    }
    fn carry(_: &[NoVal]) -> NoVal {
        NoVal
    }
    fn select(self, _: u64, _: Fq) -> NoVal {
        NoVal
    }
    fn select_kept(self, _: NoVal, _: u64, _: Fq) -> NoVal {
        NoVal
    }
    fn tcompress(_: PoolMatrix, _: u64, _: &Dom, _: &[NoVal; 8], _: &[NoVal; 8]) -> [NoVal; 8] {
        [NoVal; 8]
    }
    fn sponge(_: PoolMatrix, _: u64, _: &Dom, _: &[NoVal; 8]) -> [NoVal; 8] {
        [NoVal; 8]
    }
    fn push_row(rows: &mut usize, _: usize) {
        *rows += 1;
    }
    fn nrows(rows: &usize) -> usize {
        *rows
    }
    fn set(_: &mut usize, _: usize, _: usize, _: NoVal) {}
    fn wipe_rows(_: &mut usize) {}
    fn wipe_val(&mut self) {}
}

/// a linear form `sum c_i x_slot_i + k` with its value under the witness ([`Val`]: none in the verifier's pass)
#[derive(Clone, Debug)]
pub struct V<X: Val = Fq> {
    pub t: Vec<(usize, Fq)>,
    pub k: Fq,
    pub v: X,
}

impl<X: Val> V<X> {
    pub fn konst(c: Fq) -> V<X> {
        V {
            t: vec![],
            k: c,
            v: X::from(c),
        }
    }
    fn slot(s: usize, v: X) -> V<X> {
        V {
            t: vec![(s, Fq::ONE)],
            k: Fq::ZERO,
            v,
        }
    }
    pub fn add(&self, o: &V<X>) -> V<X> {
        self.lin(Fq::ONE, o, Fq::ONE)
    }
    pub fn sub(&self, o: &V<X>) -> V<X> {
        self.lin(Fq::ONE, o, -Fq::ONE)
    }
    pub fn addc(&self, c: Fq) -> V<X> {
        V {
            t: self.t.clone(),
            k: self.k + c,
            v: self.v.add_const(c),
        }
    }
    pub fn scale(&self, c: Fq) -> V<X> {
        V::konst(Fq::ZERO).lin(Fq::ZERO, self, c)
    }
    /// `a self + b o`, terms merged by slot
    pub fn lin(&self, a: Fq, o: &V<X>, b: Fq) -> V<X> {
        let mut t: Vec<(usize, Fq)> = Vec::with_capacity(self.t.len() + o.t.len());
        let (mut i, mut j) = (0, 0);
        while i < self.t.len() || j < o.t.len() {
            let x = self.t.get(i).map_or(usize::MAX, |e| e.0);
            let y = o.t.get(j).map_or(usize::MAX, |e| e.0);
            let (s, c) = if x < y {
                i += 1;
                (x, a * self.t[i - 1].1)
            } else if y < x {
                j += 1;
                (y, b * o.t[j - 1].1)
            } else {
                i += 1;
                j += 1;
                (x, a * self.t[i - 1].1 + b * o.t[j - 1].1)
            };
            if c != Fq::ZERO {
                t.push((s, c));
            }
        }
        V {
            t,
            k: a * self.k + b * o.k,
            v: self.v.lin(a, o.v, b),
        }
    }
}

impl<X: Val> Wipe for V<X> {
    fn wipe(&mut self) {
        self.v.wipe_val();
    }
}

pub fn sum<X: Val>(vs: &[V<X>]) -> V<X> {
    vs.iter().fold(V::konst(Fq::ZERO), |a, x| a.add(x))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum G {
    Free,
    Bit,
    Sq,
    Mul,
    Cube,
}

impl G {
    fn rows(self) -> usize {
        match self {
            G::Free | G::Bit => 1,
            G::Sq => 2,
            G::Mul | G::Cube => 3,
        }
    }
}

/// one ring-row block: `out_(i, k) = sum_j (mat(i, j) x_j)_k` (negacyclic, `x_j` 64 linear forms) `+ extra_(i, k) =
/// rhs_(i, k)`, for `i < mat.len()`, `k < kk`
pub struct Ring<X: Val = Fq> {
    pub mat: Vec<Vec<Poly>>,
    pub kk: usize,
    pub x: Vec<V<X>>,
    pub extra: Vec<V<X>>,
    pub rhs: Vec<Fq>,
}

/// The layout of the encryption's `N`-value short vectors (ARCH-POS-0031 Change 2026-11-30): L3 in every build; L0-L2
/// only under `pool-layouts` (measurement)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// every value, square and range bit in the shared sparse row groups
    #[cfg(feature = "pool-layouts")]
    L0,
    /// big groups at the preset's columns, the last rows padded
    #[cfg(feature = "pool-layouts")]
    L1,
    /// L1 at the largest column count up to the preset's that divides `N` (the caller's `ell`)
    #[cfg(feature = "pool-layouts")]
    L2,
    /// big groups of full rows at the preset's columns, the `N mod l` remaining values sparse, one norm over both
    L3,
}

impl Layout {
    /// the layouts of this build
    pub fn all() -> &'static [Layout] {
        #[cfg(feature = "pool-layouts")]
        return &[Layout::L0, Layout::L1, Layout::L2, Layout::L3];
        #[cfg(not(feature = "pool-layouts"))]
        &[Layout::L3]
    }
}

/// a big group (the crate's `cs::Big`): `n` values in `nr` value rows, their squares in `nr` rows and `bits` bit rows
/// per value row; `x + off = sum_j 2^j b_j` in every column (the combination's `beta` form) and `sum x^2 + slack = B^2`
/// over the square rows (`ones`) and the sparse remainder's squares
pub struct Big {
    pub base: usize,
    pub n: usize,
    pub nr: usize,
    pub bits: usize,
    pub off: i64,
    pub b2: i64,
    pub slack: usize,
    pub rest: Vec<usize>,
}

impl Big {
    fn vrow(&self, r: usize) -> usize {
        self.base + r
    }
    fn srow(&self, r: usize) -> usize {
        self.base + self.nr + r
    }
    fn brow(&self, j: usize, r: usize) -> usize {
        self.base + (2 + j) * self.nr + r
    }
}

/// the panic of an honest builder's [`B::check`] and [`B::circuit`] when a value was outside its range (a cheat prover
/// sets `B::honest` false)
pub const RANGE_OVERFLOW: &str = "RangeOverflow";

/// The constraint builder over values `X` ([`Val`]): `B` (`B<Fq>`) carries the witness (the prover, the reference
/// build, the circuit cache's factored build); [`Pass`] (`B<NoVal>`) is the verifier's constants-only pass over a
/// cached circuit, with no witness row and no value at all
pub struct B<X: Val = Fq> {
    pub ell: usize,
    vals: X::Rows,
    open: Vec<(G, usize, usize)>,
    pub triples: Vec<(usize, usize, usize)>,
    pub lin: Vec<(Vec<(usize, Fq)>, Fq)>,
    pub rings: Vec<Ring<X>>,
    pub bigs: Vec<Big>,
    pub layout: Layout,
    /// an out-of-range value's bits wrap and its constraint fails; with `honest` [`B::check`] and [`B::circuit`] also
    /// panic [`RANGE_OVERFLOW`]. False for a cheat witness, the verifier's zeros and `rel::prove`
    pub honest: bool,
    /// 1 once a range's word overflowed ([`Val::range_word`]): a value, so only `B<Fq>` reads it (code review round 3
    /// D-5)
    over: X,
    /// the pool circuit cache's factored build (`circuit_cache::build_shape`, owner 2026-12-07): [`B::name`] gives a
    /// form of two or more terms a virtual slot `VIRT + x` whose terms are `virt[x]`, so every constraint that uses it
    /// carries one term instead of the whole form; the verifier's combination weighs the virtual slot once and then
    /// scatters its weight to the terms ([`CachedCircuit::virt`]). Never in a prover's build or the reference
    pub factor: bool,
    pub virt: Vec<Vec<(usize, Fq)>>,
}

// test only: the pass's permutation by the generic path (the reference of the values-free pass's differential,
// `pool::rel::pass_tests`); never in a library build
#[cfg(test)]
thread_local! {
    pub(crate) static GENERIC_PERM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn generic_perm() -> bool {
    GENERIC_PERM.with(std::cell::Cell::get)
}

#[cfg(not(test))]
const fn generic_perm() -> bool {
    false
}

/// the first virtual slot of a factored build ([`B::factor`]): above every real slot (`m l` is below 2^18 at every
/// set; [`CachedCircuit::new`] refuses a build that reaches it), so a form's virtual terms sort after its real ones;
/// [`CachedCircuit::new`] moves them to `m l + x`. 2^30: a wasm32 `usize` holds it (it was 2^48, which does not
/// compile there)
pub const VIRT: usize = 1 << 30;

/// The verifier's per-call constants-only pass over a cached circuit (the pool circuit cache, 2026-12-07; owner
/// 2026-12-09, research P1b): no slot's form carries a term, so a form is its constant; the constraints' right-hand
/// sides, the ring rows' matrices and constants, the rows, the triples and the big groups come out as a full build's,
/// the terms come from the variant's [`CachedCircuit`]. It keeps no value ([`NoVal`]): no witness row, no form value.
/// The guarantee is the compiler's: verifier code that reads a value from the pass does not compile,
/// ```compile_fail,E0308
/// fn read(b: &pqzh_ligero::pool::cs::Pass) -> pqzh_ligero::fq::Fq {
///     b.rings[0].x[0].v
/// }
/// ```
/// ```compile_fail,E0599
/// fn rows(b: &pqzh_ligero::pool::cs::Pass) -> usize {
///     b.rows().len()
/// }
/// ```
/// and a pass has no circuit or combination of its own (its forms carry no term): only the cached circuit's
/// ([`Pass::comb_with`], review A-1 / C-2),
/// ```compile_fail,E0599
/// fn circuit(b: &pqzh_ligero::pool::cs::Pass) {
///     let _ = b.circuit();
/// }
/// ```
/// ```compile_fail,E0599
/// fn comb(b: &pqzh_ligero::pool::cs::Pass, rho: pqzh_ligero::fq::F4) {
///     let _ = b.comb(rho);
/// }
/// ```
/// while the same reads compile on a builder that carries the witness (the control):
/// ```
/// fn read(b: &pqzh_ligero::pool::cs::B) -> (pqzh_ligero::fq::Fq, usize) {
///     (b.rings[0].x[0].v, b.rows().len())
/// }
/// fn circuit(b: &pqzh_ligero::pool::cs::B, rho: pqzh_ligero::fq::F4) {
///     let _ = (b.circuit(), b.comb(rho));
/// }
/// ```
pub type Pass = B<NoVal>;

/// test only: a builder's state without its values, for the values-free pass's differential (`pool::rel::pass_tests`):
/// the row count, the open columns, the triples, every linear constraint, every ring block (matrices, `kk`, right-hand
/// sides, each form's constant), the big groups, the virtual slots; with `terms` every form's terms too
#[cfg(test)]
#[derive(PartialEq, Debug)]
pub(crate) struct Shape {
    m: usize,
    open: Vec<(G, usize, usize)>,
    triples: Vec<(usize, usize, usize)>,
    lin: Vec<FormShape>,
    rings: Vec<RingShape>,
    bigs: Vec<BigShape>,
    virt: Vec<Vec<(usize, Fq)>>,
    flags: (usize, Layout, bool, bool),
}

#[cfg(test)]
type FormShape = (Option<Vec<(usize, Fq)>>, Fq);

#[cfg(test)]
type BigShape = (usize, usize, usize, usize, i64, i64, usize, Vec<usize>);

#[cfg(test)]
type RingShape = (
    Vec<Vec<Poly>>,
    usize,
    Vec<Fq>,
    Vec<FormShape>,
    Vec<FormShape>,
);

#[cfg(test)]
impl<X: Val> B<X> {
    pub(crate) fn shape(&self, terms: bool) -> Shape {
        let t = |x: &[(usize, Fq)]| terms.then(|| x.to_vec());
        let f = |v: &[V<X>]| v.iter().map(|x| (t(&x.t), x.k)).collect::<Vec<_>>();
        Shape {
            m: self.m(),
            open: self.open.clone(),
            triples: self.triples.clone(),
            lin: self.lin.iter().map(|(x, r)| (t(x), *r)).collect(),
            rings: self
                .rings
                .iter()
                .map(|r| (r.mat.clone(), r.kk, r.rhs.clone(), f(&r.x), f(&r.extra)))
                .collect(),
            bigs: self
                .bigs
                .iter()
                .map(|g| {
                    (
                        g.base,
                        g.n,
                        g.nr,
                        g.bits,
                        g.off,
                        g.b2,
                        g.slack,
                        g.rest.clone(),
                    )
                })
                .collect(),
            virt: self.virt.clone(),
            flags: (self.ell, self.layout, self.honest, self.factor),
        }
    }
}

/// review P-C: the witness rows and the ring forms' values are cleared on every exit (`lib.rs` `Wipe`)
impl<X: Val> Wipe for B<X> {
    fn wipe(&mut self) {
        X::wipe_rows(&mut self.vals);
        self.over.wipe_val();
        for r in &mut self.rings {
            r.x.wipe();
            r.extra.wipe();
        }
    }
}

impl<X: Val> Drop for B<X> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl B {
    /// the witness rows (`m x l`)
    pub fn rows(&self) -> &[Vec<Fq>] {
        &self.vals
    }
}

impl Pass {
    /// the verifier's constants-only pass
    pub fn pass(ell: usize, layout: Layout) -> Pass {
        B::new(ell, layout)
    }
}

impl<X: Val> B<X> {
    /// an empty builder: `B<Fq>` carries the witness, [`Pass`] (`B<NoVal>`) none (its value type comes from the
    /// use, as in the relations' `build_mode`, whose `B::new(ell, Layout::L3)` the pool id's digest row reads, PQP-0051)
    pub fn new(ell: usize, layout: Layout) -> B<X> {
        B {
            ell,
            vals: X::Rows::default(),
            open: vec![],
            triples: vec![],
            lin: vec![],
            rings: vec![],
            bigs: vec![],
            layout,
            honest: true,
            over: X::from(Fq::ZERO),
            factor: false,
            virt: vec![],
        }
    }
    pub fn m(&self) -> usize {
        X::nrows(&self.vals)
    }
    /// a fresh column of group `g`: its rows' base and the column
    fn col(&mut self, g: G) -> (usize, usize) {
        if let Some(e) = self.open.iter_mut().find(|e| e.0 == g && e.2 < self.ell) {
            e.2 += 1;
            return (e.1, e.2 - 1);
        }
        let base = self.m();
        for _ in 0..g.rows() {
            X::push_row(&mut self.vals, self.ell);
        }
        match g {
            G::Free => {}
            G::Bit => self.triples.push((base, base, base)),
            G::Sq => self.triples.push((base, base, base + 1)),
            G::Mul => self.triples.push((base, base + 1, base + 2)),
            G::Cube => self
                .triples
                .extend([(base, base, base + 1), (base + 1, base, base + 2)]),
        }
        self.open.retain(|e| e.0 != g);
        self.open.push((g, base, 1));
        (base, 0)
    }
    fn put(&mut self, row: usize, c: usize, v: X) -> usize {
        X::set(&mut self.vals, row, c, v);
        row * self.ell + c
    }
    /// slot `s`'s form: its term, none in the constants-only pass ([`Pass`])
    fn sv(&self, s: usize, v: X) -> V<X> {
        if X::PASS {
            V {
                t: vec![],
                k: Fq::ZERO,
                v,
            }
        } else {
            V::slot(s, v)
        }
    }
    pub fn free(&mut self, v: impl Into<X>) -> V<X> {
        self.free_at(v.into()).0
    }
    /// [`B::free`] and its slot
    fn free_at(&mut self, v: X) -> (V<X>, usize) {
        let (r, c) = self.col(G::Free);
        let s = self.put(r, c, v);
        (self.sv(s, v), s)
    }
    pub fn frees(&mut self, v: &[Fq]) -> Vec<V<X>> {
        v.iter().map(|&x| self.free(x)).collect()
    }
    /// a slot under `x x = x` (boolean)
    pub fn bit(&mut self, v: impl Into<X>) -> V<X> {
        let v = v.into();
        let (r, c) = self.col(G::Bit);
        let s = self.put(r, c, v);
        self.sv(s, v)
    }
    /// `v` itself, or in a factored build ([`B::factor`]) a form of one virtual slot holding `v`'s terms (its constant
    /// and value kept): the same constraints once each virtual slot is expanded, so the same combination
    pub fn name(&mut self, v: &V<X>) -> V<X> {
        if !self.factor || v.t.len() < 2 {
            return v.clone();
        }
        self.virt.push(v.t.clone());
        V {
            t: vec![(VIRT + self.virt.len() - 1, Fq::ONE)],
            k: v.k,
            v: v.v,
        }
    }
    /// `a = b` as linear forms
    pub fn eq(&mut self, a: &V<X>, b: &V<X>) {
        let d = a.sub(b);
        self.lin.push((d.t, -d.k));
    }
    /// `a = c` (a public constant)
    pub fn eq_pub(&mut self, a: &V<X>, c: Fq) {
        self.lin.push((a.t.clone(), c - a.k));
    }
    /// `x y` as a new slot (`x`, `y` copied into the Mul column)
    pub fn mul(&mut self, x: &V<X>, y: &V<X>) -> V<X> {
        let (r, c) = self.col(G::Mul);
        let s = self.put(r, c, x.v);
        let sx = self.sv(s, x.v);
        let s = self.put(r + 1, c, y.v);
        let sy = self.sv(s, y.v);
        self.eq(&sx, x);
        self.eq(&sy, y);
        let z = x.v.mul(y.v);
        let s = self.put(r + 2, c, z);
        self.sv(s, z)
    }
    /// `x^3` as a new slot
    pub fn cube(&mut self, x: &V<X>) -> V<X> {
        let (r, c) = self.col(G::Cube);
        let s = self.put(r, c, x.v);
        let a = self.sv(s, x.v);
        self.eq(&a, x);
        self.put(r + 1, c, x.v.square());
        let z = x.v.cube();
        let s = self.put(r + 2, c, z);
        self.sv(s, z)
    }
    /// `(x, x^2)` committed in a Sq column: `x`'s own slot is the value
    pub fn sq(&mut self, v: impl Into<X>) -> (V<X>, V<X>) {
        let (x, z, _) = self.sq_at(v.into());
        (x, z)
    }
    /// [`B::sq`] and the square's slot
    fn sq_at(&mut self, v: X) -> (V<X>, V<X>, usize) {
        let (r, c) = self.col(G::Sq);
        let s = self.put(r, c, v);
        let x = self.sv(s, v);
        let sz = self.put(r + 1, c, v.square());
        (x, self.sv(sz, v.square()), sz)
    }
    /// `x` in `[0, 2^bits)`: `bits` boolean slots summing to `x`. On a value outside the bits wrap and the sum
    /// constraint fails, and the overflow is recorded for the honest builder's panic ([`B::honest`])
    pub fn range(&mut self, x: &V<X>, bits: u32) {
        self.range_off(x, bits as usize, 0);
    }
    /// `x + off` in `bits` bits
    fn range_off(&mut self, x: &V<X>, bits: usize, off: i64) {
        let s = self.int(x.v, bits, off);
        self.eq(x, &s);
    }
    /// an integer of `bits` boolean slots less `off`, `v` its value, as a linear form (no slot of its own)
    pub(crate) fn int(&mut self, v: X, bits: usize, off: i64) -> V<X> {
        let w = v.range_word(off, bits, &mut self.over);
        let bs: Vec<V<X>> = (0..bits).map(|j| self.bit(w.bit(j))).collect();
        let mut s = V::konst(Fq::from_i64(-off));
        for (j, b) in bs.iter().enumerate() {
            s = s.add(&b.scale(Fq(1 << j)));
        }
        s
    }
    /// a short vector: each value in its Sq column with its range, and `sum x^2 + slack = bound^2`
    pub fn short(&mut self, xs: &[i64], bound: usize) -> Vec<V<X>> {
        let (vs, sq) = self.sparse(xs, bound);
        self.norm(&sq, xs, bound);
        vs
    }
    pub(crate) fn norm(&mut self, sq: &[V<X>], xs: &[i64], bound: usize) {
        let b2 = (bound * bound) as i64;
        let l2 = xs
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let slack = self.free(Fq::from_i64(b2) - l2);
        self.range_off(&slack, blen(b2 as usize), 0);
        let s = sum(sq).add(&slack);
        self.eq_pub(&s, Fq(b2 as u64));
    }
    pub(crate) fn sparse(&mut self, xs: &[i64], bound: usize) -> (Vec<V<X>>, Vec<V<X>>) {
        let (vs, sq, _) = self.sparse_at(xs, bound);
        (vs, sq)
    }
    /// [`B::sparse`] and the squares' slots
    fn sparse_at(&mut self, xs: &[i64], bound: usize) -> (Vec<V<X>>, Vec<V<X>>, Vec<usize>) {
        let (bits, off) = range_of(bound);
        let (mut vs, mut sq, mut at) = (vec![], vec![], vec![]);
        for &x in xs {
            let (v, z, s) = self.sq_at(X::from(Fq::from_i64(x)));
            self.range_off(&v, bits, off);
            vs.push(v);
            sq.push(z);
            at.push(s);
        }
        (vs, sq, at)
    }

    /// one of the encryption's `N`-value short vectors (`r`, `e1`) in the builder's layout
    pub fn long(&mut self, xs: &[i64], bound: usize) -> Vec<V<X>> {
        match self.layout {
            #[cfg(feature = "pool-layouts")]
            Layout::L0 => self.short(xs, bound),
            _ => self.big(xs, bound),
        }
    }

    /// a short vector as a big group: its values' slots; at L3 the full rows only, the rest sparse in its norm
    fn big(&mut self, xs: &[i64], bound: usize) -> Vec<V<X>> {
        let (bits, off) = range_of(bound);
        let ell = self.ell;
        let (n, nr) = match self.layout {
            Layout::L3 => (xs.len() / ell * ell, xs.len() / ell),
            #[cfg(feature = "pool-layouts")]
            _ => (xs.len(), xs.len().div_ceil(ell)),
        };
        let g = Big {
            base: self.m(),
            n,
            nr,
            bits,
            off,
            b2: (bound * bound) as i64,
            slack: 0,
            rest: vec![],
        };
        for _ in 0..nr * (2 + bits) {
            X::push_row(&mut self.vals, ell);
        }
        for r in 0..nr {
            self.triples.push((g.vrow(r), g.vrow(r), g.srow(r)));
            for j in 0..bits {
                self.triples
                    .push((g.brow(j, r), g.brow(j, r), g.brow(j, r)));
            }
            // the values; the pass has no row to fill
            if X::PASS {
                continue;
            }
            for c in 0..ell {
                let x = Fq::from_i64(xs.get(r * ell + c).copied().unwrap_or(0));
                X::set(&mut self.vals, g.vrow(r), c, X::from(x));
                X::set(&mut self.vals, g.srow(r), c, X::from(x * x));
                let u = X::from(x).range_word(off, bits, &mut self.over);
                for j in 0..bits {
                    X::set(&mut self.vals, g.brow(j, r), c, u.bit(j));
                }
            }
        }
        let (rest, _, rsq) = self.sparse_at(&xs[n..], bound);
        // a cheat (test-hooks): the slack from the full rows alone, the remainder over the norm
        let l2 = xs[..if cheat!(L3Rest) { n } else { xs.len() }]
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let (slack, slack_at) = self.free_at(X::from(Fq::from_i64(g.b2) - l2));
        self.range_off(&slack, blen(g.b2 as usize), 0);
        let vs = (0..n)
            .map(|i| {
                self.sv(
                    g.vrow(i / ell) * ell + i % ell,
                    X::from(Fq::from_i64(xs[i])),
                )
            })
            .chain(rest)
            .collect();
        self.bigs.push(Big {
            slack: slack_at,
            rest: rsq,
            ..g
        });
        vs
    }

    /// a ring-row block (the encryption's `u`, `v` rows)
    pub fn ring_rows(&mut self, r: Ring<X>) {
        self.rings.push(r);
    }

    // ---- the pool hash ----

    /// the pool permutation of matrix `m` on 16 linear forms (PQP-0010): x^3 per S-box as a Cube column
    pub fn perm(&mut self, m: PoolMatrix, s: [V<X>; 16]) -> [V<X>; 16] {
        // the pass's forms carry no term (none is ever made there): its own path, on constants alone
        if X::PASS && s.iter().all(|x| x.t.is_empty()) && !generic_perm() {
            return self.perm_pass(m, &s);
        }
        let c = consts(m);
        let me = |s: &[V<X>; 16]| -> [V<X>; 16] {
            std::array::from_fn(|i| {
                (0..16).fold(V::konst(Fq::ZERO), |a, j| {
                    a.lin(Fq::ONE, &s[j], Fq(c.me[i][j]))
                })
            })
        };
        let mut s = me(&s);
        for r in 0..c.rf {
            if r == c.rf / 2 {
                for &rc in c.rc_part {
                    s[0] = self.cube(&s[0].addc(Fq(rc)));
                    let t = sum(&s);
                    s = std::array::from_fn(|i| t.lin(Fq::ONE, &s[i], Fq(c.mu[i])));
                }
            }
            let x: [V<X>; 16] = std::array::from_fn(|i| s[i].addc(Fq(c.rc_full[r][i])));
            let cubed: [V<X>; 16] = std::array::from_fn(|i| self.cube(&x[i]));
            s = me(&cubed);
        }
        s
    }

    /// [`B::perm`] in the verifier's constants-only pass (owner 2026-12-09, research P1b): every input form is its
    /// constant (no term, no value), so the permutation runs on the sixteen constants as plain `Fq`, with the same
    /// columns, triples and constraints as the generic path: each S-box takes a Cube column and pushes `(no term, k)`
    /// (the generic [`B::cube`]'s `eq(a, x)` with `a` a term-free slot form of constant 0), and its output is a
    /// term-free slot of constant 0. Only the pass takes it (`X::PASS`)
    fn perm_pass(&mut self, m: PoolMatrix, s: &[V<X>; 16]) -> [V<X>; 16] {
        let c = consts(m);
        let mut k: [Fq; 16] =
            std::array::from_fn(|i| (0..16).fold(Fq::ZERO, |a, j| a + Fq(c.me[i][j]) * s[j].k));
        for r in 0..c.rf {
            if r == c.rf / 2 {
                for &rc in c.rc_part {
                    self.cube_pass(k[0] + Fq(rc));
                    k[0] = Fq::ZERO;
                    let t = k.iter().fold(Fq::ZERO, |a, &x| a + x);
                    for i in 0..16 {
                        k[i] = t + Fq(c.mu[i]) * k[i];
                    }
                }
            }
            for i in 0..16 {
                self.cube_pass(k[i] + Fq(c.rc_full[r][i]));
            }
            // the S-box outputs are term-free slots of constant 0: so is every form of the linear layer
            k = [Fq::ZERO; 16];
        }
        std::array::from_fn(|i| V {
            t: vec![],
            k: k[i],
            v: X::from(Fq::ZERO),
        })
    }

    /// [`B::cube`] of the term-free form of constant `k` in the pass: its Cube column and the constraint `(no term, k)`
    fn cube_pass(&mut self, k: Fq) {
        self.col(G::Cube);
        self.lin.push((vec![], k));
    }

    /// the number of weight exponents the combination uses
    pub fn nweights(&self) -> u64 {
        1 + self.lin.len() as u64
            + self
                .rings
                .iter()
                .map(|r| (r.mat.len() * r.kk) as u64)
                .sum::<u64>()
            + self
                .bigs
                .iter()
                .map(|g| (g.nr * self.ell + 1) as u64)
                .sum::<u64>()
    }
}

impl B {
    fn val(&self, s: usize) -> Fq {
        self.vals[s / self.ell][s % self.ell]
    }

    /// the honest builder's diagnostic, outside the shared construction (code review round 3 D-5): a panic
    /// [`RANGE_OVERFLOW`] when a value was outside its range
    fn refuse_overflow(&self) {
        assert!(
            !self.honest || !crate::ct::verdict(self.over.0 != 0),
            "{RANGE_OVERFLOW}"
        );
    }

    /// the honest prover's check: every triple, linear constraint, ring row, range and norm holds. Every comparison runs
    /// on the secret witness, so each is a word without a branch (`a.0 ^ b.0`, nonzero where they differ; `Fq` is
    /// canonical) OR-ed into one word over the whole public shape, declassified once (`ct::verdict`) into one error:
    /// the PQZH relations' review P-B form in `cs.rs`. The work done is the public shape's, a rejected witness included
    /// (L0+L1 review cx C-1 = L-1; pqz-pool L1 Task 26a's ctgrind check)
    pub fn check(&self) -> Result<(), String> {
        self.refuse_overflow();
        let ne = |a: Fq, b: Fq| a.0 ^ b.0;
        let mut bad = 0u64;
        for &(x, y, z) in &self.triples {
            for c in 0..self.ell {
                bad |= ne(self.vals[x][c] * self.vals[y][c], self.vals[z][c]);
            }
        }
        for (t, rhs) in &self.lin {
            bad |= ne(
                t.iter().fold(Fq::ZERO, |a, &(s, c)| a + c * self.val(s)),
                *rhs,
            );
        }
        for r in &self.rings {
            for (o, row) in r.mat.iter().enumerate() {
                for k in 0..r.kk {
                    let e = &r.extra[o * r.kk + k];
                    let mut a = e.t.iter().fold(e.k, |a, &(s, c)| a + c * self.val(s));
                    for (j, p) in row.iter().enumerate() {
                        for mm in 0..D {
                            let x = &r.x[j * D + mm];
                            let xv = x.t.iter().fold(x.k, |a, &(s, c)| a + c * self.val(s));
                            a += coef(p, k, mm) * xv;
                        }
                    }
                    bad |= ne(a, r.rhs[o * r.kk + k]);
                }
            }
        }
        for g in &self.bigs {
            let mut l2 = self.val(g.slack);
            for r in 0..g.nr {
                for c in 0..self.ell {
                    let bits = (0..g.bits)
                        .fold(Fq::ZERO, |a, j| a + Fq(1 << j) * self.vals[g.brow(j, r)][c]);
                    bad |= ne(self.vals[g.vrow(r)][c] + Fq::from_i64(g.off), bits);
                    l2 += self.vals[g.srow(r)][c];
                }
            }
            for &z in &g.rest {
                l2 += self.val(z);
            }
            bad |= ne(l2, Fq::from_i64(g.b2));
        }
        if crate::ct::verdict(bad != 0) {
            return Err("the witness does not satisfy the circuit".into());
        }
        Ok(())
    }
}

/// a builder's own circuit and combination: only on one whose forms carry their terms (`B<Fq>`); a [`Pass`] has none
/// of its own (review A-1 / C-2: its forms carry no term), only the cached circuit's ([`Pass::comb_with`])
impl B {
    /// the circuit (rows, triples, this builder's combination) for the crate's Ligero
    pub fn circuit(&self) -> Circuit<'_> {
        self.refuse_overflow();
        Circuit {
            m: self.m(),
            triples: &self.triples,
            comb: Box::new(|rho| self.comb(rho)),
        }
    }

    /// the combination for `rho`: constraint `e` gets weight `rho^e`, `e = 1, 2, ...` (sparse first, then the ring rows,
    /// then the big groups' range and norm forms; review PQH-4: no exponent 0). Its relation-sized buffers are reserved
    /// fallibly (L0 review group 3: `Err(Oom)`, pqz-ffi's `NodeFault`, never an abort)
    pub fn comb(&self, rho: F4) -> Result<Comb, Oom> {
        self.comb_in(None, rho, true)
    }

    /// test-hooks: [`B::comb`] as before spike C (each ring constraint's kk-term sum per `(o, j, m)`, every slot reduced):
    /// the reference of `tests/pool_circuit_cache.rs`
    #[cfg(feature = "test-hooks")]
    pub fn comb_reference(&self, rho: F4) -> Result<Comb, Oom> {
        self.comb_in(None, rho, false)
    }
}

impl Pass {
    /// [`B::comb`] of a constants-only pass over the variant's cached circuits and the statement's words that scale a form: the
    /// same combination as a full build of the statement (the pool circuit cache; `tests/pool_circuit_cache.rs`). The
    /// cache is required: the pass's own forms carry no term
    pub fn comb_with(&self, cache: (&CachedCircuit, [Fq; SCALES]), rho: F4) -> Result<Comb, Oom> {
        self.comb_in(Some(cache), rho, true)
    }
}

impl<X: Val> B<X> {
    /// `rec`: the ring rows by [`ring_rec`] and the zero-sum slots skipped (spike C, owner 2026-12-07); else the
    /// per-row sums (the reference). The same field values either way: F_q^4 is exact, only the order of the sums moves
    fn comb_in(
        &self,
        cache: Option<(&CachedCircuit, [Fq; SCALES])>,
        rho: F4,
        rec: bool,
    ) -> Result<Comb, Oom> {
        let (m, ell) = (self.m(), self.ell);
        fn filled<T: Clone>(n: usize, x: T) -> Result<Vec<T>, Oom> {
            let mut v = try_vec(n)?;
            v.resize(n, x);
            Ok(v)
        }
        let mut own: Vec<Option<Vec<F4>>> = filled(m, None)?;
        // the real slots, then the cached circuit's virtual slots ([`CachedCircuit::virt`])
        let nv = cache.map_or(0, |(kp, _)| kp.virt.len());
        let mut acc = filled(m * ell + nv, Acc4::default())?;
        let mut rhs = F4::ZERO;
        let mut w = rho;
        let mut n = 1u64;
        let add = |acc: &mut Vec<Acc4>, t: &[(usize, Fq)], k: Fq, b: Fq, w: F4, rhs: &mut F4| {
            for &(s, c) in t {
                acc[s].add(&w, c);
            }
            *rhs += w * (b - k);
        };
        let mut at = [0usize; SCALES];
        for (e, (t, b)) in self.lin.iter().enumerate() {
            let t = cache.map_or(&t[..], |(kp, _)| &kp.lin[e][..]);
            add(&mut acc, t, Fq::ZERO, *b, w, &mut rhs);
            if let Some((kp, x)) = cache {
                for i in 0..SCALES {
                    while let Some(&(_, s, c)) = kp.scaled[i].get(at[i]).filter(|x| x.0 == e) {
                        acc[s].add(&w, x[i] * c);
                        at[i] += 1;
                    }
                }
            }
            w = w * rho;
            n += 1;
        }
        #[cfg(feature = "stage-clock")]
        let t_ring = std::time::Instant::now();
        for (ri, r) in self.rings.iter().enumerate().filter(|_| rec) {
            // constraint (o, k) weighs w_o rho^k (w one step per (o, k)); its extra form and right-hand side
            let mut wo = try_vec(r.mat.len())?;
            for o in 0..r.mat.len() {
                wo.push(w);
                for k in 0..r.kk {
                    let e = &r.extra[o * r.kk + k];
                    let t = cache.map_or(&e.t[..], |(kp, _)| &kp.rings[ri].1[o * r.kk + k][..]);
                    add(&mut acc, t, e.k, r.rhs[o * r.kk + k], w, &mut rhs);
                    w = w * rho;
                    n += 1;
                }
            }
            let xt = |i: usize| cache.map_or(&r.x[i].t[..], |(kp, _)| &kp.rings[ri].0[i][..]);
            ring_rec(r, &wo, rho, xt, &mut acc, &mut rhs)?;
        }
        // the reference: per (o, j, m) the kk-term sum of the ring constraints' weights
        for (ri, r) in self.rings.iter().enumerate().filter(|_| !rec) {
            for (o, row) in r.mat.iter().enumerate() {
                let ws: Vec<F4> = (0..r.kk)
                    .map(|_| {
                        let x = w;
                        w = w * rho;
                        n += 1;
                        x
                    })
                    .collect();
                for k in 0..r.kk {
                    let e = &r.extra[o * r.kk + k];
                    let t = cache.map_or(&e.t[..], |(kp, _)| &kp.rings[ri].1[o * r.kk + k][..]);
                    add(&mut acc, t, e.k, r.rhs[o * r.kk + k], ws[k], &mut rhs);
                }
                for (j, p) in row.iter().enumerate() {
                    for mm in 0..D {
                        let mut a = Acc4::default();
                        for (k, wk) in ws.iter().enumerate() {
                            a.add(wk, coef(p, k, mm));
                        }
                        let g = a.get();
                        let x = &r.x[j * D + mm];
                        let t = &x.t[..];
                        for &(s, c) in t {
                            acc[s].add(&g, c);
                        }
                        rhs -= g * x.k;
                    }
                }
            }
        }
        #[cfg(feature = "stage-clock")]
        super::clock::add(3, t_ring);
        let (mut beta, mut ones) = (filled(m, F4::ZERO)?, filled(m, F4::ZERO)?);
        if !self.bigs.is_empty() {
            let mut sum_beta = F4::ZERO;
            let mut pw = F4::ONE;
            for _ in 0..ell {
                sum_beta += pw;
                pw = pw * rho;
            }
            let rho_l = pw;
            for g in &self.bigs {
                for r in 0..g.nr {
                    beta[g.vrow(r)] += w;
                    for j in 0..g.bits {
                        beta[g.brow(j, r)] -= w * Fq(1 << j);
                    }
                    rhs -= w * sum_beta * Fq::from_i64(g.off);
                    w = w * rho_l;
                    n += ell as u64;
                }
                for r in 0..g.nr {
                    ones[g.srow(r)] += w;
                }
                acc[g.slack].add(&w, Fq::ONE);
                for &z in &g.rest {
                    acc[z].add(&w, Fq::ONE);
                }
                rhs += w * Fq::from_i64(g.b2);
                w = w * rho;
                n += 1;
            }
        }
        // the virtual slots, last first: each one's weight to its terms (real slots and earlier virtual slots only, so
        // a virtual slot's weight is whole before it is scattered). Field arithmetic is exact: every real slot gets the
        // sum the expanded forms give it
        if let Some((kp, _)) = cache {
            for (x, f) in kp.virt.iter().enumerate().rev() {
                let a = acc[m * ell + x];
                if a.is_zero() {
                    continue;
                }
                let g = a.get();
                for &(s, c) in f.iter() {
                    acc[s].add(&g, c);
                }
            }
        }
        for (s, a) in acc.iter().enumerate().take(m * ell) {
            // a slot no term reached: zero, no reduction (spike C `RecSkip`)
            if rec && a.is_zero() {
                continue;
            }
            let v = a.get();
            if v != F4::ZERO {
                let row = &mut own[s / ell];
                if row.is_none() {
                    *row = Some(filled(ell, F4::ZERO)?);
                }
                if let Some(r) = row {
                    r[s % ell] = v;
                }
            }
        }
        Ok(Comb {
            own,
            beta,
            ones,
            rhs,
            nweights: n,
        })
    }
}

/// A variant's cached circuits (the pool circuit cache, 2026-12-07): the terms of its zero statement's linear constraints and ring forms,
/// and per statement word that scales a form the terms it multiplies (`creator_change`'s `x salt`, op 17's rates; the only values that
/// scales a form; every other one enters a constant, a right-hand side or a ring matrix). The terms of any statement
/// of the variant are these plus `word_i` times that word's: [`CachedCircuit::new`] checks the rest of the shape is the same
pub struct CachedCircuit {
    pub m: usize,
    pub triples: Vec<(usize, usize, usize)>,
    /// per linear constraint its terms, a [`Form`] shared with every equal one ([`intern`])
    pub lin: Vec<Form>,
    /// per word of `rel::scales_mut`: `(constraint, slot, coefficient)`, constraints ascending
    pub scaled: [Vec<(usize, usize, Fq)>; SCALES],
    /// per ring block: its `x` forms' and `extra` forms' terms
    pub rings: Vec<(Vec<Form>, Vec<Form>)>,
    /// the factored build's virtual slots ([`B::name`], owner 2026-12-07): slot `m l + x` stands for `virt[x]`'s terms,
    /// which are real slots and virtual slots below `m l + x` only; any form above may carry virtual slots
    pub virt: Vec<Form>,
}

/// one linear form's terms `(slot, coefficient)`, stored once per process for every equal form of every variant (the
/// exact dedup, owner 2026-12-07: 28.3 M terms in 637 k constraints are 2.84 M terms in 66 k distinct forms)
pub type Form = std::sync::Arc<[(usize, Fq)]>;

/// the forms cached in this process, each once
static FORMS: std::sync::Mutex<Option<std::collections::HashSet<Form>>> =
    std::sync::Mutex::new(None);

/// `t` as the process' one [`Form`] equal to it
pub fn intern(t: &[(usize, Fq)]) -> Form {
    let mut g = FORMS.lock().unwrap_or_else(|e| e.into_inner());
    let set = g.get_or_insert_with(Default::default);
    if let Some(f) = set.get(t) {
        return f.clone();
    }
    let f: Form = t.into();
    set.insert(f.clone());
    f
}

/// the distinct forms cached in this process and the bytes of their terms
pub fn interned() -> (usize, usize) {
    let g = FORMS.lock().unwrap_or_else(|e| e.into_inner());
    let n = g.as_ref().map_or(0, |s| s.len());
    let t = g
        .as_ref()
        .map_or(0, |s| s.iter().map(|f| f.len()).sum::<usize>());
    (n, t * std::mem::size_of::<(usize, Fq)>() + n * 16)
}

impl CachedCircuit {
    /// the cached circuits of `base` (the zero statement's build) and `unit` (per word that scales a form its build with that
    /// word 1); `None` if a unit build differs from `base` in anything but its linear terms
    pub fn new(base: &B, unit: &[B]) -> Option<CachedCircuit> {
        let terms = |v: &[V]| v.iter().map(|x| x.t.clone()).collect::<Vec<_>>();
        // a virtual slot VIRT + x moved to m l + x (above every real slot: the terms' order is kept)
        let top = base.m() * base.ell;
        if top > VIRT {
            return None;
        }
        let re = |s: usize| if s >= VIRT { top + (s - VIRT) } else { s };
        let form =
            |t: &[(usize, Fq)]| intern(&t.iter().map(|&(s, c)| (re(s), c)).collect::<Vec<_>>());
        let forms = |v: &[V]| v.iter().map(|x| form(&x.t)).collect::<Vec<_>>();
        let mut scaled: [Vec<_>; SCALES] = Default::default();
        for (u, scaled) in unit.iter().zip(&mut scaled) {
            let same = u.m() == base.m()
                && u.virt == base.virt
                && u.triples == base.triples
                && u.lin.len() == base.lin.len()
                && u.rings.len() == base.rings.len()
                && u.rings
                    .iter()
                    .zip(&base.rings)
                    .all(|(a, b)| terms(&a.x) == terms(&b.x) && terms(&a.extra) == terms(&b.extra));
            if !same {
                return None;
            }
            for (e, (a, b)) in u.lin.iter().zip(&base.lin).enumerate() {
                let f = |t: &[(usize, Fq)]| V {
                    t: t.to_vec(),
                    k: Fq::ZERO,
                    v: Fq::ZERO,
                };
                scaled.extend(
                    f(&a.0)
                        .sub(&f(&b.0))
                        .t
                        .into_iter()
                        .map(|(s, c)| (e, re(s), c)),
                );
            }
        }
        Some(CachedCircuit {
            m: base.m(),
            triples: base.triples.clone(),
            lin: base.lin.iter().map(|x| form(&x.0)).collect(),
            scaled,
            rings: base
                .rings
                .iter()
                .map(|r| (forms(&r.x), forms(&r.extra)))
                .collect(),
            virt: base.virt.iter().map(|t| form(t)).collect(),
        })
    }

    /// the resident bytes of this shape without its forms' terms: its form references, triples and scaled terms (the
    /// terms are [`interned`]'s, once per process)
    pub fn bytes(&self) -> usize {
        16 * (self.lin.len()
            + self
                .rings
                .iter()
                .map(|(x, e)| x.len() + e.len())
                .sum::<usize>())
            + 16 * self.virt.len()
            + self.triples.len() * 24
            + self.scaled.iter().map(|x| x.len() * 24).sum::<usize>()
    }

    /// the bytes of this shape's distinct forms' terms, as if no other shape shared them (on-demand's cost of one variant)
    pub fn form_bytes(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        self.lin
            .iter()
            .chain(self.rings.iter().flat_map(|(x, e)| x.iter().chain(e)))
            .chain(&self.virt)
            .filter(|f| seen.insert(std::sync::Arc::as_ptr(f) as *const u8))
            .map(|f| f.len() * std::mem::size_of::<(usize, Fq)>() + 16)
            .sum()
    }
}

/// The ring rows' share of the combination (spike C `Rec`, owner 2026-12-07): with constraint `(o, k)`'s weight
/// `w_o rho^k`, the coefficient of `x_(j, m)` is `sum_o sum_k w_o rho^k coef(M_oj, k, m) = sum_k rho^k coef(a_j, k, m)`
/// with `a_j = sum_o w_o M_oj` (`coef` is linear in the polynomial), and `f_m = sum_(k < kk) rho^k (X^m a_j)_k` follows
/// `f_(m+1) = rho f_m - rho^kk (X^m a_j)_(kk-1) - (X^m a_j)_63` (PQZH's `cs::Bld::ring`): `rows cols D` products for
/// `a_j` and `3 D` per column, not `rows cols kk D`. `xt(i)`: the terms of `x_i` (the cached circuit's or the
/// builder's). The lazy sums of `a_j` take at most `rows` (<= 40) terms
fn ring_rec<'a, X: Val>(
    r: &Ring<X>,
    wo: &[F4],
    rho: F4,
    xt: impl Fn(usize) -> &'a [(usize, Fq)],
    acc: &mut [Acc4],
    rhs: &mut F4,
) -> Result<(), Oom> {
    let kk = r.kk;
    if kk == 0 {
        return Ok(()); // no constraint: nothing weighs the ring's forms
    }
    let mut rp = try_vec(kk + 1)?;
    rp.push(F4::ONE);
    for k in 1..=kk {
        rp.push(rp[k - 1] * rho);
    }
    let cols = r.mat.iter().map(Vec::len).max().unwrap_or(0);
    for j in 0..cols {
        let mut aa = [Acc4::default(); D];
        for (o, row) in r.mat.iter().enumerate() {
            if let Some(p) = row.get(j) {
                for t in 0..D {
                    aa[t].add(&wo[o], Fq::from_i64(p[t]));
                }
            }
        }
        let a: [F4; D] = aa.map(|x| x.get());
        // (X^m a)_i
        let xa = |m: usize, i: usize| if i >= m { a[i - m] } else { -a[i + D - m] };
        let mut f = F4::ZERO;
        for k in 0..kk {
            f += rp[k] * a[k];
        }
        for mm in 0..D {
            let x = &r.x[j * D + mm];
            for &(s, c) in xt(j * D + mm) {
                acc[s].add(&f, c);
            }
            *rhs -= f * x.k;
            f = rho * f - rp[kk] * xa(mm, kk - 1) - xa(mm, D - 1);
        }
    }
    Ok(())
}

/// the coefficient of `x_m` in `(p x)_k mod X^64 + 1`
pub fn coef(p: &Poly, k: usize, m: usize) -> Fq {
    if k >= m {
        Fq::from_i64(p[k - m])
    } else {
        -Fq::from_i64(p[k + D - m])
    }
}

/// bits of `x`
pub const fn blen(x: usize) -> usize {
    (usize::BITS - x.leading_zeros()) as usize
}

/// `(bits, off)` of `|x| <= b`: `x + 2^blen(b)` in `blen(b) + 1` bits (the crate's `range`)
pub const fn range_of(b: usize) -> (usize, i64) {
    (blen(b) + 1, 1 << blen(b))
}

/// review P-C on the pool (L0 review group 1: Codex C-2, R-2): the builder's witness rows and its ring forms' values
/// are cleared when it is dropped
#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn builder_wipe_clears_rows_and_ring_values() {
        let w = Fq(90_017_413);
        let mut b = B::new(8, Layout::L3);
        let x = b.free(w);
        b.bit(Fq::ONE);
        b.ring_rows(Ring {
            mat: vec![],
            kk: 0,
            x: vec![x.clone()],
            extra: vec![x],
            rhs: vec![],
        });
        assert!(
            b.rows().iter().flatten().any(|&v| v == w),
            "the control: the row holds the value"
        );
        b.wipe();
        assert!(
            b.rows().iter().flatten().all(|&v| v == Fq::ZERO),
            "a witness row survived"
        );
        assert!(
            b.rings
                .iter()
                .flat_map(|r| r.x.iter().chain(&r.extra))
                .all(|v| v.v == Fq::ZERO),
            "a ring form's value survived"
        );
    }
}

/// owner 2026-12-12 (A-6 redesign): `Fq`'s named hashes are the pool's (the sponge is reached by a cheat only, so the
/// honest builds do not pin it)
#[cfg(test)]
mod val_tests {
    use super::*;

    #[test]
    fn fq_hashes_are_the_pool_hashes() {
        let dom: Dom = std::array::from_fn(|i| Fq(11 + i as u64));
        let a: D8 = std::array::from_fn(|i| Fq(1_000 + i as u64));
        let r: D8 = std::array::from_fn(|i| Fq(2_000 + 3 * i as u64));
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            assert_eq!(
                <Fq as Val>::tcompress(m, 5, &dom, &a, &r),
                super::super::hash::tcompress(m, 5, &dom, &a, &r)
            );
            assert_eq!(
                <Fq as Val>::sponge(m, 8, &dom, &r),
                super::super::hash::sponge(m, 8, &dom, &r)
            );
            assert_ne!(
                <Fq as Val>::tcompress(m, 5, &dom, &a, &r),
                <Fq as Val>::tcompress(m, 5, &dom, &r, &a)
            );
        }
    }
}
