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

use super::hash::{consts, PoolMatrix};
use crate::cs::Comb;
use crate::fq::{Acc4, Fq, F4};
use crate::ligero::Circuit;
use crate::ring::{Poly, D};
use crate::{try_vec, Oom, Wipe};

/// a linear form `sum c_i x_slot_i + k` with its value under the witness
#[derive(Clone, Debug)]
pub struct V {
    pub t: Vec<(usize, Fq)>,
    pub k: Fq,
    pub v: Fq,
}

impl V {
    pub fn konst(c: Fq) -> V {
        V {
            t: vec![],
            k: c,
            v: c,
        }
    }
    fn slot(s: usize, v: Fq) -> V {
        V {
            t: vec![(s, Fq::ONE)],
            k: Fq::ZERO,
            v,
        }
    }
    pub fn add(&self, o: &V) -> V {
        self.lin(Fq::ONE, o, Fq::ONE)
    }
    pub fn sub(&self, o: &V) -> V {
        self.lin(Fq::ONE, o, -Fq::ONE)
    }
    pub fn addc(&self, c: Fq) -> V {
        V {
            t: self.t.clone(),
            k: self.k + c,
            v: self.v + c,
        }
    }
    pub fn scale(&self, c: Fq) -> V {
        V::konst(Fq::ZERO).lin(Fq::ZERO, self, c)
    }
    /// `a self + b o`, terms merged by slot
    pub fn lin(&self, a: Fq, o: &V, b: Fq) -> V {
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
            v: a * self.v + b * o.v,
        }
    }
}

impl Wipe for V {
    fn wipe(&mut self) {
        self.v.wipe();
    }
}

pub fn sum(vs: &[V]) -> V {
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
pub struct Ring {
    pub mat: Vec<Vec<Poly>>,
    pub kk: usize,
    pub x: Vec<V>,
    pub extra: Vec<V>,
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

/// the panic of the honest builder on a value outside its range (a cheat prover sets `B::honest` false)
pub const RANGE_OVERFLOW: &str = "RangeOverflow";

pub struct B {
    pub ell: usize,
    vals: Vec<Vec<Fq>>,
    open: Vec<(G, usize, usize)>,
    pub triples: Vec<(usize, usize, usize)>,
    pub lin: Vec<(Vec<(usize, Fq)>, Fq)>,
    pub rings: Vec<Ring>,
    pub bigs: Vec<Big>,
    pub layout: Layout,
    /// false only for a test-hooks cheat witness: a range takes an out-of-range value (its bits wrap, the constraint
    /// fails) instead of panicking
    pub honest: bool,
    /// the verifier's per-call pass over a cached circuit (the pool circuit cache, 2026-12-07): every slot's form carries no term, so
    /// the forms carry their constants and values only; the constraints' right-hand sides, the ring rows' matrices and
    /// constants, the triples and the big groups come out as a full build's, the terms come from the variant's
    /// [`CachedCircuit`]
    pub consts: bool,
    /// the pool circuit cache's factored build (`circuit_cache::build_shape`, owner 2026-12-07): [`B::name`] gives a
    /// form of two or more terms a virtual slot `VIRT + x` whose terms are `virt[x]`, so every constraint that uses it
    /// carries one term instead of the whole form; the verifier's combination weighs the virtual slot once and then
    /// scatters its weight to the terms ([`CachedCircuit::virt`]). Never in a prover's build or the reference
    pub factor: bool,
    pub virt: Vec<Vec<(usize, Fq)>>,
}

/// the first virtual slot of a factored build ([`B::factor`]): above every real slot (`m l` is below 2^18 at every
/// set; [`CachedCircuit::new`] refuses a build that reaches it), so a form's virtual terms sort after its real ones;
/// [`CachedCircuit::new`] moves them to `m l + x`. 2^30: a wasm32 `usize` holds it (it was 2^48, which does not
/// compile there)
pub const VIRT: usize = 1 << 30;

/// review P-C: the witness rows and the ring forms' values are cleared on every exit (`lib.rs` `Wipe`)
impl Wipe for B {
    fn wipe(&mut self) {
        self.vals.wipe();
        for r in &mut self.rings {
            r.x.wipe();
            r.extra.wipe();
        }
    }
}

impl Drop for B {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl B {
    pub fn new(ell: usize, layout: Layout) -> B {
        B {
            ell,
            vals: vec![],
            open: vec![],
            triples: vec![],
            lin: vec![],
            rings: vec![],
            bigs: vec![],
            layout,
            honest: true,
            consts: false,
            factor: false,
            virt: vec![],
        }
    }
    pub fn m(&self) -> usize {
        self.vals.len()
    }
    /// the witness rows (`m x l`)
    pub fn rows(&self) -> &[Vec<Fq>] {
        &self.vals
    }
    /// a fresh column of group `g`: its rows' base and the column
    fn col(&mut self, g: G) -> (usize, usize) {
        if let Some(e) = self.open.iter_mut().find(|e| e.0 == g && e.2 < self.ell) {
            e.2 += 1;
            return (e.1, e.2 - 1);
        }
        let base = self.vals.len();
        for _ in 0..g.rows() {
            self.vals.push(vec![Fq::ZERO; self.ell]);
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
    fn put(&mut self, row: usize, c: usize, v: Fq) -> usize {
        self.vals[row][c] = v;
        row * self.ell + c
    }
    /// slot `s`'s form: its term, none in a constants-only pass ([`B::consts`])
    fn sv(&self, s: usize, v: Fq) -> V {
        if self.consts {
            V {
                t: vec![],
                k: Fq::ZERO,
                v,
            }
        } else {
            V::slot(s, v)
        }
    }
    pub fn free(&mut self, v: Fq) -> V {
        self.free_at(v).0
    }
    /// [`B::free`] and its slot
    fn free_at(&mut self, v: Fq) -> (V, usize) {
        let (r, c) = self.col(G::Free);
        let s = self.put(r, c, v);
        (self.sv(s, v), s)
    }
    pub fn frees(&mut self, v: &[Fq]) -> Vec<V> {
        v.iter().map(|&x| self.free(x)).collect()
    }
    /// a slot under `x x = x` (boolean)
    pub fn bit(&mut self, v: Fq) -> V {
        let (r, c) = self.col(G::Bit);
        let s = self.put(r, c, v);
        self.sv(s, v)
    }
    /// `v` itself, or in a factored build ([`B::factor`]) a form of one virtual slot holding `v`'s terms (its constant
    /// and value kept): the same constraints once each virtual slot is expanded, so the same combination
    pub fn name(&mut self, v: &V) -> V {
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
    pub fn eq(&mut self, a: &V, b: &V) {
        let d = a.sub(b);
        self.lin.push((d.t, -d.k));
    }
    /// `a = c` (a public constant)
    pub fn eq_pub(&mut self, a: &V, c: Fq) {
        self.lin.push((a.t.clone(), c - a.k));
    }
    /// `x y` as a new slot (`x`, `y` copied into the Mul column)
    pub fn mul(&mut self, x: &V, y: &V) -> V {
        let (r, c) = self.col(G::Mul);
        let s = self.put(r, c, x.v);
        let sx = self.sv(s, x.v);
        let s = self.put(r + 1, c, y.v);
        let sy = self.sv(s, y.v);
        self.eq(&sx, x);
        self.eq(&sy, y);
        let z = x.v * y.v;
        let s = self.put(r + 2, c, z);
        self.sv(s, z)
    }
    /// `x^3` as a new slot
    pub fn cube(&mut self, x: &V) -> V {
        let (r, c) = self.col(G::Cube);
        let s = self.put(r, c, x.v);
        let a = self.sv(s, x.v);
        self.eq(&a, x);
        self.put(r + 1, c, x.v * x.v);
        let z = x.v * x.v * x.v;
        let s = self.put(r + 2, c, z);
        self.sv(s, z)
    }
    /// `(x, x^2)` committed in a Sq column: `x`'s own slot is the value
    pub fn sq(&mut self, v: Fq) -> (V, V) {
        let (x, z, _) = self.sq_at(v);
        (x, z)
    }
    /// [`B::sq`] and the square's slot
    fn sq_at(&mut self, v: Fq) -> (V, V, usize) {
        let (r, c) = self.col(G::Sq);
        let s = self.put(r, c, v);
        let x = self.sv(s, v);
        let sz = self.put(r + 1, c, v * v);
        (x, self.sv(sz, v * v), sz)
    }
    /// `x` in `[0, 2^bits)`: `bits` boolean slots summing to `x`. The honest builder panics `RangeOverflow` on a value
    /// outside; with `honest` false the bits wrap and the sum constraint fails
    pub fn range(&mut self, x: &V, bits: u32) {
        self.range_off(x, bits as usize, 0);
    }
    /// `x + off` in `bits` bits
    fn range_off(&mut self, x: &V, bits: usize, off: i64) {
        let w = (x.v + Fq::from_i64(off)).0;
        assert!(
            !self.honest || bits >= 64 || w >> bits == 0,
            "{RANGE_OVERFLOW}"
        );
        let bs: Vec<V> = (0..bits).map(|j| self.bit(Fq((w >> j) & 1))).collect();
        let mut s = V::konst(Fq::from_i64(-off));
        for (j, b) in bs.iter().enumerate() {
            s = s.add(&b.scale(Fq(1 << j)));
        }
        self.eq(x, &s);
    }
    /// a short vector: each value in its Sq column with its range, and `sum x^2 + slack = bound^2`
    pub fn short(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        let (vs, sq) = self.sparse(xs, bound);
        self.norm(&sq, xs, bound);
        vs
    }
    pub(crate) fn norm(&mut self, sq: &[V], xs: &[i64], bound: usize) {
        let b2 = (bound * bound) as i64;
        let l2 = xs
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let slack = self.free(Fq::from_i64(b2) - l2);
        self.range_off(&slack, blen(b2 as usize), 0);
        let s = sum(sq).add(&slack);
        self.eq_pub(&s, Fq(b2 as u64));
    }
    pub(crate) fn sparse(&mut self, xs: &[i64], bound: usize) -> (Vec<V>, Vec<V>) {
        let (vs, sq, _) = self.sparse_at(xs, bound);
        (vs, sq)
    }
    /// [`B::sparse`] and the squares' slots
    fn sparse_at(&mut self, xs: &[i64], bound: usize) -> (Vec<V>, Vec<V>, Vec<usize>) {
        let (bits, off) = range_of(bound);
        let (mut vs, mut sq, mut at) = (vec![], vec![], vec![]);
        for &x in xs {
            let (v, z, s) = self.sq_at(Fq::from_i64(x));
            self.range_off(&v, bits, off);
            vs.push(v);
            sq.push(z);
            at.push(s);
        }
        (vs, sq, at)
    }

    /// one of the encryption's `N`-value short vectors (`r`, `e1`) in the builder's layout
    pub fn long(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        match self.layout {
            #[cfg(feature = "pool-layouts")]
            Layout::L0 => self.short(xs, bound),
            _ => self.big(xs, bound),
        }
    }

    /// a short vector as a big group: its values' slots; at L3 the full rows only, the rest sparse in its norm
    fn big(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        let (bits, off) = range_of(bound);
        let ell = self.ell;
        let (n, nr) = match self.layout {
            Layout::L3 => (xs.len() / ell * ell, xs.len() / ell),
            #[cfg(feature = "pool-layouts")]
            _ => (xs.len(), xs.len().div_ceil(ell)),
        };
        let g = Big {
            base: self.vals.len(),
            n,
            nr,
            bits,
            off,
            b2: (bound * bound) as i64,
            slack: 0,
            rest: vec![],
        };
        for _ in 0..nr * (2 + bits) {
            self.vals.push(vec![Fq::ZERO; ell]);
        }
        for r in 0..nr {
            self.triples.push((g.vrow(r), g.vrow(r), g.srow(r)));
            for j in 0..bits {
                self.triples
                    .push((g.brow(j, r), g.brow(j, r), g.brow(j, r)));
            }
            for c in 0..ell {
                let x = Fq::from_i64(xs.get(r * ell + c).copied().unwrap_or(0));
                self.vals[g.vrow(r)][c] = x;
                self.vals[g.srow(r)][c] = x * x;
                let u = (x + Fq::from_i64(off)).0;
                assert!(!self.honest || u >> bits == 0, "{RANGE_OVERFLOW}");
                for j in 0..bits {
                    self.vals[g.brow(j, r)][c] = Fq((u >> j) & 1);
                }
            }
        }
        let (rest, _, rsq) = self.sparse_at(&xs[n..], bound);
        // a cheat (test-hooks): the slack from the full rows alone, the remainder over the norm
        let l2 = xs[..if cheat!(L3Rest) { n } else { xs.len() }]
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let (slack, slack_at) = self.free_at(Fq::from_i64(g.b2) - l2);
        self.range_off(&slack, blen(g.b2 as usize), 0);
        let vs = (0..n)
            .map(|i| self.sv(g.vrow(i / ell) * ell + i % ell, Fq::from_i64(xs[i])))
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
    pub fn ring_rows(&mut self, r: Ring) {
        self.rings.push(r);
    }

    // ---- the pool hash ----

    /// the pool permutation of matrix `m` on 16 linear forms (PQP-0010): x^3 per S-box as a Cube column
    pub fn perm(&mut self, m: PoolMatrix, s: [V; 16]) -> [V; 16] {
        let c = consts(m);
        let me = |s: &[V; 16]| -> [V; 16] {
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
            let x: [V; 16] = std::array::from_fn(|i| s[i].addc(Fq(c.rc_full[r][i])));
            let cubed: [V; 16] = std::array::from_fn(|i| self.cube(&x[i]));
            s = me(&cubed);
        }
        s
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

    /// the circuit (rows, triples, this builder's combination) for the crate's Ligero
    pub fn circuit(&self) -> Circuit<'_> {
        Circuit {
            m: self.m(),
            triples: &self.triples,
            comb: Box::new(|rho| self.comb(rho)),
        }
    }

    fn val(&self, s: usize) -> Fq {
        self.vals[s / self.ell][s % self.ell]
    }

    /// the honest prover's check: every triple, linear constraint, ring row, range and norm holds. Every comparison runs
    /// on the secret witness, so each is a word without a branch (`a.0 ^ b.0`, nonzero where they differ; `Fq` is
    /// canonical) OR-ed into one word over the whole public shape, declassified once (`ct::verdict`) into one error:
    /// the PQZH relations' review P-B form in `cs.rs`. The work done is the public shape's, a rejected witness included
    /// (L0+L1 review cx C-1 = L-1; pqz-pool L1 Task 26a's ctgrind check)
    pub fn check(&self) -> Result<(), String> {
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

    /// the combination for `rho`: constraint `e` gets weight `rho^e`, `e = 1, 2, ...` (sparse first, then the ring rows,
    /// then the big groups' range and norm forms; review PQH-4: no exponent 0). Its relation-sized buffers are reserved
    /// fallibly (L0 review group 3: `Err(Oom)`, pqz-ffi's `NodeFault`, never an abort)
    pub fn comb(&self, rho: F4) -> Result<Comb, Oom> {
        self.comb_with(None, rho)
    }

    /// [`B::comb`] of a constants-only pass ([`B::consts`]) over the variant's cached circuits and the statement's salt
    /// words: the same combination as a full build of the statement (the pool circuit cache; `tests/pool_circuit_cache.rs`). `None`: this
    /// builder's own terms
    pub fn comb_with(
        &self,
        cache: Option<(&CachedCircuit, [Fq; 2])>,
        rho: F4,
    ) -> Result<Comb, Oom> {
        self.comb_in(cache, rho, true)
    }

    /// test-hooks: [`B::comb`] as before spike C (each ring constraint's kk-term sum per `(o, j, m)`, every slot reduced):
    /// the reference of `tests/pool_circuit_cache.rs`
    #[cfg(feature = "test-hooks")]
    pub fn comb_reference(&self, rho: F4) -> Result<Comb, Oom> {
        self.comb_in(None, rho, false)
    }

    /// `rec`: the ring rows by [`ring_rec`] and the zero-sum slots skipped (spike C, owner 2026-12-07); else the
    /// per-row sums (the reference). The same field values either way: F_q^4 is exact, only the order of the sums moves
    fn comb_in(
        &self,
        cache: Option<(&CachedCircuit, [Fq; 2])>,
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
        let mut at = [0usize; 2];
        for (e, (t, b)) in self.lin.iter().enumerate() {
            let t = cache.map_or(&t[..], |(kp, _)| &kp.lin[e][..]);
            add(&mut acc, t, Fq::ZERO, *b, w, &mut rhs);
            if let Some((kp, salt)) = cache {
                for i in 0..2 {
                    while let Some(&(_, s, c)) = kp.salt[i].get(at[i]).filter(|x| x.0 == e) {
                        acc[s].add(&w, salt[i] * c);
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
/// and per statement salt word the terms it multiplies (`creator_change`'s `x salt`, the only statement value that
/// scales a form; every other one enters a constant, a right-hand side or a ring matrix). The terms of any statement
/// of the variant are these plus `salt_i` times the salt's: [`CachedCircuit::new`] checks the rest of the shape is the same
pub struct CachedCircuit {
    pub m: usize,
    pub triples: Vec<(usize, usize, usize)>,
    /// per linear constraint its terms, a [`Form`] shared with every equal one ([`intern`])
    pub lin: Vec<Form>,
    /// per salt word: `(constraint, slot, coefficient)`, constraints ascending
    pub salt: [Vec<(usize, usize, Fq)>; 2],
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
    /// the cached circuits of `base` (the zero statement's build) and `unit` (its builds with salt word `i` 1, the variant
    /// has a salt); `None` if a unit build differs from `base` in anything but its linear terms
    pub fn new(base: &B, unit: Option<[B; 2]>) -> Option<CachedCircuit> {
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
        let mut salt = [vec![], vec![]];
        for (i, u) in unit.iter().flatten().enumerate() {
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
                salt[i].extend(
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
            salt,
            rings: base
                .rings
                .iter()
                .map(|r| (forms(&r.x), forms(&r.extra)))
                .collect(),
            virt: base.virt.iter().map(|t| form(t)).collect(),
        })
    }

    /// the resident bytes of this shape without its forms' terms: its form references, triples and salt terms (the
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
            + self.salt.iter().map(|x| x.len() * 24).sum::<usize>()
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
fn ring_rec<'a>(
    r: &Ring,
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
