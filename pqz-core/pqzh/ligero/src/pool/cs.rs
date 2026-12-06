// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's constraint builder (PQP-52; moved from the spike's `pool-spike/src/cs.rs` onto the crate's generic Ligero,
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

/// The layout of the encryption's `N`-value short vectors (ARCH-POS-31 Change 2026-11-30): L3 in every build; L0-L2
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
}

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
    pub fn free(&mut self, v: Fq) -> V {
        let (r, c) = self.col(G::Free);
        V::slot(self.put(r, c, v), v)
    }
    pub fn frees(&mut self, v: &[Fq]) -> Vec<V> {
        v.iter().map(|&x| self.free(x)).collect()
    }
    /// a slot under `x x = x` (boolean)
    pub fn bit(&mut self, v: Fq) -> V {
        let (r, c) = self.col(G::Bit);
        V::slot(self.put(r, c, v), v)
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
        let sx = V::slot(self.put(r, c, x.v), x.v);
        let sy = V::slot(self.put(r + 1, c, y.v), y.v);
        self.eq(&sx, x);
        self.eq(&sy, y);
        let z = x.v * y.v;
        V::slot(self.put(r + 2, c, z), z)
    }
    /// `x^3` as a new slot
    pub fn cube(&mut self, x: &V) -> V {
        let (r, c) = self.col(G::Cube);
        let a = V::slot(self.put(r, c, x.v), x.v);
        self.eq(&a, x);
        self.put(r + 1, c, x.v * x.v);
        let z = x.v * x.v * x.v;
        V::slot(self.put(r + 2, c, z), z)
    }
    /// `(x, x^2)` committed in a Sq column: `x`'s own slot is the value
    pub fn sq(&mut self, v: Fq) -> (V, V) {
        let (r, c) = self.col(G::Sq);
        (
            V::slot(self.put(r, c, v), v),
            V::slot(self.put(r + 1, c, v * v), v * v),
        )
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
        let (bits, off) = range_of(bound);
        let (mut vs, mut sq) = (vec![], vec![]);
        for &x in xs {
            let (v, z) = self.sq(Fq::from_i64(x));
            self.range_off(&v, bits, off);
            vs.push(v);
            sq.push(z);
        }
        (vs, sq)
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
        let (rest, rsq) = self.sparse(&xs[n..], bound);
        // a cheat (test-hooks): the slack from the full rows alone, the remainder over the norm
        let l2 = xs[..if cheat!(L3Rest) { n } else { xs.len() }]
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let slack = self.free(Fq::from_i64(g.b2) - l2);
        self.range_off(&slack, blen(g.b2 as usize), 0);
        let vs = (0..n)
            .map(|i| V::slot(g.vrow(i / ell) * ell + i % ell, Fq::from_i64(xs[i])))
            .chain(rest)
            .collect();
        self.bigs.push(Big {
            slack: slack.t[0].0,
            rest: rsq.iter().map(|z| z.t[0].0).collect(),
            ..g
        });
        vs
    }

    /// a ring-row block (the encryption's `u`, `v` rows)
    pub fn ring_rows(&mut self, r: Ring) {
        self.rings.push(r);
    }

    // ---- the pool hash ----

    /// the pool permutation of matrix `m` on 16 linear forms (PQP-10): x^3 per S-box as a Cube column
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

    /// the honest prover's check: every triple, linear constraint, ring row, range and norm holds (the first failure).
    /// Each comparison's outcome is a public verdict (`ct::verdict`, as the PQZH relations' self-checks in `cs.rs`):
    /// over a valid witness it is always "holds", and a failure goes to the prover's caller (pqz-pool L1 Task 26a,
    /// the ctgrind check's reports at cs.rs's five comparisons)
    pub fn check(&self) -> Result<(), String> {
        for &(x, y, z) in &self.triples {
            for c in 0..self.ell {
                if crate::ct::verdict(self.vals[x][c] * self.vals[y][c] != self.vals[z][c]) {
                    return Err(format!("triple ({x}, {y}, {z}) column {c}"));
                }
            }
        }
        for (i, (t, rhs)) in self.lin.iter().enumerate() {
            if crate::ct::verdict(t.iter().fold(Fq::ZERO, |a, &(s, c)| a + c * self.val(s)) != *rhs)
            {
                return Err(format!("linear constraint {i}"));
            }
        }
        for (i, r) in self.rings.iter().enumerate() {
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
                    if crate::ct::verdict(a != r.rhs[o * r.kk + k]) {
                        return Err(format!("ring block {i} output ({o}, {k})"));
                    }
                }
            }
        }
        for (i, g) in self.bigs.iter().enumerate() {
            let mut l2 = self.val(g.slack);
            for r in 0..g.nr {
                for c in 0..self.ell {
                    let bits = (0..g.bits)
                        .fold(Fq::ZERO, |a, j| a + Fq(1 << j) * self.vals[g.brow(j, r)][c]);
                    if crate::ct::verdict(self.vals[g.vrow(r)][c] + Fq::from_i64(g.off) != bits) {
                        return Err(format!("big group {i} range ({r}, {c})"));
                    }
                    l2 += self.vals[g.srow(r)][c];
                }
            }
            for &z in &g.rest {
                l2 += self.val(z);
            }
            if crate::ct::verdict(l2 != Fq::from_i64(g.b2)) {
                return Err(format!("big group {i} norm"));
            }
        }
        Ok(())
    }

    /// the combination for `rho`: constraint `e` gets weight `rho^e`, `e = 1, 2, ...` (sparse first, then the ring rows,
    /// then the big groups' range and norm forms; review PQH-4: no exponent 0). Its relation-sized buffers are reserved
    /// fallibly (L0 review group 3: `Err(Oom)`, pqz-ffi's `NodeFault`, never an abort)
    pub fn comb(&self, rho: F4) -> Result<Comb, Oom> {
        let (m, ell) = (self.m(), self.ell);
        fn filled<T: Clone>(n: usize, x: T) -> Result<Vec<T>, Oom> {
            let mut v = try_vec(n)?;
            v.resize(n, x);
            Ok(v)
        }
        let mut own: Vec<Option<Vec<F4>>> = filled(m, None)?;
        let mut acc = filled(m * ell, Acc4::default())?;
        let mut rhs = F4::ZERO;
        let mut w = rho;
        let mut n = 1u64;
        let add = |acc: &mut Vec<Acc4>, t: &[(usize, Fq)], k: Fq, b: Fq, w: F4, rhs: &mut F4| {
            for &(s, c) in t {
                acc[s].add(&w, c);
            }
            *rhs += w * (b - k);
        };
        for (t, b) in &self.lin {
            add(&mut acc, t, Fq::ZERO, *b, w, &mut rhs);
            w = w * rho;
            n += 1;
        }
        for r in &self.rings {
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
                    add(&mut acc, &e.t, e.k, r.rhs[o * r.kk + k], ws[k], &mut rhs);
                }
                for (j, p) in row.iter().enumerate() {
                    for mm in 0..D {
                        let mut a = Acc4::default();
                        for (k, wk) in ws.iter().enumerate() {
                            a.add(wk, coef(p, k, mm));
                        }
                        let g = a.get();
                        let x = &r.x[j * D + mm];
                        for &(s, c) in &x.t {
                            acc[s].add(&g, c);
                        }
                        rhs -= g * x.k;
                    }
                }
            }
        }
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
        for (s, a) in acc.iter().enumerate() {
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
