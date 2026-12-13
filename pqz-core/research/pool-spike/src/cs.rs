// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A small constraint builder over Ligero rows (research spike, UNAUDITED).
//!
//! Slots live in row groups whose rows are tied by product triples, so a value placed in a group's column gets that
//! group's quadratic relation: `Free` (none), `Bit` (`x x = x`), `Sq` (rows x, z: `x x = z`), `Mul` (rows x, y, z:
//! `x y = z`), `Cube` (rows a, b, c: `a a = b`, `b a = c`). Values are carried as linear forms over slots (`V`), so linear
//! layers cost nothing; a linear constraint is a sparse list of terms, weighted rho^e with distinct e >= 1 in the
//! combination (as the crate's), and dense ring rows (`u = A^T r + e1`, `v = pk^T r + e2 + Delta d`) are written straight
//! into the combination. The ranges and l2 norms are the crate's (`pqzh/ligero/src/cs.rs`: x + off in bits with
//! off = 2^blen(B), and sum x^2 + slack = B^2 with the slack in blen(B^2) bits).

use crate::hash::{St, D8};
use crate::params::{ME, MU, RC_FULL, RC_PART, RF, RP};
use pqzh_ligero::cs::Comb;
use pqzh_ligero::fq::{Acc4, Fq, F4};
use pqzh_ligero::ring::{Poly, D};

/// a linear form sum c_i x_slot_i + k with its value under the witness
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
    /// a self + b o, terms merged by slot
    pub fn lin(&self, a: Fq, o: &V, b: Fq) -> V {
        let mut t: Vec<(usize, Fq)> = Vec::with_capacity(self.t.len() + o.t.len());
        let (mut i, mut j) = (0, 0);
        while i < self.t.len() || j < o.t.len() {
            let x = self.t.get(i).map(|e| e.0).unwrap_or(usize::MAX);
            let y = o.t.get(j).map(|e| e.0).unwrap_or(usize::MAX);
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

/// one ring-row block: out_(i, k) = sum_j (mat(i, j) x_j)_k (negacyclic, x_j = 64 linear forms) + extra_(i, k) =
/// rhs_(i, k), for i < mat.len(), k < kk
pub struct Ring {
    pub mat: Vec<Vec<Poly>>,
    pub kk: usize,
    pub x: Vec<V>,
    pub extra: Vec<V>,
    pub rhs: Vec<Fq>,
}

/// The layout of the encryption's N-value short vectors r and e1 (ARCH-POS-0031 Change 2026-11-30: every layout measured,
/// the calibration picks one). A build option of the builder, read by `B::new`, so the prover's and the verifier's
/// circuits are built alike: per thread (`set_layout`), else the environment variable `POOL_LAYOUT` (`L0` ... `L3`), else
/// L1. L2's column count is a Ligero parameter: `run::params()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// every value, square and range bit in the shared sparse row groups (`B::short`; the spike's first layout)
    L0,
    /// big groups in the crate's `beta` / `ones` forms at the preset's columns (the last rows padded)
    L1,
    /// L1 at the largest column count up to the preset's that divides N (no padded rows)
    L2,
    /// big groups of full rows at the preset's columns, the N mod l remaining values sparse, one norm over both
    L3,
}

impl Layout {
    pub const ALL: [Layout; 4] = [Layout::L0, Layout::L1, Layout::L2, Layout::L3];
    fn from_env() -> Layout {
        match std::env::var("POOL_LAYOUT").as_deref() {
            Err(_) | Ok("L1") => Layout::L1,
            Ok("L0") => Layout::L0,
            Ok("L2") => Layout::L2,
            Ok("L3") => Layout::L3,
            Ok(x) => panic!("POOL_LAYOUT={x}: L0, L1, L2 or L3"),
        }
    }
}

thread_local! {
    static LAYOUT: std::cell::Cell<Layout> = std::cell::Cell::new(Layout::from_env());
}

/// the builder's layout on this thread
pub fn layout() -> Layout {
    LAYOUT.with(|l| l.get())
}

/// the layout for the builders this thread makes from now on
pub fn set_layout(l: Layout) {
    LAYOUT.with(|c| c.set(l));
}

/// a big group (the crate's `cs::Big`, A-1): n values in nr = ceil(n / l) value rows, their squares in nr rows and
/// `bits` bit rows per value row; x + off = sum_j 2^j b_j in every column (the combination's shared `beta` form: no own
/// vector) and sum x^2 + slack = B^2 over the square rows (`ones`); padding columns hold 0
pub struct Big {
    pub base: usize,
    /// the group's values in its rows (the rest of an L3 group is sparse)
    pub n: usize,
    pub nr: usize,
    pub bits: usize,
    pub off: i64,
    pub b2: i64,
    pub slack: usize,
    /// L3: the square slots of the sparse remainder, in the group's norm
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

pub struct B {
    pub ell: usize,
    pub vals: Vec<Vec<Fq>>,
    open: Vec<(G, usize, usize)>,
    pub triples: Vec<(usize, usize, usize)>,
    pub lin: Vec<(Vec<(usize, Fq)>, Fq)>,
    pub rings: Vec<Ring>,
    pub bigs: Vec<Big>,
    /// false only under the mutant `DropBig`: the ranges of the encryption's r and e1 left out (every layout)
    pub big_range: bool,
    /// false only under the mutant `DropRest`: an L3 group's sparse remainder left out of its norm
    pub rest_norm: bool,
    pub layout: Layout,
}

impl B {
    pub fn new(ell: usize) -> B {
        B {
            ell,
            vals: vec![],
            open: vec![],
            triples: vec![],
            lin: vec![],
            rings: vec![],
            bigs: vec![],
            big_range: true,
            rest_norm: true,
            layout: layout(),
        }
    }
    pub fn m(&self) -> usize {
        self.vals.len()
    }
    /// a fresh column of group g: its rows' base and the column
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
    pub fn bit(&mut self, v: Fq) -> V {
        let (r, c) = self.col(G::Bit);
        V::slot(self.put(r, c, v), v)
    }
    /// a = b as linear forms
    pub fn eq(&mut self, a: &V, b: &V) {
        let d = a.sub(b);
        self.lin.push((d.t, -d.k));
    }
    pub fn eq_pub(&mut self, a: &V, c: Fq) {
        self.lin.push((a.t.clone(), c - a.k));
    }
    pub fn eq_pub8(&mut self, a: &[V], c: &D8) {
        for (x, &y) in a.iter().zip(c) {
            self.eq_pub(x, y);
        }
    }
    /// x y as a new slot (x, y copied into the Mul column)
    pub fn mul(&mut self, x: &V, y: &V) -> V {
        let (r, c) = self.col(G::Mul);
        let sx = V::slot(self.put(r, c, x.v), x.v);
        let sy = V::slot(self.put(r + 1, c, y.v), y.v);
        self.eq(&sx, x);
        self.eq(&sy, y);
        let z = x.v * y.v;
        V::slot(self.put(r + 2, c, z), z)
    }
    /// x y with x's copy holding `xv` (the honest value is x.v) and its copy constraint dropped if `free_x`
    fn mul_sel(&mut self, x: &V, xv: Fq, y: &V, free_x: bool) -> V {
        let (r, c) = self.col(G::Mul);
        let sx = V::slot(self.put(r, c, xv), xv);
        let sy = V::slot(self.put(r + 1, c, y.v), y.v);
        if !free_x {
            self.eq(&sx, x);
        }
        self.eq(&sy, y);
        let z = xv * y.v;
        V::slot(self.put(r + 2, c, z), z)
    }
    /// x^3 as a new slot
    pub fn cube(&mut self, x: &V) -> V {
        let (r, c) = self.col(G::Cube);
        let a = V::slot(self.put(r, c, x.v), x.v);
        self.eq(&a, x);
        self.put(r + 1, c, x.v * x.v);
        let z = x.v * x.v * x.v;
        V::slot(self.put(r + 2, c, z), z)
    }
    /// (x, x^2) committed in a Sq column: x's own slot is the value
    pub fn sq(&mut self, v: Fq) -> (V, V) {
        let (r, c) = self.col(G::Sq);
        (
            V::slot(self.put(r, c, v), v),
            V::slot(self.put(r + 1, c, v * v), v * v),
        )
    }
    /// x + off in `bits` bits (an out-of-range value gets wrapped bits, so the constraint fails)
    pub fn range(&mut self, x: &V, bits: usize, off: i64) {
        let w = (x.v + Fq::from_i64(off)).0;
        let bs: Vec<V> = (0..bits).map(|j| self.bit(Fq((w >> j) & 1))).collect();
        let mut s = V::konst(Fq::from_i64(-off));
        for (j, b) in bs.iter().enumerate() {
            s = s.add(&b.scale(Fq(1 << j)));
        }
        self.eq(x, &s);
    }
    /// a short vector: each value in its Sq column with its range bits, and sum x^2 + slack = b^2 (slack in bits)
    pub fn short(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        self.short_r(xs, bound, true)
    }
    fn short_r(&mut self, xs: &[i64], bound: usize, ranged: bool) -> Vec<V> {
        let (vs, sq) = self.sparse(xs, bound, ranged);
        let b2 = (bound * bound) as i64;
        let l2 = xs
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let slack = self.free(Fq::from_i64(b2) - l2);
        self.range(&slack, blen(b2 as usize), 0);
        let s = sum(&sq).add(&slack);
        self.eq_pub(&s, Fq(b2 as u64));
        vs
    }
    /// values in Sq columns with their range bits (if `ranged`): the values and their squares
    fn sparse(&mut self, xs: &[i64], bound: usize, ranged: bool) -> (Vec<V>, Vec<V>) {
        let (bits, off) = range_of(bound);
        let (mut vs, mut sq) = (vec![], vec![]);
        for &x in xs {
            let (v, z) = self.sq(Fq::from_i64(x));
            if ranged {
                self.range(&v, bits, off);
            }
            vs.push(v);
            sq.push(z);
        }
        (vs, sq)
    }

    /// one of the encryption's N-value short vectors (r, e1) in the builder's layout
    pub fn long(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        match self.layout {
            Layout::L0 => self.short_r(xs, bound, self.big_range),
            _ => self.big(xs, bound),
        }
    }

    /// a short vector as a big group (A-1): its values' slots; at L3 the full rows only, the rest sparse in its norm
    pub fn big(&mut self, xs: &[i64], bound: usize) -> Vec<V> {
        let (bits, off) = range_of(bound);
        let ell = self.ell;
        let (n, nr) = match self.layout {
            Layout::L3 => (xs.len() / ell * ell, xs.len() / ell),
            _ => (xs.len(), xs.len().div_ceil(ell)),
        };
        let base = self.vals.len();
        let g = Big {
            base,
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
                for j in 0..bits {
                    self.vals[g.brow(j, r)][c] = Fq((u >> j) & 1);
                }
            }
        }
        let (rest, rsq) = self.sparse(&xs[n..], bound, self.big_range);
        // the slack in the field (a cheat's value may square past i64); under `DropRest` without the rest
        let normed = if self.rest_norm { xs } else { &xs[..n] };
        let l2 = normed
            .iter()
            .fold(Fq::ZERO, |a, &x| a + Fq::from_i64(x) * Fq::from_i64(x));
        let slack = self.free(Fq::from_i64(g.b2) - l2);
        self.range(&slack, blen(g.b2 as usize), 0);
        let vs = (0..n)
            .map(|i| V::slot(g.vrow(i / ell) * ell + i % ell, Fq::from_i64(xs[i])))
            .chain(rest)
            .collect();
        self.bigs.push(Big {
            slack: slack.t[0].0,
            rest: if self.rest_norm {
                rsq.iter().map(|z| z.t[0].0).collect()
            } else {
                vec![]
            },
            ..g
        });
        vs
    }

    // ---- the pool hash ----

    pub fn permute(&mut self, s: &[V]) -> Vec<V> {
        let me = |s: &[V]| -> Vec<V> {
            (0..16)
                .map(|i| {
                    (0..16).fold(V::konst(Fq::ZERO), |a, j| {
                        a.lin(Fq::ONE, &s[j], Fq(ME[i][j]))
                    })
                })
                .collect()
        };
        let mut s = me(s);
        let full = |b: &mut B, s: &[V], r: usize| -> Vec<V> {
            let c: Vec<V> = (0..16)
                .map(|i| b.cube(&s[i].addc(Fq(RC_FULL[r][i]))))
                .collect();
            me(&c)
        };
        for r in 0..RF / 2 {
            s = full(self, &s, r);
        }
        for &rc in RC_PART.iter().take(RP) {
            s[0] = self.cube(&s[0].addc(Fq(rc)));
            let t = sum(&s);
            s = (0..16).map(|i| t.lin(Fq::ONE, &s[i], Fq(MU[i]))).collect();
        }
        for r in RF / 2..RF {
            s = full(self, &s, r);
        }
        s
    }
    pub fn compress(&mut self, l: &[V], r: &[V]) -> Vec<V> {
        let s: Vec<V> = l.iter().chain(r).cloned().collect();
        let p = self.permute(&s);
        (0..8).map(|i| p[i].add(&l[i])).collect()
    }
    /// H_tag(m) with the domain words `dom` (6 linear forms: constants, or the nullifier's index form)
    pub fn sponge(&mut self, tag: u64, dom: &[V], m: &[V]) -> Vec<V> {
        let cap = crate::hash::capacity(tag, m.len(), &crate::hash::NO_DOM);
        let mut s: Vec<V> = (0..16).map(|_| V::konst(Fq::ZERO)).collect();
        for i in 0..8 {
            s[8 + i] = V::konst(cap[i]);
        }
        for (i, d) in dom.iter().enumerate() {
            s[10 + i] = s[10 + i].add(d);
        }
        for c in m.chunks(8) {
            for (i, x) in c.iter().enumerate() {
                s[i] = s[i].add(x);
            }
            s = self.permute(&s);
        }
        s.truncate(8);
        s
    }
    /// the root of `leaf` along `path` with the index bits `idx` (bit i = 1: the current node is the right input), and
    /// the index as the linear form sum_i 2^i b_i of the committed bits
    pub fn path(&mut self, leaf: &[V], idx: u64, path: &[D8]) -> (Vec<V>, V) {
        let bits: Vec<Fq> = (0..path.len()).map(|i| Fq((idx >> i) & 1)).collect();
        self.path_with(leaf, &bits, &bits, path, false, false)
    }

    /// `path` with the committed index bits and the selection values given (negative tests); `free_bits`: the bits
    /// without booleanity (mutant `DropBit`), `free_sel`: the selection's copy of each bit unbound (mutant `DropSel`)
    pub fn path_with(
        &mut self,
        leaf: &[V],
        bits: &[Fq],
        sel: &[Fq],
        path: &[D8],
        free_bits: bool,
        free_sel: bool,
    ) -> (Vec<V>, V) {
        assert_eq!(
            path.len(),
            crate::hash::DEPTH,
            "a path of 32 siblings (F-2: the depth is the relation's)"
        );
        let mut cur = leaf.to_vec();
        let mut at = V::konst(Fq::ZERO);
        for (i, sib) in path.iter().enumerate() {
            let b = if free_bits {
                self.free(bits[i])
            } else {
                self.bit(bits[i])
            };
            at = at.add(&b.scale(Fq(1 << i)));
            let sib = self.frees(sib);
            let p: Vec<V> = (0..8)
                .map(|j| self.mul_sel(&b, sel[i], &sib[j].sub(&cur[j]), free_sel))
                .collect();
            let l: Vec<V> = (0..8).map(|j| cur[j].add(&p[j])).collect();
            let r: Vec<V> = (0..8).map(|j| sib[j].sub(&p[j])).collect();
            cur = self.compress(&l, &r);
        }
        (cur, at)
    }

    /// the number of weight exponents the combination uses (its `nweights`) without building it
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
    /// the circuit for the Ligero copy (rows, triples, this builder's combination)
    pub fn circuit(&self) -> crate::lig::Circuit<'_> {
        crate::lig::Circuit {
            m: self.m(),
            triples: self.triples.clone(),
            comb: Box::new(|rho| self.comb(rho)),
        }
    }

    // ---- checks and the combination ----

    fn val(&self, s: usize) -> Fq {
        self.vals[s / self.ell][s % self.ell]
    }
    /// the honest prover's check: every triple and linear constraint holds (index of the first failure)
    pub fn check(&self) -> Result<(), String> {
        for &(x, y, z) in &self.triples {
            for c in 0..self.ell {
                if self.vals[x][c] * self.vals[y][c] != self.vals[z][c] {
                    return Err(format!("triple ({x}, {y}, {z}) column {c}"));
                }
            }
        }
        for (i, (t, rhs)) in self.lin.iter().enumerate() {
            if t.iter().fold(Fq::ZERO, |a, &(s, c)| a + c * self.val(s)) != *rhs {
                return Err(format!("linear constraint {i}"));
            }
        }
        for (i, r) in self.rings.iter().enumerate() {
            for (o, row) in r.mat.iter().enumerate() {
                for k in 0..r.kk {
                    let mut a = r.extra[o * r.kk + k].k;
                    for &(s, c) in &r.extra[o * r.kk + k].t {
                        a += c * self.val(s);
                    }
                    for (j, p) in row.iter().enumerate() {
                        for m in 0..D {
                            let x = &r.x[j * D + m];
                            let xv = x.t.iter().fold(x.k, |a, &(s, c)| a + c * self.val(s));
                            a += coef(p, k, m) * xv;
                        }
                    }
                    if a != r.rhs[o * r.kk + k] {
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
                    if self.big_range && self.vals[g.vrow(r)][c] + Fq::from_i64(g.off) != bits {
                        return Err(format!("big group {i} range ({r}, {c})"));
                    }
                    l2 += self.vals[g.srow(r)][c];
                }
            }
            for &z in &g.rest {
                l2 += self.val(z);
            }
            if l2 != Fq::from_i64(g.b2) {
                return Err(format!("big group {i} norm"));
            }
        }
        Ok(())
    }
    /// the combination for rho: constraint e gets weight rho^e, e = 1, 2, ... (sparse first, then the ring rows)
    pub fn comb(&self, rho: F4) -> Comb {
        let (m, ell) = (self.m(), self.ell);
        let mut own: Vec<Option<Vec<F4>>> = vec![None; m];
        let mut acc = vec![Acc4::default(); m * ell];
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
                // x_(j, m)'s coefficient: sum_k w_k coef(p_j, k, m)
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
        // big groups: x - sum_j 2^j b_j = -off in every column (weight l rho^c, l = rho^n, ell exponents per row), then
        // sum x^2 + slack = B^2 (one exponent): the crate's order and forms
        let (mut beta, mut ones) = (vec![F4::ZERO; m], vec![F4::ZERO; m]);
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
                    if self.big_range {
                        beta[g.vrow(r)] += w;
                        for j in 0..g.bits {
                            beta[g.brow(j, r)] -= w * Fq(1 << j);
                        }
                        rhs -= w * sum_beta * Fq::from_i64(g.off);
                    }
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
                own[s / ell].get_or_insert_with(|| vec![F4::ZERO; ell])[s % ell] = v;
            }
        }
        Comb {
            own,
            beta,
            ones,
            rhs,
            nweights: n,
        }
    }
}

/// the coefficient of x_m in (p x)_k mod X^64 + 1
pub fn coef(p: &Poly, k: usize, m: usize) -> Fq {
    if k >= m {
        Fq::from_i64(p[k - m])
    } else {
        -Fq::from_i64(p[k + D - m])
    }
}

/// bits of x
pub const fn blen(x: usize) -> usize {
    (usize::BITS - x.leading_zeros()) as usize
}
/// (bits, off) of |x| <= b: x + 2^blen(b) in blen(b) + 1 bits (the crate's `range`)
pub const fn range_of(b: usize) -> (usize, i64) {
    (blen(b) + 1, 1 << blen(b))
}

/// a 16-word state of constants
pub fn konst_state(s: &St) -> Vec<V> {
    s.iter().map(|&x| V::konst(x)).collect()
}
