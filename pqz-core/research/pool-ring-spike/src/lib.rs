// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research (2026-12-07, spike C / F / op 9): copies of the pool verifier's combination (`pool::cs::B::comb`) and of
//! Ligero's `verify_circuit`, with candidate forms beside today's. Every candidate computes the same field values as
//! today's code (exact arithmetic in F_q^4, only the order of the sums changes); `main.rs corpus` and the tests below
//! compare them. Research code, UNAUDITED, never linked by a product crate.
use std::time::{Duration, Instant};

use pqzh_ligero::cs::Comb;
use pqzh_ligero::fft::{Domain, GEN};
use pqzh_ligero::fq::{batch_inv, red, Fq, EB, F4, Q};
use pqzh_ligero::ligero::{Circuit, Params, Why};
use pqzh_ligero::merkle::{depth, leaf, root_from, H};
use pqzh_ligero::pool::cs::{coef, Ring, B};
use pqzh_ligero::ring::D;
use pqzh_ligero::transcript::{Seed, Tr};
use pqzh_ligero::Oom;

/// the crate's native `Acc4` (lazy sum of F4 x Fq products in u128), copied so a zero sum can be seen
#[derive(Default, Clone, Copy)]
pub struct Acc([u128; 4]);
impl Acc {
    #[inline(always)]
    pub fn add(&mut self, a: &F4, x: Fq) {
        let x = x.0 as u128;
        for i in 0..4 {
            self.0[i] += a.0[i].0 as u128 * x;
        }
    }
    pub fn get(&self) -> F4 {
        F4(self.0.map(|v| Fq(red(v))))
    }
    fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
}

/// the combination's forms
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// today's `B::comb`, copied
    Base,
    /// today's, the ring coefficient table `coef(p, k, m)` built once per polynomial (no `from_i64` and no branch in
    /// the kk x D inner loop)
    Hoist,
    /// linearity: `a_j = sum_o w_o M_oj` first (rows x D F4 x Fq terms per column j), then `sum_k rho^k coef(a_j, k, m)`
    /// directly (kk x D F4 x F4 products per j)
    Lin,
    /// `Lin` with the 64-step recurrence of PQZH's `cs::Bld::ring` for the second step (O(D) per j)
    Rec,
    /// `Rec`, and the final pass skips the slots whose lazy sum is exactly zero (no reduction)
    RecSkip,
    /// `RecSkip` with the sparse constraints summed per slot from a slot-major copy of them ([`Csr`], built once per
    /// circuit: a verifier that keeps its circuit, option B, keeps it too) instead of scattered into the slots' sums
    Csr,
    /// timing only: the ring blocks left out (not a valid combination)
    NoRing,
}

pub const FORMS: [Form; 6] = [
    Form::Base,
    Form::Hoist,
    Form::Lin,
    Form::Rec,
    Form::RecSkip,
    Form::Csr,
];

/// `B::comb` (pqzh/ligero/src/pool/cs.rs at d657ac7f0) with the ring section in form `f`. The crate reserves the
/// buffers fallibly; this copy does not (ponytail: research only, the product keeps `try_vec`)
pub fn comb(b: &B, rho: F4, f: Form) -> Result<Comb, Oom> {
    assert!(f != Form::Csr, "Csr: comb_csr");
    comb_in(b, rho, f, None)
}

/// the sparse constraints slot-major: slot s's terms are `e[off[s]..off[s + 1]]` (constraint index, coefficient)
pub struct Csr {
    off: Vec<u32>,
    e: Vec<(u32, Fq)>,
}

impl Csr {
    pub fn new(b: &B) -> Csr {
        let ns = b.m() * b.ell;
        let mut cnt = vec![0u32; ns + 1];
        for (t, _) in &b.lin {
            for &(s, _) in t {
                cnt[s + 1] += 1;
            }
        }
        for s in 0..ns {
            cnt[s + 1] += cnt[s];
        }
        let mut pos = cnt.clone();
        let mut e = vec![(0u32, Fq::ZERO); cnt[ns] as usize];
        for (i, (t, _)) in b.lin.iter().enumerate() {
            for &(s, c) in t {
                e[pos[s] as usize] = (i as u32, c);
                pos[s] += 1;
            }
        }
        Csr { off: cnt, e }
    }
}

pub fn comb_csr(b: &B, csr: &Csr, rho: F4) -> Result<Comb, Oom> {
    comb_in(b, rho, Form::Csr, Some(csr))
}

fn comb_in(b: &B, rho: F4, f: Form, csr: Option<&Csr>) -> Result<Comb, Oom> {
    let (m, ell) = (b.m(), b.ell);
    let mut own: Vec<Option<Vec<F4>>> = vec![None; m];
    let mut acc = vec![Acc::default(); m * ell];
    let mut rhs = F4::ZERO;
    let mut w = rho;
    let mut n = 1u64;
    let add = |acc: &mut Vec<Acc>, t: &[(usize, Fq)], k: Fq, bb: Fq, w: F4, rhs: &mut F4| {
        for &(s, c) in t {
            acc[s].add(&w, c);
        }
        *rhs += w * (bb - k);
    };
    if let Some(csr) = csr {
        // the weights rho^(e + 1) once, the right-hand side constraint by constraint, then each slot's terms in order
        let mut wt = Vec::with_capacity(b.lin.len());
        let mut r = Acc::default();
        for (_, bb) in &b.lin {
            wt.push(w);
            r.add(&w, *bb);
            w = w * rho;
            n += 1;
        }
        rhs += r.get();
        for s in 0..m * ell {
            let (lo, hi) = (csr.off[s] as usize, csr.off[s + 1] as usize);
            for &(e, c) in &csr.e[lo..hi] {
                acc[s].add(&wt[e as usize], c);
            }
        }
    } else {
        for (t, bb) in &b.lin {
            add(&mut acc, t, Fq::ZERO, *bb, w, &mut rhs);
            w = w * rho;
            n += 1;
        }
    }
    for r in &b.rings {
        if f == Form::NoRing {
            let c = (r.mat.len() * r.kk) as u64;
            w = w * rho.pow(c);
            n += c;
            continue;
        }
        // the weights of row o: ws[o][k] = w_o rho^k, as today's (w advances one step per (o, k)); the extra forms and
        // the right-hand side as today's
        let mut ws: Vec<Vec<F4>> = Vec::with_capacity(r.mat.len());
        for o in 0..r.mat.len() {
            let row: Vec<F4> = (0..r.kk)
                .map(|_| {
                    let x = w;
                    w = w * rho;
                    n += 1;
                    x
                })
                .collect();
            for (k, wk) in row.iter().enumerate() {
                let e = &r.extra[o * r.kk + k];
                add(&mut acc, &e.t, e.k, r.rhs[o * r.kk + k], *wk, &mut rhs);
            }
            ws.push(row);
        }
        match f {
            Form::Base | Form::Hoist => ring_per_row(r, &ws, f == Form::Hoist, &mut acc, &mut rhs),
            _ => ring_lin(r, &ws, rho, f != Form::Lin, &mut acc, &mut rhs),
        }
    }
    let (mut beta, mut ones) = (vec![F4::ZERO; m], vec![F4::ZERO; m]);
    if !b.bigs.is_empty() {
        let mut sum_beta = F4::ZERO;
        let mut pw = F4::ONE;
        for _ in 0..ell {
            sum_beta += pw;
            pw = pw * rho;
        }
        let rho_l = pw;
        for g in &b.bigs {
            let vrow = |r: usize| g.base + r;
            let srow = |r: usize| g.base + g.nr + r;
            let brow = |j: usize, r: usize| g.base + (2 + j) * g.nr + r;
            for r in 0..g.nr {
                beta[vrow(r)] += w;
                for j in 0..g.bits {
                    beta[brow(j, r)] -= w * Fq(1 << j);
                }
                rhs -= w * sum_beta * Fq::from_i64(g.off);
                w = w * rho_l;
                n += ell as u64;
            }
            for r in 0..g.nr {
                ones[srow(r)] += w;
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
    let skip = matches!(f, Form::RecSkip | Form::Csr);
    for (s, a) in acc.iter().enumerate() {
        if skip && a.is_zero() {
            continue;
        }
        let v = a.get();
        if v != F4::ZERO {
            let row = &mut own[s / ell];
            if row.is_none() {
                *row = Some(vec![F4::ZERO; ell]);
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

/// today's ring section: per (o, j, m) the kk-term sum `g = sum_k ws[o][k] coef(M_oj, k, m)` (O(rows cols kk D))
fn ring_per_row(r: &Ring, ws: &[Vec<F4>], hoist: bool, acc: &mut [Acc], rhs: &mut F4) {
    for (o, row) in r.mat.iter().enumerate() {
        for (j, p) in row.iter().enumerate() {
            // tab[k - m + D - 1] = coef(p, k, m)
            let tab: [Fq; 2 * D - 1] = std::array::from_fn(|i| {
                if i >= D - 1 {
                    Fq::from_i64(p[i + 1 - D])
                } else {
                    -Fq::from_i64(p[i + 1])
                }
            });
            for mm in 0..D {
                let mut a = Acc::default();
                if hoist {
                    for (k, wk) in ws[o].iter().enumerate() {
                        a.add(wk, tab[k + D - 1 - mm]);
                    }
                } else {
                    for (k, wk) in ws[o].iter().enumerate() {
                        a.add(wk, coef(p, k, mm));
                    }
                }
                let g = a.get();
                let x = &r.x[j * D + mm];
                for &(s, c) in &x.t {
                    acc[s].add(&g, c);
                }
                *rhs -= g * x.k;
            }
        }
    }
}

/// linearity: with ws[o][k] = w_o rho^k, the coefficient of x_(j, m) is `sum_o sum_k w_o rho^k coef(M_oj, k, m) =
/// sum_k rho^k coef(a_j, k, m)`, `a_j = sum_o w_o M_oj` (coef is linear in the polynomial). `rec`: the second sum by
/// f_(m+1) = rho f_m - rho^kk (X^m a)_(kk-1) - (X^m a)_63 (PQZH's `cs::Bld::ring`)
fn ring_lin(r: &Ring, ws: &[Vec<F4>], rho: F4, rec: bool, acc: &mut [Acc], rhs: &mut F4) {
    let kk = r.kk;
    if kk == 0 {
        return; // no weight: today's adds zero everywhere
    }
    let mut rp = vec![F4::ONE; kk + 1];
    for k in 1..=kk {
        rp[k] = rp[k - 1] * rho;
    }
    let cols = r.mat.iter().map(|row| row.len()).max().unwrap_or(0);
    for j in 0..cols {
        let mut aa = [Acc::default(); D];
        for (o, row) in r.mat.iter().enumerate() {
            if let Some(p) = row.get(j) {
                let wo = ws[o][0];
                for t in 0..D {
                    aa[t].add(&wo, Fq::from_i64(p[t]));
                }
            }
        }
        let a: [F4; D] = aa.map(|x| x.get());
        // (X^m a)_idx
        let xa = |m: usize, idx: usize| {
            if idx >= m {
                a[idx - m]
            } else {
                -a[idx + D - m]
            }
        };
        let mut f = F4::ZERO;
        if rec {
            for k in 0..kk {
                f += rp[k] * a[k];
            }
        }
        for mm in 0..D {
            let g = if rec {
                f
            } else {
                let mut s = F4::ZERO;
                for k in 0..kk {
                    s += rp[k] * xa(mm, k);
                }
                s
            };
            let x = &r.x[j * D + mm];
            for &(s, c) in &x.t {
                acc[s].add(&g, c);
            }
            *rhs -= g * x.k;
            if rec {
                f = rho * f - rp[kk] * xa(mm, kk - 1) - xa(mm, D - 1);
            }
        }
    }
}

/// field-equal combinations (the verifier reads only these values)
pub fn same(a: &Comb, b: &Comb) -> bool {
    a.own == b.own
        && a.beta == b.beta
        && a.ones == b.ones
        && a.rhs == b.rhs
        && a.nweights == b.nweights
}

// ---- verify_circuit (pqzh/ligero/src/ligero.rs at d657ac7f0), copied with stage timers and candidate options ----

const BLIND: usize = 12;
const FB: usize = 4 * EB;

/// verify-side candidates for the column checks (each field-equal to today's)
#[derive(Clone, Copy, Debug, Default)]
pub struct Opt {
    /// eta_j = GEN omega_n^j by one power per opened index, not the whole n-point table of H_n
    pub eta_pow: bool,
    /// the own vectors' Lagrange sums over their nonzero entries only
    pub sparse_own: bool,
    /// the Lagrange weights without the column's factor s = (eta^k - 1) / k, which multiplies the column's sum once
    pub fold_s: bool,
    /// the own vectors' sums and the three eval4 by Winograd's pairs: sum_c a_c b_c = sum_p (a_2p + b_2p+1)(a_2p+1 +
    /// b_2p) - sum_p a_2p a_2p+1 - sum_p b_2p b_2p+1, exact in u128 (half the products; the a-pairs once per verify)
    pub wino: bool,
}

/// per component sum_p a_2p a_2p+1 (exact)
fn pairs_a(a: &[F4]) -> [u128; 4] {
    let mut t = [0u128; 4];
    for p in a.chunks_exact(2) {
        for q in 0..4 {
            t[q] += p[0].0[q].0 as u128 * p[1].0[q].0 as u128;
        }
    }
    t
}

/// sum_p b_2p b_2p+1 over the first `len` entries (exact)
fn pairs_b(b: &[Fq], len: usize) -> u128 {
    b[..len & !1]
        .chunks_exact(2)
        .map(|p| p[0].0 as u128 * p[1].0 as u128)
        .sum()
}

/// sum_c a_c b_c (c < a.len()) by Winograd's pairs: values < 2^50, so each pair product < 2^102 and the sum of at most
/// 2^10 of them fits u128; the result is the same integer as the lazy sum's, reduced once
fn wino(a: &[F4], aa: &[u128; 4], b: &[Fq], bb: u128) -> F4 {
    let mut t = [0u128; 4];
    for (x, y) in a.chunks_exact(2).zip(b.chunks_exact(2)) {
        let (b0, b1) = (y[0].0, y[1].0);
        for q in 0..4 {
            t[q] += (x[0].0[q].0 + b1) as u128 * (x[1].0[q].0 + b0) as u128;
        }
    }
    if a.len() % 2 == 1 {
        let (x, y) = (a[a.len() - 1], b[a.len() - 1].0 as u128);
        for q in 0..4 {
            t[q] += x.0[q].0 as u128 * y;
        }
    }
    F4(std::array::from_fn(|q| Fq(red(t[q] - aa[q] - bb))))
}

/// wall time per stage, summed over calls
#[derive(Default, Clone, Debug)]
pub struct Stages {
    pub head: Duration,
    pub merkle: Duration,
    pub comb: Duration,
    pub domains: Duration,
    pub powers_eval: Duration,
    pub proximity: Duration,
    pub lagrange: Duration,
    pub own: Duration,
    pub shared: Duration,
    pub quadratic: Duration,
}

impl Stages {
    pub fn rows(&self) -> Vec<(&'static str, Duration)> {
        vec![
            ("head (decode, transcript, pow, indices)", self.head),
            ("columns decode + Merkle", self.merkle),
            ("comb(rho)", self.comb),
            ("domains H_k, H_n", self.domains),
            ("x powers + 3 eval4 (d2 terms)", self.powers_eval),
            ("proximity (2 m)", self.proximity),
            ("Lagrange (batch_inv over l)", self.lagrange),
            ("own vectors (rows x l)", self.own),
            ("beta / ones (2 m + l)", self.shared),
            ("quadratic (triples)", self.quadratic),
        ]
    }
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn f4s(&mut self, n: usize) -> Option<Vec<F4>> {
        (0..n).map(|_| self.take(FB).and_then(F4::get)).collect()
    }
}

fn eval4(c: &[F4], xp: &[Fq]) -> F4 {
    let mut a = Acc::default();
    for (v, &x) in c.iter().zip(xp) {
        a.add(v, x);
    }
    a.get()
}

macro_rules! ok {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return Ok(Some(Why::Malformed)),
        }
    };
}

/// `ligero::verify_circuit`, copied: `Ok(None)` valid, `Ok(Some(check))` rejected by that check
pub fn verify_circuit(
    c: &Circuit,
    seed: Seed,
    op: u8,
    stmt: &[u8],
    proof: &[u8],
    p: &Params,
    o: Opt,
    st: &mut Stages,
) -> Result<Option<Why>, Oom> {
    let t0 = Instant::now();
    if !(1..=p.max_len_rows(c.m)).contains(&proof.len()) {
        return Ok(Some(Why::Malformed));
    }
    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);
    let d2 = 2 * k - 1;
    let mut rd = Rd(proof);
    let root: H = ok!(ok!(rd.take(32)).try_into().ok());
    let poly_bytes = (2 * d2 + (d2 - ell)) * FB;
    let polys = &proof[32..32 + poly_bytes.min(proof.len() - 32)];
    let wp = ok!(rd.f4s(d2));
    let qp = ok!(rd.f4s(d2));
    let hp = ok!(rd.f4s(d2 - ell));
    let nonce = ok!(rd.take(8));

    let mut tr = Tr::seeded(seed, op, stmt);
    tr.absorb(&root);
    let f4s = |tr: &mut Tr, n: usize| -> Vec<F4> { (0..n).map(|_| tr.f4()).collect() };
    let (ca, cb) = (f4s(&mut tr, m), f4s(&mut tr, m));
    let (cl, cq, rho) = (tr.f4(), tr.f4(), tr.f4());
    let rq = f4s(&mut tr, c.triples.len());
    tr.absorb(polys);
    if !tr.pow_ok(u64::from_be_bytes(ok!(nonce.try_into().ok())), p.pow_bits) {
        return Ok(Some(Why::Pow));
    }
    tr.absorb(nonce);
    let mut idx: Vec<usize> = (0..p.t).map(|_| tr.index(n)).collect();
    idx.sort_unstable();
    idx.dedup();
    let t1 = Instant::now();
    st.head += t1 - t0;

    let w = m + BLIND;
    let mut cols = Vec::with_capacity(idx.len());
    let mut leaves = Vec::with_capacity(idx.len());
    for &j in &idx {
        let salt = ok!(rd.take(32));
        let b = ok!(rd.take(w * EB));
        let mut c = Vec::with_capacity(w);
        for e in b.chunks(EB) {
            c.push(ok!(Fq::get(e)));
        }
        leaves.push((j, leaf(salt, b)));
        cols.push(c);
    }
    if ok!(root_from(leaves, depth(n), || rd
        .take(32)
        .map(|h| h.try_into().unwrap())))
        != root
        || !rd.0.is_empty()
    {
        return Ok(Some(Why::Merkle));
    }
    let t2 = Instant::now();
    st.merkle += t2 - t1;

    let comb: Comb = (c.comb)(rho)?;
    let t3 = Instant::now();
    st.comb += t3 - t2;
    if (qp[0] + qp[k]) * Fq(k as u64) != comb.rhs {
        return Ok(Some(Why::LinearSum));
    }
    let hk = Domain::try_new(k)?;
    let etas: Vec<Fq> = if o.eta_pow {
        let om = GEN.pow((Q - 1) / n as u64);
        idx.iter().map(|&j| GEN * om.pow(j as u64)).collect()
    } else {
        let hn = Domain::try_new(n)?;
        idx.iter().map(|&j| GEN * hn.w[j]).collect()
    };
    let own: Vec<(usize, &Vec<F4>)> = comb
        .own
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.as_ref().map(|v| (i, v)))
        .collect();
    // sparse_own: per own row its nonzero entries
    let own_nz: Vec<(usize, Vec<(usize, F4)>)> = if o.sparse_own {
        own.iter()
            .map(|&(i, v)| {
                (
                    i,
                    v.iter()
                        .copied()
                        .enumerate()
                        .filter(|x| x.1 != F4::ZERO)
                        .collect(),
                )
            })
            .collect()
    } else {
        vec![]
    };
    let mut beta = Vec::with_capacity(ell);
    beta.push(F4::ONE);
    for c in 1..ell {
        beta.push(beta[c - 1] * rho);
    }
    let k_inv = Fq(k as u64).inv();
    let (pw, pq, ph) = if o.wino {
        (pairs_a(&wp), pairs_a(&qp), pairs_a(&hp))
    } else {
        ([0; 4], [0; 4], [0; 4])
    };
    let own_pairs: Vec<[u128; 4]> = if o.wino {
        own.iter().map(|(_, v)| pairs_a(v)).collect()
    } else {
        vec![]
    };
    let t4 = Instant::now();
    st.domains += t4 - t3;
    let (mut xp, mut dif, mut lc) = (
        Vec::with_capacity(d2),
        Vec::with_capacity(ell),
        Vec::with_capacity(ell),
    );
    for ((&_j, u), &eta) in idx.iter().zip(&cols).zip(&etas) {
        let s0 = Instant::now();
        xp.clear();
        let mut x = Fq::ONE;
        for _ in 0..d2 {
            xp.push(x);
            x = x * eta;
        }
        let (we, qe, he) = if o.wino {
            let (bd, bh) = (pairs_b(&xp, d2), pairs_b(&xp, hp.len()));
            (
                wino(&wp, &pw, &xp, bd),
                wino(&qp, &pq, &xp, bd),
                wino(&hp, &ph, &xp, bh),
            )
        } else {
            (eval4(&wp, &xp), eval4(&qp, &xp), eval4(&hp, &xp))
        };
        let blind = |b: usize| {
            F4([
                u[m + 4 * b],
                u[m + 4 * b + 1],
                u[m + 4 * b + 2],
                u[m + 4 * b + 3],
            ])
        };
        let (b0, bl, bq) = (blind(0), blind(1), blind(2));
        let s1 = Instant::now();

        let (mut sa, mut sb) = (Acc::default(), Acc::default());
        for i in 0..m {
            sa.add(&ca[i], u[i]);
            sb.add(&cb[i], u[i]);
        }
        if we != sa.get() + sb.get() * xp[k - 1] + cl * bl + cq * bq + b0 {
            return Ok(Some(Why::Proximity));
        }
        let s2 = Instant::now();

        dif.clear();
        dif.extend((0..ell).map(|c| eta - hk.w[c]));
        let (inv, zeta) = batch_inv(&dif)?;
        let s = (xp[k] - Fq::ONE) * k_inv;
        lc.clear();
        if o.fold_s {
            lc.extend((0..ell).map(|c| hk.w[c] * inv[c]));
        } else {
            lc.extend((0..ell).map(|c| hk.w[c] * inv[c] * s));
        }
        let s3 = Instant::now();
        let r_at = |v: &[F4]| {
            let mut a = Acc::default();
            for (x, &l) in v.iter().zip(&lc) {
                a.add(x, l);
            }
            a.get()
        };
        let mut acc = F4::ZERO;
        if o.wino {
            let bl = pairs_b(&lc, ell);
            for (&(i, v), aa) in own.iter().zip(&own_pairs) {
                acc += wino(v, aa, &lc, bl) * u[i];
            }
        } else if o.sparse_own {
            for (i, v) in &own_nz {
                let mut a = Acc::default();
                for &(c, x) in v {
                    a.add(&x, lc[c]);
                }
                acc += a.get() * u[*i];
            }
        } else {
            for &(i, v) in &own {
                acc += r_at(v) * u[i];
            }
        }
        let s4 = Instant::now();
        let (mut sbeta, mut sones) = (Acc::default(), Acc::default());
        for i in 0..m {
            sbeta.add(&comb.beta[i], u[i]);
            sones.add(&comb.ones[i], u[i]);
        }
        let ones_at = lc.iter().fold(Fq::ZERO, |a, &l| a + l);
        let mut lin = acc + r_at(&beta) * sbeta.get() + sones.get() * ones_at;
        if o.fold_s {
            lin = lin * s;
        }
        if qe != lin + bl {
            return Ok(Some(Why::LinearColumn));
        }
        let s5 = Instant::now();

        let mut qa = Acc::default();
        for (t, &(x, y, z)) in c.triples.iter().enumerate() {
            qa.add(&rq[t], u[x] * u[y] - u[z]);
        }
        if he * zeta != qa.get() + bq {
            return Ok(Some(Why::Quadratic));
        }
        let s6 = Instant::now();
        st.powers_eval += s1 - s0;
        st.proximity += s2 - s1;
        st.lagrange += s3 - s2;
        st.own += s4 - s3;
        st.shared += s5 - s4;
        st.quadratic += s6 - s5;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqzh_ligero::pool::cs::{Layout, V};

    /// splitmix64
    struct R(u64);
    impl R {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn fq(&mut self) -> Fq {
            Fq(self.next() % Q)
        }
        fn f4(&mut self) -> F4 {
            F4([self.fq(), self.fq(), self.fq(), self.fq()])
        }
        /// a centred coefficient in (-q/2, q/2], the ends included half the time
        fn centred(&mut self) -> i64 {
            let h = ((Q - 1) / 2) as i64;
            match self.next() % 8 {
                0 => h,
                1 => -h,
                2 => 0,
                _ => (self.next() % Q) as i64 - h,
            }
        }
        fn form(&mut self, slots: usize) -> V {
            let nt = (self.next() % 4) as usize;
            let mut t: Vec<(usize, Fq)> = (0..nt)
                .map(|_| ((self.next() as usize) % slots, self.fq()))
                .collect();
            t.sort_by_key(|x| x.0);
            t.dedup_by_key(|x| x.0);
            V {
                t,
                k: self.fq(),
                v: Fq::ZERO,
            }
        }
    }

    /// differential: random ring blocks (shapes 1..4 x 1..4 and the pool's own K x K / 1 x K at kk 64 / 16, kk also
    /// 1, 2, 63), random linear constraints, random rho; every form field-equal to today's copy, and today's copy
    /// field-equal to the crate's own `B::comb`
    #[test]
    fn forms_match_today() {
        let mut g = R(7);
        let kmax = pqzh_ligero::ring::K;
        for case in 0..60 {
            let ell = 8 + (g.next() % 24) as usize;
            let mut b = B::new(ell, Layout::L3);
            let nslots = 40 * ell;
            for _ in 0..nslots {
                b.free(Fq::ZERO);
            }
            let slots = b.m() * ell;
            for _ in 0..(g.next() % 6) {
                let f = g.form(slots);
                b.lin.push((f.t, g.fq()));
            }
            let nblk = 1 + (g.next() % 2) as usize;
            for _ in 0..nblk {
                let (rows, cols, kk) = match case % 6 {
                    0 => (kmax, kmax, D),
                    1 => (1, kmax, 16),
                    2 => (1 + (g.next() % 4) as usize, 1 + (g.next() % 4) as usize, 1),
                    3 => (1 + (g.next() % 4) as usize, 1 + (g.next() % 4) as usize, 63),
                    4 => (1 + (g.next() % 4) as usize, 1 + (g.next() % 4) as usize, 2),
                    _ => (1 + (g.next() % 4) as usize, 1 + (g.next() % 4) as usize, D),
                };
                let mat = (0..rows)
                    .map(|_| {
                        (0..cols)
                            .map(|_| std::array::from_fn(|_| g.centred()))
                            .collect()
                    })
                    .collect();
                let x = (0..cols * D).map(|_| g.form(slots)).collect();
                let extra = (0..rows * kk).map(|_| g.form(slots)).collect();
                let rhs = (0..rows * kk).map(|_| g.fq()).collect();
                b.ring_rows(Ring {
                    mat,
                    kk,
                    x,
                    extra,
                    rhs,
                });
            }
            let rho = g.f4();
            let today = b.comb(rho).unwrap();
            let base = comb(&b, rho, Form::Base).unwrap();
            assert!(
                same(&today, &base),
                "case {case}: the copy differs from the crate's"
            );
            for f in FORMS.iter().copied().filter(|f| *f != Form::Csr) {
                assert!(
                    same(&base, &comb(&b, rho, f).unwrap()),
                    "case {case}: {f:?} differs"
                );
            }
            assert!(
                same(&base, &comb_csr(&b, &Csr::new(&b), rho).unwrap()),
                "case {case}: Csr differs"
            );
        }
    }

    /// the test can fail: a one-coefficient change in one ring matrix changes the combination
    #[test]
    fn positive_control() {
        let mut g = R(9);
        let ell = 16;
        let mut b = B::new(ell, Layout::L3);
        for _ in 0..8 * ell {
            b.free(Fq::ZERO);
        }
        let slots = b.m() * ell;
        let mk = |g: &mut R, d: i64| {
            let mut mat: Vec<Vec<[i64; D]>> = (0..2)
                .map(|_| {
                    (0..2)
                        .map(|_| std::array::from_fn(|_| (g.next() % 1000) as i64 - 500))
                        .collect()
                })
                .collect();
            mat[1][0][5] += d;
            mat
        };
        let mut g2 = R(9);
        let (m0, m1) = (mk(&mut g, 0), mk(&mut g2, 1));
        let x: Vec<V> = (0..2 * D)
            .map(|i| V {
                t: vec![(i % slots, Fq::ONE)],
                k: Fq::ZERO,
                v: Fq::ZERO,
            })
            .collect();
        let ring = |mat| Ring {
            mat,
            kk: D,
            x: x.clone(),
            extra: (0..2 * D).map(|_| V::konst(Fq::ZERO)).collect(),
            rhs: vec![Fq::ZERO; 2 * D],
        };
        b.ring_rows(ring(m0));
        let rho = g.f4();
        let mut b1 = B::new(ell, Layout::L3);
        for _ in 0..8 * ell {
            b1.free(Fq::ZERO);
        }
        b1.ring_rows(ring(m1));
        for f in FORMS.iter().copied().filter(|f| *f != Form::Csr) {
            assert!(
                !same(&comb(&b, rho, f).unwrap(), &comb(&b1, rho, f).unwrap()),
                "{f:?} blind to the change"
            );
        }
    }
}
