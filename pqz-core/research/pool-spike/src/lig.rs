// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! pqzh's Ligero prover and verifier, copied and made generic over the circuit (research spike, UNAUDITED).
//!
//! Source: `pqz-core/pqzh/ligero/src/ligero.rs` at `0db2bc1e0` (`prove_once`, `verify_inner`, `zeta_poly`,
//! `mul_poly`, `interp`, `draw`, `Rd`, `max_len_exact`, `soundness`). The crate fixes its circuit by the statement's op
//! (`cs::Layout`, `cs::comb`), which the pool relations do not have; the protocol (commitment of m rows and 12 blinding
//! rows, the proximity, linear and quadratic tests, grinding, t column openings, the proof grammar) is unchanged. What
//! differs, all outside the protocol: the circuit is an argument (rows m, triples, the combination for a challenge), the
//! prover's randomness is keccak256 in counter mode over a seed (the crate's is SHAKE256 hedged with the witness; the
//! seed must be fresh and secret, `run::seed`, or the proof is not zero knowledge), and the cheat hooks and the
//! out-of-memory paths are left out. `tests/lig.rs` checks the copy against the crate both ways.

use pqzh_ligero::cs::Comb;
use pqzh_ligero::fft::{Domain, GEN};
use pqzh_ligero::fq::{batch_inv, Acc4, Fq, EB, F4, Q};
use pqzh_ligero::ligero::{factor, Params};
use pqzh_ligero::merkle::{depth, keccak, leaf, root_from, Tree, H};
use pqzh_ligero::transcript::Tr;

const FB: usize = 4 * EB;
const BLIND: usize = 12;

/// A circuit: m rows of l slots, row-wise product triples (x, y, z: row x times row y equals row z in every slot) and
/// the linear constraints' combination for a challenge rho.
pub struct Circuit<'a> {
    pub m: usize,
    pub triples: Vec<(usize, usize, usize)>,
    pub comb: Box<dyn Fn(F4) -> Comb + 'a>,
}

/// the check that rejected a proof
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Malformed,
    Pow,
    Merkle,
    LinearSum,
    Proximity,
    LinearColumn,
    Quadratic,
}

/// prover randomness: keccak256("POOL-SPIKE-RNG" || seed || be64(counter)), 8-byte words masked to LOG2Q bits, < q
struct Rng {
    seed: [u8; 32],
    ctr: u64,
    buf: Vec<u64>,
}
impl Rng {
    fn word(&mut self) -> u64 {
        if self.buf.is_empty() {
            let h = keccak(&[b"POOL-SPIKE-RNG", &self.seed, &self.ctr.to_be_bytes()]);
            self.ctr += 1;
            self.buf = h
                .chunks(8)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
                .collect();
        }
        self.buf.pop().unwrap()
    }
    fn fq(&mut self) -> Fq {
        loop {
            let v = self.word() & crate::MASK;
            if v < Q {
                return Fq(v);
            }
        }
    }
    fn vec(&mut self, n: usize) -> Vec<Fq> {
        (0..n).map(|_| self.fq()).collect()
    }
    fn salt(&mut self) -> H {
        let mut s = [0u8; 32];
        for c in s.chunks_mut(8) {
            c.copy_from_slice(&self.word().to_be_bytes());
        }
        s
    }
}

type P4 = [Vec<Fq>; 4];

fn get4(p: &P4, i: usize) -> F4 {
    F4([p[0][i], p[1][i], p[2][i], p[3][i]])
}

fn zeta_poly(hk: &Domain, ell: usize) -> Vec<Fq> {
    let mut z = vec![Fq::ONE];
    for &r in &hk.w[..ell] {
        let mut nz = vec![Fq::ZERO; z.len() + 1];
        for (i, &v) in z.iter().enumerate() {
            nz[i + 1] += v;
            nz[i] -= v * r;
        }
        z = nz;
    }
    z
}

fn mul_poly(a: &[Fq], b: &[Fq]) -> Vec<Fq> {
    let mut out = vec![Fq::ZERO; a.len() + b.len() - 1];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            out[i + j] += x * y;
        }
    }
    out
}

fn interp(hk: &Domain, v: &[F4]) -> P4 {
    std::array::from_fn(|s| {
        let mut e: Vec<Fq> = v.iter().map(|x| x.0[s]).collect();
        e.resize(hk.n, Fq::ZERO);
        hk.ifft(&e)
    })
}

type Draw = (Vec<F4>, Vec<F4>, F4, F4, F4, Vec<F4>);
fn draw(tr: &mut Tr, m: usize, ntri: usize) -> Draw {
    let a = (0..m).map(|_| tr.f4()).collect();
    let b = (0..m).map(|_| tr.f4()).collect();
    let (cl, cq, rho) = (tr.f4(), tr.f4(), tr.f4());
    let r = (0..ntri).map(|_| tr.f4()).collect();
    (a, b, cl, cq, rho, r)
}

fn poly_bytes(p: &Params) -> usize {
    (2 * (2 * p.k - 1) + (2 * p.k - 1 - p.ell)) * FB
}

/// the longest proof for m rows (the crate's `max_len_exact`)
pub fn max_len(m: usize, p: &Params) -> usize {
    let d = depth(p.n);
    let mid: usize = (1..d).map(|l| p.t.min(p.n.div_ceil(1 << l))).sum();
    32 + poly_bytes(p) + 8 + p.t * (32 + (m + BLIND) * EB) + (mid + 2 - p.t) * 32
}

/// soundness bits (the crate's `soundness`, proven regime): query, proximity, linear and quadratic field terms,
/// keccak collisions, combined
pub fn soundness_bits(m: usize, nweights: u64, p: &Params) -> f64 {
    let fbits = 4.0 * (Q as f64).log2();
    let f = factor(p.n, p.k, true);
    let terms = [
        p.t as f64 * -f.log2() + p.pow_bits as f64,
        fbits - ((2 * m + 3) as f64 * p.n as f64).log2(),
        fbits - (nweights as f64).log2(),
        fbits,
        128.0,
    ];
    -terms.iter().map(|b| (-b).exp2()).sum::<f64>().log2()
}

/// Proves: `rows` is the m x l witness matrix, `op` and `stmt` seed the transcript (the crate's `Tr::new`).
pub fn prove(
    c: &Circuit,
    rows: &[Vec<Fq>],
    op: u8,
    stmt: &[u8],
    p: &Params,
    seed: [u8; 32],
) -> Vec<u8> {
    let mut rng = Rng {
        seed,
        ctr: 0,
        buf: vec![],
    };
    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);
    assert_eq!(rows.len(), m);
    let (hk, hn, h2) = (Domain::new(k), Domain::new(n), Domain::new(p.n2()));
    let pc: Vec<Vec<Fq>> = rows
        .iter()
        .map(|r| {
            let mut v = r.clone();
            v.extend((ell..k).map(|_| rng.fq()));
            hk.ifft(&v)
        })
        .collect();
    let d2 = 2 * k - 1;
    let z = zeta_poly(&hk, ell);
    let u0: P4 = std::array::from_fn(|_| rng.vec(d2));
    let ul: P4 = std::array::from_fn(|_| {
        let mut v = rng.vec(d2);
        v[0] = -v[k];
        v
    });
    let h0: P4 = std::array::from_fn(|_| rng.vec(d2 - ell));
    let uq: P4 = std::array::from_fn(|s| mul_poly(&z, &h0[s]));
    let enc: Vec<Vec<Fq>> = pc
        .iter()
        .chain(u0.iter())
        .chain(ul.iter())
        .chain(uq.iter())
        .map(|c| hn.coset_fft(c, GEN))
        .collect();
    let salts: Vec<H> = (0..n).map(|_| rng.salt()).collect();
    let col = |j: usize| {
        let mut b = Vec::with_capacity((m + BLIND) * EB);
        for r in enc.iter() {
            r[j].put(&mut b);
        }
        b
    };
    let tree = Tree::new((0..n).map(|j| leaf(&salts[j], &col(j))).collect());
    let root = tree.root();
    let mut tr = Tr::new(op, stmt);
    tr.absorb(&root);
    let (ca, cb, cl, cq, rho, rq) = draw(&mut tr, m, c.triples.len());
    let mut wp: Vec<F4> = (0..d2)
        .map(|i| cl * get4(&ul, i) + cq * get4(&uq, i) + get4(&u0, i))
        .collect();
    for i in 0..m {
        for cc in 0..k {
            wp[cc] += ca[i] * pc[i][cc];
            wp[cc + k - 1] += cb[i] * pc[i][cc];
        }
    }
    let comb = (c.comb)(rho);
    let n2 = h2.n;
    let pe: Vec<Vec<Fq>> = pc.iter().map(|c| h2.fft(c)).collect();
    let mut qe = vec![Acc4::default(); n2];
    let fft4 = |c: &P4| -> P4 { std::array::from_fn(|s| h2.fft(&c[s])) };
    for i in 0..m {
        if let Some(v) = &comb.own[i] {
            let re = fft4(&interp(&hk, v));
            for x in 0..n2 {
                qe[x].add(&get4(&re, x), pe[i][x]);
            }
        }
    }
    let mut beta = vec![F4::ONE; ell];
    for cc in 1..ell {
        beta[cc] = beta[cc - 1] * rho;
    }
    let mut qe: Vec<F4> = qe.iter().map(|a| a.get()).collect();
    for (vec, sc) in [(beta, &comb.beta), (vec![F4::ONE; ell], &comb.ones)] {
        if sc.iter().all(|&x| x == F4::ZERO) {
            continue;
        }
        let re = fft4(&interp(&hk, &vec));
        let mut s = vec![Acc4::default(); n2];
        for i in (0..m).filter(|&i| sc[i] != F4::ZERO) {
            for x in 0..n2 {
                s[x].add(&sc[i], pe[i][x]);
            }
        }
        for x in 0..n2 {
            qe[x] += get4(&re, x) * s[x].get();
        }
    }
    let ifft4 = |e: &[F4]| -> P4 {
        std::array::from_fn(|s| h2.ifft(&e.iter().map(|v| v.0[s]).collect::<Vec<_>>()))
    };
    let qc = ifft4(&qe);
    let qp: Vec<F4> = (0..d2).map(|i| get4(&qc, i) + get4(&ul, i)).collect();
    let mut pq = vec![Acc4::default(); n2];
    for (t, &(x, y, zr)) in c.triples.iter().enumerate() {
        for i in 0..n2 {
            pq[i].add(&rq[t], pe[x][i] * pe[y][i] - pe[zr][i]);
        }
    }
    let pq: Vec<F4> = pq.iter().map(|a| a.get()).collect();
    let pc0 = ifft4(&pq);
    let mut rem: Vec<F4> = (0..d2).map(|i| get4(&pc0, i)).collect();
    let mut hp = vec![F4::ZERO; d2 - ell];
    for i in (0..d2 - ell).rev() {
        let cc = rem[i + ell];
        hp[i] = cc + get4(&h0, i);
        for (j, &zj) in z.iter().enumerate() {
            rem[i + j] -= cc * zj;
        }
    }
    let mut out = root.to_vec();
    for v in wp.iter().chain(&qp).chain(&hp) {
        v.put(&mut out);
    }
    tr.absorb(&out[32..]);
    let nonce = (0u64..).find(|&x| tr.pow_ok(x, p.pow_bits)).unwrap();
    out.extend_from_slice(&nonce.to_be_bytes());
    tr.absorb(&nonce.to_be_bytes());
    let mut idx: Vec<usize> = (0..p.t).map(|_| tr.index(n)).collect();
    idx.sort_unstable();
    idx.dedup();
    for &j in &idx {
        out.extend_from_slice(&salts[j]);
        out.extend_from_slice(&col(j));
    }
    for h in tree.multiproof(&idx) {
        out.extend_from_slice(&h);
    }
    out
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
    let mut a = Acc4::default();
    for (v, &x) in c.iter().zip(xp) {
        a.add(v, x);
    }
    a.get()
}

/// `Ok(())` = valid, `Err(check)` = rejected by that check
pub fn verify(c: &Circuit, op: u8, stmt: &[u8], proof: &[u8], p: &Params) -> Result<(), Why> {
    let ok = |b: bool, w: Why| if b { Ok(()) } else { Err(w) };
    let m = c.m;
    ok((1..=max_len(m, p)).contains(&proof.len()), Why::Malformed)?;
    let (n, k, ell) = (p.n, p.k, p.ell);
    let d2 = 2 * k - 1;
    let mut rd = Rd(proof);
    let root: H = rd.take(32).ok_or(Why::Malformed)?.try_into().unwrap();
    let polys = &proof[32..32 + poly_bytes(p).min(proof.len() - 32)];
    let wp = rd.f4s(d2).ok_or(Why::Malformed)?;
    let qp = rd.f4s(d2).ok_or(Why::Malformed)?;
    let hp = rd.f4s(d2 - ell).ok_or(Why::Malformed)?;
    let nonce = rd.take(8).ok_or(Why::Malformed)?;
    let mut tr = Tr::new(op, stmt);
    tr.absorb(&root);
    let (ca, cb, cl, cq, rho, rq) = draw(&mut tr, m, c.triples.len());
    tr.absorb(polys);
    ok(
        tr.pow_ok(u64::from_be_bytes(nonce.try_into().unwrap()), p.pow_bits),
        Why::Pow,
    )?;
    tr.absorb(nonce);
    let mut idx: Vec<usize> = (0..p.t).map(|_| tr.index(n)).collect();
    idx.sort_unstable();
    idx.dedup();
    let w = m + BLIND;
    let mut cols = vec![];
    let mut leaves = vec![];
    for &j in &idx {
        let salt = rd.take(32).ok_or(Why::Malformed)?;
        let b = rd.take(w * EB).ok_or(Why::Malformed)?;
        let col: Option<Vec<Fq>> = b.chunks(EB).map(Fq::get).collect();
        cols.push(col.ok_or(Why::Malformed)?);
        leaves.push((j, leaf(salt, b)));
    }
    let r = root_from(leaves, depth(n), || {
        rd.take(32).map(|h| h.try_into().unwrap())
    })
    .ok_or(Why::Malformed)?;
    ok(r == root && rd.0.is_empty(), Why::Merkle)?;
    let comb = (c.comb)(rho);
    ok((qp[0] + qp[k]) * Fq(k as u64) == comb.rhs, Why::LinearSum)?;
    let (hk, hn) = (Domain::new(k), Domain::new(n));
    let own: Vec<(usize, &Vec<F4>)> = comb
        .own
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.as_ref().map(|v| (i, v)))
        .collect();
    let mut beta = vec![F4::ONE; ell];
    for cc in 1..ell {
        beta[cc] = beta[cc - 1] * rho;
    }
    let k_inv = Fq(k as u64).inv();
    for (&j, u) in idx.iter().zip(&cols) {
        let eta = GEN * hn.w[j];
        let mut xp = Vec::with_capacity(d2);
        let mut x = Fq::ONE;
        for _ in 0..d2 {
            xp.push(x);
            x = x * eta;
        }
        let (we, qe, he) = (eval4(&wp, &xp), eval4(&qp, &xp), eval4(&hp, &xp));
        let blind = |b: usize| {
            F4([
                u[m + 4 * b],
                u[m + 4 * b + 1],
                u[m + 4 * b + 2],
                u[m + 4 * b + 3],
            ])
        };
        let (b0, bl, bq) = (blind(0), blind(1), blind(2));
        let (mut sa, mut sb) = (Acc4::default(), Acc4::default());
        for i in 0..m {
            sa.add(&ca[i], u[i]);
            sb.add(&cb[i], u[i]);
        }
        ok(
            we == sa.get() + sb.get() * xp[k - 1] + cl * bl + cq * bq + b0,
            Why::Proximity,
        )?;
        let dif: Vec<Fq> = (0..ell).map(|cc| eta - hk.w[cc]).collect();
        let (inv, zeta) = batch_inv(&dif).expect("memory");
        let s = (xp[k] - Fq::ONE) * k_inv;
        let lc: Vec<Fq> = (0..ell).map(|cc| hk.w[cc] * inv[cc] * s).collect();
        let r_at = |v: &[F4]| {
            let mut a = Acc4::default();
            for (x, &l) in v.iter().zip(&lc) {
                a.add(x, l);
            }
            a.get()
        };
        let mut acc = F4::ZERO;
        for &(i, v) in &own {
            acc += r_at(v) * u[i];
        }
        let (mut sbeta, mut sones) = (Acc4::default(), Acc4::default());
        for i in 0..m {
            sbeta.add(&comb.beta[i], u[i]);
            sones.add(&comb.ones[i], u[i]);
        }
        let ones_at = lc.iter().fold(Fq::ZERO, |a, &l| a + l);
        ok(
            qe == acc + r_at(&beta) * sbeta.get() + sones.get() * ones_at + bl,
            Why::LinearColumn,
        )?;
        let mut qa = Acc4::default();
        for (t, &(x, y, z)) in c.triples.iter().enumerate() {
            qa.add(&rq[t], u[x] * u[y] - u[z]);
        }
        ok(he * zeta == qa.get() + bq, Why::Quadratic)?;
    }
    Ok(())
}
