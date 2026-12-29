// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The SIS (Ajtai) tree path measured in the Ligero copy (owner 2026-11-30, the ARCH-POS-0031 Change: "a spike measures
//! the SIS relation in Ligero to replace the estimate"; research code, UNAUDITED).
//! Node h(l, r) = A bits(l || r) mod q over R_q = Z_q[X]/(X^64 + 1): a digest is one ring element (64 coefficients,
//! n = 1, the sizing's choice of docs/research/2026-11-30-pqz-pool-hash.md section 7), its input the 2 * 64 * B bits of
//! two digests (B = LOG2Q bits per coefficient, coefficient-major, least significant bit first), A one row of 2B
//! uniform ring elements expanded from a label. The circuit per level: the path bit, the sibling's bits, the current
//! node's bits (the previous output's decomposition; the leaf's at level 0), one selection product per bit position
//! (5 committed slots per bit position), and the ring row A x = y with y the next level's bits' value (or the public
//! root). As in the sizing, the decomposition is not proven canonical (a coefficient's bits may encode y + q < 2^B).
use crate::cs::{coef, Ring, B, V};
use crate::hash::expand;
use crate::rel::{Mutant, Rel, POOL_LABEL};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::ring::{centre, Poly, D};

pub type Sd = [Fq; D];
/// bits per coefficient
pub const BITS: usize = pqz_stmt::LOG2Q as usize;

/// A: 2B uniform ring elements from SHAKE-free keccak expansion of a fixed label (as the hash's vectors)
pub fn matrix() -> Vec<Poly> {
    let v = expand(b"SCAAS-POOL-SIS-A-V0", 2 * BITS * D);
    v.chunks(D)
        .map(|c| std::array::from_fn(|m| centre(c[m].0)))
        .collect()
}

pub fn bits(d: &Sd) -> Vec<Fq> {
    (0..D * BITS)
        .map(|f| Fq((d[f / BITS].0 >> (f % BITS)) & 1))
        .collect()
}

/// h(l, r) = A bits(l || r)
pub fn hash(a: &[Poly], l: &Sd, r: &Sd) -> Sd {
    let x: Vec<Fq> = [bits(l), bits(r)].concat();
    std::array::from_fn(|k| {
        a.iter().enumerate().fold(Fq::ZERO, |acc, (j, p)| {
            (0..D).fold(acc, |acc, m| acc + coef(p, k, m) * x[j * D + m])
        })
    })
}

/// the root of `leaf` at `idx` along `path`
pub fn root_of(a: &[Poly], leaf: &Sd, idx: u64, path: &[Sd]) -> Sd {
    path.iter().enumerate().fold(*leaf, |cur, (i, sib)| {
        if (idx >> i) & 1 == 0 {
            hash(a, &cur, sib)
        } else {
            hash(a, sib, &cur)
        }
    })
}

/// the statement: the tree's depth and root
#[derive(Clone)]
pub struct SisPath {
    pub depth: usize,
    pub root: Sd,
}

#[derive(Clone)]
pub struct SisPathWit {
    pub leaf: Sd,
    pub idx: u64,
    pub path: Vec<Sd>,
}

impl Rel for SisPath {
    type W = SisPathWit;
    fn op(&self) -> u8 {
        0xab
    }
    fn bytes(&self, _m: Option<Mutant>) -> Vec<u8> {
        let mut o = POOL_LABEL.to_vec();
        o.extend_from_slice(&(self.depth as u32).to_be_bytes());
        for x in &self.root {
            o.extend_from_slice(&x.0.to_be_bytes());
        }
        o
    }
    fn build(&self, w: &SisPathWit, ell: usize, m: Option<Mutant>) -> B {
        path(self, w, ell, m)
    }
    fn dummy(&self) -> SisPathWit {
        SisPathWit {
            leaf: [Fq::ZERO; D],
            idx: 0,
            path: vec![[Fq::ZERO; D]; self.depth],
        }
    }
}

pub fn path(s: &SisPath, w: &SisPathWit, ell: usize, m: Option<Mutant>) -> B {
    assert_eq!(w.path.len(), s.depth, "a path of the tree's depth");
    let a = matrix();
    let mut b = B::new(ell);
    let mut curv = w.leaf;
    let mut cur: Vec<V> = bits(&curv).iter().map(|&x| b.bit(x)).collect();
    for (i, sibv) in w.path.iter().enumerate() {
        let bit = (w.idx >> i) & 1;
        let bi = b.bit(Fq(bit));
        let sib: Vec<V> = bits(sibv).iter().map(|&x| b.bit(x)).collect();
        let p: Vec<V> = (0..D * BITS)
            .map(|j| b.mul(&bi, &sib[j].sub(&cur[j])))
            .collect();
        let l = (0..D * BITS).map(|j| cur[j].add(&p[j]));
        let r = (0..D * BITS).map(|j| sib[j].sub(&p[j]));
        let x: Vec<V> = l.chain(r).collect();
        let y = if bit == 0 {
            hash(&a, &curv, sibv)
        } else {
            hash(&a, sibv, &curv)
        };
        let top = i + 1 == s.depth;
        let (extra, rhs, next) = if top {
            (
                (0..D).map(|_| V::konst(Fq::ZERO)).collect(),
                s.root.to_vec(),
                vec![],
            )
        } else {
            let nb: Vec<V> = bits(&y).iter().map(|&x| b.bit(x)).collect();
            let extra = (0..D)
                .map(|k| {
                    (0..BITS).fold(V::konst(Fq::ZERO), |acc, t| {
                        acc.lin(Fq::ONE, &nb[k * BITS + t], -Fq(1 << t))
                    })
                })
                .collect();
            (extra, vec![Fq::ZERO; D], nb)
        };
        // the mutant DropRoot leaves the top level's row (the root binding) out
        if !(top && m == Some(Mutant::DropRoot)) {
            b.rings.push(Ring {
                mat: vec![a.clone()],
                kk: D,
                x,
                extra,
                rhs,
            });
        }
        cur = next;
        curv = y;
    }
    b
}

pub mod fixture {
    use super::*;

    /// a tree of `depth` with six leaves (indices 0..5), the path of leaf 5 (bits 101)
    pub fn path(depth: usize) -> (SisPath, SisPathWit) {
        let a = matrix();
        let leaf = |i: u8| -> Sd {
            expand(&[b"sis-leaf".as_slice(), &[i]].concat(), D)
                .try_into()
                .unwrap()
        };
        let mut level: Vec<Sd> = (0..6).map(leaf).collect();
        let mut zero: Sd = [Fq::ZERO; D];
        let mut sibs = vec![];
        let idx = 5u64;
        for i in 0..depth {
            let k = (idx >> i) as usize ^ 1;
            sibs.push(*level.get(k).unwrap_or(&zero));
            level = level
                .chunks(2)
                .map(|c| hash(&a, &c[0], c.get(1).unwrap_or(&zero)))
                .collect();
            zero = hash(&a, &zero, &zero);
        }
        let l5 = leaf(5);
        let root = root_of(&a, &l5, idx, &sibs);
        assert_eq!(root, level[0]);
        (
            SisPath { depth, root },
            SisPathWit {
                leaf: l5,
                idx,
                path: sibs,
            },
        )
    }
}
