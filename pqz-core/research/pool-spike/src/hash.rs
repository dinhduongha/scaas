// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash, reference implementation (docs/research/2026-11-30-pqz-pool-hash.md): the permutation on F_q^16,
//! the compression C(l, r) = first 8 of P(l || r) + (l || r) (tree nodes), the sponge H_tag (rate 8, capacity 8, word 8
//! = tag, word 9 = input length, absorb by addition), and the depth-32 incremental tree (frontier, as the Solidity).

use crate::params::{IV, ME, MU, RC_FULL, RC_PART, RF, RP};
use pqzh_ligero::fq::Fq;

pub type D8 = [Fq; 8];
pub type St = [Fq; 16];

pub const TAG_LEAF: u64 = 1;
pub const TAG_NF: u64 = 2;
pub const TAG_ADDR: u64 = 3;
pub const TAG_CW: u64 = 4;
/// the association tree's leaf H_asp(label) (E-1)
pub const TAG_ASP: u64 = 5;
/// the label the contract derives from its deposit counter (E-1)
pub const TAG_LABEL: u64 = 6;
/// the pool spec's tagged compressions (owner 2026-11-30, hash review F-1): the precommitment p = C_7(a, rho)
pub const TAG_PRE: u64 = 7;
/// the CREATOR secret chain rho_next = H_8(rho) (sponge, one block)
pub const TAG_RHO_NEXT: u64 = 8;
/// the CREATOR value pad C_9(rho', nf) in the domain pi + salt (tagged compression)
pub const TAG_PAD: u64 = 9;
/// the LINEAGE nullifier C_10(rho, nk) in the domain pi + leaf index (tagged compression; the shift on nk, R-1)
pub const TAG_NF_LINEAGE: u64 = 10;
/// the hidden deposit's step-1 commitment c = C_11(p, (beta, 0^7)) (tagged compression)
pub const TAG_COMMIT: u64 = 11;
/// the auditor link's commitment cl = C_12(rho_l, (n, 0^7)) (tagged compression; the pool spec's PQP-0036)
pub const TAG_LINK: u64 = 12;
pub const DEPTH: usize = 32;

/// the six domain words of a sponge's capacity (after the tag and the input length)
pub type Dom = [Fq; 6];
pub const NO_DOM: Dom = [Fq::ZERO; 6];

/// the capacity of H_tag: word 8 = tag, word 9 = input length, words 10..16 = the generator's IV + dom (F-6: a tree
/// node C(m, r) - m equals a one-block H_tag(m) only for r = this capacity, a fixed pseudo-random digest, so finding
/// such a node is a preimage problem; E-4: dom carries the pool's constant; F-1: the nullifier adds the leaf index)
pub fn capacity(tag: u64, len: usize, dom: &Dom) -> D8 {
    std::array::from_fn(|i| match i {
        0 => Fq(tag),
        1 => Fq(len as u64),
        _ => Fq(IV[i - 2]) + dom[i - 2],
    })
}

/// the pool's constant (E-4): six words from its chain and token (the contract derives it once, at creation)
pub fn pool_dom(chain_uid: &[u8], token: &[u8]) -> Dom {
    expand(
        &[b"SCAAS-POOL-DOM-V0".as_slice(), chain_uid, token].concat(),
        6,
    )
    .try_into()
    .unwrap()
}

/// the nullifier's domain (F-1): the pool's constant with the leaf index added to its word 0
pub fn nf_dom(pool: &Dom, idx: u64) -> Dom {
    let mut d = *pool;
    d[0] += Fq(idx);
    d
}

/// the CREATOR value pad's domain (hash review F-6, spec review F-1): the pool's constant with the per-build salt's
/// two field words added to its words 0 and 1
pub fn pad_dom(pool: &Dom, salt: [Fq; 2]) -> Dom {
    let mut d = *pool;
    d[0] += salt[0];
    d[1] += salt[1];
    d
}

/// x^3
pub fn cube(x: Fq) -> Fq {
    x * x * x
}

/// the external matrix
pub fn me(s: &St) -> St {
    std::array::from_fn(|i| (0..16).fold(Fq::ZERO, |a, j| a + Fq(ME[i][j]) * s[j]))
}

/// the internal matrix J + diag(MU): y_i = MU_i x_i + sum x
pub fn mi(s: &St) -> St {
    let sum = s.iter().fold(Fq::ZERO, |a, &x| a + x);
    std::array::from_fn(|i| Fq(MU[i]) * s[i] + sum)
}

fn full(s: &mut St, r: usize) {
    for i in 0..16 {
        s[i] = cube(s[i] + Fq(RC_FULL[r][i]));
    }
    *s = me(s);
}

pub fn permute(s: &mut St) {
    *s = me(s);
    for r in 0..RF / 2 {
        full(s, r);
    }
    for &c in RC_PART.iter().take(RP) {
        s[0] = cube(s[0] + Fq(c));
        *s = mi(s);
    }
    for r in RF / 2..RF {
        full(s, r);
    }
}

pub fn compress(l: &D8, r: &D8) -> D8 {
    let mut s: St = std::array::from_fn(|i| if i < 8 { l[i] } else { r[i - 8] });
    permute(&mut s);
    std::array::from_fn(|i| s[i] + l[i])
}

/// the tagged compression C_tag(x, y; dom) = C(x, y + capacity(tag, 16, dom)): one permutation for a 16-word input
/// (hash review F-1: a two-block sponge's generic preimage cost is the capacity's half; one permutation keeps the
/// one-block level). Its tags are never sponge tags.
pub fn tcompress(tag: u64, dom: &Dom, x: &D8, y: &D8) -> D8 {
    let k = capacity(tag, 16, dom);
    compress(x, &std::array::from_fn(|i| y[i] + k[i]))
}

/// the LINEAGE nullifier of the note at leaf `idx`, `C_10(rho, nk; pi + idx)` (pool spec PQP-0011; Fable re-review R-1,
/// R-2): the capacity, with the index, shifts the owner's `nk`, never the payer's `rho`. The rule for every tag: the
/// shifted block is chosen only by a party that knows every input of the hash (or is fixed by the relation)
pub fn nf_lineage(pool: &Dom, idx: u64, nk: &D8, rho: &D8) -> D8 {
    tcompress(TAG_NF_LINEAGE, &nf_dom(pool, idx), rho, nk)
}

/// H_tag(m) in domain `dom`, m non-empty
pub fn sponge(tag: u64, dom: &Dom, m: &[Fq]) -> D8 {
    assert!(!m.is_empty());
    let mut s = [Fq::ZERO; 16];
    s[8..].copy_from_slice(&capacity(tag, m.len(), dom));
    for c in m.chunks(8) {
        for (i, &x) in c.iter().enumerate() {
            s[i] += x;
        }
        permute(&mut s);
    }
    std::array::from_fn(|i| s[i])
}

/// empty subtree roots z_0 = 0, z_(h+1) = C(z_h, z_h), h <= DEPTH
pub fn zeros() -> Vec<D8> {
    let mut z = vec![[Fq::ZERO; 8]];
    for h in 0..DEPTH {
        z.push(compress(&z[h], &z[h]));
    }
    z
}

/// append-only tree of depth DEPTH: the frontier insert of the Solidity, and paths for the prover
pub struct Tree {
    pub zeros: Vec<D8>,
    filled: Vec<D8>,
    pub leaves: Vec<D8>,
    pub root: D8,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Tree {
        let zeros = zeros();
        Tree {
            filled: zeros[..DEPTH].to_vec(),
            root: zeros[DEPTH],
            zeros,
            leaves: vec![],
        }
    }
    /// inserts a leaf at the next index; returns the index (panics with `TreeFull` at 2^DEPTH, PQP-0007)
    pub fn insert(&mut self, leaf: D8) -> usize {
        let idx = self.leaves.len();
        self.root =
            insert_frontier(&mut self.filled, &self.zeros, idx as u64, &leaf).expect("TreeFull");
        self.leaves.push(leaf);
        idx
    }
    /// the filled subtrees (the frontier the contract stores)
    pub fn frontier(&self) -> Vec<D8> {
        self.filled.clone()
    }
    /// the siblings of leaf `idx`, bottom up (bit i of idx: 1 = the current node is the right input)
    pub fn path(&self, idx: usize) -> Vec<D8> {
        let mut level = self.leaves.clone();
        let mut out = vec![];
        for (i, z) in self.zeros[..DEPTH].iter().enumerate() {
            out.push(*level.get((idx >> i) ^ 1).unwrap_or(z));
            level = level
                .chunks(2)
                .map(|c| compress(&c[0], c.get(1).unwrap_or(z)))
                .collect();
        }
        out
    }
}

/// a full depth-DEPTH tree (PQP-0007's `TreeFull()`)
#[derive(Debug, PartialEq, Eq)]
pub struct TreeFull;

/// the frontier insert of leaf `idx` (the contract's): updates `filled`, returns the new root
pub fn insert_frontier(
    filled: &mut [D8],
    zeros: &[D8],
    idx: u64,
    leaf: &D8,
) -> Result<D8, TreeFull> {
    if idx >> DEPTH != 0 {
        return Err(TreeFull);
    }
    let mut cur = *leaf;
    for i in 0..DEPTH {
        if (idx >> i) & 1 == 0 {
            filled[i] = cur;
            cur = compress(&cur, &zeros[i]);
        } else {
            cur = compress(&filled[i], &cur);
        }
    }
    Ok(cur)
}

/// the root from a leaf, its index and its path
pub fn root_of(leaf: &D8, idx: usize, path: &[D8]) -> D8 {
    path.iter().enumerate().fold(*leaf, |cur, (i, sib)| {
        if (idx >> i) & 1 == 0 {
            compress(&cur, sib)
        } else {
            compress(sib, &cur)
        }
    })
}

/// field elements from keccak256(tag || be64(counter)), 8-byte words masked to LOG2Q bits, accepted below q (vectors, tests)
pub fn expand(tag: &[u8], n: usize) -> Vec<Fq> {
    let mut out = vec![];
    let mut ctr = 0u64;
    while out.len() < n {
        let h = pqzh_ligero::merkle::keccak(&[tag, &ctr.to_be_bytes()]);
        ctr += 1;
        for c in h.chunks(8) {
            let v = u64::from_be_bytes(c.try_into().unwrap()) & crate::MASK;
            if v < pqzh_ligero::fq::Q && out.len() < n {
                out.push(Fq(v));
            }
        }
    }
    out
}
