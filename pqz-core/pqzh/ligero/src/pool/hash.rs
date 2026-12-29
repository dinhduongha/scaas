// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash (PQP-0010, PQP-0011; moved from the spike's `pool-spike/src/hash.rs`), generic over the external layer
//! (`PoolMatrix`, the token's `hashMatrix`): the permutation on F_q^16 from the generator's constants
//! (`params/sets/<set>/rust/pool_hash_{mds,p2}.rs`, gen_pool_hash.py), the tree node `C(l, r) = first 8 of P(l ‖ r) + l`,
//! the sponge `H_tag(dom; m)` (rate 8, word 8 = tag, word 9 = `len(m)`, words 10..16 = `IV + dom`, absorb by
//! addition), the tagged compression `C_tag(x, y; dom) = C(x, y + κ)`, `κ = (tag, 16, IV + dom)` (the shift on `y`:
//! PQP-0011's shift rule), the pool constant `π` (PQP-0006), and the depth-32 note tree (PQP-0007: `TreeFull` at 2^32).
//! UNAUDITED.

use crate::fq::{csub, redx, Fq, L, Q};
use crate::merkle::keccak;

#[cfg(not(any(feature = "set-n2304-kmax4096", feature = "set-n2560-kmax16384")))]
#[path = "../../../../params/sets/n2048-kmax1024/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
pub mod mds;
#[cfg(not(any(feature = "set-n2304-kmax4096", feature = "set-n2560-kmax16384")))]
#[path = "../../../../params/sets/n2048-kmax1024/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
pub mod p2;
#[cfg(feature = "set-n2304-kmax4096")]
#[path = "../../../../params/sets/n2304-kmax4096/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
pub mod mds;
#[cfg(feature = "set-n2304-kmax4096")]
#[path = "../../../../params/sets/n2304-kmax4096/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
pub mod p2;
#[cfg(feature = "set-n2560-kmax16384")]
#[path = "../../../../params/sets/n2560-kmax16384/rust/pool_hash_mds.rs"]
#[rustfmt::skip]
pub mod mds;
#[cfg(feature = "set-n2560-kmax16384")]
#[path = "../../../../params/sets/n2560-kmax16384/rust/pool_hash_p2.rs"]
#[rustfmt::skip]
pub mod p2;

const _: () = assert!(mds::Q == Q && p2::Q == Q, "the pool hash's q is the set's");

/// whether this set has the pool hash (every set pqzh builds for has it; n2816-kmax65536 has neither)
pub const HAS_POOL: bool = mds::HAS_POOL && p2::HAS_POOL;

/// the token's `hashMatrix`: 0 the Cauchy MDS external layer (the default), 1 Poseidon2's circ(2 M4, M4, M4, M4)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolMatrix {
    Mds,
    P2,
}

pub type D8 = [Fq; 8];
pub type Dom = [Fq; 6];
pub type St = [Fq; 16];

pub const TAG_LEAF: u64 = 1;
/// the `CREATOR` nullifier `H_2(ρ)`
pub const TAG_NF: u64 = 2;
/// the address `a_k = C_3(o, d_k)`, a tagged compression, no domain (PQP-0011's key chain, O4)
pub const TAG_ADDR: u64 = 3;
/// step A's amount commitment `c_w = H_4(w_lo, w_hi, ρ_w)`
pub const TAG_CW: u64 = 4;
/// the association leaf `H_5(label)`
pub const TAG_ASP: u64 = 5;
pub const TAG_LABEL: u64 = 6;
/// the precommitment `p = C_7(a, ρ)`
pub const TAG_PRE: u64 = 7;
/// the `CREATOR` secret chain `ρ_next = H_8(ρ)`
pub const TAG_RHO_NEXT: u64 = 8;
/// the `CREATOR` value pad `C_9(ρ′, nf)`, the salt in the domain
pub const TAG_PAD: u64 = 9;
/// the `LINEAGE` nullifier `C_10(ρ, nk)`, the leaf index in the domain
pub const TAG_NF_LINEAGE: u64 = 10;
/// step 1's commitment `c = C_11(p, (β, 0^7))`
pub const TAG_COMMIT: u64 = 11;
/// the auditor link's commitment `cl = C_12(ρ_l, (n, 0^7))` (PQP-0036)
pub const TAG_LINK: u64 = 12;
/// the spend image `ak = H_13(ask)`, a sponge of 8 words, no domain (PQP-0011's key chain)
pub const TAG_SPEND: u64 = 13;
/// the incoming viewing key `o = C_14(ak, nk)`, a tagged compression, no domain (PQP-0011's key chain)
pub const TAG_IVK: u64 = 14;
pub const DEPTH: usize = 32;
/// the longest sponge input (the leaf, 19 words)
pub const MAX_SPONGE: usize = 19;

pub(crate) struct K {
    pub(crate) rf: usize,
    pub(crate) rc_full: &'static [[u64; 16]],
    pub(crate) rc_part: &'static [u64],
    pub(crate) me: &'static [[u64; 16]; 16],
    pub(crate) mu: &'static [u64; 16],
    iv: &'static [u64; 6],
}

/// the generated constants of matrix `m` (the circuit builder's permutation, `pool::cs`)
pub(crate) fn consts(m: PoolMatrix) -> K {
    k(m)
}

const fn k(m: PoolMatrix) -> K {
    match m {
        PoolMatrix::Mds => K {
            rf: mds::RF,
            rc_full: &mds::RC_FULL,
            rc_part: &mds::RC_PART,
            me: &mds::ME,
            mu: &mds::MU,
            iv: &mds::IV,
        },
        PoolMatrix::P2 => K {
            rf: p2::RF,
            rc_full: &p2::RC_FULL,
            rc_part: &p2::RC_PART,
            me: &p2::ME,
            mu: &p2::MU,
            iv: &p2::IV,
        },
    }
}

fn cube(x: Fq) -> Fq {
    x * x * x
}

fn ext(me: &[[u64; 16]; 16], s: &St) -> St {
    std::array::from_fn(|i| (0..16).fold(Fq::ZERO, |a, j| a + Fq(me[i][j]) * s[j]))
}

/// the permutation in place
pub fn permute(m: PoolMatrix, s: &mut St) {
    let c = k(m);
    let full = |s: &mut St, r: usize| {
        for (x, &rc) in s.iter_mut().zip(&c.rc_full[r]) {
            *x = cube(*x + Fq(rc));
        }
        *s = ext(c.me, s);
    };
    *s = ext(c.me, s);
    for r in 0..c.rf / 2 {
        full(s, r);
    }
    for &rc in c.rc_part {
        s[0] = cube(s[0] + Fq(rc));
        let sum = s.iter().fold(Fq::ZERO, |a, &x| a + x);
        for (x, &mu) in s.iter_mut().zip(c.mu) {
            *x = Fq(mu) * *x + sum;
        }
    }
    for r in c.rf / 2..c.rf {
        full(s, r);
    }
}

/// the tree node `C(l, r)`
pub fn compress(m: PoolMatrix, l: &D8, r: &D8) -> D8 {
    let mut s: St = std::array::from_fn(|i| if i < 8 { l[i] } else { r[i - 8] });
    permute(m, &mut s);
    std::array::from_fn(|i| s[i] + l[i])
}

// ---- the Merkle hash op's compression (PQP-0054 "Implementation"; the Merkle hash plan, Task 1) ----
//
// The same permutation as `permute`, beside it: the reference `compress` stays the one the circuits and every other
// caller use. Each external-layer output word sums its 16 products unreduced in a u128 and reduces once: a product is
// below 2^(2 LOG2Q), the row's largest sum `(q − 1)·Σ_j M[i][j]` (88, 95 and 104 bits for Cauchy MDS, 49, 53 and 57
// for Poseidon2 at the three pool sets) below 2^(2 LOG2Q + 4), `redx`'s bound. The partial rounds' word sum is lazy
// too (16 words below 2^(LOG2Q + 4)). `const fn`, so the empty subtrees below are compile-time constants. No secret is
// involved: the op hashes public tree nodes. Inputs are canonical (the op refuses a word `>= q` before any hashing).

const fn cube_c(x: u64) -> u64 {
    let x2 = redx(x as u128 * x as u128);
    redx(x2 as u128 * x as u128)
}

/// the external layer: per output word one u128 sum of the 16 products, reduced once
const fn ext_opt(me: &[[u64; 16]; 16], s: &[u64; 16]) -> [u64; 16] {
    let mut o = [0u64; 16];
    let mut i = 0;
    while i < 16 {
        let mut acc: u128 = 0;
        let mut j = 0;
        while j < 16 {
            acc += me[i][j] as u128 * s[j] as u128;
            j += 1;
        }
        o[i] = redx(acc);
        i += 1;
    }
    o
}

const fn full_c(rc: &[u64; 16], me: &[[u64; 16]; 16], s: &mut [u64; 16]) {
    let mut i = 0;
    while i < 16 {
        s[i] = cube_c(csub(s[i] + rc[i]));
        i += 1;
    }
    *s = ext_opt(me, s);
}

const fn compress_c(m: PoolMatrix, l: &D8, r: &D8) -> D8 {
    let c = k(m);
    let mut s = [0u64; 16];
    let mut i = 0;
    while i < 8 {
        s[i] = l[i].0;
        s[i + 8] = r[i].0;
        i += 1;
    }
    s = ext_opt(c.me, &s);
    let mut rd = 0;
    while rd < c.rf / 2 {
        full_c(&c.rc_full[rd], c.me, &mut s);
        rd += 1;
    }
    let mut p = 0;
    while p < c.rc_part.len() {
        s[0] = cube_c(csub(s[0] + c.rc_part[p]));
        let mut sum = 0u64;
        let mut j = 0;
        while j < 16 {
            sum += s[j];
            j += 1;
        }
        j = 0;
        while j < 16 {
            s[j] = redx(c.mu[j] as u128 * s[j] as u128 + sum as u128);
            j += 1;
        }
        p += 1;
    }
    while rd < c.rf {
        full_c(&c.rc_full[rd], c.me, &mut s);
        rd += 1;
    }
    let mut out = [Fq::ZERO; 8];
    i = 0;
    while i < 8 {
        out[i] = Fq(csub(s[i] + l[i].0));
        i += 1;
    }
    out
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// test-hooks: the optimised compressions this thread ran (the Merkle hash op's refusals hash nothing)
    pub static OPT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// the tree node `C(l, r)`, optimised (PQP-0054): equal to [`compress`] on canonical inputs; the Merkle hash op's
pub fn compress_opt(m: PoolMatrix, l: &D8, r: &D8) -> D8 {
    #[cfg(feature = "test-hooks")]
    OPT_CALLS.with(|c| c.set(c.get() + 1));
    compress_c(m, l, r)
}

const fn ztable(m: PoolMatrix) -> [D8; DEPTH + 1] {
    let mut z = [[Fq::ZERO; 8]; DEPTH + 1];
    let mut h = 0;
    while h < DEPTH {
        z[h + 1] = compress_c(m, &z[h], &z[h]);
        h += 1;
    }
    z
}

/// the empty subtrees of each matrix, computed at compile time: no call builds them
static Z_MDS: [D8; DEPTH + 1] = ztable(PoolMatrix::Mds);
static Z_P2: [D8; DEPTH + 1] = ztable(PoolMatrix::P2);

/// the empty subtrees `z_0 = 0^8`, `z_(i+1) = C(z_i, z_i)` of `m` (PQP-0007), the Merkle hash op's compile-time table;
/// [`zeros`] is the independent recurrence
pub fn empty_subtrees(m: PoolMatrix) -> &'static [D8; DEPTH + 1] {
    match m {
        PoolMatrix::Mds => &Z_MDS,
        PoolMatrix::P2 => &Z_P2,
    }
}

/// the capacity of `H_tag` / `C_tag`: tag, input length, `IV + dom`. The tag is a word below q (panics otherwise: a
/// caller's bug, every tag is a small constant; L0+L1 review cx C-4: never reduced to its residue)
pub fn capacity(m: PoolMatrix, tag: u64, len: usize, dom: &Dom) -> D8 {
    assert!(tag < crate::fq::Q, "pool hash: a tag outside [0, q)");
    let iv = k(m).iv;
    std::array::from_fn(|i| match i {
        0 => Fq(tag),
        1 => Fq(len as u64),
        _ => Fq(iv[i - 2]) + dom[i - 2],
    })
}

/// `H_tag(dom; msg)`, `1 ≤ len(msg) ≤ 19` (panics outside: a caller's bug, every use has a fixed length)
pub fn sponge(m: PoolMatrix, tag: u64, dom: &Dom, msg: &[Fq]) -> D8 {
    assert!(
        !msg.is_empty() && msg.len() <= MAX_SPONGE,
        "sponge input length {}",
        msg.len()
    );
    let mut s = [Fq::ZERO; 16];
    s[8..].copy_from_slice(&capacity(m, tag, msg.len(), dom));
    for c in msg.chunks(8) {
        for (x, &w) in s.iter_mut().zip(c) {
            *x += w;
        }
        permute(m, &mut s);
    }
    std::array::from_fn(|i| s[i])
}

/// `C_tag(x, y; dom) = C(x, y + κ)`: the capacity shifts `y`, the block chosen only by a party that knows every input
pub fn tcompress(m: PoolMatrix, tag: u64, dom: &Dom, x: &D8, y: &D8) -> D8 {
    let kappa = capacity(m, tag, 16, dom);
    compress(m, x, &std::array::from_fn(|i| y[i] + kappa[i]))
}

/// the `LINEAGE` nullifier of the note at leaf `idx`: `C_10(ρ, nk; π + idx)` (the shift on the owner's `nk`, R-1)
pub fn nf_lineage(m: PoolMatrix, pool: &Dom, idx: u32, nk: &D8, rho: &D8) -> D8 {
    tcompress(m, TAG_NF_LINEAGE, &nf_dom(pool, idx), rho, nk)
}

/// field elements from `keccak256(seed ‖ be64(ctr))`, `ctr` from 0: 8-byte big-endian words masked to `LOG2Q` bits,
/// accepted below `q` (PQP-0005's key expansion, PQP-0006's pool constant)
pub fn expand(seed: &[u8], n: usize) -> Vec<Fq> {
    let mask = (1u64 << L) - 1;
    let mut out = Vec::with_capacity(n);
    let mut ctr = 0u64;
    while out.len() < n {
        let h = keccak(&[seed, &ctr.to_be_bytes()]);
        ctr += 1;
        for c in h.chunks(8) {
            let v = u64::from_be_bytes(c.try_into().expect("8 bytes")) & mask;
            if v < Q && out.len() < n {
                out.push(Fq(v));
            }
        }
    }
    out
}

/// the pool constant `π` (PQP-0006): six words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖ token(20) ‖ be64(ctr))`
pub fn pool_dom(chain_uid: &[u8; 32], token: &[u8; 20]) -> Dom {
    expand(
        &[b"SCAAS-POOL-DOM-V0".as_slice(), chain_uid, token].concat(),
        6,
    )
    .try_into()
    .expect("six words")
}

/// a nullifier's domain: `π` with the leaf index added to word 0
pub fn nf_dom(pool: &Dom, idx: u32) -> Dom {
    let mut d = *pool;
    d[0] += Fq(u64::from(idx));
    d
}

/// the `CREATOR` value pad's domain: `π` with the salt's two words added to words 0 and 1
pub fn pad_dom(pool: &Dom, salt: [Fq; 2]) -> Dom {
    let mut d = *pool;
    d[0] += salt[0];
    d[1] += salt[1];
    d
}

/// the empty subtree roots `z_0 = 0`, `z_(h+1) = C(z_h, z_h)`
pub fn zeros(m: PoolMatrix) -> [D8; DEPTH + 1] {
    let mut z = [[Fq::ZERO; 8]; DEPTH + 1];
    for h in 0..DEPTH {
        z[h + 1] = compress(m, &z[h], &z[h]);
    }
    z
}

/// the root from a leaf, its index and its path (bit `i` of `idx` set: the node is the right input at level `i`)
pub fn root_of(m: PoolMatrix, leaf: &D8, idx: u32, path: &[D8; DEPTH]) -> D8 {
    path.iter().enumerate().fold(*leaf, |cur, (i, sib)| {
        if (idx >> i) & 1 == 0 {
            compress(m, &cur, sib)
        } else {
            compress(m, sib, &cur)
        }
    })
}

/// a full tree: an insert at index 2^32 (PQP-0007's `TreeFull()`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeFull;

/// the append-only depth-32 note tree: the contract's frontier insert, and paths for a wallet
pub struct Tree {
    m: PoolMatrix,
    next: u64,
    filled: [D8; DEPTH],
    zeros: [D8; DEPTH + 1],
    root: D8,
    /// the leaves, kept by a tree built by `Tree::new` only (a resumed tree keeps none: L0 review group 7, Codex R-12)
    history: bool,
    leaves: Vec<D8>,
}

impl Tree {
    pub fn new(m: PoolMatrix) -> Tree {
        let zeros = zeros(m);
        Tree {
            m,
            next: 0,
            filled: std::array::from_fn(|i| zeros[i]),
            root: zeros[DEPTH],
            zeros,
            history: true,
            leaves: vec![],
        }
    }

    /// a tree resumed from the contract's state (`nextIndex`, `frontier`): inserts and the root, no leaf history (a
    /// wallet rebuilds a path from every leaf, `Tree::new`). `Err(TreeFull)` at `next >= 2^32`: a full tree's root is
    /// not derivable from its frontier (the last insert's leaf is in no frontier entry), and it takes no insert (L0
    /// review group 7: Codex C-6, R-11, E-8; Fable R-6)
    pub fn at(m: PoolMatrix, next: u64, frontier: [D8; DEPTH]) -> Result<Tree, TreeFull> {
        if next >= 1u64 << DEPTH {
            return Err(TreeFull);
        }
        let zeros = zeros(m);
        let mut cur = zeros[0];
        for (i, (f, z)) in frontier.iter().zip(&zeros).enumerate() {
            cur = if (next >> i) & 1 == 1 {
                compress(m, f, &cur)
            } else {
                compress(m, &cur, z)
            };
        }
        Ok(Tree {
            m,
            next,
            filled: frontier,
            root: cur,
            zeros,
            history: false,
            leaves: vec![],
        })
    }

    /// inserts `leaf` at the next index and returns that index; `Err(TreeFull)` at 2^32, the tree unchanged
    pub fn insert(&mut self, leaf: D8) -> Result<u32, TreeFull> {
        let fits = self.next < 1u64 << DEPTH;
        if !fits {
            return Err(TreeFull);
        }
        let idx = self.next as u32;
        let mut cur = leaf;
        for i in 0..DEPTH {
            if (idx >> i) & 1 == 0 {
                self.filled[i] = cur;
                cur = compress(self.m, &cur, &self.zeros[i]);
            } else {
                cur = compress(self.m, &self.filled[i], &cur);
            }
        }
        self.root = cur;
        self.next += 1;
        if self.history {
            self.leaves.push(leaf);
        }
        Ok(idx)
    }

    pub fn root(&self) -> D8 {
        self.root
    }

    /// the number of leaves (the next index), up to 2^32
    pub fn len(&self) -> u64 {
        self.next
    }

    pub fn is_empty(&self) -> bool {
        self.next == 0
    }

    /// leaf `idx` (a tree built by `Tree::new`)
    pub fn leaf(&self, idx: u32) -> D8 {
        assert!(self.history, "a resumed tree keeps no leaves");
        // named, as `path`'s (L0+L1 review Fable R-5): not a slice index message
        assert!(u64::from(idx) < self.next, "no leaf {idx}");
        self.leaves[idx as usize]
    }

    /// the siblings of leaf `idx`, bottom up (a tree built by `Tree::new`)
    pub fn path(&self, idx: u32) -> [D8; DEPTH] {
        assert!(self.history, "a resumed tree keeps no leaves");
        assert!(u64::from(idx) < self.next, "no leaf {idx}");
        let mut level = self.leaves.clone();
        std::array::from_fn(|i| {
            let sib = *level
                .get(((idx >> i) ^ 1) as usize)
                .unwrap_or(&self.zeros[i]);
            level = level
                .chunks(2)
                .map(|c| compress(self.m, &c[0], c.get(1).unwrap_or(&self.zeros[i])))
                .collect();
            sib
        })
    }
}

#[cfg(test)]
mod tree_tests {
    use super::*;

    /// L0 review group 7 (Codex R-12): a tree resumed from the frontier keeps no leaf history (its readers refuse it)
    /// and reaches the fresh tree's root after the same inserts
    #[test]
    fn resumed_tree_keeps_no_history() {
        let m = PoolMatrix::Mds;
        let leaf = |i: u64| -> D8 { std::array::from_fn(|j| Fq(i * 8 + j as u64 + 1)) };
        let mut t = Tree::new(m);
        (0..5).for_each(|i| assert_eq!(t.insert(leaf(i)), Ok(i as u32)));
        let mut r = Tree::at(m, 5, t.filled).expect("below capacity");
        assert_eq!(r.root(), t.root(), "the control: the resumed root");
        for i in 5..9 {
            t.insert(leaf(i)).unwrap();
            r.insert(leaf(i)).unwrap();
        }
        assert_eq!(r.root(), t.root());
        assert_eq!(
            t.leaves.len(),
            9,
            "the control: a fresh tree keeps its leaves"
        );
        assert!(r.leaves.is_empty(), "a resumed tree keeps no leaves");
    }
}
