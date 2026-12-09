// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool relations' gadgets on the constraint builder (PQP-0011, core §7; the spike's `rel.rs` helpers with the
//! spec's precommitment `p` and flag `β`): the hash modes, the key chain `ak = H_13(ask)`, `o = C_14(ak, nk)`,
//! `a = C_3(o, d_k)` (owner 2026-12-02), the precommitment, the leaf, both nullifiers, the depth-32 path, the
//! limb conservation with its exact carry, the payout digits `δ` and the encryption at op 1's bounds. Each gadget
//! constrains only what its doc says; the relations (`rel.rs`) bind the public words. UNAUDITED.

use super::cs::{sum, Val, B, V};
use super::hash::{capacity, Dom, PoolMatrix, D8, DEPTH, MAX_SPONGE};
use super::hash::{TAG_ADDR, TAG_IVK, TAG_LEAF, TAG_NF, TAG_NF_LINEAGE, TAG_PRE, TAG_SPEND};
use crate::fq::Fq;
use crate::ring::{a_matrix, Poly, D, DELTA, K};
use crate::set::{BETA_2, BETA_E, BETA_S};

/// eight witness words (the witness's, or values the relation computed: [`Val`])
pub fn frees8<X: Val, W: Into<X> + Copy>(b: &mut B<X>, x: &[W; 8]) -> [V<X>; 8] {
    std::array::from_fn(|i| b.free(x[i]))
}

/// a public domain as constants
pub fn konst6<X: Val>(d: &Dom) -> [V<X>; 6] {
    std::array::from_fn(|i| V::konst(d[i]))
}

/// eight words equal to the public `c`
pub fn eq_pub8<X: Val>(b: &mut B<X>, x: &[V<X>; 8], c: &D8) {
    for (v, &w) in x.iter().zip(c) {
        b.eq_pub(v, w);
    }
}

/// eight words equal
pub fn eq8<X: Val>(b: &mut B<X>, x: &[V<X>; 8], y: &[V<X>; 8]) {
    for (a, c) in x.iter().zip(y) {
        b.eq(a, c);
    }
}

/// `H_tag(dom; msg)` (PQP-0011): capacity word 8 the tag, 9 the length, 10-15 `IV + dom`; rate 8 by addition
pub fn sponge<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    tag: u64,
    dom: &[V<X>; 6],
    msg: &[V<X>],
) -> [V<X>; 8] {
    assert!(
        !msg.is_empty() && msg.len() <= MAX_SPONGE,
        "sponge input length {}",
        msg.len()
    );
    let cap = capacity(m, tag, msg.len(), &[Fq::ZERO; 6]);
    let mut s: [V<X>; 16] = std::array::from_fn(|i| match i {
        0..8 => V::konst(Fq::ZERO),
        8 | 9 => V::konst(cap[i - 8]),
        _ => dom[i - 10].addc(cap[i - 8]),
    });
    for c in msg.chunks(8) {
        for (x, w) in s.iter_mut().zip(c) {
            *x = x.add(w);
        }
        s = b.perm(m, s);
    }
    std::array::from_fn(|i| s[i].clone())
}

/// the tree node `C(l, r) = first 8 of P(l ‖ r) + l`
pub fn compress<X: Val>(b: &mut B<X>, m: PoolMatrix, l: &[V<X>; 8], r: &[V<X>; 8]) -> [V<X>; 8] {
    let p = b.perm(
        m,
        std::array::from_fn(|i| {
            if i < 8 {
                l[i].clone()
            } else {
                r[i - 8].clone()
            }
        }),
    );
    std::array::from_fn(|i| p[i].add(&l[i]))
}

/// `C_tag(x, y; dom) = C(x, y + κ)`, `κ = (tag, 16, IV + dom)`
pub fn tcompress<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    tag: u64,
    dom: &[V<X>; 6],
    x: &[V<X>; 8],
    y: &[V<X>; 8],
) -> [V<X>; 8] {
    let k = capacity(m, tag, 16, &[Fq::ZERO; 6]);
    let y: [V<X>; 8] = std::array::from_fn(|i| {
        let w = y[i].addc(k[i]);
        if i < 2 {
            w
        } else {
            w.add(&dom[i - 2])
        }
    });
    compress(b, m, x, &y)
}

fn no_dom<X: Val>() -> [V<X>; 6] {
    konst6(&[Fq::ZERO; 6])
}

/// the spend image `ak = H_13(ask)`, `dom` 0
pub fn spend_image<X: Val>(b: &mut B<X>, m: PoolMatrix, ask: &[V<X>; 8]) -> [V<X>; 8] {
    sponge(b, m, TAG_SPEND, &no_dom(), ask)
}

/// the incoming view value `o = C_14(ak, nk)`, `dom` 0
pub fn ivk<X: Val>(b: &mut B<X>, m: PoolMatrix, ak: &[V<X>; 8], nk: &[V<X>; 8]) -> [V<X>; 8] {
    tcompress(b, m, TAG_IVK, &no_dom(), ak, nk)
}

/// the address `a_k = C_3(o, d_k)`, `dom` 0
pub fn addr<X: Val>(b: &mut B<X>, m: PoolMatrix, o: &[V<X>; 8], d_k: &[V<X>; 8]) -> [V<X>; 8] {
    tcompress(b, m, TAG_ADDR, &no_dom(), o, d_k)
}

/// the precommitment `p = C_7(a, ρ; π)`
pub fn precommit<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    pi: &[V<X>; 6],
    a: &[V<X>; 8],
    rho: &[V<X>; 8],
) -> [V<X>; 8] {
    tcompress(b, m, TAG_PRE, pi, a, rho)
}

/// the leaf `cm = H_1(v_lo, v_hi, β, label, p; π)` (19 words)
pub fn leaf<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    pi: &[V<X>; 6],
    v: &[V<X>; 2],
    beta: &V<X>,
    label: &[V<X>; 8],
    p: &[V<X>; 8],
) -> [V<X>; 8] {
    let msg: Vec<V<X>> = v
        .iter()
        .chain([beta])
        .chain(label)
        .chain(p)
        .cloned()
        .collect();
    sponge(b, m, TAG_LEAF, pi, &msg)
}

/// a nullifier's domain: `π` with the index of the committed path bits added to word 0
fn nf_dom<X: Val>(pi: &[V<X>; 6], bits: &[V<X>; DEPTH]) -> [V<X>; 6] {
    let mut d = pi.clone();
    d[0] = d[0].add(&idx_from_bits(bits));
    d
}

/// the `LINEAGE` nullifier `C_10(ρ, nk; π + idx)` (the shift on `nk`)
pub fn nf_lineage<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    pi: &[V<X>; 6],
    bits: &[V<X>; DEPTH],
    rho: &[V<X>; 8],
    nk: &[V<X>; 8],
) -> [V<X>; 8] {
    tcompress(b, m, TAG_NF_LINEAGE, &nf_dom(pi, bits), rho, nk)
}

/// the `CREATOR` nullifier `H_2(ρ; π + idx)`
pub fn nf_creator<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    pi: &[V<X>; 6],
    bits: &[V<X>; DEPTH],
    rho: &[V<X>; 8],
) -> [V<X>; 8] {
    sponge(b, m, TAG_NF, &nf_dom(pi, bits), rho)
}

/// 32 committed path bits holding `v`, each boolean by its own gate (`x x = x`)
pub fn bits32<X: Val>(b: &mut B<X>, v: &[Fq; DEPTH]) -> [V<X>; DEPTH] {
    std::array::from_fn(|i| b.bit(v[i]))
}

/// the path bits of leaf index `idx` (bit `i` set: the node is the right input at level `i`)
pub fn idx_bits<X: Val>(b: &mut B<X>, idx: u32) -> [V<X>; DEPTH] {
    bits32(b, &std::array::from_fn(|i| Fq(u64::from((idx >> i) & 1))))
}

/// the index `sum_i 2^i b_i` of the committed bits
pub fn idx_from_bits<X: Val>(bits: &[V<X>; DEPTH]) -> V<X> {
    sum(&bits
        .iter()
        .enumerate()
        .map(|(i, x)| x.scale(Fq(1 << i)))
        .collect::<Vec<_>>())
}

/// the root of `leaf` along the siblings `sibs` (bottom up) at the committed bits (from `bits32` / `idx_bits`): per
/// level a selection copy of the bit, bound to it, swaps the inputs (`l = cur + s (sib - cur)`, `r = sib - s (sib -
/// cur)`) of `C(l, r)`
pub fn path32<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    leaf: &[V<X>; 8],
    bits: &[V<X>; DEPTH],
    sibs: &[D8; DEPTH],
) -> [V<X>; 8] {
    // each level's input and output by its virtual slots in the circuit cache's factored build (`B::name`, owner
    // 2026-12-07): a level's forms otherwise carry every earlier level's terms
    let mut cur: [V<X>; 8] = std::array::from_fn(|j| b.name(&leaf[j]));
    for (i, (bit, sib)) in bits.iter().zip(sibs).enumerate() {
        let sib = frees8(b, sib);
        let s = if i == 0 && cheat!(PathSel) {
            bit.v.map(|x| Fq::ONE - x)
        } else {
            bit.v
        };
        let sel = b.free(s);
        b.eq(&sel, bit);
        let p: [V<X>; 8] = std::array::from_fn(|j| b.mul(&sel, &sib[j].sub(&cur[j])));
        let l: [V<X>; 8] = std::array::from_fn(|j| cur[j].add(&p[j]));
        let r: [V<X>; 8] = std::array::from_fn(|j| sib[j].sub(&p[j]));
        let out = compress(b, m, &l, &r);
        cur = std::array::from_fn(|j| b.name(&out[j]));
    }
    cur
}

/// a 32-bit limb: a witness slot with its range `[0, 2^32)`
pub fn limb<X: Val>(b: &mut B<X>, x: Fq) -> V<X> {
    let v = b.free(x);
    b.range(&v, 32);
    v
}

/// the bits of the carry's encoding for `m` addends: `ceil(log2 m)`
pub const fn carry_bits(m: usize) -> u32 {
    usize::BITS - (m - 1).leading_zeros()
}

/// the carry `k` exactly in `[0, m)` (core §7.3, Fable FP-6): `k` and `m - 1 - k` each in `ceil(log2 m)` bits, so `k =
/// m … 2^bits - 1` is refused; the bit width is only the encoding
pub fn carry<X: Val>(b: &mut B<X>, k: &V<X>, m: usize) {
    b.range(k, carry_bits(m));
    b.range(&k.scale(-Fq::ONE).addc(Fq(m as u64 - 1)), carry_bits(m));
}

/// `sum lhs = rhs` over two 32-bit limbs (core §7.3): `sum lo = rhs_lo + 2^32 k`, `sum hi + k = rhs_hi` exact in `F_q`,
/// one carry `k` in `[0, m)` for the `m = lhs.len()` addends. The limbs' ranges are their own (`limb`, `digits16`, or
/// public words)
pub fn conserve<X: Val>(b: &mut B<X>, lhs: &[[V<X>; 2]], rhs: &[V<X>; 2]) {
    let lo = sum(&lhs.iter().map(|x| x[0].clone()).collect::<Vec<_>>());
    let hi = sum(&lhs.iter().map(|x| x[1].clone()).collect::<Vec<_>>());
    let lows: Vec<X> = lhs.iter().map(|x| x[0].v).collect();
    let [mut kv] = X::derive(&lows, |lo| {
        let low: u128 = lo.iter().map(|x| u128::from(x.0)).sum();
        [Fq((low >> 32) as u64)]
    });
    if cheat!(CarryM) {
        kv = X::from(Fq(lhs.len() as u64));
    }
    if cheat!(CarryField) {
        kv = rhs[1].v.map2(hi.v, |r, h| r - h);
    }
    if cheat!(ChangeLimb) || cheat!(WLimb) {
        kv = X::from(Fq::ZERO);
    }
    let k = b.free(kv);
    carry(b, &k, lhs.len());
    b.eq(&lo, &rhs[0].add(&k.scale(Fq(1 << 32))));
    b.eq(&hi.add(&k), &rhs[1]);
}

/// the payout digits `δ_i < 16` (core §7.4) and the two limbs they form, `sum_(i<8) 16^i δ_i` and `sum_(i>=8) 16^(i-8) δ_i`
pub fn digits16<X: Val>(b: &mut B<X>, dg: &[V<X>; 16]) -> [V<X>; 2] {
    for d in dg {
        b.range(d, 4);
    }
    digit_limbs(dg)
}

/// [`digits16`]'s two limbs without the digits' ranges (a caller that ranges them itself)
pub fn digit_limbs<X: Val>(dg: &[V<X>; 16]) -> [V<X>; 2] {
    let lim = |s: &[V<X>]| {
        sum(&s
            .iter()
            .enumerate()
            .map(|(i, d)| d.scale(Fq(1 << (4 * i))))
            .collect::<Vec<_>>())
    };
    [lim(&dg[..8]), lim(&dg[8..])]
}

fn rhs(p: &Poly, kk: usize) -> Vec<Fq> {
    p[..kk].iter().map(|&c| Fq::from_i64(c)).collect()
}

/// the shared short `(r, e1)` of one encryption at op 1's bounds (`BETA_S`, `BETA_E`, the builder's layout) with `u =
/// A^T r + e1`; `r`'s slots for its legs
pub fn enc_short<X: Val>(b: &mut B<X>, u: &[Poly], r: &[i64], e1: &[i64]) -> Vec<V<X>> {
    let rv = b.long(r, BETA_S);
    let e1 = b.long(e1, BETA_E);
    enc_u(b, u, &rv, e1);
    rv
}

/// [`enc_short`]'s rows `u = A^T r + e1` over `r`'s and `e1`'s slots, placed by the caller (a relation places them at
/// op 1's bounds itself, so each range is its own call site's)
pub fn enc_u<X: Val>(b: &mut B<X>, u: &[Poly], rv: &[V<X>], e1: Vec<V<X>>) {
    let a = a_matrix();
    b.ring_rows(super::cs::Ring {
        mat: (0..K)
            .map(|i| (0..K).map(|j| a[j * K + i]).collect())
            .collect(),
        kk: D,
        x: rv.to_vec(),
        extra: e1,
        rhs: u.iter().flat_map(|p| rhs(p, D)).collect(),
    });
}

/// one leg `v = pk^T r + e2 + Δ δ` (16 coefficients) over `enc_short`'s `r`, `e2` at op 1's bound `BETA_2`
pub fn enc_leg<X: Val>(
    b: &mut B<X>,
    pk: &[Poly],
    v: &Poly,
    r: &[V<X>],
    e2: &[i64],
    dg: &[V<X>; 16],
) {
    let (e2v, sq) = b.sparse(e2, BETA_2);
    b.norm(&sq, e2, BETA_2);
    enc_v(b, pk, v, r, &e2v, dg);
}

/// [`enc_leg`]'s rows over `e2`'s slots, placed by the caller (a relation that places them itself, so its norm is its
/// own call site's)
pub fn enc_v<X: Val>(
    b: &mut B<X>,
    pk: &[Poly],
    v: &Poly,
    r: &[V<X>],
    e2v: &[V<X>],
    dg: &[V<X>; 16],
) {
    b.ring_rows(super::cs::Ring {
        mat: vec![pk.to_vec()],
        kk: 16,
        x: r.to_vec(),
        extra: (0..16)
            .map(|k| e2v[k].lin(Fq::ONE, &dg[k], Fq(DELTA as u64)))
            .collect(),
        rhs: rhs(v, 16),
    });
}
