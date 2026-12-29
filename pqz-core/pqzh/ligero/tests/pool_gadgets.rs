// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool gadgets (pqz-pool L0 Task 9, PQP-0011, core §7): one honest proof per gadget against the reference of
//! `pool::hash`, and per constraint a cheat witness the intact circuit refuses, each beside its accepted control. The
//! cheats are proved without the prover's checks (`prove_circuit(.., check = false)`) and verified against the same
//! circuit. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::fq::Fq;
use pqzh_ligero::ligero::{prove_circuit, verify_circuit};
use pqzh_ligero::pool::cs::{Layout, B, V};
use pqzh_ligero::pool::gadgets::{
    addr, bits32, carry, conserve, digits16, enc_leg, enc_short, eq_pub8, frees8, idx_bits,
    idx_from_bits, ivk, konst6, leaf, limb, nf_creator, nf_lineage, path32, precommit, spend_image,
};
use pqzh_ligero::pool::hooks::{self, Cheat};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqzh_ligero::ring::{digits, encrypt, keypair, polys, Poly, D, K, N};
use pqzh_ligero::set::{BETA_2, BETA_E, BETA_S};
use pqzh_ligero::transcript::Seed;
use pqzh_ligero::Params;

const OP: u8 = 9;
const STMT: &[u8] = b"a pool gadget";
const MS: [PoolMatrix; 2] = [PoolMatrix::Mds, PoolMatrix::P2];

fn new() -> B {
    B::new(Params::proven().ell, Layout::L3)
}

/// a proof made without the prover's checks, and the verifier's verdict on it
fn verified(b: &B) -> bool {
    let p = Params::proven();
    let pf = prove_circuit(
        &b.circuit(),
        Seed::Pool,
        OP,
        STMT,
        b.rows(),
        [5; 32],
        &p,
        false,
    )
    .expect("proves");
    verify_circuit(&b.circuit(), Seed::Pool, OP, STMT, &pf, &p)
        .expect("memory")
        .is_none()
}

/// an honest witness: every constraint holds and the proof verifies
fn ok(b: &B) -> bool {
    b.check().is_ok() && verified(b)
}

/// a cheat: a constraint fails and the proof is refused
fn refused(b: &B) -> bool {
    b.check().is_err() && !verified(b)
}

fn w8(seed: &str) -> D8 {
    h::expand(seed.as_bytes(), 8).try_into().unwrap()
}

fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

fn vals(x: &[V; 8]) -> D8 {
    std::array::from_fn(|i| x[i].v)
}

#[test]
fn key_chain_matches_reference() {
    let zero = [Fq::ZERO; 6];
    for m in MS {
        let (ask, nk, d1, d2) = (w8("ask"), w8("nk"), w8("d1"), w8("d2"));
        let ak = h::sponge(m, h::TAG_SPEND, &zero, &ask);
        let o = h::tcompress(m, h::TAG_IVK, &zero, &ak, &nk);
        let a1 = h::tcompress(m, h::TAG_ADDR, &zero, &o, &d1);
        let a2 = h::tcompress(m, h::TAG_ADDR, &zero, &o, &d2);
        assert_ne!(a1, a2, "two diversifiers of one key set give two addresses");
        let mut b = new();
        let (askv, nkv, d1v, d2v) = (
            frees8(&mut b, &ask),
            frees8(&mut b, &nk),
            frees8(&mut b, &d1),
            frees8(&mut b, &d2),
        );
        let akv = spend_image(&mut b, m, &askv);
        let ov = ivk(&mut b, m, &akv, &nkv);
        let (x1, x2) = (addr(&mut b, m, &ov, &d1v), addr(&mut b, m, &ov, &d2v));
        assert_eq!(
            (vals(&akv), vals(&ov), vals(&x1), vals(&x2)),
            (ak, o, a1, a2),
            "{m:?}"
        );
        eq_pub8(&mut b, &x1, &a1);
        eq_pub8(&mut b, &x2, &a2);
        assert!(ok(&b), "{m:?}");
    }
}

#[test]
fn leaf_matches_reference() {
    let pi = pi();
    for m in MS {
        let (a, rho, label) = (w8("a"), w8("rho"), w8("label"));
        let v: u64 = 0x89ab_cdef_0123_4567;
        let p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho);
        let msg: Vec<Fq> = [Fq(v & 0xffff_ffff), Fq(v >> 32), Fq(1)]
            .into_iter()
            .chain(label)
            .chain(p)
            .collect();
        let cm = h::sponge(m, h::TAG_LEAF, &pi, &msg);
        let mut b = new();
        let piv = konst6(&pi);
        let (av, rv, lv) = (
            frees8(&mut b, &a),
            frees8(&mut b, &rho),
            frees8(&mut b, &label),
        );
        let pv = precommit(&mut b, m, &piv, &av, &rv);
        let vv = [limb(&mut b, Fq(v & 0xffff_ffff)), limb(&mut b, Fq(v >> 32))];
        let beta = b.bit(Fq(1));
        let cv = leaf(&mut b, m, &piv, &vv, &beta, &lv, &pv);
        assert_eq!((vals(&pv), vals(&cv)), (p, cm), "{m:?}");
        eq_pub8(&mut b, &cv, &cm);
        assert!(ok(&b), "{m:?}");
    }
}

#[test]
fn nf_both_modes_match_reference() {
    let pi = pi();
    let idx: u32 = 0xdead_beef;
    for m in MS {
        let (nk, rho) = (w8("nk"), w8("rho"));
        let lin = h::nf_lineage(m, &pi, idx, &nk, &rho);
        let cre = h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, idx), &rho);
        let mut b = new();
        let piv = konst6(&pi);
        let bits = idx_bits(&mut b, idx);
        assert_eq!(idx_from_bits(&bits).v, Fq(u64::from(idx)));
        let (nkv, rv) = (frees8(&mut b, &nk), frees8(&mut b, &rho));
        let x = nf_lineage(&mut b, m, &piv, &bits, &rv, &nkv);
        let y = nf_creator(&mut b, m, &piv, &bits, &rv);
        assert_eq!((vals(&x), vals(&y)), (lin, cre), "{m:?}");
        eq_pub8(&mut b, &x, &lin);
        eq_pub8(&mut b, &y, &cre);
        assert!(ok(&b), "{m:?}");
    }
}

fn sibs() -> [D8; DEPTH] {
    std::array::from_fn(|i| w8(&format!("sib{i}")))
}

#[test]
fn path_idx_2_pow_32_minus_1() {
    for m in MS {
        let lf = w8("leaf");
        let want = h::root_of(m, &lf, u32::MAX, &sibs());
        let mut b = new();
        let bits = idx_bits(&mut b, u32::MAX);
        assert_eq!(idx_from_bits(&bits).v, Fq(u64::from(u32::MAX)));
        let l = frees8(&mut b, &lf);
        let r = path32(&mut b, m, &l, &bits, &sibs());
        assert_eq!(vals(&r), want, "{m:?}");
        eq_pub8(&mut b, &r, &want);
        assert!(ok(&b), "{m:?}");
    }
}

/// `m` addends with every low limb `2^32 - 1`: the carry is `m - 1`, the largest in range
#[test]
fn conserve_carry_bounds() {
    for m in [3u64, 4, 5] {
        let mut b = new();
        let lhs: Vec<[V; 2]> = (0..m)
            .map(|_| [limb(&mut b, Fq((1 << 32) - 1)), limb(&mut b, Fq(0))])
            .collect();
        let rhs = [limb(&mut b, Fq((1 << 32) - m)), limb(&mut b, Fq(m - 1))];
        conserve(&mut b, &lhs, &rhs);
        assert!(ok(&b), "m = {m}");
    }
}

/// a path of index 0 whose level-0 bit holds `bit0`
fn path_with_bit0(bit0: u64) -> B {
    let mut b = new();
    b.honest = false;
    let mut v = [Fq::ZERO; DEPTH];
    v[0] = Fq(bit0);
    let bits = bits32(&mut b, &v);
    let l = frees8(&mut b, &w8("leaf"));
    let r = path32(&mut b, PoolMatrix::Mds, &l, &bits, &sibs());
    let root = vals(&r);
    eq_pub8(&mut b, &r, &root);
    b
}

#[test]
fn cheat_path_bit_two() {
    assert!(ok(&path_with_bit0(1)), "control");
    assert!(refused(&path_with_bit0(2)));
}

#[test]
fn cheat_path_sel() {
    assert!(ok(&path_with_bit0(1)), "control");
    assert!(refused(&hooks::with(Cheat::PathSel, || path_with_bit0(1))));
}

/// a conservation of limbs `lhs` against `rhs`, each limb in a ranged slot
fn conservation(lhs: &[[u64; 2]], rhs: [u64; 2]) -> B {
    let mut b = new();
    b.honest = false;
    let l: Vec<[V; 2]> = lhs
        .iter()
        .map(|x| [limb(&mut b, Fq(x[0])), limb(&mut b, Fq(x[1]))])
        .collect();
    let r = [limb(&mut b, Fq(rhs[0])), limb(&mut b, Fq(rhs[1]))];
    conserve(&mut b, &l, &r);
    b
}

/// a low limb of `2^32` (the conservation, the carry and the high limbs holding): only the limb's range is broken
#[test]
fn cheat_limb_2_pow_32() {
    assert!(
        ok(&conservation(&[[(1 << 32) - 1, 0], [1, 0]], [0, 1])),
        "control"
    );
    assert!(refused(&conservation(&[[1 << 32, 0], [0, 0]], [0, 1])));
}

/// the carry gadget alone, `k` a free input under no limb equation (Codex W-4, controller call 176)
fn carry_alone(k: u64, m: usize) -> B {
    let mut b = new();
    b.honest = false;
    let kv = b.free(Fq(k));
    carry(&mut b, &kv, m);
    b
}

#[test]
fn cheat_carry_m() {
    for m in [2u64, 3, 4, 5] {
        assert!(ok(&carry_alone(m - 1, m as usize)), "control m = {m}");
        assert!(refused(&carry_alone(m, m as usize)), "k = m = {m}");
    }
}

const LHS: [[u64; 2]; 3] = [[1, 5], [2, 6], [3, 7]];

#[test]
fn cheat_high_limb_off() {
    assert!(ok(&conservation(&LHS, [6, 18])), "control");
    assert!(refused(&conservation(&LHS, [6, 19])));
}

/// the low sum off by one, every limb and the carry in range, the high equation holding (the spike's `DropLo`)
#[test]
fn cheat_low_limb_off() {
    assert!(ok(&conservation(&LHS, [6, 18])), "control");
    assert!(refused(&conservation(&LHS, [7, 18])));
}

fn digits_of(dg: [u64; 16], lo: u64) -> B {
    let mut b = new();
    b.honest = false;
    let d: [V; 16] = std::array::from_fn(|i| b.free(Fq(dg[i])));
    let l = digits16(&mut b, &d);
    b.eq_pub(&l[0], Fq(lo));
    b.eq_pub(&l[1], Fq::ZERO);
    b
}

/// digit 0 holding 16 and digit 1 zero form the same limb as digits (0, 1): only digit 0's range is broken
#[test]
fn cheat_digit_16() {
    let mut control = [0; 16];
    control[1] = 1;
    let mut bad = [0; 16];
    bad[0] = 16;
    assert!(ok(&digits_of(control, 16)), "control");
    assert!(refused(&digits_of(bad, 16)));
}

fn small(n: usize, step: usize, x: i64) -> Vec<i64> {
    (0..n)
        .map(|i| {
            if i % step == 0 {
                if i % (2 * step) == 0 {
                    x
                } else {
                    -x
                }
            } else {
                0
            }
        })
        .collect()
}

/// an encryption of `x` to one key with this `e2`, its leg proved
fn encryption(e2: Vec<i64>) -> B {
    let s: Vec<Poly> = polys(&small(N, 5, 1));
    let e: Vec<Poly> = polys(&small(N, 7, 1));
    let pk = keypair(&s, &e);
    let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
    let x: u64 = 0x0123_4567_89ab_cdef;
    let (u, vs) = encrypt(
        &[&pk],
        &[digits(x)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2),
    );
    let mut b = new();
    b.honest = false;
    let rv = enc_short(&mut b, &u, &r, &e1);
    let dg: [V; 16] = std::array::from_fn(|i| b.free(Fq(u64::from(digits(x)[i]))));
    let l = digits16(&mut b, &dg);
    b.eq_pub(&l[0], Fq(x & 0xffff_ffff));
    b.eq_pub(&l[1], Fq(x >> 32));
    enc_leg(&mut b, &pk, &vs[0], &rv, &e2, &dg);
    b
}

/// `e2` at the l2 bound `BETA_2` is accepted; one more unit of its squared norm is refused (every value in range)
#[test]
fn cheat_enc_e2_over_beta2() {
    const { assert!(BETA_S * BETA_S >= N / 4 && BETA_E * BETA_E >= 4 * N / 3 && K * D == N) };
    let mut e2 = vec![0i64; 16];
    e2[0] = BETA_2 as i64;
    assert!(ok(&encryption(e2.clone())), "control");
    e2[1] = 1;
    assert!(refused(&encryption(e2)));
}
