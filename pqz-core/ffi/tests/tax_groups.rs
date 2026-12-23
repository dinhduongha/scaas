// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment's randomness groups (spec 2026-12-22-pqz-taxed-payment PTX-0022, PTX-0033; plan Task A8): the group
//! seeds, the draws and windows of every form, the pairwise key comparison, the memo. Every negative has its control beside
//! it. UNAUDITED.
use pqz_ffi::fixture::wit_key;
use pqz_ffi::memo;
use pqz_ffi::pqzl::{self, EncMulti, Key, PK_BYTES};
use pqz_ffi::selftest::{digits, reg_statement};
use pqz_ffi::stmt::{read_coeffs, write_coeffs, DELTA, PQZL_ID, Q};
use pqz_ffi::tax_enc::{enc_tax, grp_seed, Leg};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::sync::OnceLock;

const SEED: [u8; 32] = [0x5E; 32];
const UAS: [[u8; 32]; 3] = [[0x11; 32], [0x22; 32], [0x33; 32]];
/// the net, the tax, the hidden fee, the new balance: no digit of the first two is equal, so a difference shows
const AMOUNTS: [u64; 4] = [
    0x1234_5678_9ABC_DEF0,
    0x0FED_CBA9_8765_4321,
    0x2D,
    0x0102_0304_0506_0708,
];

type Pk = Box<[u8; PK_BYTES]>;

/// the sender, the payee, the tax account, the fee payee, the auditor
fn keys() -> &'static [Key] {
    static K: OnceLock<Vec<Key>> = OnceLock::new();
    K.get_or_init(|| {
        (1..=5)
            .map(|b| pqzl::keygen(&[b; 32]).expect("keygen"))
            .collect()
    })
}

fn pks() -> Vec<Pk> {
    keys().iter().map(|k| k.pk.clone()).collect()
}

/// The encryption of a form under the five keys of `pk` (a form without a party ignores its key).
fn build(form: (bool, bool, bool), pk: &[Pk], uas: &[[u8; 32]; 3]) -> Option<EncMulti> {
    let (s, f, a) = form;
    let legs: Vec<Leg> = (0..2 + f as usize)
        .map(|j| Leg {
            ua: &uas[j],
            pk: &pk[1 + j],
            d: digits(AMOUNTS[j]),
        })
        .collect();
    enc_tax(
        s,
        &pk[0],
        digits(AMOUNTS[3]),
        &legs,
        a.then_some(&*pk[4]),
        &SEED,
    )
    .expect("no fault of this process")
}

fn forms() -> impl Iterator<Item = (bool, bool, bool)> {
    (0..8u8).map(|c| (c & 4 != 0, c & 2 != 0, c & 1 != 0))
}

/// What the holder of a group seed reads: the digits of `v` when the seed gives the group's `u` and `v` is the key's leg.
fn opens(
    seed: &[u8; 32],
    keys: &[&[u8; PK_BYTES]],
    at: usize,
    u: &[u8; PK_BYTES],
    v: &[u8; 128],
) -> Option<[u8; 16]> {
    let e = pqzl::enc(keys, &vec![[0; 16]; keys.len()], seed)?;
    if e.u[..] != u[..] {
        return None;
    }
    let (x, x0) = (coeffs(v), coeffs(&e.vs[at]));
    let mut d = [0u8; 16];
    for i in 0..16 {
        let t = (x[i] + Q - x0[i]) % Q;
        if t % DELTA as u64 != 0 || t / DELTA as u64 > 15 {
            return None;
        }
        d[i] = (t / DELTA as u64) as u8;
    }
    Some(d)
}

fn coeffs(b: &[u8]) -> Vec<u64> {
    let mut c = vec![0; b.len() / 8];
    read_coeffs(b, &mut c).expect("canonical");
    c
}

fn bytes(c: &[u64]) -> Pk {
    let mut b = Vec::new();
    write_coeffs(c, &mut b).expect("canonical");
    b.into_boxed_slice().try_into().expect("a key's length")
}

/// The noise of a difference of two ciphertexts under one mask, far under DELTA: an unrelated pair passes at a coefficient
/// with a chance of about NOISE / DELTA.
const NOISE: i128 = 1 << 20;

/// The digit differences `d_i - d'_i` read from two published ciphertexts: `None` where the noise is not small.
fn differences(v: &[u8; 128], w: &[u8; 128]) -> [Option<i64>; 16] {
    let (x, y) = (coeffs(v), coeffs(w));
    core::array::from_fn(|i| {
        let t = (x[i] as i128 - y[i] as i128).rem_euclid(Q as i128);
        let t = if t > Q as i128 / 2 { t - Q as i128 } else { t };
        let d = (t + (DELTA as i128 / 2) * t.signum()) / DELTA as i128;
        ((t - d * DELTA as i128).abs() < NOISE && d.abs() < 16).then_some(d as i64)
    })
}

fn want(a: u64, b: u64) -> [Option<i64>; 16] {
    let (a, b) = (digits(a), digits(b));
    core::array::from_fn(|i| Some(a[i] as i64 - b[i] as i64))
}

/// The group seed again, written from the spec: the label, `seed_enc`, `be4(g)`, then each leg's UA and key hash.
fn seed_ref(parent: &[u8; 32], g: u32, legs: &[(&[u8; 32], &Pk)]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"SCAAS-PQZ-ENC-TAXGRP-V1");
    h.update(parent);
    h.update(&g.to_be_bytes());
    for (ua, pk) in legs {
        h.update(&ua[..]);
        h.update(&pqz_ffi::opening::keccak(&[&pk[..]]));
    }
    let mut out = [0; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// The seeds a holder of `held` can make for a group: the seed itself and every derivation of this crate from it.
fn reachable(held: &[u8; 32], legs: &[Leg]) -> Vec<[u8; 32]> {
    let mut v = vec![*held];
    for g in 0..4 {
        v.push(grp_seed(held, g, legs));
        v.push(pqzl::enc_group_seed(held, g as usize));
    }
    v
}

fn legs_of(pk: &[Pk]) -> Vec<Leg<'_>> {
    (0..3)
        .map(|j| Leg {
            ua: &UAS[j],
            pk: &pk[1 + j],
            d: [0; 16],
        })
        .collect()
}

#[test]
fn payment_seed_does_not_open_fee() {
    let pk = pks();
    let legs = legs_of(&pk);
    let c = build((true, true, false), &pk, &UAS).expect("form (1, 1, 0)");
    let (s1, s2) = (
        grp_seed(&SEED, 1, &legs[..2]),
        grp_seed(&SEED, 2, &legs[2..]),
    );
    let fee = |s: &[u8; 32]| opens(s, &[&pk[3]], 0, &c.groups[1].u, &c.v[2]);
    let pay = |s: &[u8; 32], j: usize| opens(s, &[&pk[1], &pk[2]], j, &c.groups[0].u, &c.v[j]);
    for s in reachable(&s1, &legs[2..]) {
        assert_eq!(fee(&s), None, "the payment group's seed opens the fee leg");
    }
    // the controls: each seed opens its own group
    assert_eq!(
        pay(&s1, 0),
        Some(digits(AMOUNTS[0])),
        "the payee's own seed"
    );
    assert_eq!(pay(&s1, 1), Some(digits(AMOUNTS[1])), "the tax account's");
    assert_eq!(fee(&s2), Some(digits(AMOUNTS[2])), "the fee payee's own");
}

#[test]
fn fee_seed_does_not_open_payment() {
    let pk = pks();
    let legs = legs_of(&pk);
    let c = build((true, true, false), &pk, &UAS).expect("form (1, 1, 0)");
    let s1 = grp_seed(&SEED, 1, &legs[..2]);
    let s2 = grp_seed(&SEED, 2, &legs[2..]);
    let pay = |s: &[u8; 32]| opens(s, &[&pk[1], &pk[2]], 0, &c.groups[0].u, &c.v[0]);
    let own = |s: &[u8; 32]| opens(s, &[&pk[0]], 0, &c.groups[2].u, &c.v_f);
    assert_eq!(pay(&s1), Some(digits(AMOUNTS[0])), "control: its own seed");
    assert_eq!(own(&SEED), Some(digits(AMOUNTS[3])), "control: seed_enc");
    for s in reachable(&s2, &legs[..2]) {
        assert_eq!(pay(&s), None, "the fee group's seed opens the payment");
    }
    for s in [&s1, &s2]
        .into_iter()
        .flat_map(|s| reachable(s, &legs[..1]))
    {
        assert_eq!(own(&s), None, "a leg group's seed opens the new balance");
    }
}

/// A salt used again (one `seed_enc`) with another party of a group gives that group another seed, so another `u`; the
/// other group's stays. The seed itself equals the spec's formula computed here.
#[test]
fn another_party_another_group_seed() {
    let pk = pks();
    let legs = legs_of(&pk);
    let s1 = grp_seed(&SEED, 1, &legs[..2]);
    assert_eq!(
        s1,
        seed_ref(&SEED, 1, &[(&UAS[0], &pk[1]), (&UAS[1], &pk[2])])
    );
    assert_eq!(
        grp_seed(&SEED, 2, &legs[2..]),
        seed_ref(&SEED, 2, &[(&UAS[2], &pk[3])])
    );
    let form = (true, true, true);
    let c = build(form, &pk, &UAS).expect("the control");
    let same = build(form, &pk, &UAS).expect("the control again");
    assert!(c.groups.iter().zip(&same.groups).all(|(a, b)| a.u == b.u));
    let mut other_ua = UAS;
    other_ua[0][31] ^= 1;
    let mut other_key = pks();
    other_key[1] = pqzl::keygen(&[0x77; 32]).expect("keygen").pk.clone();
    for (name, d) in [
        ("the payee's UA", build(form, &pk, &other_ua)),
        ("the payee's key", build(form, &other_key, &UAS)),
    ] {
        let d = d.expect(name);
        assert!(
            c.groups[0].u != d.groups[0].u,
            "{name}: the payment group's u"
        );
        assert!(c.groups[1].u == d.groups[1].u, "{name}: the fee group's u");
        assert!(c.groups[2].u == d.groups[2].u, "{name}: the sender's u");
    }
}

/// Every form: the number and order of the groups, each group's seed, and every ciphertext decrypted at its window by the
/// key it names; the draws with the spec's order, from the group's seed alone.
#[test]
fn tax_enc_every_form() {
    let (pk, k) = (pks(), keys());
    let legs = legs_of(&pk);
    for form @ (s, f, a) in forms() {
        let c = build(form, &pk, &UAS).expect("a form");
        let m = 2 + f as usize;
        assert_eq!(
            c.groups.len(),
            1 + f as usize + s as usize,
            "{form:?}: groups"
        );
        assert_eq!((c.v.len(), c.v_a.len()), (m, a as usize * m), "{form:?}");
        let own = if s { c.groups.len() - 1 } else { 0 };
        let dec = |key: &Key, g: usize, v: &[u8; 128], w: usize, amount: u64, what: &str| {
            let ct: Vec<u8> = c.groups[g].u.iter().chain(v).copied().collect();
            let (d, _) =
                pqzl::dec_win(&key.s, ct[..].try_into().expect("a ciphertext"), w).expect("dec");
            assert_eq!(d, digits(amount).map(i64::from), "{form:?}: {what}");
        };
        for j in 0..m {
            let (g, w) = [(0, 0), (0, 1), (1, 0)][j];
            dec(&k[1 + j], g, &c.v[j], 0, AMOUNTS[j], "a leg");
            if a {
                dec(&k[4], g, &c.v_a[j], w, AMOUNTS[j], "an auditor copy");
            }
        }
        dec(&k[0], own, &c.v_f, 0, AMOUNTS[3], "the new balance");
        // each group again from its seed: the legs, then with S = 0 the new balance, then the auditor copies
        let seeds = if s {
            [
                grp_seed(&SEED, 1, &legs[..2]),
                grp_seed(&SEED, 2, &legs[2..]),
            ]
        } else {
            [SEED, pqzl::enc_group_seed(&SEED, 1)]
        };
        let d = AMOUNTS.map(digits);
        for (g, js) in [(0, 0..2), (1, 2..m)] {
            if js.is_empty() {
                continue;
            }
            let (mut ks, mut ms, mut ws): (Vec<&[u8; PK_BYTES]>, Vec<_>, Vec<u8>) =
                Default::default();
            for j in js.clone() {
                (ks.push(&pk[1 + j]), ms.push(d[j]), ws.push(0));
            }
            if g == own {
                (ks.push(&pk[0]), ms.push(d[3]), ws.push(0));
            }
            for (i, j) in js.clone().enumerate().filter(|_| a) {
                (ks.push(&pk[4]), ms.push(d[j]), ws.push(i as u8));
            }
            let e = pqzl::enc_win(&ks, Some(&ws), &ms, &seeds[g]).expect("a group");
            let mut got = c.v[js.clone()].to_vec();
            got.extend((g == own).then_some(c.v_f));
            got.extend_from_slice(if a { &c.v_a[js.clone()] } else { &[] });
            assert!(
                e.u == c.groups[g].u && e.vs == got,
                "{form:?}: group {g}'s draws"
            );
            // the witness's noise: the legs', the new balance's, the auditor copies', as drawn
            let mut e2 = c.e2[js.clone()].to_vec();
            e2.extend((g == own).then_some(c.e2_f));
            e2.extend_from_slice(if a { &c.e2_a[js] } else { &[] });
            let x = &c.groups[g];
            assert!(
                e.e2 == e2 && e.r == x.r && e.e1 == x.e1,
                "{form:?}: group {g}'s noise"
            );
        }
        if s {
            let e = pqzl::enc(&[&pk[0]], &[d[3]], &SEED).expect("the sender's group");
            assert!(
                e.u == c.groups[own].u
                    && e.vs[0] == c.v_f
                    && e.e2[0] == c.e2_f
                    && e.r == c.groups[own].r
                    && e.e1 == c.groups[own].e1,
                "{form:?}: seed_enc"
            );
        }
    }
}

/// Two equal keys of the statement, in one group or two: nothing comes back, in every form that names both.
#[test]
fn tax_enc_equal_keys_refused() {
    let mut pairs = std::collections::BTreeSet::new();
    for form @ (_, f, a) in forms() {
        let named: Vec<usize> = (0..5).filter(|&i| (i != 3 || f) && (i != 4 || a)).collect();
        assert!(
            build(form, &pks(), &UAS).is_some(),
            "{form:?}: five distinct keys"
        );
        for (n, &j) in named.iter().enumerate() {
            for &i in &named[..n] {
                let mut pk = pks();
                pk[j] = pk[i].clone();
                assert!(
                    build(form, &pk, &UAS).is_none(),
                    "{form:?}: keys {i} and {j} equal"
                );
                pairs.insert((i, j));
            }
        }
    }
    assert_eq!(pairs.len(), 10, "every pair of the five keys");
    // another number of legs than two or three, beside the controls above
    let pk = pks();
    for n in [0, 1, 4] {
        let legs: Vec<Leg> = (0..n)
            .map(|j| Leg {
                ua: &UAS[j % 3],
                pk: &pk[1 + j],
                d: [1; 16],
            })
            .collect();
        let r = enc_tax(true, &pk[0], [0; 16], &legs, None, &SEED);
        assert!(r.expect("no fault").is_none(), "{n} legs");
    }
}

/// The two auditor copies of the payment group share a key and an `r`: at windows 0 and 1 their difference says nothing;
/// the control puts both at window 0 and reads every digit difference.
#[test]
fn tax_auditor_windows() {
    let pk = pks();
    for s in [false, true] {
        let c = build((s, true, true), &pk, &UAS).expect("a form with the auditor");
        assert_eq!(
            differences(&c.v_a[0], &c.v_a[1]),
            [None; 16],
            "the copies' windows"
        );
        let g = &c.groups[0];
        let d = [digits(AMOUNTS[0]), digits(AMOUNTS[1])];
        // one key twice at one window: `enc` refuses it, so the control is one call per copy under the same r, e1
        let one = |m: [u8; 16]| pqzl::enc(&[&pk[4]], &[m], &SEED).expect("one copy").vs[0];
        assert_eq!(
            differences(&one(d[0]), &one(d[1])),
            want(AMOUNTS[0], AMOUNTS[1]),
            "the control"
        );
        assert_eq!(g.vs.len(), 2 + 2 + !s as usize);
    }
}

/// Why every key carries a verified `R_REG` proof (PTX-0033): a payee key made from a public key of another party, no
/// secret known, passes the comparison of bytes and publishes every digit of `N - T`; the original key's proof does not
/// verify for it.
#[test]
fn tax_related_key_leaks() {
    let (pk, k) = (pks(), keys());
    let form = (false, false, true);
    let c = build(form, &pk, &UAS).expect("the control");
    assert_eq!(
        differences(&c.v[0], &c.v[1]),
        [None; 16],
        "independent keys"
    );
    assert_eq!(
        differences(&c.v[0], &c.v_a[1]),
        [None; 16],
        "independent keys"
    );
    // pk_tax plus one in each polynomial's constant coefficient
    let mut near = coeffs(&pk[2][..]);
    near.iter_mut().step_by(64).for_each(|x| *x = (*x + 1) % Q);
    // X^-16 pk_a, per ring element of degree 64: coefficient i is a[i + 16], or -a[i - 48]
    let turned: Vec<u64> = coeffs(&pk[4][..])
        .chunks(64)
        .flat_map(|p| {
            (0..64).map(|i| {
                if i < 48 {
                    p[i + 16]
                } else {
                    (Q - p[i - 48]) % Q
                }
            })
        })
        .collect();
    for (name, bad, owner) in [
        ("the tax account's key plus delta", near, 2),
        ("the auditor's key turned by a window", turned, 4),
    ] {
        let mut ks = pks();
        ks[1] = bytes(&bad);
        let c = build(form, &ks, &UAS).unwrap_or_else(|| panic!("{name}: the bytes differ"));
        let other = if owner == 2 { &c.v[1] } else { &c.v_a[1] };
        assert_eq!(
            differences(&c.v[0], other),
            want(AMOUNTS[0], AMOUNTS[1]),
            "{name}"
        );
        let st = |p: &Pk| reg_statement(&PQZL_ID, &p[..]);
        let proof = pqz_ffi::prove(3, &st(&pk[owner]), &wit_key(&k[owner]), &[9; 32])
            .expect("the owner's R_REG");
        assert_eq!(
            pqzl::verify_fast(3, &st(&pk[owner]), &proof),
            Ok(true),
            "{name}: control"
        );
        assert_eq!(
            pqzl::verify_fast(3, &st(&ks[1]), &proof),
            Ok(false),
            "{name}"
        );
    }
}

/// CTR-PQZ-0023's memo at the taxed payment's two leg counts.
#[test]
fn tax_memo_lengths() {
    let h = pqz_ffi::stmt::tax::Tax::header(false, true);
    for (m, len) in [(2, 98), (3, 138)] {
        let legs: Vec<_> = (0..m).map(|j| (AMOUNTS[j], UAS[j])).collect();
        let memo = memo::seal(&[7; 32], &h, true, &legs).expect("a memo");
        assert_eq!(memo.len(), len);
        assert_eq!(memo::open(&[7; 32], &h, &memo), Some((true, legs)));
    }
}
