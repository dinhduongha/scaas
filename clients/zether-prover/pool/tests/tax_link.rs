// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZPX-0004, ZPX-0007: the taxed credit and its Σ link alone, over any digest (the entry's proofs are in tax_memo.rs, the merged
//! check in tax_range.rs). A forged link is honest but for the one point named, so the equation it breaks is known.
//! UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{One, Zero};
use tax_common::*;
use zether_pool::sigma::{zether_ua, SigmaError};
use zether_pool::tax_sigma::link::{failures, prove, record};
use zether_pool::tax_sigma::{Parties, TaxCredit, TaxEq, TaxForge, TaxSigma, TaxSkip};

const FORMS: [(bool, bool); 4] = [(false, false), (false, true), (true, false), (true, true)];
const V: [u64; 3] = [1_000, 100, 10];

fn legs(p: &Parties) -> Vec<Fr> {
    V.iter().take(p.legs.len()).map(|x| f(*x)).collect()
}

fn check(p: &Parties, x: &(TaxCredit, TaxSigma)) -> Result<Vec<(TaxEq, usize)>, SigmaError> {
    failures(p, &DIGEST, &x.0, &x.1, &TaxSkip::default())
}

fn build(p: &Parties, v: &[Fr], w: Fr, forge: TaxForge) -> (TaxCredit, TaxSigma) {
    let (c, s, _) = prove(p, &DIGEST, v, w, 7, &forge).unwrap();
    (c, s)
}

fn skip(eq: TaxEq) -> TaxSkip {
    TaxSkip {
        eq: Some(eq),
        ..TaxSkip::default()
    }
}

#[test]
fn tax_link_roundtrip() {
    for (fee_leg, copies) in FORMS {
        let p = parties(fee_leg, copies);
        let v = legs(&p);
        let (c, s) = build(&p, &v, v.iter().sum(), TaxForge::default());
        assert_eq!(check(&p, &(c.clone(), s.clone())), Ok(vec![]));
        let m = v.len();
        assert_eq!(c.encode().len(), (2 + 4 * m) * 128);
        assert_eq!(s.encode().len(), (2 + 4 * m) * 128 + (3 + 3 * m) * 32);
        assert_eq!(c.record(&p).len(), 640 * m);
        // the receiver's opening: c_j − y·dW = v_j·G
        for (j, l) in c.legs.iter().enumerate() {
            let y = f(0x7ec0 + j as u64);
            assert_eq!(l.c.into_group() - c.d_w * y, g() * v[j], "leg {j}");
            assert_eq!(l.c_a.is_zero(), !copies);
        }
        // another digest, another party word, another epoch: every equation moves
        let other = failures(&p, &[0xd2; 32], &c, &s, &TaxSkip::default()).unwrap();
        assert!(!other.is_empty());
        let mut q = p.clone();
        q.key_epoch += 1;
        assert!(!check(&q, &(c, s)).unwrap().is_empty());
        // a tax of 0
        let v0: Vec<Fr> = [f(1_000), f(0), f(10)][..m].to_vec();
        let x = build(&p, &v0, v0.iter().sum(), TaxForge::default());
        assert_eq!(check(&p, &x), Ok(vec![]));
    }
}

/// ZPX-0004's sequence: every label with its byte length, `a5` last.
#[test]
fn tax_link_transcript_sequence() {
    let p = parties(true, true);
    let v = legs(&p);
    let (c, s) = build(&p, &v, v.iter().sum(), TaxForge::default());
    let r = record(&p, &DIGEST, &c, &s);
    assert_eq!(r.init, "SCAAS-ZETHER-POOL-TAXCREDIT-V1");
    let got: Vec<(&str, usize)> = r.absorbs.iter().map(|(l, d)| (*l, d.len())).collect();
    let mut want = vec![
        ("chainUid", 32),
        ("chainid", 32),
        ("token", 20),
        ("stmt", 32),
        ("G", 128),
        ("Hb", 128),
        ("M", 1),
    ];
    want.extend([
        ("Y0", 128),
        ("ua0", 32),
        ("Y1", 128),
        ("ua1", 32),
        ("Y2", 128),
        ("ua2", 32),
    ]);
    want.extend([
        ("Y_a", 128),
        ("keyEpoch", 8),
        ("B1", 128),
        ("B2", 128),
        ("B3", 128),
        ("dW", 128),
    ]);
    for l in [
        "c0", "cA0", "dA0", "V0", "c1", "cA1", "dA1", "V1", "c2", "cA2", "dA2", "V2",
    ] {
        want.push((l, 128));
    }
    for l in [
        "cCpW", "a1", "a20", "a30", "a40", "a60", "a21", "a31", "a41", "a61", "a22", "a32", "a42",
        "a62", "a5",
    ] {
        want.push((l, 128));
    }
    assert_eq!(got, want);
}

/// Legs that sum to `w′ ≠ w` under a commitment of `w`: L5 and no other equation refuses them. The verifier without L5 takes
/// each. The verifier of L5 with `zV_0` alone takes a fixture of its own, whose `a5`, `zR0`, `zR1` answer for leg 0, which the
/// true verifier refuses at L5 alone.
#[test]
fn tax_link_sum_binding() {
    for (fee_leg, copies) in FORMS {
        let p = parties(fee_leg, copies);
        let v = legs(&p);
        let w: Fr = v.iter().sum();
        let mut swapped = v.clone();
        swapped[0] += Fr::one();
        for (v, w) in [(&v, w + Fr::one()), (&v, w - Fr::one()), (&swapped, w)] {
            let x = build(&p, v, w, TaxForge::default());
            assert_eq!(check(&p, &x), Ok(vec![(TaxEq::L5, 0)]));
            assert_eq!(
                failures(&p, &DIGEST, &x.0, &x.1, &skip(TaxEq::L5)),
                Ok(vec![])
            );
        }
        let leg0 = TaxForge {
            l5_leg0: true,
            ..TaxForge::default()
        };
        let x = build(&p, &v, v[0], leg0);
        assert_eq!(check(&p, &x), Ok(vec![(TaxEq::L5, 0)]));
        let blind = TaxSkip {
            l5_leg0: true,
            ..TaxSkip::default()
        };
        assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &blind), Ok(vec![]));
    }
}

/// A point made for its value plus 1 breaks its own equation alone, in every leg; the verifier without it takes the link.
#[test]
fn tax_link_each_equation() {
    let p = parties(true, true);
    let v = legs(&p);
    let w: Fr = v.iter().sum();
    let eqs = [TaxEq::L2, TaxEq::L3, TaxEq::L4, TaxEq::L6];
    let all = eqs.iter().flat_map(|e| (0..3).map(|j| (*e, j)));
    for bump in all.chain([(TaxEq::L1, 0)]) {
        let forge = TaxForge {
            bump: Some(bump),
            ..TaxForge::default()
        };
        let x = build(&p, &v, w, forge);
        assert_eq!(check(&p, &x), Ok(vec![bump]));
        assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &skip(bump.0)), Ok(vec![]));
    }
}

/// The key of another registered account in a leg's place, with no envelope: no credit and no link. A leg's key `O`.
#[test]
fn tax_recipient_key_each_leg() {
    let good = parties(true, false);
    let v = legs(&good);
    let w: Fr = v.iter().sum();
    let honest = TaxForge::default();
    assert!(prove(&good, &DIGEST, &v, w, 7, &honest).is_ok());
    for j in 0..3 {
        let mut p = good.clone();
        p.legs[j].0 = key(3);
        let r = prove(&p, &DIGEST, &v, w, 7, &honest).map(|_| ());
        assert_eq!(r, Err(SigmaError::Tax("RECIPIENT_KEY_MISMATCH")), "leg {j}");
        // the reference verifier compares too
        let unchecked = TaxForge {
            unchecked: true,
            ..TaxForge::default()
        };
        let x = build(&p, &v, w, unchecked);
        assert_eq!(
            check(&p, &x),
            Err(SigmaError::Tax("RECIPIENT_KEY_MISMATCH"))
        );
        let blind = TaxSkip {
            recipients: true,
            ..TaxSkip::default()
        };
        assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &blind), Ok(vec![]));
        p.legs[j] = (G1Affine::zero(), zether_ua(&G1Affine::zero()));
        let r = prove(&p, &DIGEST, &v, w, 7, &honest).map(|_| ());
        assert!(matches!(r, Err(SigmaError::Input(_))), "leg {j}: O");
    }
}

/// ZPX-0007, each pair: two equal keys are refused by the verifier, whose control without the comparison takes them, and the
/// two credits then show the difference of their amounts.
#[test]
fn tax_equal_keys_each_pair() {
    let good = parties(true, true);
    let v = legs(&good);
    let w: Fr = v.iter().sum();
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let mut p = good.clone();
        p.legs[j] = p.legs[i];
        let x = build(&p, &v, w, TaxForge::default());
        assert_eq!(check(&p, &x), Err(SigmaError::BadTaxSigma));
        let blind = TaxSkip {
            equal_keys: true,
            ..TaxSkip::default()
        };
        assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &blind), Ok(vec![]));
        let d = x.0.legs[i].c.into_group() - x.0.legs[j].c;
        assert_eq!(d, g() * (v[i] - v[j]));
    }
}

/// `dW = O`, `cCpW = O`; the copies: one with `dA = O`, one shared by two legs, one in a credit without them, a response
/// nobody reads.
#[test]
fn tax_credit_refusals() {
    let p = parties(true, true);
    let v = legs(&p);
    let w: Fr = v.iter().sum();
    let zero_s = TaxForge {
        s: Some(Fr::zero()),
        ..TaxForge::default()
    };
    assert_eq!(
        check(&p, &build(&p, &v, w, zero_s)),
        Err(SigmaError::BadCredit)
    );
    let mut x = build(&p, &v, w, TaxForge::default());
    x.0.ccp_w = G1Affine::zero();
    assert_eq!(check(&p, &x), Err(SigmaError::BadCredit));
    let blind = TaxSkip {
        copies: true,
        ..TaxSkip::default()
    };
    for t in [[f(5), f(0), f(6)], [f(5), f(6), f(5)]] {
        let forge = TaxForge {
            t: Some(t.to_vec()),
            ..TaxForge::default()
        };
        let x = build(&p, &v, w, forge);
        assert_eq!(check(&p, &x), Err(SigmaError::BadTaxSigma));
        assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &blind), Ok(vec![]));
    }
    // one `cA` under two `dA`: `t_1` makes up for the values' difference, so that comparison alone refuses it
    let t = [f(5), f(5) + (v[0] - v[1]) / f(0x7ec0 + 9), f(6)];
    let forge = TaxForge {
        t: Some(t.to_vec()),
        ..TaxForge::default()
    };
    let x = build(&p, &v, w, forge);
    let [a, b] = [&x.0.legs[0], &x.0.legs[1]];
    assert!(a.c_a == b.c_a && a.d_a != b.d_a);
    assert_eq!(check(&p, &x), Err(SigmaError::BadTaxSigma));
    assert_eq!(failures(&p, &DIGEST, &x.0, &x.1, &blind), Ok(vec![]));
    let off = parties(true, false);
    let good = build(&off, &v, w, TaxForge::default());
    let edits: [fn(&mut (TaxCredit, TaxSigma)); 5] = [
        |x| x.0.legs[1].c_a = g(),
        |x| x.0.legs[1].d_a = g(),
        |x| x.1.legs[2].a3 = g(),
        |x| x.1.legs[2].a4 = g(),
        |x| x.1.legs[0].z_t = Fr::one(),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut x = good.clone();
        edit(&mut x);
        assert_eq!(check(&off, &x), Err(SigmaError::BadTaxSigma), "edit {i}");
    }
    let mut short = good.clone();
    short.0.legs.pop();
    assert_eq!(check(&off, &short), Err(SigmaError::BadTaxSigma));
}

/// ZAP-0036: no point of the credit or of its link is `O`, but the copies' where they are left out. Each case holds every equation
/// with that one point `O`, so what refuses it is the rule and no equation.
#[test]
fn tax_link_identity_each_point() {
    type Of = fn(&(TaxCredit, TaxSigma)) -> G1Affine;
    let y = |i: u64| f(0x7ec0 + i);
    let (s, t) = (f(5), f(6));
    let (value, own) = (f(1_000), TaxForge::default);
    let zero = |zero| TaxForge { zero, ..own() };
    let of_s = TaxForge {
        s: Some(s),
        ..own()
    };
    let of_t = TaxForge {
        t: Some(vec![t, f(7), f(8)]),
        ..own()
    };
    let cases: [(&str, bool, Fr, TaxForge, Of); 10] = [
        ("c", false, -(s * y(0)), of_s, |x| x.0.legs[0].c),
        ("V", false, f(0), zero(&["gamma_0"]), |x| x.0.legs[0].v),
        ("a1", false, value, zero(&["k_s"]), |x| x.1.a1),
        ("a2", false, value, zero(&["k_v0", "k_s"]), |x| {
            x.1.legs[0].a2
        }),
        ("a6", false, value, zero(&["k_v0", "k_g0"]), |x| {
            x.1.legs[0].a6
        }),
        (
            "a5",
            false,
            value,
            zero(&["k_v0", "k_v1", "k_v2", "k_r0", "k_r1"]),
            |x| x.1.a5,
        ),
        ("cA", true, -(t * y(9)), of_t, |x| x.0.legs[0].c_a),
        ("a3", true, value, zero(&["k_t0"]), |x| x.1.legs[0].a3),
        ("a4", true, value, zero(&["k_v0", "k_t0"]), |x| {
            x.1.legs[0].a4
        }),
        ("none", true, value, own(), |_| G1Affine::zero()),
    ];
    let blind = TaxSkip {
        identity: true,
        ..TaxSkip::default()
    };
    for (name, copied, first, forge, at) in cases {
        for copies in [false, true] {
            if copied && !copies {
                continue; // the point is `O` there and no equation reads it
            }
            let p = parties(true, copies);
            let v = [first, f(100), f(10)];
            let x = build(&p, &v, v.iter().sum(), forge.clone());
            assert!(at(&x).is_zero(), "{name}");
            let held = failures(&p, &DIGEST, &x.0, &x.1, &blind);
            assert_eq!(held, Ok(vec![]), "{name}: an equation fails");
            let want = match name {
                "none" => Ok(vec![]),
                _ => Err(SigmaError::BadTaxSigma),
            };
            assert_eq!(check(&p, &x), want, "{name}, copies {copies}");
        }
    }
}

/// ZAP-0068: no two draws of a link are one value, within a link or across two of one payment; every role is there.
#[test]
fn tax_link_draws_recorded() {
    let p = parties(true, true);
    let v = legs(&p);
    let w: Fr = v.iter().sum();
    let mut seen = std::collections::HashMap::new();
    for seed in [7, 8] {
        let (_, _, t) = prove(&p, &DIGEST, &v, w, seed, &TaxForge::default()).unwrap();
        // s, t_j, γ_j; k_s, per leg three, k_r0, k_r1
        assert_eq!(t.draws.len(), 7 + 12);
        for d in t.draws {
            let was = seen.insert(d.value, (seed, d.coord));
            assert!(was.is_none(), "{} is {was:?}", d.coord);
        }
    }
}
