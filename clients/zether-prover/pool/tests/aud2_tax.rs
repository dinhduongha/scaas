// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! SAU-0014, SAU-0050: `Z_POOL_OUT_TAX2`, the taxed credit with a second auditor's copy of leg 0: its Σ link over any digest and
//! in the merged check, then the consuming entry with its context word by the test's own encoder. A forged link is honest but for
//! the one point named, made before the challenge. The circuit and its keys are the built hidden withdraw's. UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, PrimeField, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};
use std::collections::HashSet;
use std::sync::OnceLock;
use tax_common::*;
use zether_pool::circuit::withdraw::WithdrawWit;
use zether_pool::kat::{self, var, FEE};
use zether_pool::keys::preprocess_id;
use zether_pool::plonk::{fr_bytes, g1_bytes, ProvingKey, VerifyingKey};
use zether_pool::setup::Powers;
use zether_pool::sigma::{
    prove_withdraw_second_traced, zether_ua, Forge, SecondAuditor, SigmaError, Trace,
};
use zether_pool::tax_bytes::{
    prove_tax_withdraw_second_bytes, verify_tax_withdraw_bytes, verify_tax_withdraw_second_bytes,
    TaxSecondBytes, TaxWithdrawStmtBytes,
};
use zether_pool::tax_ctx::*;
use zether_pool::tax_range::ranged::{self, Proof};
use zether_pool::tax_sigma::link::{failures, order, prove, record};
use zether_pool::tax_sigma::{Parties, TaxCredit, TaxEq, TaxForge, TaxSigma, TaxSkip};
use zether_prover::curve::Bls12381;
use zether_prover::keys::ZetherKey;
use zether_prover::schnorr::{open_second_auditor, verify_second_opening, SecondEntry};
use zether_prover::tax::{is_wide, Block};
use zether_prover::tax_build::{env_hash, PayRef};

/// `(fee leg, the state's copies)`.
const FORMS: [(bool, bool); 4] = [(false, false), (false, true), (true, false), (true, true)];
const V: [u64; 3] = [1_000, 100, 10];
const X_C: u64 = 0x7ec0 + 8;

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn form(fee_leg: bool, copies: bool) -> Parties {
    with_second(parties(fee_leg, copies))
}

fn legs(p: &Parties) -> Vec<Fr> {
    V.iter().take(p.legs.len()).map(|x| f(*x)).collect()
}

fn build(p: &Parties, v: &[Fr], w: Fr, forge: TaxForge) -> (TaxCredit, TaxSigma) {
    let (c, s, _) = prove(p, &DIGEST, v, w, 7, &forge).unwrap();
    (c, s)
}

fn honest(p: &Parties) -> (TaxCredit, TaxSigma) {
    let v = legs(p);
    build(p, &v, v.iter().sum(), TaxForge::default())
}

fn failing(
    p: &Parties,
    x: &(TaxCredit, TaxSigma),
    skip: &TaxSkip,
) -> Result<Vec<(TaxEq, usize)>, SigmaError> {
    failures(p, &DIGEST, &x.0, &x.1, skip)
}

fn check(p: &Parties, x: &(TaxCredit, TaxSigma)) -> Result<Vec<(TaxEq, usize)>, SigmaError> {
    failing(p, x, &TaxSkip::default())
}

fn skip(eq: TaxEq) -> TaxSkip {
    TaxSkip {
        eq: Some(eq),
        ..TaxSkip::default()
    }
}

fn bump(eq: TaxEq, leg: usize) -> TaxForge {
    TaxForge {
        bump: Some((eq, leg)),
        ..TaxForge::default()
    }
}

/// `c − x·d`.
fn opens(c: G1Affine, d: G1Affine, x: u64) -> G1Affine {
    (c.into_group() - d * f(x)).into_affine()
}

/// Every form holds in the link and in the merged check; C reads `N` and nothing of the other legs, the state's auditor every
/// leg when it has its copies; without them leg 0 keeps `dA_0`, `a3_0` and `zT_0` alone.
#[test]
fn second_tax_link_forms() {
    for (fee_leg, copies) in FORMS {
        let p = form(fee_leg, copies);
        let m = p.legs.len();
        let x = honest(&p);
        let (c, s) = &x;
        assert_eq!(check(&p, &x), Ok(vec![]));
        assert_eq!(c.encode().len(), (3 + 4 * m) * 128);
        assert_eq!(c.abi().len(), (3 + 4 * 3) * 128);
        assert_eq!(s.encode().len(), (3 + 4 * m) * 128 + (3 + 3 * m) * 32);
        let record = c.record(&p);
        assert_eq!(record.len(), 640 * m + 128);
        let l = &c.legs[0];
        let c_a2 = c.c_a2.unwrap();
        let first = [p.legs[0].0, l.c, c.d_w, l.c_a, l.d_a, c_a2, p.legs[1].0];
        let first: Vec<u8> = first.iter().flat_map(g1_bytes).collect();
        assert_eq!(record[..first.len()], first);
        assert_eq!(opens(c_a2, l.d_a, X_C), mul(g(), f(V[0])), "C");
        for (j, (l, s)) in c.legs.iter().zip(&s.legs).enumerate() {
            let y = 0x7ec0 + j as u64;
            assert_eq!(opens(l.c, c.d_w, y), mul(g(), f(V[j])), "leg {j}");
            assert_eq!(l.c_a.is_zero(), !copies);
            assert_eq!(s.a4.is_zero(), !copies);
            let t = copies || j == 0;
            assert_eq!([l.d_a, s.a3].map(|x| x.is_zero()), [!t; 2], "leg {j}");
            assert_eq!(s.z_t.is_zero(), !t, "leg {j}");
            if copies {
                assert_eq!(opens(l.c_a, l.d_a, 0x7ec0 + 9), mul(g(), f(V[j])));
            }
        }
        // leg 0's two copies are under one t_0 and two keys; no other two copies share a randomness
        assert_ne!(c.legs[0].c_a, c_a2);
        let t: HashSet<_> = c.legs.iter().map(|l| g1_bytes(&l.d_a)).collect();
        assert_eq!(t.len(), if copies { m } else { 2 });

        let b = t1(fee_leg);
        let v = legs(&p);
        let o = ranged::prove(&p, &DIGEST, &b, &v, v.iter().sum(), 7, &TaxForge::default());
        let o = o.unwrap();
        assert_eq!(
            ranged::verify(&p, &DIGEST, &b, &o, &TaxSkip::default()),
            Ok(())
        );
    }
}

/// SAU-0014's sequence: `Y_c` and its UA after `keyEpoch`, `cA2_0` after `dA0`, `a7` after `a40`, `a5` last; one list in both
/// forms, `Y_a` and `a40` as `O` without the state's copies.
#[test]
fn second_tax_transcript_sequence() {
    for copies in [true, false] {
        let p = form(true, copies);
        let (c, s) = honest(&p);
        let r = record(&p, &DIGEST, &c, &s);
        assert_eq!(r.init, "SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1");
        let got: Vec<&str> = r.absorbs.iter().map(|a| a.0).collect();
        let want = "chainUid chainid token stmt G Hb M Y0 ua0 Y1 ua1 Y2 ua2 Y_a keyEpoch Y_c secondAuditorUA B1 B2 B3 dW \
                    c0 cA0 dA0 cA2_0 V0 c1 cA1 dA1 V1 c2 cA2 dA2 V2 cCpW a1 a20 a30 a40 a7 a60 a21 a31 a41 a61 a22 a32 \
                    a42 a62 a5";
        assert_eq!(got, want.split(' ').collect::<Vec<_>>());
        let of = |l: &str| &r.absorbs.iter().find(|a| a.0 == l).unwrap().1[..];
        assert_eq!(of("stmt"), DIGEST);
        assert_eq!(of("Y_c"), g1_bytes(&key(8)));
        assert_eq!(of("secondAuditorUA"), zether_ua(&key(8)));
        assert_eq!(of("cA2_0"), g1_bytes(&c.c_a2.unwrap()));
        assert_eq!(of("a7"), g1_bytes(&s.a7.unwrap()));
        for l in ["Y_a", "cA0", "a40"] {
            assert_eq!(of(l), if copies { of(l).to_vec() } else { vec![0; 128] });
            assert_eq!(of(l).iter().all(|b| *b == 0), !copies, "{l}");
        }
    }
}

/// L7 stands at L4_0's place plus one: after L3_0 where L4_0 is not there, and each equation has the weight of its place.
#[test]
fn second_tax_fold_order() {
    use TaxEq::*;
    for (copies, want) in [
        (
            true,
            vec![
                (L1, 0),
                (L2, 0),
                (L3, 0),
                (L4, 0),
                (L7, 0),
                (L6, 0),
                (L2, 1),
                (L3, 1),
                (L4, 1),
                (L6, 1),
                (L5, 0),
            ],
        ),
        (
            false,
            vec![
                (L1, 0),
                (L2, 0),
                (L3, 0),
                (L7, 0),
                (L6, 0),
                (L2, 1),
                (L6, 1),
                (L5, 0),
            ],
        ),
    ] {
        let p = form(false, copies);
        let (c, s) = honest(&p);
        assert_eq!(order(&p, &DIGEST, &c, &s), Ok(want));
    }
    let file = load("zether-pool/aud2_tax_transcript.json");
    let made = zether_pool::tax_kat::second_transcripts().unwrap();
    assert_eq!(made["rows"], file["rows"]);
    let mut alone = 0;
    for r in made["rows"].as_array().unwrap() {
        let word = |v| Fr::from_be_bytes_mod_order(&hx(v));
        let rho = word(&r["foldRho"]);
        let mut w = Fr::one();
        for e in r["foldWeights"].as_array().unwrap() {
            assert_eq!(word(&e["weight"]), w);
            w *= rho;
        }
        alone += u32::from(r["copies"] == false);
    }
    assert_eq!(alone, 2, "rows without the state's copies");
}

/// A point made for its value plus 1 breaks its own equation alone, in every form; the verifier without it takes the link, and
/// the merged check answers the one named error. L3 of leg 0 without the state's copies is a `dA_0` of another randomness: C
/// could not open its copy, and no other line shows it.
#[test]
fn second_tax_each_equation() {
    use TaxEq::*;
    let merged = |p: &Parties, forge: &TaxForge, skip: &TaxSkip| {
        let v = legs(p);
        let b = t3(true);
        let o: Proof = ranged::prove(p, &DIGEST, &b, &v, v.iter().sum(), 7, forge).unwrap();
        ranged::verify(p, &DIGEST, &b, &o, skip)
    };
    for copies in [true, false] {
        let p = form(true, copies);
        let v = legs(&p);
        let w: Fr = v.iter().sum();
        let mut lines = vec![(L1, 0), (L3, 0), (L7, 0)];
        lines.extend((0..3).flat_map(|j| [(L2, j), (L6, j)]));
        if copies {
            lines.extend([(L4, 0), (L3, 1), (L4, 1), (L3, 2), (L4, 2)]);
        }
        for (eq, j) in lines {
            let forge = bump(eq, j);
            let x = build(&p, &v, w, forge.clone());
            assert_eq!(check(&p, &x), Ok(vec![(eq, j)]));
            assert_eq!(failing(&p, &x, &skip(eq)), Ok(vec![]));
            let bad = Err(SigmaError::BadTaxSigma);
            assert_eq!(merged(&p, &forge, &TaxSkip::default()), bad, "{eq:?} {j}");
            assert_eq!(merged(&p, &forge, &skip(eq)), Ok(()), "{eq:?} {j}");
            let read = opens(x.0.c_a2.unwrap(), x.0.legs[0].d_a, X_C) == mul(g(), v[0]);
            assert_eq!(read, !matches!((eq, j), (L3, 0) | (L7, 0)), "{eq:?} {j}");
        }
    }
}

/// Legs that sum to another `w`, and L5 answered for leg 0 alone: L5 refuses each, with C too.
#[test]
fn second_tax_sum_binding() {
    for (fee_leg, copies) in FORMS {
        let p = form(fee_leg, copies);
        let v = legs(&p);
        let w: Fr = v.iter().sum();
        for w in [w + Fr::one(), w - Fr::one()] {
            let x = build(&p, &v, w, TaxForge::default());
            assert_eq!(check(&p, &x), Ok(vec![(TaxEq::L5, 0)]));
            assert_eq!(failing(&p, &x, &skip(TaxEq::L5)), Ok(vec![]));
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
        assert_eq!(failing(&p, &x, &blind), Ok(vec![]));
    }
}

/// `a7` made after the challenge for a copy of another amount: refused, as `a7` is absorbed.
#[test]
fn second_tax_commitment_after_the_challenge() {
    let p = form(true, false);
    let v = legs(&p);
    let mut x = build(&p, &v, v.iter().sum(), bump(TaxEq::L7, 0));
    let e = record(&p, &DIGEST, &x.0, &x.1).e.unwrap();
    let l = x.1.legs[0];
    let a7 = g() * l.z_v + key(8) * l.z_t - x.0.c_a2.unwrap() * e;
    x.1.a7 = Some(a7.into_affine());
    assert_ne!(check(&p, &x), Ok(vec![]));
}

/// A link for one C verifies for no other, nor for none, and the twin's link does not verify with a C.
#[test]
fn second_tax_link_binds_c() {
    for copies in [true, false] {
        let p = form(true, copies);
        let x = honest(&p);
        let other = Parties {
            second: Some((key(3), zether_ua(&key(3)))),
            ..p.clone()
        };
        assert_ne!(check(&other, &x), Ok(vec![]));
        let bad = Err(SigmaError::BadTaxSigma);
        let twin = parties(true, copies);
        assert_eq!(check(&twin, &x), bad, "its points at the twin");
        let (mut c, mut s) = x.clone();
        (c.c_a2, s.a7) = (None, None);
        assert_ne!(check(&twin, &(c, s)), Ok(vec![]), "stripped");
        let built = honest(&twin);
        assert_eq!(check(&twin, &built), Ok(vec![]));
        // without the state's copies the twin's dA_0 is O, which the credit's own check names first
        let want = if copies {
            bad
        } else {
            Err(SigmaError::BadCredit)
        };
        assert_eq!(check(&p, &built), want, "the twin's link");
        // the twin's link with the copy and a7 put on
        let (mut c, mut s) = built;
        (c.c_a2, s.a7) = (x.0.c_a2, x.1.a7);
        if !copies {
            assert_eq!(check(&p, &(c, s)), Err(SigmaError::BadCredit));
        } else {
            assert_ne!(check(&p, &(c, s)), Ok(vec![]));
        }
    }
}

/// `Y_c` is a key, its word's, and none of the legs' nor the auditor's: refused before anything is drawn, and by the verifier,
/// whose control without the comparison takes the link.
#[test]
fn second_tax_keys() {
    let p = form(true, true);
    let v = legs(&p);
    let w: Fr = v.iter().sum();
    let with = |y: G1Affine| Parties {
        second: Some((y, zether_ua(&y))),
        ..p.clone()
    };
    let ask = |p: &Parties| prove(p, &DIGEST, &v, w, 7, &TaxForge::default()).map(|_| ());
    let unchecked = TaxForge {
        unchecked: true,
        ..TaxForge::default()
    };
    assert_eq!(ask(&p), Ok(()));
    for i in [0u64, 1, 2, 9] {
        let q = with(key(i));
        assert!(matches!(ask(&q), Err(SigmaError::Input(_))), "account {i}");
        let x = build(&q, &v, w, unchecked.clone());
        assert_eq!(check(&q, &x), Err(SigmaError::BadTaxSigma), "account {i}");
        let blind = TaxSkip {
            equal_keys: true,
            ..TaxSkip::default()
        };
        assert_eq!(failing(&q, &x, &blind), Ok(vec![]), "account {i}");
    }
    assert!(matches!(
        ask(&with(G1Affine::zero())),
        Err(SigmaError::Input(_))
    ));
    let word = Parties {
        second: Some((key(8), zether_ua(&key(3)))),
        ..p.clone()
    };
    assert!(matches!(ask(&word), Err(SigmaError::Input(_))));
    let x = build(&word, &v, w, unchecked);
    assert!(matches!(check(&word, &x), Err(SigmaError::Input(_))));
    // without the state's copies its auditor may be the one named
    let alone = Parties {
        second: Some((key(9), zether_ua(&key(9)))),
        ..parties(true, false)
    };
    assert_eq!(check(&alone, &honest(&alone)), Ok(vec![]));
}

/// No point L7 or L3_0 reads is `O`: each case holds every equation with that one point `O`, so the rule refuses it and no
/// equation. Without the state's copies nothing of them is there, on any leg.
#[test]
fn second_tax_points() {
    type Of = fn(&(TaxCredit, TaxSigma)) -> G1Affine;
    let own = TaxForge::default;
    let t = f(6);
    let of_t = |t| TaxForge {
        t: Some(vec![t, Fr::zero(), Fr::zero()]),
        ..own()
    };
    let k_0 = |k_v, k_t| TaxForge {
        k_0: Some((k_v, k_t)),
        ..own()
    };
    let p = form(true, false);
    let blind = TaxSkip {
        identity: true,
        ..TaxSkip::default()
    };
    let (credit, sigma) = (SigmaError::BadCredit, SigmaError::BadTaxSigma);
    let cases: [(&str, Fr, TaxForge, SigmaError, Of); 4] = [
        ("cA2", -(t * f(X_C)), of_t(t), credit, |x| x.0.c_a2.unwrap()),
        ("dA", f(1_000), of_t(Fr::zero()), credit, |x| {
            x.0.legs[0].d_a
        }),
        ("a3", f(1_000), k_0(t, Fr::zero()), sigma, |x| {
            x.1.legs[0].a3
        }),
        ("a7", f(1_000), k_0(-(t * f(X_C)), t), sigma, |x| {
            x.1.a7.unwrap()
        }),
    ];
    // the rule under test is the only one with something to refuse
    let zeros = |(c, s): &(TaxCredit, TaxSigma)| {
        let legs = c.legs.iter().zip(&s.legs);
        let legs = legs.flat_map(|(c, s)| [c.c, c.c_a, c.d_a, c.v, s.a2, s.a3, s.a4, s.a6]);
        let whole = [c.d_w, c.ccp_w, c.c_a2.unwrap(), s.a1, s.a5, s.a7.unwrap()];
        legs.chain(whole).filter(|x| x.is_zero()).count()
    };
    let control = zeros(&honest(&p));
    for (name, first, forge, want, at) in cases {
        let v = [first, f(100), f(10)];
        let x = build(&p, &v, v.iter().sum(), forge);
        assert!(at(&x).is_zero(), "{name}");
        assert_eq!(zeros(&x), control + 1, "{name}: alone");
        assert_eq!(failing(&p, &x, &blind), Ok(vec![]), "{name}");
        assert_eq!(check(&p, &x), Err(want), "{name}");
    }
    // the state's points where it has no auditor, made before the challenge: no line reads them
    let blind = TaxSkip {
        copies: true,
        ..TaxSkip::default()
    };
    let v = legs(&p);
    let stray = |stray| {
        build(
            &p,
            &v,
            v.iter().sum(),
            TaxForge {
                stray: Some(stray),
                ..own()
            },
        )
    };
    for at in [
        ("cA", 0),
        ("a4", 0),
        ("cA", 1),
        ("dA", 1),
        ("a3", 1),
        ("a4", 1),
        ("cA", 2),
        ("dA", 2),
        ("a3", 2),
        ("a4", 2),
    ] {
        let x = stray(at);
        assert_eq!(failing(&p, &x, &blind), Ok(vec![]), "{at:?}");
        assert_eq!(check(&p, &x), Err(sigma), "{at:?}");
    }
    for leg in [1, 2] {
        let mut x = honest(&p);
        x.1.legs[leg].z_t = Fr::one();
        assert_eq!(failing(&p, &x, &blind), Ok(vec![]), "zT_{leg}");
        assert_eq!(check(&p, &x), Err(sigma), "zT_{leg}");
    }
}

/// `cA2_0` and `a7` are there exactly with a second auditor. Without one that rule alone refuses them: they are absorbed and no
/// line reads them, so the twin would take a copy nobody proved. With one an absent point is read as `O` and refused as such.
#[test]
fn second_tax_points_only_with_c() {
    let bad = Err(SigmaError::BadTaxSigma);
    let blind = TaxSkip {
        surplus: true,
        ..TaxSkip::default()
    };
    for copies in [true, false] {
        let twin = parties(true, copies);
        let v = legs(&twin);
        for surplus in [[true, false], [false, true], [true, true]] {
            let forge = TaxForge {
                surplus,
                ..TaxForge::default()
            };
            let x = build(&twin, &v, v.iter().sum(), forge);
            assert_eq!(failing(&twin, &x, &blind), Ok(vec![]), "{surplus:?}");
            assert_eq!(check(&twin, &x), bad, "at the twin: {surplus:?}");
        }
        let p = form(true, copies);
        let (c, s) = honest(&p);
        let without = [
            (
                TaxCredit {
                    c_a2: None,
                    ..c.clone()
                },
                s.clone(),
            ),
            (c, TaxSigma { a7: None, ..s }),
        ];
        for x in without {
            assert_eq!(check(&p, &x), bad);
            assert_eq!(failing(&p, &x, &blind), bad, "read as O");
        }
    }
}

/// SAU-0014, ZPX-0006: L7 has a power of its own in the merged check. Errors of L7 and of the line before it that cancel pass
/// under one power and are refused under two.
#[test]
fn second_tax_l7_has_its_own_weight() {
    for copies in [true, false] {
        let p = form(true, copies);
        let v = legs(&p);
        let b = t1(true);
        let before = if copies { TaxEq::L4 } else { TaxEq::L3 };
        let forge = TaxForge {
            bump: Some((before, 0)),
            against: true,
            ..TaxForge::default()
        };
        let o = ranged::prove(&p, &DIGEST, &b, &v, v.iter().sum(), 7, &forge).unwrap();
        let failed = check(&p, &(o.credit.clone(), o.sigma.clone()));
        assert_eq!(failed, Ok(vec![(before, 0), (TaxEq::L7, 0)]));
        let shared = TaxSkip {
            own_weight: true,
            ..TaxSkip::default()
        };
        assert_eq!(ranged::verify(&p, &DIGEST, &b, &o, &shared), Ok(()));
        let r = ranged::verify(&p, &DIGEST, &b, &o, &TaxSkip::default());
        assert!(r.is_err(), "one power for two lines, copies {copies}");
    }
}

/// ZAP-0068: the second auditor adds one secret and one nonce without the state's copies and none with them; no two draws are
/// one value.
#[test]
fn second_tax_draws() {
    for (copies, want) in [(true, 7 + 12), (false, 5 + 10)] {
        let p = form(true, copies);
        let v = legs(&p);
        let (_, _, t) = prove(&p, &DIGEST, &v, v.iter().sum(), 7, &TaxForge::default()).unwrap();
        assert_eq!(t.draws.len(), want);
        let values: HashSet<_> = t.draws.iter().map(|d| fr_bytes(&d.value)).collect();
        assert_eq!(values.len(), want);
    }
}

// ---- the entry ----

fn keys(id: u8) -> &'static (ProvingKey, VerifyingKey) {
    static P: OnceLock<Powers> = OnceLock::new();
    static K: [OnceLock<(ProvingKey, VerifyingKey)>; 16] = [const { OnceLock::new() }; 16];
    K[id as usize].get_or_init(|| {
        let p = P.get_or_init(|| Powers::test_insecure(16_384 + 3, 2, kat::SRS_SEED));
        let (pk, vk, _) = preprocess_id(&p.srs().unwrap(), id).unwrap();
        (pk, vk)
    })
}

fn reference() -> PayRef {
    PayRef {
        salt: [0x51; 32],
        pay_no: [0x4e; 32],
    }
}

fn stmt(fee_leg: bool, copies: bool) -> TaxWithdrawStmt {
    TaxWithdrawStmt {
        domain: domain(),
        pool_id: f(0x9001),
        relayer: [0x22; 32],
        fee: FEE,
        valid_until: 500_000,
        delivery_hash: [0xde; 32],
        block: Block {
            pay_id: reference().pay_id(),
            ..t1(fee_leg)
        },
        tax_class: 1,
        keys: (0..2 + u64::from(fee_leg)).map(key).collect(),
        y_a: Some(key(9)),
        key_epoch: 3,
        credit_copies: copies,
        second: Some((key(8), zether_ua(&key(8)))),
    }
}

fn split(st: &TaxWithdrawStmt) -> [u64; 3] {
    [400, 40, if st.block.fee_leg() { 4 } else { 0 }]
}

fn pay(
    id: u8,
    st: &TaxWithdrawStmt,
    seed: Option<u8>,
    forge: &TaxForge,
) -> Result<(TaxWithdrawProof, Trace), SigmaError> {
    let (r, split) = (reference(), split(st));
    let p = Payment {
        split,
        reference: Some(&r),
        envelopes: &[],
    };
    let wit = WithdrawWit {
        w: split.iter().sum(),
        ..kat::withdraw_wit()
    };
    let seed = seed.map(|b| [b; 32]);
    prove_tax_withdraw_traced(&keys(id).0, var(id), st, wit, &p, seed, forge)
}

fn verify(id: u8, st: &TaxWithdrawStmt, out: &TaxWithdrawProof) -> Result<(), SigmaError> {
    verify_tax_withdraw(&keys(id).1, var(id), st, out)
}

const PAY: &str = "ZetherPoolPayWithTaxSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass,bytes32 secondAuditorUA)";
const CTX: &str = "ZetherPoolPayWithTaxSecondAuditorCtx(ZetherPoolPayWithTaxSecondAuditor p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)";

fn word(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The statement digest from the spec's type strings, for a payment without envelopes.
fn digest_of(id: u8, st: &TaxWithdrawStmt, o: &TaxWithdrawProof) -> [u8; 32] {
    let (p, b, d) = (&o.public, &st.block, &st.domain);
    let asp = if var(id).association {
        p.asp_root
    } else {
        Fr::zero()
    };
    let words = [
        keccak(PAY.as_bytes()),
        d.chain_uid,
        fr_bytes(&p.root),
        fr_bytes(&asp),
        fr_bytes(&p.nf),
        fr_bytes(&p.change_leaf),
        fr_bytes(&p.wmemo),
        st.relayer,
        word(st.fee.into()),
        word(st.valid_until.into()),
        b.payee,
        b.tax_account,
        b.fee_payee,
        word(b.tax_rate_lo),
        word(b.tax_floor),
        word(b.tax_rate_hi),
        word(b.tax_cap),
        word(b.min_amt),
        word(b.fee_rate_lo),
        word(b.fee_floor),
        b.pay_id,
        word(0),
        word(0),
        word(st.tax_class.into()),
        st.second.unwrap().1,
    ];
    // dW, cCpW, then per leg c, cA, dA, V, the absent leg O; cA2 after leg 0's dA
    let c = &o.credit;
    let mut credit = [c.d_w, c.ccp_w].map(|p| g1_bytes(&p)).concat();
    for j in 0..3 {
        let points = c.legs.get(j).map_or(vec![G1Affine::zero(); 4], |l| {
            let mut p = vec![l.c, l.c_a, l.d_a, l.v];
            if j == 0 {
                p.insert(3, c.c_a2.unwrap());
            }
            p
        });
        credit.extend(points.iter().flat_map(g1_bytes));
    }
    let link = o.link.as_ref().map_or([0; 32], |l| {
        keccak(&[l.c_a, l.d_a, l.ccp].map(|p| g1_bytes(&p)).concat())
    });
    let ctx = [
        keccak([CTX, PAY].concat().as_bytes()),
        keccak(&words.concat()),
        env_hash(&[]),
        keccak(&credit),
        keccak(&o.split_memo),
        st.delivery_hash,
        link,
    ];
    let mut token = [0u8; 32];
    token[12..].copy_from_slice(&d.token);
    let domain = [
        keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
        keccak(b"SCaaS ZetherToken"),
        keccak(b"1"),
        word(d.chain_id.into()),
        token,
        d.chain_uid,
    ];
    keccak(
        &[
            &[0x19u8, 1][..],
            &keccak(&domain.concat()),
            &keccak(&ctx.concat()),
        ]
        .concat(),
    )
}

/// The entry under the built keys (`keys.json`'s digests), with and without the link, the fee leg and the state's copies: the
/// digest is this file's own, proved reduced and absorbed whole.
#[test]
fn second_tax_entry() {
    let file = load("zether-pool/keys.json");
    for (id, fee_leg, copies) in [
        (8u8, false, false),
        (9, true, true),
        (9, true, false),
        (15, false, true),
    ] {
        let row = file["rows"].as_array().unwrap().iter();
        let row = row
            .clone()
            .find(|r| r["circuitId"] == u64::from(id))
            .unwrap();
        assert_eq!(
            keys(id).1.digest().unwrap()[..],
            hx(&row["digest"]),
            "circuit {id}"
        );
        let st = stmt(fee_leg, copies);
        let (o, t) = pay(id, &st, None, &TaxForge::default()).unwrap();
        assert_eq!(verify(id, &st, &o), Ok(()), "circuit {id}");
        assert_eq!(o.digest, digest_of(id, &st, &o), "circuit {id}: digest");
        assert_eq!(o.public.ctx, Fr::from_be_bytes_mod_order(&o.digest));
        for r in &t.transcripts {
            let stmt = r.absorbs.iter().find(|a| a.0 == "stmt").unwrap();
            assert_eq!(stmt.1, o.digest, "{}", r.init);
        }
        // the payer reads its split back, the masks keyed to the record with cA2
        let note = kat::withdraw_wit();
        let nsec = if var(id).creator { note.rho } else { note.nk };
        let parties = st.parties(keys(id).1.cp_bases()[0]).unwrap();
        let at = Attempt {
            domain: &st.domain,
            nullifier: fr_bytes(&o.public.nf),
            change_leaf: fr_bytes(&o.public.change_leaf),
            record_hash: keccak(&o.credit.record(&parties)),
        };
        let w = split(&st).iter().sum();
        assert_eq!(at.open_split(&nsec, &o.split_memo, w), Some(split(&st)));
    }
}

/// `aud2_tax_proofs.json` holds both range lists: four of 64 bits, then one of 128. The bytes are `zether-pool-vectors aud2
/// --check`'s (CI).
#[test]
fn second_tax_file_has_a_wide_list() {
    let file = load("zether-pool/aud2_tax_proofs.json");
    let rows = file["rows"].as_array().unwrap();
    let wide = rows.iter().map(|r| {
        assert!(r["credit"]["legs"][0]["cA2"].is_string());
        is_wide(&block(&r["args"]).pool_ranges().unwrap())
    });
    assert_eq!(wide.collect::<Vec<_>>(), [false, false, false, false, true]);
}

/// A pending payout verifies for its own C alone; stripped of it, or the twin's with a C put on, it does not. The auditor link
/// and the opening proof of a plain, a taxed and a hidden withdraw with C of the same note stand under other digests.
#[test]
fn second_tax_entry_separation() {
    let st = stmt(false, true);
    let twin = TaxWithdrawStmt {
        second: None,
        ..st.clone()
    };
    let own = TaxForge::default();
    let (o, _) = pay(9, &st, Some(1), &own).unwrap();
    let (built, _) = pay(9, &twin, Some(1), &own).unwrap();
    assert_eq!(verify(9, &st, &o), Ok(()));
    assert_eq!(verify(9, &twin, &built), Ok(()));
    let bad = Err(SigmaError::BadProof);
    let other = TaxWithdrawStmt {
        second: Some((key(3), zether_ua(&key(3)))),
        ..st.clone()
    };
    assert_eq!(verify(9, &other, &o), bad, "another C");
    assert_eq!(verify(9, &twin, &o), bad, "at the twin's entry");
    assert_eq!(verify(9, &st, &built), bad, "the twin's at this entry");
    let mut stripped = o.clone();
    (stripped.credit.c_a2, stripped.sigma.a7) = (None, None);
    assert_eq!(verify(9, &twin, &stripped), bad, "stripped");

    // a hidden withdraw with C of the same note
    let hidden = zether_pool::sigma::WithdrawStmt {
        credit_copy: true,
        ..kat::wstmt(500_000)
    };
    let c = SecondAuditor {
        y_c: key(8),
        ua: zether_ua(&key(8)),
        pay_id: [0; 32],
    };
    let wit = WithdrawWit {
        w: 440,
        ..kat::withdraw_wit()
    };
    let (pk, id) = (&keys(9).0, var(9));
    let (h, _) = prove_withdraw_second_traced(
        pk,
        id,
        &hidden,
        &c,
        wit.clone(),
        Some([1; 32]),
        Forge::default(),
    )
    .unwrap();
    let (plain, _) = zether_pool::sigma::prove_withdraw_traced(
        pk,
        id,
        &hidden,
        wit,
        Some([1; 32]),
        Forge::default(),
    )
    .unwrap();
    for (what, digest, pok) in [
        ("plain", plain.digest, plain.credit.as_ref().unwrap().1.pok),
        ("taxed", built.digest, built.pok),
        (
            "hidden with C",
            h.withdraw.digest,
            h.withdraw.credit.as_ref().unwrap().1.pok,
        ),
    ] {
        let forge = TaxForge {
            link_digest: Some(digest),
            ..TaxForge::default()
        };
        let (x, _) = pay(9, &st, Some(1), &forge).unwrap();
        assert_eq!(
            verify(9, &st, &x),
            Err(SigmaError::BadAuditorLink),
            "{what}: link"
        );
        let mut x = o.clone();
        x.pok = pok;
        assert_eq!(
            verify(9, &st, &x),
            Err(SigmaError::BadOpeningPok),
            "{what}: opening"
        );
    }
}

/// The builder refuses the key of C before anything is encrypted, and the bytes entries are the same entry.
#[test]
fn second_tax_bytes() {
    let st = stmt(false, false);
    let sb = TaxWithdrawStmtBytes {
        domain: st.domain,
        pool_id: fr_bytes(&st.pool_id),
        relayer: st.relayer,
        fee: st.fee,
        valid_until: st.valid_until,
        delivery_hash: st.delivery_hash,
        block: st.block.clone(),
        tax_class: st.tax_class,
        keys: st.keys.iter().map(g1_bytes).collect(),
        y_a: st.y_a.as_ref().map(g1_bytes),
        key_epoch: st.key_epoch,
        credit_copies: st.credit_copies,
    };
    let of = |y: G1Affine| TaxSecondBytes {
        y_c: g1_bytes(&y),
        ua: zether_ua(&y),
    };
    let w = kat::withdraw_wit();
    let wb = zether_pool::sigma::WithdrawWitBytes {
        v: w.v,
        w: split(&st).iter().sum(),
        label: fr_bytes(&w.label),
        ask: fr_bytes(&w.ask),
        d: fr_bytes(&w.d),
        nk: fr_bytes(&w.nk),
        rho: fr_bytes(&w.rho),
        rho2: fr_bytes(&w.rho2),
        path: w.path.map(|x| fr_bytes(&x)),
        index: w.index,
        asp_path: w.asp_path.map(|x| fr_bytes(&x)),
        asp_index: w.asp_index,
        a2: fr_bytes(&w.a2),
        rho2_free: fr_bytes(&w.rho2_free),
        ..Default::default()
    };
    let r = reference();
    let p = Payment {
        split: split(&st),
        reference: Some(&r),
        envelopes: &[],
    };
    let (pk, vk) = keys(8);
    let ask = |c: &TaxSecondBytes| prove_tax_withdraw_second_bytes(pk, 8, &sb, c, &wb, &p);
    let c = of(key(8));
    let o = ask(&c).unwrap();
    let check = |c: &TaxSecondBytes, o: &_| verify_tax_withdraw_second_bytes(vk, 8, &sb, c, o);
    assert_eq!(check(&c, &o), Ok(()));
    assert!(verify_tax_withdraw_bytes(vk, 8, &sb, &o.withdraw).is_err());
    let word = TaxSecondBytes { ua: [7; 32], ..c };
    let refused = |r| matches!(r, Err(SigmaError::Input(_)));
    for (what, c) in [
        ("the payee", of(key(0))),
        ("the tax account", of(key(1))),
        ("another's word", word),
        ("O", of(G1Affine::zero())),
    ] {
        assert!(refused(ask(&c).map(|_| ())), "{what}");
        assert!(check(&c, &o).is_err(), "{what}");
    }
    for point in [zether_pool::forged::points(&g()).off_subgroup, [0; 128]] {
        let (mut a, mut b) = (o.clone(), o.clone());
        a.c_a2 = point;
        b.a7 = point;
        assert!(refused(check(&c, &a)) && refused(check(&c, &b)));
    }
}

/// SAU-0050: C proves `N` off chain from leg 0 of the stored record, by the proof of every other copy of it.
#[test]
fn second_tax_opening() {
    let p = form(true, false);
    let (c, _) = honest(&p);
    let d = p.domain;
    let record = c.record(&p);
    let entry = |record: &[u8]| {
        SecondEntry::<Bls12381>::of_pool_credit(
            d.chain_id,
            d.chain_uid,
            d.token,
            [0x4f; 32],
            record,
            zether_ua(&key(8)),
        )
    };
    let e = entry(&record).unwrap();
    let k = ZetherKey::<Bls12381>::from_secret(X_C.into()).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(9);
    let opening = open_second_auditor(&e, V[0], &k, &mut rng).unwrap();
    assert!(verify_second_opening(&e, V[0], &opening).is_ok());
    assert!(verify_second_opening(&e, V[1], &opening).is_err());
    assert!(entry(&record[128..]).is_err(), "the twin's record");
}
