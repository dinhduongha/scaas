// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! SAU-0013, SAU-0033, SAU-0050: the hidden withdraw with a second auditor, its credit's copy, its Σ link and its statement
//! digest, encoded here from the spec's type strings and never through the crate's encoder. The circuit, its public inputs and
//! its key are the built hidden withdraw's. Proofs over an INSECURE seeded test SRS (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::sync::OnceLock;
use tax_common::{f, g, mul};
use zether_pool::forged::points;
use zether_pool::kat::{var, withdraw_wit, wstmt, SRS_SEED, W};
use zether_pool::keys::preprocess_id;
use zether_pool::plonk::{fr_bytes, g1_bytes, g1_from_bytes, ProvingKey, VerifyingKey};
use zether_pool::setup::Powers;
use zether_pool::sigma::{
    prove_withdraw, prove_withdraw_second, prove_withdraw_second_bytes,
    prove_withdraw_second_traced, second_withdraw_digest, verify_withdraw, verify_withdraw_second,
    verify_withdraw_second_bytes, verify_withdraw_second_skipping, zether_ua, CreditRule,
    CreditSigma, Domain, Forge, Link, SecondAuditor, SecondAuditorBytes, SecondCopy,
    SecondWithdrawProof, SigmaError, Skip, Trace, WithdrawStmt, WithdrawStmtBytes,
    WithdrawWitBytes, INIT_CREDIT_AUD2,
};
use zether_prover::curve::Bls12381;
use zether_prover::keys::ZetherKey;
use zether_prover::schnorr::{
    open_second_auditor, verify_second_opening, OpeningKind, SecondEntry,
};

const X_C: u64 = 0xc0c0;
const X_A: u64 = 0xa0d1;
const X_RCPT: u64 = 0x7ecf;

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn u256(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

fn reduce(x: &[u8; 32]) -> Fr {
    Fr::from_be_bytes_mod_order(x)
}

fn ge_r(x: &[u8; 32]) -> bool {
    fr_bytes(&reduce(x)) != *x
}

fn keys(id: u8) -> &'static (ProvingKey, VerifyingKey) {
    static P: OnceLock<Powers> = OnceLock::new();
    static K: [OnceLock<(ProvingKey, VerifyingKey)>; 16] = [const { OnceLock::new() }; 16];
    K[id as usize].get_or_init(|| {
        let p = P.get_or_init(|| Powers::test_insecure(16_384 + 3, 2, SRS_SEED));
        let (pk, vk, _) = preprocess_id(&p.srs().unwrap(), id).unwrap();
        (pk, vk)
    })
}

/// The second auditor whose secret is `x`, the payment under `pay_id`.
fn auditor(x: u64, pay_id: [u8; 32]) -> SecondAuditor {
    let y_c = mul(g(), f(x));
    SecondAuditor {
        y_c,
        ua: zether_ua(&y_c),
        pay_id,
    }
}

fn stmt(copy: bool) -> WithdrawStmt {
    WithdrawStmt {
        credit_copy: copy,
        delivery_hash: [0xde; 32],
        ..wstmt(500_000)
    }
}

fn prove(
    id: u8,
    s: &WithdrawStmt,
    c: &SecondAuditor,
    seed: u8,
    forge: Forge,
) -> (SecondWithdrawProof, Trace) {
    prove_withdraw_second_traced(
        &keys(id).0,
        var(id),
        s,
        c,
        withdraw_wit(),
        Some([seed; 32]),
        forge,
    )
    .unwrap()
}

fn verify(
    id: u8,
    s: &WithdrawStmt,
    c: &SecondAuditor,
    o: &SecondWithdrawProof,
) -> Result<(), SigmaError> {
    verify_withdraw_second(&keys(id).1, var(id), s, c, o)
}

fn skip(n: u8) -> Skip {
    Skip {
        eq: Some((Link::Credit, n)),
        ..Skip::default()
    }
}

/// SAU-0033 from its text: `ZetherPoolWithdrawHiddenSecondAuditorCtx` under the token's domain.
fn digest_of(id: u8, s: &WithdrawStmt, c: &SecondAuditor, o: &SecondWithdrawProof) -> [u8; 32] {
    const W_TYPE: &str = "ZetherPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)";
    let ctx_type = format!("ZetherPoolWithdrawHiddenSecondAuditorCtx(ZetherPoolWithdrawHiddenSecondAuditor w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash){W_TYPE}");
    let p = &o.withdraw.public;
    let asp = if var(id).association {
        p.asp_root
    } else {
        Fr::zero()
    };
    let w = keccak(
        &[
            keccak(W_TYPE.as_bytes()),
            s.domain.chain_uid,
            fr_bytes(&p.root),
            fr_bytes(&asp),
            fr_bytes(&p.nf),
            fr_bytes(&p.change_leaf),
            s.recipient,
            fr_bytes(&p.wmemo),
            s.relayer,
            u256(s.fee),
            u256(s.valid_until),
            c.ua,
            c.pay_id,
        ]
        .concat(),
    );
    let k = &o.withdraw.credit.as_ref().unwrap().0;
    let points = [k.c_w, k.d_w, k.c_wa, k.d_wa, k.ccp_w, o.copy.c_wa2];
    let credit = keccak(&points.iter().flat_map(g1_bytes).collect::<Vec<_>>());
    let link = o.withdraw.link.as_ref().map_or([0; 32], |l| {
        keccak(&[g1_bytes(&l.c_a), g1_bytes(&l.d_a), g1_bytes(&l.ccp)].concat())
    });
    let body = [
        keccak(ctx_type.as_bytes()),
        w,
        credit,
        s.delivery_hash,
        link,
    ];
    let mut token = [0u8; 32];
    token[12..].copy_from_slice(&s.domain.token);
    let domain = keccak(
        &[
            keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
            keccak(b"SCaaS ZetherToken"),
            keccak(b"1"),
            u256(s.domain.chain_id),
            token,
            s.domain.chain_uid,
        ]
        .concat(),
    );
    keccak(&[&[0x19u8, 1][..], &domain, &keccak(&body.concat())].concat())
}

/// The ciphertext `(c, d)` opened by the secret `x`.
fn opens(c: G1Affine, d: G1Affine, x: u64) -> G1Affine {
    (c.into_group() - d * f(x)).into_affine()
}

/// Both forms, with and without the auditor link and the state's copy: the digest of this file's own encoder, absorbed whole
/// and proved reduced, a digest `≥ r` among them; the payee, the state's auditor and C read the one amount; the stored record.
#[test]
fn second_credit_forms() {
    let w = mul(g(), f(W));
    let mut above = 0;
    for (id, copy, pay_id) in [
        (8u8, true, [0; 32]),
        (8, false, [0x5a; 32]),
        (9, true, [0x5a; 32]),
        (9, false, [0; 32]),
    ] {
        let (s, c) = (stmt(copy), auditor(X_C, pay_id));
        // the key is the built circuit's own
        assert_eq!(keys(id).1.circuit_id(), Some(id));
        let (o, t) = (0u8..)
            .map(|seed| prove(id, &s, &c, seed, Forge::default()))
            .find(|(o, _)| ge_r(&o.withdraw.digest) == copy)
            .unwrap();
        let digest = o.withdraw.digest;
        above += usize::from(ge_r(&digest));
        assert_eq!(digest, digest_of(id, &s, &c, &o), "circuit {id}: digest");
        assert_eq!(second_withdraw_digest(var(id), &s, &c, &o), Ok(digest));
        let public = &o.withdraw.public;
        assert_eq!(public.ctx, reduce(&digest), "the circuit's word is reduced");
        assert_eq!(public.inputs(var(id))[5], reduce(&digest));
        for r in &t.transcripts {
            let stmt = r.absorbs.iter().find(|a| a.0 == "stmt").unwrap();
            assert_eq!(stmt.1, digest, "{}: the whole digest", r.init);
        }
        assert_eq!(verify(id, &s, &c, &o), Ok(()));

        let (k, sig) = o.withdraw.credit.as_ref().unwrap();
        assert_eq!(opens(k.c_w, k.d_w, X_RCPT), w, "the payee");
        assert_eq!(opens(o.copy.c_wa2, k.d_wa, X_C), w, "C");
        assert_eq!(k.c_wa.is_zero(), !copy);
        assert_eq!(sig.a[3].is_zero(), !copy);
        assert!(!k.d_wa.is_zero() && !sig.a[2].is_zero());
        if copy {
            assert_eq!(opens(k.c_wa, k.d_wa, X_A), w, "the state's auditor");
            assert_ne!(k.c_wa, o.copy.c_wa2, "one randomness, two keys");
        }
        assert_ne!(k.d_w, k.d_wa, "the payee's randomness is its own");
        let record = o.record(&s.y_rcpt).unwrap();
        let points = [s.y_rcpt, k.c_w, k.d_w, k.c_wa, k.d_wa, o.copy.c_wa2];
        assert_eq!(record, points.iter().flat_map(g1_bytes).collect::<Vec<_>>());
        assert_eq!(record.len(), 768);
    }
    assert_eq!(above, 2, "digests at and above r");
}

/// SAU-0013's transcript: its init, every label in order, `Y_a` and `a4` as `O` without the state's copy, the states and `e`
/// replayed here.
#[test]
fn second_credit_transcript_sequence() {
    let order = [
        "chainUid",
        "chainid",
        "token",
        "stmt",
        "G",
        "Y_rcpt",
        "recipient",
        "Y_a",
        "keyEpoch",
        "Y_c",
        "secondAuditorUA",
        "B1",
        "B2",
        "B3",
        "cW",
        "dW",
        "cWa",
        "dWa",
        "cWa2",
        "cCpW",
        "a1",
        "a2",
        "a3",
        "a4",
        "a5",
        "a6",
    ];
    for copy in [true, false] {
        let (s, c) = (stmt(copy), auditor(X_C, [0; 32]));
        let (o, t) = prove(8, &s, &c, 1, Forge::default());
        let init = "SCAAS-ZETHER-POOL-CREDIT-AUD2-V1";
        let mut of = t.transcripts.iter().filter(|r| r.init == init);
        let r = of.next().unwrap();
        assert!(of.next().is_none());
        // the built credit's transcript is not run
        assert!(t
            .transcripts
            .iter()
            .all(|r| r.init != "SCAAS-ZETHER-POOL-CREDIT-V1"));
        let labels: Vec<&str> = r.absorbs.iter().map(|a| a.0).collect();
        assert_eq!(labels, order);
        let of = |l: &str| &r.absorbs.iter().find(|a| a.0 == l).unwrap().1;
        assert_eq!(of("Y_c")[..], g1_bytes(&c.y_c));
        assert_eq!(of("secondAuditorUA")[..], c.ua);
        assert_eq!(of("cWa2")[..], g1_bytes(&o.copy.c_wa2));
        assert_eq!(of("a6")[..], g1_bytes(&o.copy.a6));
        for l in ["Y_a", "cWa", "a4"] {
            assert_eq!(of(l).iter().all(|b| *b == 0), !copy, "{l}");
        }
        let mut st = keccak(init.as_bytes());
        for ((label, data), state) in r.absorbs.iter().zip(&r.states) {
            let mut b = [&st[..], &[0, label.len() as u8], label.as_bytes()].concat();
            b.extend((data.len() as u32).to_be_bytes());
            b.extend(data);
            st = keccak(&b);
            assert_eq!(st, *state, "{label}");
        }
    }
}

/// Every equation refuses its own false value and no other does: the proof passes with that one line dropped. Line 6 is the
/// copy for C of another amount; line 4 without the state's copy is a `dWa` of another randomness, which nothing else sees and
/// which C could not open.
#[test]
fn second_credit_each_equation() {
    let c = auditor(X_C, [0x5a; 32]);
    let other = Some(f(W + 1));
    let cases = [
        (
            1,
            true,
            Forge {
                c_w: other,
                ..Forge::default()
            },
        ),
        (
            2,
            true,
            Forge {
                d_w: other,
                ..Forge::default()
            },
        ),
        (
            3,
            true,
            Forge {
                c_wa: other,
                ..Forge::default()
            },
        ),
        (
            4,
            true,
            Forge {
                d_wa: other,
                ..Forge::default()
            },
        ),
        (
            4,
            false,
            Forge {
                d_wa: other,
                ..Forge::default()
            },
        ),
        (
            6,
            true,
            Forge {
                c_wa2: other,
                ..Forge::default()
            },
        ),
        (
            6,
            false,
            Forge {
                c_wa2: other,
                ..Forge::default()
            },
        ),
    ];
    for (n, copy, forge) in cases {
        let s = stmt(copy);
        let (o, _) = prove(8, &s, &c, 2, forge);
        let what = format!("line {n}, the state's copy {copy}");
        assert_eq!(
            verify(8, &s, &c, &o),
            Err(SigmaError::BadCreditSigma),
            "{what}"
        );
        let without = |n| verify_withdraw_second_skipping(&keys(8).1, var(8), &s, &c, &o, skip(n));
        for m in 1..=6 {
            assert_eq!(without(m).is_ok(), m == n, "{what}, without line {m}");
        }
        let d_wa = o.withdraw.credit.as_ref().unwrap().0.d_wa;
        let read = opens(o.copy.c_wa2, d_wa, X_C) == mul(g(), f(W));
        assert_eq!(read, n < 4, "{what}: C reads the amount");
    }
}

/// `a6` made after the challenge for a copy of another amount: refused, as `a6` is absorbed.
#[test]
fn second_credit_commitment_after_the_challenge() {
    let (s, c) = (stmt(true), auditor(X_C, [0; 32]));
    let forge = Forge {
        c_wa2: Some(f(W + 1)),
        ..Forge::default()
    };
    let (mut o, t) = prove(8, &s, &c, 3, forge);
    let r = t.transcripts.iter().find(|r| r.init == INIT_CREDIT_AUD2);
    let e = r.unwrap().e.unwrap();
    let z = &o.withdraw.credit.as_ref().unwrap().1;
    o.copy.a6 = (g() * z.z_w + c.y_c * z.z_t - o.copy.c_wa2 * e).into_affine();
    assert_eq!(verify(8, &s, &c, &o), Err(SigmaError::BadCreditSigma));
}

/// A pending payout verifies for its own second auditor and reference and for no other, nor for none; a built hidden
/// withdraw does not verify with a second auditor added.
#[test]
fn second_credit_binds_c_and_the_reference() {
    let (s, c) = (stmt(true), auditor(X_C, [0x5a; 32]));
    let (o, _) = prove(9, &s, &c, 4, Forge::default());
    assert_eq!(verify(9, &s, &c, &o), Ok(()));
    let mut pay_id = c;
    pay_id.pay_id[31] ^= 1;
    for (what, c) in [
        ("another second auditor", auditor(X_C + 1, c.pay_id)),
        ("another reference", pay_id),
        ("no reference", auditor(X_C, [0; 32])),
    ] {
        assert_eq!(verify(9, &s, &c, &o), Err(SigmaError::BadProof), "{what}");
        // under the changed statement's own digest the circuit's proof is what refuses it
        let mut o = o.clone();
        o.withdraw.digest = second_withdraw_digest(var(9), &s, &c, &o).unwrap();
        o.withdraw.public.ctx = reduce(&o.withdraw.digest);
        assert_eq!(
            verify(9, &s, &c, &o),
            Err(SigmaError::BadProof),
            "{what}, digest"
        );
    }
    let mut other = s;
    other.key_epoch += 1;
    assert!(verify(9, &other, &c, &o).is_err(), "another epoch");

    // stripped, and the reverse
    let vk = &keys(9).1;
    assert_eq!(
        verify_withdraw(vk, var(9), &s, &o.withdraw),
        Err(SigmaError::BadProof)
    );
    let built = prove_withdraw(&keys(9).0, var(9), &s, withdraw_wit()).unwrap();
    assert_eq!(verify_withdraw(vk, var(9), &s, &built), Ok(()));
    for own_digest in [false, true] {
        let mut x = SecondWithdrawProof {
            withdraw: built.clone(),
            copy: o.copy,
        };
        if own_digest {
            x.withdraw.digest = second_withdraw_digest(var(9), &s, &c, &x).unwrap();
            x.withdraw.public.ctx = reduce(&x.withdraw.digest);
        }
        assert_eq!(verify(9, &s, &c, &x), Err(SigmaError::BadProof));
    }
}

/// SAU-0011: the key of C is a key, its word's, and no party's, before anything is encrypted; the verifier refuses the same.
/// Without the state's copy the state's auditor may be the one named.
#[test]
fn second_credit_keys() {
    let (s, c) = (stmt(true), auditor(X_C, [0; 32]));
    let ask = |s: &WithdrawStmt, c: &SecondAuditor| {
        prove_withdraw_second(&keys(8).0, var(8), s, c, withdraw_wit()).map(|_| ())
    };
    let of = |y_c| SecondAuditor {
        y_c,
        ua: zether_ua(&y_c),
        ..c
    };
    assert_eq!(ask(&s, &c), Ok(()));
    let key = Err(SigmaError::Input("Y_c: O or off the subgroup"));
    assert_eq!(ask(&s, &of(G1Affine::zero())), key);
    let off = points(&g()).off_subgroup;
    assert!(g1_from_bytes(&off).is_err());
    let party =
        SigmaError::Input("SecondAuditorAsParty: Y_c is a party's or the state's auditor's key");
    let any = Forge {
        any_second_key: true,
        ..Forge::default()
    };
    for (what, y_c) in [
        ("the payee", s.y_rcpt),
        ("the state's auditor", s.y_a.unwrap()),
    ] {
        let c = of(y_c);
        assert_eq!(ask(&s, &c), Err(party), "{what}");
        let (o, _) = prove(8, &s, &c, 5, any);
        assert_eq!(
            verify(8, &s, &c, &o),
            Err(SigmaError::BadCreditSigma),
            "{what}"
        );
    }
    let word = SecondAuditor { ua: [7; 32], ..c };
    let not_its = Err(SigmaError::Input("secondAuditorUA: not the UA of Y_c"));
    assert_eq!(ask(&s, &word), not_its);
    let (o, _) = prove(8, &s, &word, 5, any);
    assert_eq!(verify(8, &s, &word, &o), Err(SigmaError::BadCreditSigma));

    let shared = of(s.y_a.unwrap());
    let alone = stmt(false);
    let (o, _) = prove(8, &alone, &shared, 6, Forge::default());
    assert_eq!(verify(8, &alone, &shared, &o), Ok(()));
    // a payout of a public amount has no credit to copy
    let r = prove_withdraw_second(&keys(0).0, var(0), &s, &c, withdraw_wit()).map(|_| ());
    assert!(matches!(r, Err(SigmaError::Input(_))));
}

/// The points C needs are there, and the state's copy is all there or all absent.
#[test]
fn second_credit_points() {
    let c = auditor(X_C, [0; 32]);
    // each made before the digest and the challenge with every line holding: its rule alone refuses it
    let own = Forge::default;
    let k = |k_w, k_t| Forge {
        k_w: Some(k_w),
        k_t: Some(k_t),
        ..own()
    };
    let t = |t_w| Forge {
        t_w: Some(t_w),
        ..own()
    };
    let a4 = Forge {
        a4: Some(f(1)),
        ..own()
    };
    let t_c = -f(W) * f(X_C).inverse().unwrap();
    let (credit, sigma) = (SigmaError::BadCredit, SigmaError::BadCreditSigma);
    use CreditRule::*;
    let cases = [
        ("a6 is O", true, A6Zero, sigma, k(-f(6) * f(X_C), f(6))),
        ("a6 is O", false, A6Zero, sigma, k(-f(6) * f(X_C), f(6))),
        ("a3 is O", true, A3Zero, sigma, k(f(6), f(0))),
        ("a3 is O", false, A3Zero, sigma, k(f(6), f(0))),
        (
            "a4 is O with the state's copy",
            true,
            A4Presence,
            sigma,
            k(-f(6) * f(X_A), f(6)),
        ),
        ("a4 without the state's copy", false, A4Presence, sigma, a4),
        ("dWa is O", false, DWaZero, credit, t(f(0))),
        ("cWa2 is O", true, CWa2Zero, credit, t(t_c)),
        ("cWa2 is O", false, CWa2Zero, credit, t(t_c)),
    ];
    for (what, copy, rule, want, forge) in cases {
        let s = stmt(copy);
        let (o, _) = prove(8, &s, &c, 7, forge);
        let skip = Skip {
            rule: Some(rule),
            ..Skip::default()
        };
        let without = verify_withdraw_second_skipping(&keys(8).1, var(8), &s, &c, &o, skip);
        assert_eq!(without, Ok(()), "{what}: alone");
        assert_eq!(verify(8, &s, &c, &o), Err(want), "{what}");
    }
    // responses, of no transcript
    type Edit = fn(&mut CreditSigma);
    let edits: [(&str, bool, Edit); 2] = [
        ("zT is 0", false, |s| s.z_t = Fr::zero()),
        ("zW changed", true, |s| s.z_w += f(1)),
    ];
    for (what, copy, edit) in edits {
        let s = stmt(copy);
        let (mut o, _) = prove(8, &s, &c, 7, own());
        edit(&mut o.withdraw.credit.as_mut().unwrap().1);
        assert_eq!(verify(8, &s, &c, &o), Err(sigma), "{what}");
    }
    let s = stmt(false);
    // the statement says whether the state's copy is there
    let (o, _) = prove(8, &s, &c, 7, Forge::default());
    let asked = WithdrawStmt {
        credit_copy: true,
        ..s
    };
    assert_eq!(verify(8, &asked, &c, &o), Err(SigmaError::AuditorCopy));
    // a copy under the auditor key O is a commitment to nothing
    let mut o_key = stmt(true);
    let (o, _) = prove(8, &o_key, &c, 7, Forge::default());
    o_key.y_a = Some(G1Affine::zero());
    assert_eq!(verify(8, &o_key, &c, &o), Err(SigmaError::BadCreditSigma));
}

/// ZAP-0068: over two calls of circuit 9 under seeds of their own no draw is one value, the opening PoKs' nonces are not the
/// links', and the product entry draws a seed of its own per call.
#[test]
fn second_credit_draws() {
    let (s, c) = (stmt(true), auditor(X_C, [0x5a; 32]));
    let pk = &keys(9).0;
    let mut by_value = HashMap::<[u8; 32], Vec<String>>::new();
    for _ in 0..2 {
        let (o, t) = prove_withdraw_second_traced(
            pk,
            var(9),
            &s,
            &c,
            withdraw_wit(),
            None,
            Forge::default(),
        )
        .unwrap();
        let (credit, link) = (o.withdraw.credit.unwrap().1, o.withdraw.link.unwrap());
        assert_ne!(credit.pok.a, credit.a[4], "a nonce repeated: credit");
        assert_ne!(link.pok.a, link.a3, "a nonce repeated: auditor");
        for d in t.draws {
            let name = format!("{} role {} {}", d.link, d.role, d.coord);
            by_value.entry(fr_bytes(&d.value)).or_default().push(name);
        }
    }
    let repeats: Vec<_> = by_value.values().filter(|v| v.len() > 1).collect();
    assert!(repeats.is_empty(), "a nonce repeated: {repeats:?}");

    let call = || {
        let o = prove_withdraw_second(pk, var(9), &s, &c, withdraw_wit()).unwrap();
        let (credit, sigma) = o.withdraw.credit.unwrap();
        [credit.d_w, credit.d_wa, sigma.a[0], sigma.a[2], o.copy.a6]
    };
    let (one, two) = (call(), call());
    for i in 0..one.len() {
        assert_ne!(one[i], two[i], "two calls, one draw: point {i}");
    }
}

/// The product prover takes no payee's UA that is not `Y_rcpt`'s: a note paid to a key no one named.
#[test]
fn second_credit_recipient() {
    let c = auditor(X_C, [0; 32]);
    for copy in [true, false] {
        let s = WithdrawStmt {
            recipient: zether_ua(&mul(g(), f(X_RCPT + 1))),
            ..stmt(copy)
        };
        let r = prove_withdraw_second(&keys(8).0, var(8), &s, &c, withdraw_wit());
        let want = SigmaError::Input("recipient: not the UA of Y_rcpt");
        assert_eq!(r.map(|_| ()), Err(want), "another payee's UA proved");
    }
}

/// The bytes entries over the same statement; an encoding out of its form is `Input`.
#[test]
fn second_credit_bytes() {
    let s = stmt(false);
    let c = auditor(X_C, [0x5a; 32]);
    let sb = WithdrawStmtBytes {
        domain: s.domain,
        pool_id: fr_bytes(&s.pool_id),
        leg: s.leg,
        recipient: s.recipient,
        relayer: s.relayer,
        fee: s.fee,
        valid_until: s.valid_until,
        delivery_hash: s.delivery_hash,
        y_rcpt: Some(g1_bytes(&s.y_rcpt)),
        y_a: s.y_a.as_ref().map(g1_bytes),
        key_epoch: s.key_epoch,
        credit_copy: s.credit_copy,
    };
    let cb = SecondAuditorBytes {
        y_c: g1_bytes(&c.y_c),
        ua: c.ua,
        pay_id: c.pay_id,
    };
    let w = withdraw_wit();
    let wb = WithdrawWitBytes {
        v: w.v,
        w: w.w,
        label: fr_bytes(&w.label),
        ask: fr_bytes(&w.ask),
        d: fr_bytes(&w.d),
        nk: fr_bytes(&w.nk),
        rho: fr_bytes(&w.rho),
        rho2: fr_bytes(&w.rho2),
        path: w
            .path
            .iter()
            .map(fr_bytes)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        index: w.index,
        asp_path: w
            .asp_path
            .iter()
            .map(fr_bytes)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        asp_index: w.asp_index,
        a2: fr_bytes(&w.a2),
        rho2_free: fr_bytes(&w.rho2_free),
        ..WithdrawWitBytes::default()
    };
    let (pk, vk) = keys(8);
    let o = prove_withdraw_second_bytes(pk, 8, &sb, &cb, &wb).unwrap();
    let check = |c: &SecondAuditorBytes, o: &_| verify_withdraw_second_bytes(vk, 8, &sb, c, o);
    assert_eq!(check(&cb, &o), Ok(()));
    let off = points(&g()).off_subgroup;
    for point in [off, [0; 128]] {
        let mut bad = o.clone();
        bad.c_wa2 = point;
        assert!(matches!(check(&cb, &bad), Err(SigmaError::Input(_))));
        let mut bad = o.clone();
        bad.a6 = point;
        assert!(matches!(check(&cb, &bad), Err(SigmaError::Input(_))));
        let bad = SecondAuditorBytes { y_c: point, ..cb };
        assert!(matches!(check(&bad, &o), Err(SigmaError::Input(_))));
        let r = prove_withdraw_second_bytes(pk, 8, &sb, &bad, &wb).map(|_| ());
        assert!(matches!(r, Err(SigmaError::Input(_))));
    }
}

/// SAU-0050: C proves the amount of its copy off chain, from the credit's record and the record's word; no other amount,
/// nullifier, word or key; the opening of another kind is not one of this kind.
#[test]
fn second_credit_opening() {
    let (s, c) = (stmt(false), auditor(X_C, [0; 32]));
    let (o, _) = prove(8, &s, &c, 8, Forge::default());
    let nf = fr_bytes(&o.withdraw.public.nf);
    let record = o.record(&s.y_rcpt).unwrap();
    let Domain {
        chain_uid,
        chain_id,
        token,
    } = s.domain;
    let entry = |nf, ua| {
        SecondEntry::<Bls12381>::of_pool_credit(chain_id, chain_uid, token, nf, &record, ua)
            .unwrap()
    };
    let e = entry(nf, c.ua);
    let key = |x: u64| ZetherKey::<Bls12381>::from_secret(x.into()).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(9);
    let opening = open_second_auditor(&e, W, &key(X_C), &mut rng).unwrap();
    let holds = |e: &_, w, o: &[u8]| verify_second_opening(e, w, o).is_ok();
    assert!(holds(&e, W, &opening));
    assert!(!holds(&e, W + 1, &opening), "another amount");
    let mut other = nf;
    other[31] ^= 1;
    assert!(
        !holds(&entry(other, c.ua), W, &opening),
        "another nullifier"
    );
    let shared = zether_ua(&s.y_a.unwrap());
    assert!(!holds(&entry(nf, shared), W, &opening), "another word");
    assert!(open_second_auditor(&e, W + 1, &key(X_C), &mut rng).is_err());
    assert!(open_second_auditor(&e, W, &key(X_A), &mut rng).is_err());
    let short = SecondEntry::<Bls12381>::of_pool_credit(
        chain_id,
        chain_uid,
        token,
        nf,
        &record[..640],
        c.ua,
    );
    assert!(short.is_err(), "the built record holds no copy for C");
    assert_eq!(OpeningKind::SecondAuditor as u8, 4);
}

/// The proofs of this file are made under the built circuits' keys: their digests are `keys.json`'s. A built withdraw keeps its
/// transcript and does not take the new entry.
#[test]
fn second_credit_moves_no_built_key() {
    let rows = tax_common::load("zether-pool/keys.json");
    for id in [8u8, 9] {
        let row = (rows["rows"].as_array().unwrap().iter()).find(|r| r["circuitId"] == id);
        let digest = tax_common::hx(&row.unwrap()["digest"]);
        assert_eq!(keys(id).1.digest().unwrap()[..], digest, "circuit {id}");
    }
    let s = stmt(true);
    let o = prove_withdraw(&keys(8).0, var(8), &s, withdraw_wit()).unwrap();
    assert_eq!(verify_withdraw(&keys(8).1, var(8), &s, &o), Ok(()));
    let copy = SecondCopy {
        c_wa2: g(),
        a6: g(),
    };
    let x = SecondWithdrawProof { withdraw: o, copy };
    let c = auditor(X_C, [0; 32]);
    assert_eq!(verify(8, &s, &c, &x), Err(SigmaError::BadProof));
}
