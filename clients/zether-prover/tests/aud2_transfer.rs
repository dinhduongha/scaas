// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX2`, the transfer with a second auditor, and the opening of its copy (spec 2026-12-27-second-auditor, SAU-0010,
//! SAU-0011, SAU-0050; the rows of SAU-0080 for the prover side). UNAUDITED.
#![cfg(all(feature = "test-hooks", feature = "hazmat"))]

use ark_ff::{Field, Zero};
use zether_prover::abi::{self, Tok};
use zether_prover::aud2::hooks::{fold_of, forge};
use zether_prover::aud2::{
    direct_binding, max_recipients_aud2, op_tag_aud2, proof_system_id_aud2, prove_transfer_second,
    verify_transfer_second, verify_transfer_second_merged, SecondPayment, SecondTransferProof,
    SecondTransferStatement,
};
use zether_prover::aud2_fixtures::{
    as_kind_2, domain_cases, only, openings, payment, plain, rng, transfer_cases,
    transfer_controls, By, AUDITOR, SECOND,
};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{
    encode_point, encode_scalar, generator, keccak256, proof_system_id_multi, ua_of, Bls12381, Fr,
    G,
};
use zether_prover::envelope::NamedAuditor;
use zether_prover::schnorr::{
    open_chaum_pedersen, open_second_auditor, verify_opening, verify_second_opening, Entry,
    OpeningKind, SecondEntry,
};
use zether_prover::tax_fixtures::{fr, key};
use zether_prover::transcript::{hash_to_scalar, Transcript};
use zether_prover::zether::{
    derive_t, memo_len, prove_transfer_multi, verify_transfer_multi, Binding, MultiTransferProof,
    MultiTransferStatement, TransferMode, MAX_RECIPIENTS,
};
use zether_prover::ZError;

type C = Bls12381;
type Built = (SecondTransferStatement<C>, SecondTransferProof<C>);

const MODES: [TransferMode; 2] = [TransferMode::Hash, TransferMode::Bundle];

fn prove(g: &Gens<C>, p: &SecondPayment<C>, seed: u64) -> Built {
    let (st, pr, _) = prove_transfer_second(g, &key(0), p, &mut rng(seed)).unwrap();
    (st, pr)
}

fn refused(g: &Gens<C>, p: &SecondPayment<C>) -> String {
    let r = prove_transfer_second(g, &key(0), p, &mut rng(1));
    r.map(|_| ()).unwrap_err().to_string()
}

/// `M` 1, 2 and the largest, both record modes, with and without the state's copies: the lengths, the decoders, each
/// auditor's decryption, the leg's own `t_j`, the record and the memo.
#[test]
fn aud2_roundtrip() {
    let g = Gens::<C>::new();
    let base = generator::<C>();
    for mode in MODES {
        for auditor in [true, false] {
            for m in [1, 2, MAX_RECIPIENTS] {
                let values: Vec<u64> = (0..m as u64).map(|j| 100 * j).collect();
                let p = payment(mode, auditor, &values);
                let (st, pr, w) = prove_transfer_second(&g, &key(0), &p, &mut rng(7)).unwrap();
                verify_transfer_second(&g, &st, &pr).unwrap();
                verify_transfer_second_merged(&g, &st, &pr).unwrap();
                let (s, b) = (st.encode(), pr.encode());
                assert_eq!(s.len(), 576 + 128 * (7 + 5 * m));
                assert_eq!(b.len(), SecondTransferProof::<C>::wire_len(m));
                assert!(SecondTransferStatement::<C>::decode(&s).unwrap() == st);
                assert!(SecondTransferProof::<C>::decode(&b, m).unwrap() == pr);
                assert!(SecondTransferStatement::<C>::decode(&s[..s.len() - 1]).is_err());
                assert!(SecondTransferProof::<C>::decode(&b[..b.len() - 1], m).is_err());
                let h = &st.multi.header;
                for (j, (l, c)) in st.multi.legs.iter().zip(&st.c_aud2).enumerate() {
                    let v = base * fr(values[j] as u128);
                    assert!(*c - l.d_aud * key(SECOND).x == v, "C opens leg {j}");
                    let t = derive_t::<C>(&key(0).x, h, &key(0).ua(), &h.salt, j);
                    assert!(w.t[j] == t && l.d_aud == base * t, "t_{j}");
                    assert!(l.c_out - st.multi.d_out * key(10 + j as u32).x == v);
                    if auditor {
                        assert!(l.c_aud - l.d_aud * key(AUDITOR).x == v);
                    } else {
                        assert!(l.c_aud.is_zero() && pr.multi.legs[j].a_aud.is_zero());
                        assert!(!pr.multi.legs[j].a_daud.is_zero());
                    }
                }
                let r = st.record();
                assert_eq!(r.len(), 17 + 768 * m);
                assert_eq!((&r[..16], r[16]), (&h.salt[..], 2));
                let last = &r[17 + 768 * (m - 1)..];
                assert_eq!(last[640..], encode_point::<C>(&st.c_aud2[m - 1])[..]);
                assert_eq!(
                    last[256..384],
                    encode_point::<C>(&st.multi.d_out)[..],
                    "D_out third"
                );
                let hash = mode == TransferMode::Hash;
                assert_eq!(w.memo.len(), if hash { memo_len(m) } else { 0 });
            }
        }
    }
}

/// SAU-0010's bytes by hand: the statement's order, the two absorbs in the commitments' order, `c`; the ids and tags by their
/// preimages. A commitment left out of the absorb moves `c` here.
#[test]
fn aud2_statement_and_transcript_order() {
    let g = Gens::<C>::new();
    let e = |p: &G<C>| encode_point::<C>(p);
    for auditor in [true, false] {
        let (st, pr) = prove(&g, &plain(auditor), 3);
        let m = &st.multi;
        let s = st.encode();
        let id = keccak256(b"scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/aud2");
        assert_eq!(proof_system_id_aud2::<C>(), id);
        assert_eq!(
            s[..32],
            keccak256(b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE"),
            "the op tag"
        );
        assert_eq!(
            op_tag_aud2(TransferMode::Hash),
            keccak256(b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH")
        );
        assert_eq!(s[32..64], id);
        let mut want = [0x99u8; 32].to_vec();
        for p in [
            &m.y_f, &m.y_a, &st.y_c, &m.acc.c, &m.acc.d, &m.d_out, &m.c_deb,
        ] {
            want.extend(e(p));
        }
        want.extend(abi::u256(2));
        for (l, c) in m.legs.iter().zip(&st.c_aud2) {
            for p in [&l.y_t, &l.c_out, &l.c_aud, &l.d_aud, c] {
                want.extend(e(p));
            }
        }
        assert_eq!(s[512..], want);

        let p = &pr.multi;
        let mut commit = Vec::new();
        for x in [&p.v_b, &p.a_y, &p.a_d, &p.a_deb, &p.a_bal, &p.a_vb] {
            commit.extend(e(x));
        }
        for (l, a) in p.legs.iter().zip(&pr.a_aud2) {
            for x in [&l.v_v, &l.a_out, &l.a_aud, &l.a_daud, a, &l.a_vv] {
                commit.extend(e(x));
            }
        }
        assert_eq!(pr.encode()[..commit.len()], commit, "the proof starts so");
        let mut tr = Transcript::new();
        tr.absorb("statement", &s);
        tr.absorb("sigma.commit", &commit);
        let c = tr.challenge::<C>("sigma.c");
        let built = verify_transfer_second(&g, &st, &pr).unwrap();
        assert_eq!(built.states[2], tr.state(), "the state after sigma.c");
        // E6''_j under that c, with the leg's own responses
        for (j, l) in p.legs.iter().enumerate() {
            let left = generator::<C>() * l.z_v + st.y_c * l.z_t;
            assert!(left == st.c_aud2[j] * c + pr.a_aud2[j], "E6''_{j}");
        }
    }
}

/// The built form's op tag, its id, a longer statement and a fee of another name mod r: the decoder alone refuses each, by name.
#[test]
fn aud2_domain_negatives_alone() {
    let g = Gens::<C>::new();
    let cases = domain_cases(&g);
    assert_eq!(cases.len(), 8);
    for c in cases {
        assert!(c.alone, "{}: a line fails", c.id);
        let r = SecondTransferStatement::<C>::decode(&c.statement);
        assert_eq!(r.err(), Some(ZError::BadStatement(c.refusal)), "{}", c.id);
        SecondTransferProof::<C>::decode(&c.proof, 2).unwrap();
    }
}

/// SAU-0010, CTR-ZTH-0053: `ρ` is of a fork after `sigma.c` over the whole proof; the lines present take its consecutive powers,
/// E6″_j right after E6′_j, and a line that is not there leaves no gap.
#[test]
fn aud2_fold_weights() {
    let g = Gens::<C>::new();
    for auditor in [true, false] {
        let (st, pr) = prove(&g, &plain(auditor), 5);
        let (rho, weights) = fold_of(&g, &st, &pr).unwrap();
        let mut fork = Transcript::new();
        fork.absorb("statement", &st.encode());
        fork.absorb("sigma.commit", &pr.encode()[..128 * (6 + 6 * 2)]);
        fork.challenge::<C>("sigma.c");
        fork.absorb("fold.proof", &pr.encode());
        assert!(rho == fork.challenge::<C>("fold.rho"), "rho");
        let lines: Vec<&str> = weights.iter().map(|w| w.0.as_str()).collect();
        let want = if auditor {
            "E1 E2 E3_0 E6_0 E6'_0 E6''_0 E7_0 E3_1 E6_1 E6'_1 E6''_1 E7_1 E4 E5 E8"
        } else {
            "E1 E2 E3_0 E6'_0 E6''_0 E7_0 E3_1 E6'_1 E6''_1 E7_1 E4 E5 E8"
        };
        assert_eq!(lines.join(" "), want);
        let mut power = fr(1);
        for (line, w) in weights {
            assert!(w == power, "{line}: the weight, auditor {auditor}");
            power *= rho;
        }
    }
}

/// The merged check reads every range proof and the byte group no line reads, each as the check by lines does.
#[test]
fn aud2_merged_reads_the_whole_proof() {
    let g = Gens::<C>::new();
    let (st, pr) = prove(&g, &plain(false), 5);
    type Edit = fn(&mut SecondTransferProof<C>);
    let edits: [(&str, Edit); 4] = [
        ("t_hat of leg 0", |q| q.multi.legs[0].bp_v.t_hat += fr(1)),
        ("a of leg 1", |q| q.multi.legs[1].bp_v.ipa_a += fr(1)),
        ("a of b'", |q| q.multi.bp_b.ipa_a += fr(1)),
        ("z_gb", |q| q.multi.z_gb += fr(1)),
    ];
    for (what, edit) in edits {
        let mut q = pr.clone();
        edit(&mut q);
        assert!(verify_transfer_second(&g, &st, &q).is_err(), "{what}");
        let merged = verify_transfer_second_merged(&g, &st, &q);
        assert_eq!(
            merged.err(),
            Some(ZError::Verify("the merged check")),
            "{what}"
        );
    }
}

/// Rows 3, 5 and 17: each negative fails its own line, or its own refusal, and nothing else; its control lands, and C opens it.
#[test]
fn aud2_negatives_alone() {
    let g = Gens::<C>::new();
    let controls = transfer_controls(&g);
    for (st, pr) in &controls {
        verify_transfer_second(&g, st, pr).unwrap();
        let l = &st.multi.legs[0];
        let v = generator::<C>() * fr(5_000);
        assert!(st.c_aud2[0] - l.d_aud * key(SECOND).x == v);
    }
    let cases = transfer_cases(&g);
    for c in &cases {
        only(&g, c).unwrap();
        // drawn as its control is: but for another auditor's key, which the salt covers, the row differs by its change alone
        let of = &controls[usize::from(c.auditor)].0;
        if (c.statement.y_c, c.statement.multi.y_a) == (of.y_c, of.multi.y_a) {
            let salts = [&c.statement, of].map(|s| s.multi.header.salt);
            assert_eq!(
                salts[0], salts[1],
                "{}: another seed than its control's",
                c.id
            );
        }
    }
    let has = |by| cases.iter().any(|c| c.by == by && !c.auditor);
    for j in 0..2 {
        assert!(has(By::Line("E6''", j)) && has(By::Line("E6'", j)));
        assert!(has(By::OwnWeight(j)) && has(By::Line("E7", j)));
        assert!(has(By::Line("auditor off but A_aud != O", j)));
    }
    assert!(has(By::Line("E8", 0)));
    // a wrong D_aud_j without the state's copy: C reads no amount of its copy
    let c = cases
        .iter()
        .find(|c| c.by == By::Line("E6'", 0) && !c.auditor);
    let st = &c.unwrap().statement;
    let read = st.c_aud2[0] - st.multi.legs[0].d_aud * key(SECOND).x;
    assert!(read != generator::<C>() * fr(5_000));
}

/// Any byte group of a finished proof or statement moved: refused.
#[test]
fn aud2_tampered() {
    let g = Gens::<C>::new();
    let one = generator::<C>();
    let (st, pr) = prove(&g, &plain(false), 5);
    let mut q = pr.clone();
    q.a_aud2[1] += one;
    assert!(verify_transfer_second(&g, &st, &q).is_err(), "A_aud2");
    let mut q = pr.clone();
    q.multi.legs[0].z_t += fr(1);
    assert!(verify_transfer_second(&g, &st, &q).is_err(), "z_t");
    let mut q = pr.clone();
    q.a_aud2.pop();
    assert!(verify_transfer_second(&g, &st, &q).is_err(), "one short");
    let mut s = st.clone();
    s.pay_id[0] ^= 1;
    assert!(verify_transfer_second(&g, &s, &pr).is_err(), "payId");
    let mut s = st.clone();
    s.y_c = key(7).y;
    assert!(verify_transfer_second(&g, &s, &pr).is_err(), "another C");
    // the record mode flipped on a finished proof (row 16)
    let mut s = st.clone();
    s.multi.mode = TransferMode::Hash;
    s.multi.header.memo_hash = [1; 32];
    assert!(verify_transfer_second(&g, &s, &pr).is_err(), "HASH");
    let mut b = st.encode();
    b[..32].copy_from_slice(&op_tag_aud2(TransferMode::Hash));
    let s = SecondTransferStatement::<C>::decode(&b).unwrap();
    assert!(s.multi.mode == TransferMode::Hash);
    // its memo hash is 0 there, so the refusal is the statement's; the proof's own is above and the lines'
    assert!(verify_transfer_second(&g, &s, &pr).is_err());
    let failed = zether_prover::aud2::hooks::failures(&g, &s, &pr).unwrap();
    assert!(failed.contains(&("E1", 0)) && failed.contains(&("E6''", 1)));
}

/// Row 2: neither form's decoder takes the other's tag or id, whole or one word alone, and no proof length fits.
#[test]
fn aud2_id_serves_only_this_form() {
    let g = Gens::<C>::new();
    let p = plain(true);
    let (st, pr) = prove(&g, &p, 9);
    let (mst, mpr, _) = prove_transfer_multi(
        &g,
        &key(0),
        p.header.clone(),
        0,
        p.mode,
        &p.recipients,
        p.y_a,
        p.acc,
        p.balance,
        &mut rng(9),
    )
    .unwrap();
    verify_transfer_multi(&g, &mst, &mpr).unwrap();
    let set = |b: &[u8], w: usize, v: [u8; 32]| {
        let mut b = b.to_vec();
        b[32 * w..32 * w + 32].copy_from_slice(&v);
        b
    };
    let name = |r: Result<(), ZError>| r.unwrap_err();
    let (new, old) = (st.encode(), mst.encode());
    let (new_id, old_id) = (proof_system_id_aud2::<C>(), proof_system_id_multi::<C>());
    let as_new = |b: &[u8]| SecondTransferStatement::<C>::decode(b).map(|_| ());
    let as_old = |b: &[u8]| MultiTransferStatement::<C>::decode(b).map(|_| ());
    as_new(&new).unwrap();
    as_old(&old).unwrap();
    for mode in MODES {
        let tag = ZError::BadStatement("opTag");
        assert_eq!(name(as_new(&set(&new, 0, mode.op_tag()))), tag);
        assert_eq!(name(as_old(&set(&old, 0, op_tag_aud2(mode)))), tag);
    }
    let id = ZError::BadStatement("proofSystemId");
    assert_eq!(name(as_new(&set(&new, 1, old_id))), id);
    assert_eq!(name(as_old(&set(&old, 1, new_id))), id);
    // the whole statements, and with both words of the other form
    for (b, tag, i) in [
        (&old, op_tag_aud2(p.mode), new_id),
        (&old, [0; 32], [0; 32]),
    ] {
        assert!(as_new(&set(&set(b, 0, tag), 1, i)).is_err());
    }
    assert!(as_new(&old).is_err() && as_old(&new).is_err());
    assert!(as_old(&set(&set(&new, 0, p.mode.op_tag()), 1, old_id)).is_err());
    assert!(MultiTransferProof::<C>::decode(&pr.encode(), 2).is_err());
    assert!(SecondTransferProof::<C>::decode(&mpr.encode(), 2).is_err());
}

/// SAU-0003, SAU-0011, SAU-0031: what the builder refuses before it draws a salt; each beside the plain payment, which builds.
#[test]
fn aud2_builder_refusals() {
    let g = Gens::<C>::new();
    let binding = |ua, check| Binding::Unwrap(direct_binding(&NamedAuditor { ua, check }));
    let with = |a: bool, f: &dyn Fn(&mut SecondPayment<C>)| {
        let mut p = plain(a);
        f(&mut p);
        p
    };
    let direct = |b: Binding| with(true, &|p| p.header.binding = b);
    let ua = key(AUDITOR).ua();
    for p in [
        plain(true),
        plain(false),
        direct(binding(ua, 0)),
        direct(binding(ua, 2)),
        with(false, &|p| p.header.binding = Binding::Relayed([1; 32])),
        with(true, &|p| p.decoy_fee = 3),
    ] {
        let (st, pr) = prove(&g, &p, 2);
        verify_transfer_second(&g, &st, &pr).unwrap();
    }
    let word = "SCAAS-ZETHER-AUDITOR2-V1";
    let built = NamedAuditor { ua, check: 0 }.binding();
    for (p, why) in [
        (with(true, &|p| p.y_c = key(0).y), "SecondAuditorAsParty"),
        (with(true, &|p| p.y_c = key(11).y), "SecondAuditorAsParty"),
        (with(true, &|p| p.y_c = p.y_a), "Y_c = Y_a"),
        (with(false, &|p| p.y_c = G::<C>::zero()), "Y_c = O"),
        (with(true, &|p| p.y_a = key(10).y), "AuditorKeyAsParty"),
        (direct(Binding::Direct), word),
        (direct(Binding::Unwrap(built)), word),
        (direct(binding(ua, 3)), word),
        (direct(binding([0; 32], 0)), word),
        (
            with(false, &|p| p.header.binding = binding([0; 32], 1)),
            word,
        ),
        (
            with(true, &|p| {
                p.recipients.pop();
                p.decoy_fee = 1;
            }),
            "DecoyFeeOutOfRange",
        ),
        (
            payment(TransferMode::Bundle, true, &[1; MAX_RECIPIENTS + 1]),
            "recipient count",
        ),
    ] {
        let got = refused(&g, &p);
        assert!(got.contains(why), "{got} is not {why}");
    }
}

/// The cap on `M` is the chain's: at 2^24 (EIP-7825) each form's measured largest builds and one payee more is refused by
/// name; a higher cap, and none, take what the contract takes, 16 in every form; the decoder and the verifier read no cap.
#[test]
fn aud2_the_chains_cap() {
    let g = Gens::<C>::new();
    let of = |mode, a, m: usize, cap| {
        let mut p = payment(mode, a, &vec![1; m]);
        p.tx_gas_cap = cap;
        p
    };
    let over = |p: &SecondPayment<C>| match prove_transfer_second(&g, &key(0), p, &mut rng(1)) {
        Err(ZError::GasCap { m, max_m, cap, .. }) => (m, max_m, cap),
        r => panic!("not GasCap: {:?}", r.map(|_| ()).err()),
    };
    const EIP_7825: Option<u64> = Some(1 << 24);
    for (mode, a, largest) in [
        (TransferMode::Hash, true, 16),
        (TransferMode::Hash, false, 16),
        (TransferMode::Bundle, true, 13),
        (TransferMode::Bundle, false, 14),
    ] {
        assert_eq!(max_recipients_aud2(mode, a, EIP_7825), largest);
        assert_eq!(max_recipients_aud2(mode, a, Some(1 << 25)), MAX_RECIPIENTS);
        assert_eq!(max_recipients_aud2(mode, a, None), MAX_RECIPIENTS);
        assert_eq!(max_recipients_aud2(mode, a, Some(1_000_000)), 0);
        prove(&g, &of(mode, a, largest, EIP_7825), 2);
        if largest < MAX_RECIPIENTS {
            let p = of(mode, a, largest + 1, EIP_7825);
            assert_eq!(over(&p), (largest + 1, largest, 1 << 24));
        }
        for cap in [None, Some(1 << 25)] {
            let (st, pr) = prove(&g, &of(mode, a, MAX_RECIPIENTS, cap), 3);
            assert!(SecondTransferStatement::<C>::decode(&st.encode()).unwrap() == st);
            verify_transfer_second(&g, &st, &pr).unwrap();
            // one leg more, and the count alone refuses it
            let mut long = st.clone();
            long.multi.legs.push(st.multi.legs[0].clone());
            long.c_aud2.push(st.c_aud2[0]);
            assert!(SecondTransferStatement::<C>::decode(&long.encode()).is_err());
            let e = long.validate().unwrap_err().to_string();
            assert!(e.contains("recipient count"), "{e}");
        }
    }
    // 1 % of the cap stays free: a cap equal to a row does not take it
    let exact = Some(16_400_670);
    assert_eq!(max_recipients_aud2(TransferMode::Bundle, false, exact), 13);
    // the least cap whose 99 % holds that row, and one gas less
    for (cap, m) in [(16_566_333, 14), (16_566_332, 13)] {
        assert_eq!(
            max_recipients_aud2(TransferMode::Bundle, false, Some(cap)),
            m
        );
    }
    // what the build adds to a row counts: the relayer's signer and a decoy fee's legs
    let row = |more: u64| {
        let mut p = of(TransferMode::Bundle, true, 13, EIP_7825);
        p.signer_gas = more;
        p
    };
    prove(&g, &row(0), 4);
    assert_eq!(over(&row(1 << 24)), (13, 0, 1 << 24));
    assert!(refused(&g, &row(u64::MAX)).contains("overflows"));
    let mut p = of(TransferMode::Bundle, false, 14, EIP_7825);
    p.recipients[13].1 = 0;
    p.decoy_fee = 1;
    assert_eq!(over(&p), (14, 12, 1 << 24));
}

/// Row 4: in one statement every `(key, randomness point)` pair of a ciphertext is there once, and every `D_aud_j` is a point,
/// with and without the state's copies.
#[test]
fn aud2_no_key_twice_under_one_randomness() {
    let g = Gens::<C>::new();
    for auditor in [true, false] {
        let (st, _) = prove(&g, &payment(TransferMode::Hash, auditor, &[0, 0, 5, 5]), 4);
        let m = &st.multi;
        let mut seen = vec![(m.y_f, m.d_out)];
        for l in &m.legs {
            assert!(!l.d_aud.is_zero());
            seen.extend([(l.y_t, m.d_out), (st.y_c, l.d_aud)]);
            if auditor {
                seen.push((m.y_a, l.d_aud));
            }
        }
        assert_eq!(seen.len(), 1 + 4 * (2 + usize::from(auditor)));
        for i in 0..seen.len() {
            assert!(!seen[..i].contains(&seen[i]), "pair {i}");
        }
    }
}

/// Row 18: a repeated random source repeats the salt only for a byte-identical build: the record mode, `Y_c` and `payId` too.
#[test]
fn aud2_salt_hedged() {
    let g = Gens::<C>::new();
    let salt = |f: &dyn Fn(&mut SecondPayment<C>)| {
        let mut p = plain(false);
        f(&mut p);
        prove(&g, &p, 77).0.multi.header.salt
    };
    let base = salt(&|_| ());
    assert_eq!(base, salt(&|_| ()), "the source repeats");
    let others = [
        salt(&|p| p.mode = TransferMode::Hash),
        salt(&|p| p.y_c = key(7).y),
        salt(&|p| p.pay_id[31] ^= 1),
        salt(&|p| p.recipients[1].1 += 1),
    ];
    for (i, s) in others.iter().enumerate() {
        assert_ne!(*s, base, "field {i}");
        assert!(!others[..i].contains(s), "field {i}");
    }
}

/// `pre ‖ G ‖ Y_c ‖ D_aud_j ‖ C_aud2_j` of CTR-ZTH-0040 with the kind byte 4, by hand.
fn prefix(e: &SecondEntry<C>, amount: u64, kind: u8, y: &G<C>) -> Vec<u8> {
    let mut b = b"SCAAS-ZETHER-DISCLOSE-V2".to_vec();
    b.extend(abi::u256(e.chain_id));
    b.extend(e.chain_uid);
    b.extend(e.token);
    b.extend(e.entry_ref);
    b.extend(abi::u256(e.index));
    b.extend(abi::u256(amount));
    b.push(kind);
    for p in [generator::<C>(), *y, e.d_aud, e.c_aud2] {
        b.extend(encode_point::<C>(&p));
    }
    b
}

fn encode_opening(y: &G<C>, a1: &G<C>, a2: &G<C>, z: &Fr<C>) -> Vec<u8> {
    let p = |p: &G<C>| Tok::Bytes(encode_point::<C>(p));
    abi::encode(&[p(y), p(a1), p(a2), Tok::Word(encode_scalar::<C>(z))])
}

/// Row 11: C's opening holds for its amount, leg, entry, chain and word alone, under its kind alone.
#[test]
fn aud2_opening() {
    let g = Gens::<C>::new();
    for (id, e, amount, o, holds) in openings(&g) {
        assert_eq!(verify_second_opening(&e, amount, &o).is_ok(), holds, "{id}");
    }
    let c = key(SECOND);
    let (st, _) = prove(&g, &plain(true), 6);
    let e = st.second_entry(0, c.ua()).unwrap();
    assert!(st.second_entry(2, c.ua()).is_err());
    let o = open_second_auditor(&e, 5_000, &c, &mut rng(1)).unwrap();
    verify_second_opening(&e, 5_000, &o).unwrap();
    // the challenge is the one of the kind byte 4 over the points in order
    let point = |i: usize| &o[128 + 160 * i + 32..128 + 160 * i + 160];
    let mut pre = prefix(&e, 5_000, 4, &c.y);
    pre.extend(point(1));
    pre.extend(point(2));
    let ch = hash_to_scalar::<C>(&keccak256(&pre));
    let z = zether_prover::curve::decode_scalar::<C>(&o[96..128]).unwrap();
    let a1 = zether_prover::curve::decode_point::<C>(point(1)).unwrap();
    assert_eq!(point(0), encode_point::<C>(&c.y));
    assert!(generator::<C>() * z == a1 + c.y * ch);

    // the prover: another key, another amount
    let r = |k, v| open_second_auditor(&e, v, &key(k), &mut rng(1)).is_err();
    assert!(r(AUDITOR, 5_000) && r(SECOND, 5_001));
    // the encoding is one: no byte after it, no other offset
    let mut long = o.clone();
    long.extend([0; 32]);
    assert!(verify_second_opening(&e, 5_000, &long).is_err());
    let mut moved = o.clone();
    moved[31] ^= 0x20;
    assert!(verify_second_opening(&e, 5_000, &moved).is_err());

    // the kinds apart: the state's auditor's opening of the same leg, and C's under every built kind
    let (m, l) = (&st.multi, &st.multi.legs[0]);
    let built = |y_a: G<C>, c_aud: G<C>| Entry::<C> {
        chain_id: e.chain_id,
        chain_uid: e.chain_uid,
        token: e.token,
        entry_ref: e.entry_ref,
        index: 0,
        y_t: l.y_t,
        c_out: l.c_out,
        d_out: m.d_out,
        y_a,
        c_aud,
        d_aud: l.d_aud,
    };
    // C's own copy opened as kind 2, re-encoded with its key as kind 4
    let as_c = built(c.y, e.c_aud2);
    let four = as_kind_2(&st, &e, 5_000, &c);
    assert_eq!(four.len(), o.len());
    assert!(verify_second_opening(&e, 5_000, &four).is_err());
    let bytes = |i: usize| Tok::Bytes(point(i).to_vec());
    let three = abi::encode(&[
        bytes(1),
        bytes(2),
        Tok::Word(o[96..128].try_into().unwrap()),
    ]);
    for kind in [
        OpeningKind::ReceiverX,
        OpeningKind::Auditor,
        OpeningKind::SenderCp,
        OpeningKind::SecondAuditor,
    ] {
        for o in [&o, &three] {
            assert!(verify_opening(&as_c, 5_000, kind, o).is_err(), "{kind:?}");
        }
    }
    let r = open_chaum_pedersen(&as_c, 5_000, OpeningKind::SecondAuditor, &c, &mut rng(2));
    assert!(r.is_err(), "kind 4 has its own prover");
    // the state's auditor's kind still opens its leg of this payment
    let aud = built(m.y_a, l.c_aud);
    let a = key(AUDITOR);
    let o2 = open_chaum_pedersen(&aud, 5_000, OpeningKind::Auditor, &a, &mut rng(3)).unwrap();
    verify_opening(&aud, 5_000, OpeningKind::Auditor, &o2).unwrap();
}

/// Row 17: an opening of another amount whose `A1` or `A2` is chosen after a challenge that leaves that point out. It holds for
/// a verifier that does not absorb the point (shown by the equations here) and for no other.
#[test]
fn aud2_opening_commitments_absorbed() {
    let g = Gens::<C>::new();
    let c = key(SECOND);
    let (st, _, w) = prove_transfer_second(&g, &key(0), &plain(false), &mut rng(6)).unwrap();
    let e = st.second_entry(0, c.ua()).unwrap();
    let (base, v, forged) = (generator::<C>(), 5_000u64, 5_001u64);
    let n = e.c_aud2 - base * fr(forged as u128);
    let k = fr(123_456_789);
    let holds = |ch: Fr<C>, a1: G<C>, a2: G<C>, z: Fr<C>| {
        base * z == a1 + c.y * ch && e.d_aud * z == a2 + n * ch
    };
    // A2 left out: C itself picks it last
    let a1 = base * k;
    let mut pre = prefix(&e, forged, 4, &c.y);
    pre.extend(encode_point::<C>(&a1));
    let ch = hash_to_scalar::<C>(&keccak256(&pre));
    let z = k + ch * c.x;
    let a2 = e.d_aud * z - n * ch;
    assert!(holds(ch, a1, a2, z));
    let o = encode_opening(&c.y, &a1, &a2, &z);
    assert!(verify_second_opening(&e, forged, &o).is_err(), "A2");
    // A1 left out: who knows t_0 (the payer) writes N = [x']D_aud and picks A1 last
    let x = c.x + (fr(v as u128) - fr(forged as u128)) * w.t[0].inverse().unwrap();
    assert!(e.d_aud * x == n);
    let a2 = e.d_aud * k;
    let mut pre = prefix(&e, forged, 4, &c.y);
    pre.extend(encode_point::<C>(&a2));
    let ch = hash_to_scalar::<C>(&keccak256(&pre));
    let z = k + ch * x;
    let a1 = base * z - c.y * ch;
    assert!(holds(ch, a1, a2, z));
    let o = encode_opening(&c.y, &a1, &a2, &z);
    assert!(verify_second_opening(&e, forged, &o).is_err(), "A1");
}

/// The forging prover without a change is the honest one: a negative differs from its control by its edit alone.
#[test]
fn aud2_forge_is_honest_unchanged() {
    let g = Gens::<C>::new();
    let p = plain(true);
    let (st, pr) = forge(&g, &key(0), &p, |_, _| (), |_| (), &mut rng(5)).unwrap();
    let honest = prove(&g, &p, 5);
    assert!((st, pr) == honest);
    assert_eq!(ua_of::<C>(&honest.0.y_c), key(SECOND).ua());
}
