// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX2`, the taxed payment with a second auditor (spec 2026-12-27-second-auditor, SAU-0011, SAU-0012; the rows of
//! SAU-0080 for the prover side). UNAUDITED.
#![cfg(all(feature = "test-hooks", feature = "hazmat"))]

use ark_ff::Zero;
use rand_core::{CryptoRng, RngCore};
use zether_prover::aud2::direct_binding;
use zether_prover::aud2_fixtures::{rng, tax_negatives, tax_payment, AUDITOR, SECOND};
use zether_prover::aud2_tax::{
    op_tag_tax_aud2, proof_system_id_tax_aud2, prove_tax_second, verify_tax_second,
    SecondTaxPayment, SecondTaxProof, SecondTaxStatement,
};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{encode_point, generator, keccak256, Bls12381, G};
use zether_prover::envelope::NamedAuditor;
use zether_prover::schnorr::{open_second_auditor, verify_second_opening};
use zether_prover::tax::{op_tag_tax, proof_system_id_tax, Amounts, Block, Check, TaxStatement};
use zether_prover::tax_fixtures::{acc_of, fr, key, terms, Case};
use zether_prover::tax_proof::hooks::{fold_of, salt_of_second, verify_form_without};
use zether_prover::tax_proof::{prove_tax, verify_tax};
use zether_prover::transcript::Transcript;
use zether_prover::zether::{derive_t, Binding};
use zether_prover::ZError;

type C = Bls12381;

fn block(fee_leg: bool) -> Block {
    terms([80_000, 7, 100_000, 0], 1, fee_leg.then_some([10_000, 0]))
}

fn amounts(fee_leg: bool) -> Amounts {
    Amounts {
        n: 100_000,
        t: 8_500,
        f: if fee_leg { 1_000 } else { 0 },
        fee: 0,
    }
}

fn pay(fee_leg: bool, auditor: bool) -> SecondTaxPayment<C> {
    let mut b = block(fee_leg);
    b.tax_cap = 10;
    tax_payment(&b, amounts(fee_leg), auditor)
}

fn prove(g: &Gens<C>, p: &SecondTaxPayment<C>, seed: u64) -> (Vec<u8>, Vec<u8>) {
    let t = prove_tax_second(g, &key(0), p, &mut rng(seed)).unwrap();
    (t.statement.encode(), t.proof.encode())
}

/// Both leg counts, with and without the state's copies: the lengths, the decoders, each auditor's decryption, the record.
#[test]
fn aud2_tax_roundtrip() {
    let g = Gens::<C>::wide();
    let base = generator::<C>();
    for fee_leg in [false, true] {
        for auditor in [true, false] {
            let p = pay(fee_leg, auditor);
            let m = 2 + usize::from(fee_leg);
            let t = prove_tax_second(&g, &key(0), &p, &mut rng(7)).unwrap();
            let (s, b) = (t.statement.encode(), t.proof.encode());
            verify_tax_second(&g, &s, &b).unwrap();
            assert_eq!(s.len(), if fee_leg { 3_488 } else { 2_976 });
            assert_eq!(s.len(), SecondTaxStatement::<C>::len_for(fee_leg));
            assert!(SecondTaxStatement::<C>::decode(&s).unwrap() == t.statement);
            let ranges = p.tax.block.ranges().unwrap();
            assert_eq!(b.len(), SecondTaxProof::<C>::wire_len(&ranges));
            assert!(SecondTaxProof::<C>::decode(&b, &ranges).unwrap() == t.proof);
            t.statement.token_rules(&p.tax.token_auditor).unwrap();

            let st = &t.statement.tax;
            let (h, l) = (&st.header, &st.legs[0]);
            let n = base * fr(100_000);
            assert!(
                t.statement.c_aud2 - l.d_aud * key(SECOND).x == n,
                "C reads N"
            );
            let own = derive_t::<C>(&key(0).x, h, &key(0).ua(), &h.salt, 0);
            assert!(l.d_aud == base * own && t.witness.t[0] == own, "t_0");
            for (j, l) in st.legs.iter().enumerate() {
                let a = &t.proof.tax.multi.legs[j];
                if auditor {
                    let v = base * t.witness.v[j];
                    assert!(l.c_aud - l.d_aud * key(AUDITOR).x == v);
                    continue;
                }
                assert!(l.c_aud.is_zero() && a.a_aud.is_zero());
                // leg 0's randomness point is C's copy's; legs 1 and 2 have no copy at all
                assert_eq!(l.d_aud.is_zero(), j > 0);
                assert_eq!(a.a_daud.is_zero() && a.z_t.is_zero(), j > 0);
            }
            let r = t.statement.record();
            assert_eq!(r.len(), 17 + 768 + 640 * (m - 1));
            assert_eq!(r[16], 3);
            assert_eq!(
                r[17 + 640..17 + 768],
                encode_point::<C>(&t.statement.c_aud2)[..]
            );
            let built = st.record();
            assert_eq!(r[..16], built[..16]);
            assert_eq!(r[17..17 + 640], built[16..16 + 640]);
            assert_eq!(r[17 + 768..], built[16 + 640..]);

            // C's opening of the payee's leg
            let e = t.statement.second_entry(key(SECOND).ua()).unwrap();
            let o = open_second_auditor(&e, 100_000, &key(SECOND), &mut rng(8)).unwrap();
            verify_second_opening(&e, 100_000, &o).unwrap();
            assert!(verify_second_opening(&e, 100_001, &o).is_err());
        }
    }
}

/// The two points' places in the statement, `A_aud2_0`'s in the proof and in the absorb, `c`, and the ids by their preimages.
#[test]
fn aud2_tax_statement_and_transcript_order() {
    let g = Gens::<C>::wide();
    for auditor in [true, false] {
        let p = pay(true, auditor);
        let t = prove_tax_second(&g, &key(0), &p, &mut rng(3)).unwrap();
        let (s, b) = (t.statement.encode(), t.proof.encode());
        let st = &t.statement;
        let id = keccak256(b"scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/tax/aud2");
        assert_eq!(proof_system_id_tax_aud2::<C>(), id);
        assert_eq!(
            op_tag_tax_aud2(),
            keccak256(b"SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1/HASH")
        );
        // the built statement with the two words changed and the two points taken out
        let point = |i: usize| s[928 + 128 * i..928 + 128 * (i + 1)].to_vec();
        assert_eq!(point(2), encode_point::<C>(&st.y_c));
        assert_eq!(point(11), encode_point::<C>(&st.c_aud2));
        let mut without = st.tax.encode();
        without[..32].copy_from_slice(&op_tag_tax_aud2());
        without[32..64].copy_from_slice(&id);
        let cut = [
            &s[..928 + 256],
            &s[928 + 384..928 + 11 * 128],
            &s[928 + 12 * 128..],
        ]
        .concat();
        assert_eq!(cut, without);

        let multi = &t.proof.tax.multi;
        let e = |p: &G<C>| encode_point::<C>(p);
        let mut commit = Vec::new();
        for x in [
            &multi.v_b,
            &multi.a_y,
            &multi.a_d,
            &multi.a_deb,
            &multi.a_bal,
            &multi.a_vb,
        ] {
            commit.extend(e(x));
        }
        for (j, l) in multi.legs.iter().enumerate() {
            for x in [&l.v_v, &l.a_out, &l.a_aud, &l.a_daud] {
                commit.extend(e(x));
            }
            if j == 0 {
                commit.extend(e(&t.proof.a_aud2));
            }
            commit.extend(e(&l.a_vv));
        }
        assert_eq!(b[..commit.len()], commit);
        let mut tr = Transcript::new();
        tr.absorb("statement", &s);
        tr.absorb("sigma.commit", &commit);
        let c = tr.challenge::<C>("sigma.c");
        assert_eq!(verify_tax_second(&g, &s, &b).unwrap().states[2], tr.state());
        let l = &multi.legs[0];
        let left = generator::<C>() * l.z_v + st.y_c * l.z_t;
        assert!(left == st.c_aud2 * c + t.proof.a_aud2, "E6''_0");
    }
}

/// SAU-0010, SAU-0012: the lines present take consecutive powers of the fold's `ρ`, `E6″_0` right after `E6′_0`, and a line
/// that is not there leaves no gap.
#[test]
fn aud2_tax_fold_weights() {
    let g = Gens::<C>::wide();
    for auditor in [true, false] {
        let (s, b) = prove(&g, &pay(false, auditor), 5);
        let (rho, weights) = fold_of(&g, &s, &b, true).unwrap();
        let lines: Vec<&str> = weights.iter().map(|w| w.0.as_str()).collect();
        let want = if auditor {
            "E1 E2 E3_0 E6_0 E6'_0 E6''_0 E7_0 E3_1 E6_1 E6'_1 E7_1 E4 E5 E8"
        } else {
            "E1 E2 E3_0 E6'_0 E6''_0 E7_0 E3_1 E7_1 E4 E5 E8"
        };
        assert_eq!(lines.join(" "), want);
        let mut power = fr(1);
        for (line, w) in weights {
            assert!(w == power, "{line}: the weight, auditor {auditor}");
            power *= rho;
        }
    }
}

/// Every negative of the built form in this one, and this one's own: refused by its check and accepted without it.
#[test]
fn aud2_tax_negatives_alone() {
    let g = Gens::<C>::wide();
    // what the vector file holds is what is checked here, the built form's sections among it
    let sections = tax_negatives(&g);
    let names: Vec<_> = sections.iter().map(|s| s.0).collect();
    let built = [
        "decoder",
        "rule",
        "equalKeys",
        "sigma",
        "shape",
        "shift",
        "wrap",
    ];
    for name in ["second", "domain"].iter().chain(&built) {
        assert!(names.contains(name), "no section {name}");
    }
    for (name, cases, values) in &sections {
        assert!(!cases.is_empty(), "{name}: empty");
        let want = if *name == "wrap" { cases.len() } else { 0 };
        assert_eq!(values.len(), want, "{name}: values");
    }
    let cases: Vec<Case> = sections.into_iter().flat_map(|s| s.1).collect();
    let mut seen = std::collections::HashSet::new();
    for c in &cases {
        if seen.insert(c.control.1.clone()) {
            let r = verify_tax_second(&g, &c.control.0, &c.control.1);
            r.unwrap_or_else(|e| panic!("{}: its control: {e}", c.id));
        }
        verify_form_without(&g, &c.bad.0, &c.bad.1, true, c.check)
            .unwrap_or_else(|e| panic!("{}: not alone: {e}", c.id));
        let e = verify_tax_second(&g, &c.bad.0, &c.bad.1);
        let merged = matches!(
            c.check,
            Check::Range(_)
                | Check::Shift(_)
                | Check::Sigma(_)
                | Check::SecondWeight
                | Check::ProofWithoutAuditor
        );
        let want = if merged {
            ZError::Verify(c.refusal)
        } else {
            ZError::BadStatement(c.refusal)
        };
        assert_eq!(e.err(), Some(want), "{}", c.id);
    }
}

/// Row 2: the built verifier and this one take only their own id, op tag and length.
#[test]
fn aud2_tax_id_serves_only_this_form() {
    let g = Gens::<C>::wide();
    let p = pay(false, true);
    let (s, b) = prove(&g, &p, 9);
    let t = prove_tax(&g, &key(0), &p.tax, &mut rng(9)).unwrap();
    let (bs, bb) = (t.statement.encode(), t.proof.encode());
    verify_tax_second(&g, &s, &b).unwrap();
    verify_tax(&g, &bs, &bb).unwrap();
    assert!(verify_tax(&g, &s, &b).is_err());
    assert!(verify_tax_second(&g, &bs, &bb).is_err());
    let set = |b: &[u8], w: usize, v: [u8; 32]| {
        let mut b = b.to_vec();
        b[32 * w..32 * w + 32].copy_from_slice(&v);
        b
    };
    let bad = |what| Some(ZError::BadStatement(what));
    let new = |b: &[u8]| SecondTaxStatement::<C>::decode(b).err();
    let old = |b: &[u8]| TaxStatement::<C>::decode(b).err();
    assert_eq!(new(&set(&s, 0, op_tag_tax())), bad("opTag"));
    assert_eq!(
        new(&set(&s, 1, proof_system_id_tax::<C>())),
        bad("proofSystemId")
    );
    assert_eq!(old(&set(&bs, 0, op_tag_tax_aud2())), bad("opTag"));
    assert_eq!(
        old(&set(&bs, 1, proof_system_id_tax_aud2::<C>())),
        bad("proofSystemId")
    );
    // both words of the other form: the length
    let as_new = set(
        &set(&bs, 0, op_tag_tax_aud2()),
        1,
        proof_system_id_tax_aud2::<C>(),
    );
    assert_eq!(new(&as_new), bad("tax statement length"));
}

/// What the builder refuses before it draws a salt, each beside a payment that builds.
#[test]
fn aud2_tax_builder_refusals() {
    let g = Gens::<C>::wide();
    let refused = |p: &SecondTaxPayment<C>| {
        let r = prove_tax_second(&g, &key(0), p, &mut rng(1));
        r.map(|_| ()).unwrap_err().to_string()
    };
    let word = |ua, check| Binding::Unwrap(direct_binding(&NamedAuditor { ua, check }));
    let ua = key(AUDITOR).ua();
    let with = |a: bool, f: &dyn Fn(&mut SecondTaxPayment<C>)| {
        let mut p = pay(true, a);
        f(&mut p);
        p
    };
    prove(&g, &with(true, &|p| p.tax.header.binding = word(ua, 1)), 1);
    // C may be an auditor of the token's when the state's copy is left out (SAU-0006)
    prove(
        &g,
        &with(false, &|p| {
            p.tax.token_auditor = key(AUDITOR).y;
            p.y_c = key(AUDITOR).y;
        }),
        1,
    );
    let built = NamedAuditor { ua, check: 0 }.binding();
    for (p, why) in [
        (with(true, &|p| p.y_c = key(0).y), "SecondAuditorAsParty"),
        (with(true, &|p| p.y_c = key(1).y), "SecondAuditorAsParty"),
        (with(false, &|p| p.y_c = key(2).y), "SecondAuditorAsParty"),
        (with(true, &|p| p.y_c = key(3).y), "SecondAuditorAsParty"),
        (with(true, &|p| p.y_c = key(AUDITOR).y), "Y_c = Y_a"),
        (with(false, &|p| p.y_c = G::<C>::zero()), "Y_c = O"),
        (
            with(false, &|p| p.tax.header.binding = Binding::Direct),
            "header",
        ),
        (
            with(true, &|p| p.tax.header.binding = Binding::Unwrap(built)),
            "header",
        ),
        (
            with(true, &|p| p.tax.header.binding = word([0; 32], 0)),
            "header",
        ),
        (with(false, &|p| p.tax.tax.1 = 1), "TAX_BELOW_FLOOR"),
    ] {
        let got = refused(&p);
        assert!(got.contains(why), "{got} is not {why}");
    }
}

/// A random source that fails: whatever is refused by name under it was refused before a byte was asked for.
struct NoRng;
impl RngCore for NoRng {
    fn next_u32(&mut self) -> u32 {
        panic!("next_u32")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("next_u64")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("fill_bytes")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START);
        Err(code.unwrap().into())
    }
}
impl CryptoRng for NoRng {}

/// ZTX-0030's order in this form: the witness's refusals and `Y_c`'s come before the salt.
#[test]
fn aud2_tax_refused_before_the_salt() {
    let g = Gens::<C>::wide();
    type Edit = fn(&mut SecondTaxPayment<C>);
    let edits: [(&str, Edit); 5] = [
        ("TAX_BELOW_FLOOR", |p| p.tax.tax.1 = 1),
        ("BALANCE_BELOW_TOTAL", |p| {
            p.tax.balance = 1;
            p.tax.acc = acc_of(fr(1));
        }),
        ("balance does not decrypt from acc", |p| p.tax.balance += 1),
        ("SecondAuditorAsParty", |p| p.y_c = key(1).y),
        ("Y_c = O", |p| p.y_c = G::<C>::zero()),
    ];
    for auditor in [true, false] {
        for (why, edit) in edits {
            let mut p = pay(true, auditor);
            edit(&mut p);
            let r = prove_tax_second(&g, &key(0), &p, &mut NoRng);
            let got = r.map(|_| ()).unwrap_err().to_string();
            assert!(got.contains(why), "{got} is not {why}");
        }
        let r = prove_tax_second(&g, &key(0), &pay(true, auditor), &mut NoRng);
        assert_eq!(r.map(|_| ()), Err(ZError::Rng), "a good payment draws");
    }
}

/// Row 18: `Y_c`, the amounts and the form's op tag are in the salt's context.
#[test]
fn aud2_tax_salt_hedged() {
    let g = Gens::<C>::wide();
    let salt = |y_c, t| {
        let mut p = pay(false, true);
        // the balance and its encryption stay, so the amount alone moves
        (p.y_c, p.tax.tax.1) = (y_c, t);
        let t = prove_tax_second(&g, &key(0), &p, &mut rng(77)).unwrap();
        t.statement.tax.header.salt
    };
    let c = key(SECOND).y;
    let base = salt(c, 8_500);
    assert_eq!(base, salt(c, 8_500), "the source repeats");
    assert_ne!(base, salt(key(7).y, 8_500));
    assert_ne!(base, salt(c, 8_501), "T is not in the salt");
    let p = pay(false, true).tax;
    let t = prove_tax(&g, &key(0), &p, &mut rng(77)).unwrap();
    assert_ne!(base, t.statement.header.salt, "the built form's");
    // `Y_c` moves the salt too, so the tag shows only with it fixed
    let of = |tag: &[u8]| salt_of_second(&key(0), &p, &c, tag, &mut rng(77)).unwrap();
    assert_eq!(base, of(&op_tag_tax_aud2()), "the op tag first");
    assert_ne!(base, of(&[]));
}
