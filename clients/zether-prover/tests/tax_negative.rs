// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! No line of the taxed payment's rule has an accepting proof (spec 2026-12-22-zether-taxed-payment, ZTX-0011, ZTX-0015,
//! ZTX-0016): a prover that skips every check (`tax_fixtures.rs`) against the reference verifier, and against the verifier
//! without the one check a row is about, which accepts it (the positive control of each negative). Feature `test-hooks`.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_ff::Zero;
use serde_json::Value;
use tax_common::{amounts, block, load, rng, C};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{generator, Fr, G};
use zether_prover::tax::{Check, TaxStatement, W64};
use zether_prover::tax_fixtures::{
    decoder_cases, equal_key_cases, forged, fr, key, payment, rule_cases, shape_cases, shift_cases,
    sigma_cases, token_rule_pairs, wrap_cases, Case, Pair,
};
use zether_prover::tax_proof::hooks::{verify_without, Forge};
use zether_prover::tax_proof::{prove_tax, verify_tax};
use zether_prover::ZError;

/// Refused by `verify_tax`, accepted without `check`: the refusal is that check's, and nothing else of the fixture is wrong.
fn only(g: &Gens<C>, (st, pr): &Pair, check: Check, what: &str) -> ZError {
    if let Err(e) = verify_without(g, st, pr, check) {
        panic!("{what}: not accepted without {check:?}: {e}");
    }
    match verify_tax(g, st, pr) {
        Err(e) => e,
        Ok(_) => panic!("{what}: ACCEPTED"),
    }
}

fn run(g: &Gens<C>, c: &Case) {
    let (st, pr) = &c.control;
    verify_tax(g, st, pr).unwrap_or_else(|e| panic!("{}: its control: {e}", c.id));
    let e = only(g, &c.bad, c.check, &c.id);
    let want = match c.check {
        Check::Range(_) | Check::Shift(_) | Check::Sigma(_) | Check::ProofWithoutAuditor => {
            ZError::Verify(c.refusal)
        }
        _ => ZError::BadStatement(c.refusal),
    };
    assert_eq!(e, want, "{}", c.id);
}

/// Every row of `rule.json` that refuses: the honest prover by the row's name, the forged proof by the one range proof of the
/// broken line; the accepting neighbour, the nearest row of the same words, through the same forging prover verifies. The
/// class row whose words are its own class's and whose tax is another class's is one of them; the row that names another
/// class's words is the token's `TaxTermsMismatch` and is no negative of the proof.
#[test]
fn tax_negative_rows() {
    let g = Gens::<C>::wide();
    let v = load("tax/rule.json");
    let mut rows = v["rows"].as_array().unwrap().clone();
    let classes = v["classes"]["rows"].as_array().unwrap();
    let classes: Vec<_> = classes.iter().filter(|r| r["token"].is_null()).collect();
    assert_eq!(classes.len(), 3);
    for r in classes {
        let mut row = r["call"].clone();
        (row["id"], row["answer"]) = (r["id"].clone(), r["builder"].clone());
        (row["F"], row["fee"]) = ("0".into(), "0".into());
        rows.push(row);
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, r) in rows.iter().enumerate() {
        let name = r["answer"].as_str().unwrap();
        if name == "accept" {
            continue;
        }
        let (b, a, id) = (block(&r["words"]), amounts(r), r["id"].as_str().unwrap());
        let row = match name {
            "NET_BELOW_MIN" => 1,
            "TAX_BELOW_FLOOR" if b.tax_rate_lo == 0 => 2,
            "FEE_BELOW_FLOOR" if b.fee_rate_lo == 0 => 3,
            "AMOUNT_RANGE" => 4,
            "TAX_BELOW_FLOOR" => 5,
            "TAX_ABOVE_CAP" => 6,
            "FEE_BELOW_FLOOR" => 7,
            _ => panic!("{name}"),
        };
        let (auditor, seed) = (i % 2 == 0, i as u64);
        let p = payment(&b, a, auditor, 0);
        match prove_tax(&g, &key(0), &p, &mut rng(1)) {
            Err(e) => assert_eq!(e.to_string(), name, "{id}"),
            Ok(_) => panic!("{id}: built"),
        }
        let bad = forged(&g, &p, Forge::default(), seed);
        let e = only(&g, &bad, Check::Range(row), id);
        assert_eq!(e, ZError::Verify("tax: the merged check"), "{id}");
        let apart = |x: &&Value| {
            let o = amounts(x);
            [(a.n, o.n), (a.t, o.t), (a.f, o.f), (a.fee, o.fee)]
                .map(|(x, y)| x.abs_diff(y))
                .iter()
                .fold(0u128, |s, d| s.saturating_add(*d))
        };
        let same = rows
            .iter()
            .filter(|x| x["answer"] == "accept" && x["words"] == r["words"])
            .min_by_key(apart)
            .unwrap_or_else(|| panic!("{id}: no accepting neighbour"));
        // one unit away; N = 499 has its own exact tax; the class row is the tax of the other class, 20 below
        let far = apart(&same);
        assert!(
            far == 1 || (name, far) == ("NET_BELOW_MIN", 2) || far == 20,
            "{id}: {far}"
        );
        let p = payment(&b, amounts(same), auditor, 0);
        let (st, pr) = forged(&g, &p, Forge::default(), seed);
        verify_tax(&g, &st, &pr).unwrap_or_else(|e| panic!("{}: {e}", same["id"]));
        seen.insert(row);
    }
    assert_eq!(seen.len(), 7, "every range proof refuses a row: {seen:?}");
    // an amount of 2^64 has no accepting proof (the header's fee: `tax_decoder_fixtures`). Without a fee payee no statement
    // holds an F, so a row whose only wide amount is that F has none to forge (its name: `tax_rule_rows`)
    let mut wide = 0;
    for r in v["width"].as_array().unwrap() {
        let (b, a) = (block(&r["words"]), amounts(r));
        if a.n >= W64 || a.t >= W64 || (a.f >= W64 && b.fee_leg()) {
            wide += 1;
            let (st, pr) = forged(&g, &payment(&b, a, false, 0), Forge::default(), 2);
            assert!(verify_tax(&g, &st, &pr).is_err(), "{}", r["id"]);
        }
    }
    assert_eq!(wide, 5, "the width rows a statement holds");
}

/// The lines of the rule one unit outside, and the balance one short: the rows forge reads.
#[test]
fn tax_rule_fixtures() {
    let g = Gens::<C>::wide();
    let cases = rule_cases(&g, None);
    let mut checks: Vec<_> = cases.iter().map(|c| format!("{:?}", c.check)).collect();
    checks.sort();
    checks.dedup();
    assert_eq!(checks.len(), 7, "each of the seven range proofs");
    cases.iter().for_each(|c| run(&g, c));
}

/// ZTX-0015: a field-size leg whose bound difference is small. The verifier without the leg's own range proof accepts it,
/// which is why proofs 1 to 3 are in every list; no other proof refuses it.
#[test]
fn tax_wrap_rows() {
    let g = Gens::<C>::wide();
    let cases = wrap_cases(&g, None);
    assert_eq!(cases.len(), 3);
    for (c, value) in cases {
        let small = |v: Fr<C>| zether_prover::bulletproofs::in_range::<C>(&v, 128);
        assert!(
            !small(value) && !small(-value),
            "{}: no small integer",
            c.id
        );
        run(&g, &c);
        for row in (1..=7).filter(|r| Check::Range(*r) != c.check) {
            let r = verify_without(&g, &c.bad.0, &c.bad.1, Check::Range(row));
            assert!(r.is_err(), "{}: accepted without proof {row}", c.id);
        }
    }
}

/// ZTX-0011: a statement that holds the out-of-range word with a proof made over it, one per check of the decoder; its
/// control has the word at its top.
#[test]
fn tax_decoder_fixtures() {
    let g = Gens::<C>::wide();
    let cases = decoder_cases(&g, None);
    let of = |c: Check| cases.iter().filter(|x| x.check == c).count();
    for c in [
        Check::Fee,
        Check::TaxRateLo,
        Check::TaxFloor,
        Check::TaxRateHi,
        Check::TaxCap,
        Check::MinAmt,
        Check::FeeRateLo,
        Check::FeeFloor,
        Check::FeeWords,
        Check::TaxClass,
        Check::OpTag,
        Check::ProofSystemId,
        Check::Length,
    ] {
        assert!(of(c) >= 1, "{c:?}");
    }
    cases.iter().for_each(|c| run(&g, c));
}

/// ZTX-0016: each of the six pairs, refused by the byte comparison alone. What it protects: with the payee's key as the tax
/// account's, `N − T` is read from `C_out_0 − C_out_1`.
#[test]
fn tax_equal_key_fixtures() {
    let g = Gens::<C>::wide();
    let cases = equal_key_cases(&g, None);
    assert_eq!(cases.len(), 6);
    cases.iter().for_each(|c| run(&g, c));
    let c = cases.iter().find(|c| c.id == "2 = 1").unwrap();
    let st = TaxStatement::<C>::decode(&c.bad.0).unwrap();
    let d = st.legs[0].c_out - st.legs[1].c_out;
    let mut q = G::<C>::zero();
    let found = (0..2_000).find(|_| {
        q += generator::<C>();
        q == d
    });
    assert_eq!(found, Some(899), "N − T = 900 from public points");
    assert!(d == generator::<C>() * fr(900));
}

/// ZTX-0012 (review OC-1): each of the equations no changed response singles out, by a statement proven over the one wrong
/// value it ties. E7_j and E8 own a scalar each (`tax_every_part_bound`).
#[test]
fn tax_sigma_fixtures() {
    let g = Gens::<C>::wide();
    let cases = sigma_cases(&g, None);
    assert_eq!(cases.len(), 4 + 3 * 3);
    cases.iter().for_each(|c| run(&g, c));
}

/// ZTX-0013: each shift applied to the commitment its proof is checked on (`test_shiftApplied` in forge reads the same rows).
#[test]
fn tax_shift_fixtures() {
    let g = Gens::<C>::wide();
    let cases = shift_cases(&g, None);
    assert_eq!(cases.len(), 3);
    cases.iter().for_each(|c| run(&g, c));
}

/// ZTX-0016, CTR-ZTH-0037: each refusal by the points' bytes, for every leg and every pair of legs, by a statement with a
/// proof over it. What a shared `t_j` shows: `C_aud_2 − C_aud_1 = [F − T]G` in public.
#[test]
fn tax_shape_fixtures() {
    let g = Gens::<C>::wide();
    let cases = shape_cases(&g, None);
    assert_eq!(cases.len(), 3 + 5 + 6 + 12 + 3);
    cases.iter().for_each(|c| run(&g, c));
    let c = cases.iter().find(|c| c.id == "D_aud_2 = D_aud_1").unwrap();
    let st = TaxStatement::<C>::decode(&c.bad.0).unwrap();
    let d = st.legs[1].c_aud - st.legs[2].c_aud;
    assert!(
        d == generator::<C>() * fr(100 - 7),
        "T − F from public points"
    );
}

/// The token's rules are the token's: a statement that breaks one alone, with a proof over it, verifies, so no such statement
/// may stand as a verifier's negative; `token_rules` refuses it.
#[test]
fn tax_token_rules_are_not_the_verifiers() {
    let g = Gens::<C>::wide();
    let pairs = token_rule_pairs(&g);
    assert_eq!(pairs.len(), 11);
    for (id, (st, pr)) in pairs {
        verify_tax(&g, &st, &pr).unwrap_or_else(|e| panic!("{id}: the verifier refuses it: {e}"));
        let r = TaxStatement::<C>::decode(&st).and_then(|s| s.token_rules(&key(9).y));
        assert!(r.is_err(), "{id}: no token rule refuses it");
    }
}
