// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! No line of the taxed payment's rule has an accepting proof (spec 2026-12-22-zether-taxed-payment, ZTX-0011, ZTX-0015,
//! ZTX-0016): a prover that skips every check (`tax_fixtures.rs`) against the reference verifier, and against the verifier
//! without the one check a row is about, which accepts it (the positive control of each negative). Feature `test-hooks`.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_ff::Zero;
use tax_common::{amounts, block, load, rng, C};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{generator, Fr, G};
use zether_prover::tax::{Check, TaxStatement, W64};
use zether_prover::tax_fixtures::{
    decoder_cases, equal_key_cases, forged, fr, key, payment, rule_cases, wrap_cases, Case, Pair,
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
        Check::Range(_) => ZError::Verify(c.refusal),
        _ => ZError::BadStatement(c.refusal),
    };
    assert_eq!(e, want, "{}", c.id);
}

/// Every row of `rule.json` that refuses: the honest prover by the row's name, the forged proof by the one range proof of the
/// broken line; the accepting neighbour, a row of the same words, through the same forging prover verifies. (A class row
/// that names another class's words is the token's `TaxTermsMismatch` and is no negative of the proof.)
#[test]
fn tax_negative_rows() {
    let g = Gens::<C>::wide();
    let v = load("tax/rule.json");
    let rows = v["rows"].as_array().unwrap();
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
        let same = rows
            .iter()
            .find(|x| x["answer"] == "accept" && x["words"] == r["words"])
            .unwrap_or_else(|| panic!("{id}: no accepting neighbour"));
        let p = payment(&b, amounts(same), auditor, 0);
        let (st, pr) = forged(&g, &p, Forge::default(), seed);
        verify_tax(&g, &st, &pr).unwrap_or_else(|e| panic!("{}: {e}", same["id"]));
        seen.insert(row);
    }
    assert_eq!(seen.len(), 7, "every range proof refuses a row: {seen:?}");
    // an amount of 2^64 has no accepting proof (the header's fee: `tax_decoder_fixtures`)
    for r in v["width"].as_array().unwrap() {
        let (b, a) = (block(&r["words"]), amounts(r));
        if a.fee < W64 {
            let (st, pr) = forged(&g, &payment(&b, a, false, 0), Forge::default(), 2);
            assert!(verify_tax(&g, &st, &pr).is_err(), "{}", r["id"]);
        }
    }
}

/// The lines of the rule one unit outside, and the balance one short: the rows forge reads.
#[test]
fn tax_rule_fixtures() {
    let g = Gens::<C>::wide();
    let cases = rule_cases(&g);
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
    let cases = wrap_cases(&g);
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
    let cases = decoder_cases(&g);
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
    let cases = equal_key_cases(&g);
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
