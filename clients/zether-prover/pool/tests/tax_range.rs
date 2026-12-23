// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZPX-0005, ZPX-0006: the range proofs of the taxed credit on its link, and the one merged check, over any digest and without
//! the PLONK proof (tax_memo.rs has the whole entry). UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use tax_common::*;
use zether_pool::sigma::SigmaError;
use zether_pool::tax_range::ranged::{prove, verify, Proof};
use zether_pool::tax_sigma::{Parties, TaxEq, TaxForge, TaxSkip};
use zether_prover::tax::{Amounts, Block, Check, W64};

fn parties_for(b: &Block, copies: bool) -> Parties {
    parties(b.fee_leg(), copies)
}

fn unchecked() -> TaxForge {
    TaxForge {
        unchecked: true,
        ..TaxForge::default()
    }
}

/// The legs `v` (as many as `b` has) under `b`, `w` their sum in the field.
fn build(b: &Block, v: &[Fr], seed: u64, forge: &TaxForge) -> (Parties, Proof) {
    let p = parties_for(b, true);
    let v = &v[..p.legs.len()];
    let out = prove(&p, &DIGEST, b, v, v.iter().sum(), seed, forge).unwrap();
    (p, out)
}

fn check(b: &Block, (p, out): &(Parties, Proof), skip: TaxSkip) -> Result<(), SigmaError> {
    verify(p, &DIGEST, b, out, &skip)
}

fn without(check: Check) -> TaxSkip {
    TaxSkip {
        check: Some(check),
        ..TaxSkip::default()
    }
}

const BAD: Result<(), SigmaError> = Err(SigmaError::BadTaxSigma);

/// Part 1's `tax_ranges.json` without row 4 is the pool's list, one list for both routes. The exact tax with a fee above 1 %:
/// the tax rows at 64 bits and the fee row at 128 whatever the tax words say, proven at `F = 2^45`.
#[test]
fn tax_pool_range_list() {
    let file = load("zether/tax_ranges.json");
    let rows = file["rows"].as_array().unwrap();
    assert!(rows.len() >= 20);
    for r in rows {
        let b = block(&r["words"]);
        let want: Vec<(u64, u64, Vec<String>)> = r["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["row"] != 4)
            .map(|x| {
                let on = x["on"].as_array().unwrap().iter();
                (
                    x["row"].as_u64().unwrap(),
                    x["width"].as_u64().unwrap(),
                    on.map(|k| k.as_str().unwrap().to_string()).collect(),
                )
            })
            .collect();
        let got: Vec<(u64, u64, Vec<String>)> = b
            .pool_ranges()
            .unwrap()
            .iter()
            .map(|r| {
                assert!(!r.vb);
                let on = r.v.iter().chain([&0, &r.g]);
                (
                    r.row as u64,
                    r.width as u64,
                    on.map(|k| k.to_string()).collect(),
                )
            })
            .collect();
        assert_eq!(got, want, "{}", r["id"]);
        assert_eq!(b.ranges().unwrap().len(), want.len() + 1);
    }

    let b = t1(true);
    let widths: Vec<(u8, usize)> = b
        .pool_ranges()
        .unwrap()
        .iter()
        .map(|r| (r.row, r.width))
        .collect();
    assert_eq!(
        widths,
        [(1, 64), (2, 64), (3, 64), (5, 64), (6, 64), (7, 128)]
    );
    let v = [f(1_000), f(100), f(1 << 45)];
    let x = build(&b, &v, 7, &TaxForge::default());
    assert_eq!(x.1.ranges.len(), 3 * 2_208 + 2 * 2_208 + 2_464);
    assert_eq!(check(&b, &x, TaxSkip::default()), Ok(()));
}

/// A tax of 0, no copies, no fee leg; a changed range proof, response, block word or digest is refused.
#[test]
fn tax_range_roundtrip() {
    let b = t3(false);
    let p = parties_for(&b, false);
    let v = [f(1_000), f(0)];
    let mut out = prove(&p, &DIGEST, &b, &v, f(1_000), 7, &TaxForge::default()).unwrap();
    let ok = TaxSkip::default();
    assert_eq!(verify(&p, &DIGEST, &b, &out, &ok), Ok(()));
    assert_eq!(verify(&p, &[0xd2; 32], &b, &out, &ok), BAD);
    let floor = Block {
        tax_floor: 1,
        ..b.clone()
    };
    assert_eq!(verify(&p, &DIGEST, &floor, &out, &ok), BAD);
    out.sigma.legs[1].z_g += Fr::one();
    assert_eq!(verify(&p, &DIGEST, &b, &out, &ok), BAD);
    out.sigma.legs[1].z_g -= Fr::one();
    let n = out.ranges.len();
    out.ranges[n - 1] ^= 1;
    assert_eq!(verify(&p, &DIGEST, &b, &out, &ok), BAD);
    out.ranges[n - 1] ^= 1;
    // a proof too few, one too many
    let kept = out.ranges.clone();
    out.ranges.truncate(n - 2_208);
    assert_eq!(verify(&p, &DIGEST, &b, &out, &ok), BAD);
    out.ranges = [&kept[..], &kept[..2_208]].concat();
    assert_eq!(verify(&p, &DIGEST, &b, &out, &ok), BAD);
}

/// Each equation in the merged check: a point made for its value plus 1 is refused, and the check without that equation takes
/// it. L5 the same by a sum that is not `w`.
#[test]
fn tax_merged_each_equation() {
    let b = t3(true);
    let p = parties_for(&b, true);
    let (v, w) = ([f(1_000), f(100), f(10)], f(1_110));
    let eq = |eq| TaxSkip {
        eq: Some(eq),
        ..TaxSkip::default()
    };
    for (name, j) in [
        (TaxEq::L1, 0),
        (TaxEq::L2, 0),
        (TaxEq::L3, 1),
        (TaxEq::L4, 2),
        (TaxEq::L6, 1),
    ] {
        let forge = TaxForge {
            bump: Some((name, j)),
            ..TaxForge::default()
        };
        let x = prove(&p, &DIGEST, &b, &v, w, 7, &forge).unwrap();
        assert_eq!(verify(&p, &DIGEST, &b, &x, &TaxSkip::default()), BAD);
        assert_eq!(verify(&p, &DIGEST, &b, &x, &eq(name)), Ok(()), "{name:?}");
    }
    let x = prove(&p, &DIGEST, &b, &v, w + Fr::one(), 7, &TaxForge::default()).unwrap();
    assert_eq!(verify(&p, &DIGEST, &b, &x, &TaxSkip::default()), BAD);
    assert_eq!(verify(&p, &DIGEST, &b, &x, &eq(TaxEq::L5)), Ok(()));
}

/// ZPX-0006 (2): a leg of `r − 5` beside one of `w + 5` sums to `w` mod `r`. Under words that leave the wrapped leg to its own
/// range proof, the verifier refuses it and the one that does not check that proof takes it.
#[test]
fn tax_leg_proof_excludes_wraparound() {
    let five = f(5);
    let (w, wrapped) = (f(1_000) + five, -five);
    let t2 = Block {
        tax_rate_lo: 50_000,
        ..t3(false)
    };
    for (b, v, row) in [
        (t3(false), [w, wrapped, f(0)], 2),
        (t2, [wrapped, w, f(0)], 1),
        (t3(true), [w, f(0), wrapped], 3),
    ] {
        let x = build(&b, &v, 7, &unchecked());
        assert_eq!(check(&b, &x, TaxSkip::default()), BAD, "row {row}");
        assert_eq!(check(&b, &x, without(Check::Range(row))), Ok(()));
    }
}

/// The verifier checks the word ranges itself, before a scalar: each word out of range is refused, though the proof over it
/// verifies without the check.
#[test]
fn tax_word_ranges() {
    let (big, w64) = (f(u64::MAX) + f(6), W64);
    let over = 1_000_001;
    let base = |fee_leg| t3(fee_leg);
    let small = [f(1_000), f(2_000), f(2_000)];
    let cases: [(Block, [Fr; 3], Check); 8] = [
        (
            Block {
                tax_rate_lo: over,
                ..base(false)
            },
            small,
            Check::TaxRateLo,
        ),
        (
            Block {
                tax_floor: w64,
                ..base(false)
            },
            [f(1_000), big, f(0)],
            Check::TaxFloor,
        ),
        (
            Block {
                tax_rate_hi: over,
                ..base(false)
            },
            small,
            Check::TaxRateHi,
        ),
        (
            Block {
                tax_cap: w64,
                ..base(false)
            },
            small,
            Check::TaxCap,
        ),
        (
            Block {
                min_amt: w64,
                ..base(false)
            },
            [big, f(0), f(0)],
            Check::MinAmt,
        ),
        (
            Block {
                fee_rate_lo: over,
                ..base(true)
            },
            small,
            Check::FeeRateLo,
        ),
        (
            Block {
                fee_floor: w64,
                ..base(true)
            },
            [f(1_000), f(0), big],
            Check::FeeFloor,
        ),
        (
            Block {
                fee_rate_lo: 1,
                ..base(false)
            },
            small,
            Check::FeeWords,
        ),
    ];
    for (b, v, word) in cases {
        let forge = TaxForge {
            words: Some(word),
            ..unchecked()
        };
        let x = build(&b, &v, 7, &forge);
        assert_eq!(check(&b, &x, TaxSkip::default()), BAD, "{word:?}");
        assert_eq!(check(&b, &x, without(word)), Ok(()), "{word:?}");
    }
}

/// Every row of `rule.json`: an accepting one proves and verifies; a refusing one has its name, and a proof made without the
/// witness check is refused, but for a sum of `2^64` and above over legs their own proofs admit, which the circuit's `w` and
/// `change` below `2^64` refuse and the credit cannot (ZPX-0006 (2), (3)).
#[test]
fn tax_negative_rows() {
    let file = load("tax/rule.json");
    let rows = file["rows"].as_array().unwrap().iter();
    let mut refused = 0;
    for r in rows.chain(file["width"].as_array().unwrap()) {
        let b = block(&r["words"]);
        let [n, t, fv, fee] = ["N", "T", "F", "fee"].map(|k| num(&r[k]));
        let a = Amounts { n, t, f: fv, fee };
        let answer = r["answer"].as_str().unwrap();
        let name = b.refusal(&a, None).unwrap();
        assert_eq!(name.unwrap_or("accept"), answer, "{}", r["id"]);
        let v = [n, t, fv].map(Fr::from);
        if answer == "accept" {
            let x = build(&b, &v, 7, &TaxForge::default());
            assert_eq!(check(&b, &x, TaxSkip::default()), Ok(()), "{}", r["id"]);
            continue;
        }
        let x = build(&b, &v, 7, &unchecked());
        // a leg's own proof admits below 2^65 (its floor shifted off): what is left to the circuit is the sum
        let legs = b.pool_ranges().unwrap();
        let fits = |i: usize| {
            let g = legs.iter().find(|r| r.row as usize == i + 1);
            g.is_none_or(|r| r.holds([n, t, fv][i] as i128 + r.g))
        };
        let sum_alone = answer == "AMOUNT_RANGE" && (0..3).all(fits);
        assert!(!sum_alone || n + t + fv + fee >= W64);
        let want = if sum_alone { Ok(()) } else { BAD };
        assert_eq!(check(&b, &x, TaxSkip::default()), want, "{}", r["id"]);
        refused += u32::from(want == BAD);
    }
    assert!(refused >= 10, "{refused} rows refused by the proof");
}

/// A random source that repeats: two splits of one `w` give the Bulletproofs other blinds, because their nonces are hedged
/// over the witness and the digest. The control: one witness twice gives the same.
#[test]
fn tax_repeated_source() {
    let b = t3(false);
    let blinds = |n: u64, t: u64, digest: [u8; 32]| -> Vec<Fr> {
        let p = parties_for(&b, true);
        let v = [f(n), f(t)];
        let out = prove(&p, &digest, &b, &v, f(1_100), 7, &TaxForge::default()).unwrap();
        let of_ranges = out.trace.draws.iter().filter(|d| d.link == "range proof");
        of_ranges.map(|d| d.value).collect()
    };
    let one = blinds(1_000, 100, DIGEST);
    assert_eq!(one.len(), 2 * (4 + 2 * 64));
    assert_eq!(one, blinds(1_000, 100, DIGEST));
    for other in [blinds(999, 101, DIGEST), blinds(1_000, 100, [0xd2; 32])] {
        assert!(one.iter().zip(&other).all(|(a, b)| a != b));
    }
    assert!(one.iter().all(|x| !x.is_zero()));
}
