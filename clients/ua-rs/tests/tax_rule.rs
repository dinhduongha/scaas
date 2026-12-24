// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment's rule and class mapping against `smartcontracts/vectors/tax/rule.json` (PTX-0013, PTX-0015).
//! UNAUDITED.
use scaas_ua::tax::{
    matching_classes, payment_class, pool_split, pool_ways_out, public_fee_floor, token_accepts,
    FeeLeg, StatedTax, TaxClass, TaxRefusal, TaxWords, TaxedAmounts, TokenTaxRefusal, WayOut,
};
use serde_json::Value;

fn rule() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/tax/rule.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn n<T: std::str::FromStr<Err: std::fmt::Debug>>(v: &Value) -> T {
    v.as_str().unwrap().parse().unwrap()
}
fn words(w: &Value) -> TaxWords {
    TaxWords {
        rate_lo: n(&w["taxRateLo"]),
        floor: n(&w["taxFloor"]),
        rate_hi: n(&w["taxRateHi"]),
        cap: n(&w["taxCap"]),
    }
}
/// The amounts of the row `r`, `fee` its public fee.
fn amounts(r: &Value, fee: u128) -> TaxedAmounts {
    let w = &r["words"];
    // a hidden fee without its payee is no value of `TaxedAmounts` but as a leg: two width rows give one, answered by the width
    let leg = r["F"] != "0" || w["feePayee"].as_str().unwrap() != format!("0x{}", "0".repeat(64));
    TaxedAmounts {
        net: n(&r["N"]),
        tax: n(&r["T"]),
        fee_leg: leg.then(|| FeeLeg {
            amount: n(&r["F"]),
            rate_lo: n(&w["feeRateLo"]),
            floor: n(&w["feeFloor"]),
        }),
        fee,
    }
}
/// The rule's answer to the row `r`, by name.
fn answer(r: &Value) -> &'static str {
    let w = &r["words"];
    amounts(r, n(&r["fee"]))
        .check(&words(w), n(&w["minAmt"]), None)
        .map_or_else(TaxRefusal::name, |()| "accept")
}

#[test]
fn every_row_of_the_rule_table() {
    let d = rule();
    let rows = d["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 51);
    for r in rows {
        assert_eq!(answer(r), r["answer"], "{}", r["id"]);
        let w = &r["words"];
        let floor = public_fee_floor(n(&w["feeRateLo"]), n(&w["feeFloor"]), n(&w["minAmt"]));
        assert_eq!(floor, n::<u128>(&r["publicFeeFloor"]), "{}", r["id"]);
    }
    // a changed cell is seen
    let mut r = rows[0].clone();
    r["T"] = "101".into();
    assert_ne!(answer(&r), rows[0]["answer"]);
    let width = d["width"].as_array().unwrap();
    assert_eq!(width.len(), 7);
    for r in width {
        assert_eq!(answer(r), r["answer"], "{}", r["id"]);
    }
}

#[test]
fn tax_balance_below_total() {
    let a = TaxedAmounts {
        net: 1000,
        tax: 100,
        fee_leg: None,
        fee: 1,
    };
    let w = words(&rule()["rows"][0]["words"]);
    assert_eq!(a.check(&w, 0, Some(1101)), Ok(()));
    assert_eq!(
        a.check(&w, 0, Some(1100)),
        Err(TaxRefusal::BalanceBelowTotal)
    );
    // (R) comes first, the rule after
    let over = TaxedAmounts { net: 1 << 64, ..a };
    assert_eq!(over.check(&w, 0, Some(1)), Err(TaxRefusal::AmountRange));
    let sum = TaxedAmounts {
        net: u128::MAX,
        ..a
    };
    assert_eq!(sum.check(&w, 0, None), Err(TaxRefusal::AmountRange));
    let low = TaxedAmounts { tax: 99, ..a };
    assert_eq!(
        low.check(&w, 0, Some(1)),
        Err(TaxRefusal::BalanceBelowTotal)
    );
}

#[test]
fn every_class_row_of_the_table() {
    let d = rule();
    let c = &d["classes"];
    let rows = c["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    for r in rows {
        let classes: Vec<TaxClass> = c["classes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| TaxClass {
                id: x["taxClass"].as_u64().unwrap() as u8,
                retired: r["retired"].as_array().unwrap().contains(&x["taxClass"]),
                words: words(x),
            })
            .collect();
        let call = &r["call"];
        let id = call["taxClass"].as_u64().unwrap() as u8;
        let w = words(&call["words"]);
        let want = match r["token"]["name"].as_str() {
            None => Ok(()),
            Some("ConfTaxClassUnknown") => Err(TokenTaxRefusal::ConfTaxClassUnknown(id)),
            Some("ConfTaxClassRetired") => Err(TokenTaxRefusal::ConfTaxClassRetired(id)),
            Some("TaxTermsMismatch") => Err(TokenTaxRefusal::TaxTermsMismatch),
            Some(x) => panic!("{x}"),
        };
        assert_eq!(token_accepts(&classes, id, &w), want, "{}", r["id"]);
        if let Some(b) = r["builder"].as_str() {
            let a = TaxedAmounts {
                net: n(&call["N"]),
                tax: n(&call["T"]),
                fee_leg: None,
                fee: 0,
            };
            let got = a.check(&w, 0, None);
            assert_eq!(got.map_or_else(TaxRefusal::name, |()| "accept"), b);
        }
    }
}

/// `tax_invoice_class_match`'s cases that need no build (PTX-0015).
#[test]
fn an_invoice_maps_to_the_classes_it_matches() {
    let t1 = |id, rate| TaxClass {
        id,
        retired: false,
        words: TaxWords {
            rate_lo: rate,
            floor: 0,
            rate_hi: rate,
            cap: 0,
        },
    };
    let t2 = TaxClass {
        id: 3,
        retired: false,
        words: TaxWords {
            rate_lo: 80_000,
            floor: 0,
            rate_hi: 100_000,
            cap: 0,
        },
    };
    let old = TaxClass {
        retired: true,
        ..t1(4, 50_000)
    };
    let all = [t1(1, 80_000), t1(2, 100_000), t2, old];
    let amount = |net, tax| StatedTax::Amount { net, tax };
    let ids = |s| matching_classes(&all, s);
    let class = |s, named| payment_class(&all, s, named).map(|c| c.id);

    // a rate is the exact words: the range that holds it is no match
    assert_eq!(ids(StatedTax::Rate(80_000)), [1]);
    assert_eq!(class(StatedTax::Rate(100_000), None), Ok(2));
    assert_eq!(
        class(StatedTax::Rate(90_000), None),
        Err(TaxRefusal::NoMatchingClass)
    );
    assert_eq!(
        class(StatedTax::Rate(50_000), None),
        Err(TaxRefusal::NoMatchingClass),
        "a retired class"
    );
    // an amount: inside the range, at a T1's exact tax, one beside it
    assert_eq!(class(amount(1000, 90), None), Ok(3));
    assert_eq!(ids(amount(1000, 80)), [1, 3]);
    assert_eq!(ids(amount(1000, 81)), [3]);
    assert_eq!(ids(amount(1000, 101)), [0u8; 0]);
    // two matches: nothing picks, the person names one of them
    assert_eq!(
        class(amount(1000, 80), None),
        Err(TaxRefusal::ClassRequired)
    );
    assert_eq!(class(amount(1000, 80), Some(3)), Ok(3));
    assert_eq!(class(amount(1000, 80), Some(1)), Ok(1));
    assert_eq!(
        class(amount(1000, 80), Some(2)),
        Err(TaxRefusal::NoMatchingClass),
        "live, no match"
    );
    // the order: not live, no match, a choice open
    assert_eq!(
        class(StatedTax::Rate(90_000), Some(4)),
        Err(TaxRefusal::ClassNotLive)
    );
    assert_eq!(
        class(StatedTax::Nothing, Some(9)),
        Err(TaxRefusal::ClassNotLive)
    );
    assert_eq!(
        class(StatedTax::Nothing, None),
        Err(TaxRefusal::ClassRequired)
    );
    assert_eq!(class(StatedTax::Nothing, Some(2)), Ok(2));
    let one = [t1(1, 80_000)];
    assert_eq!(
        payment_class(&one, StatedTax::Nothing, None),
        Err(TaxRefusal::ClassRequired),
        "one live class is still to be confirmed"
    );
}

/// The section `pool` (PPX-0046): a candidate of a record's `w`, the sums no `w` holds, the search of a split.
#[test]
fn every_pool_row_of_the_table() {
    let d = rule();
    let rows = d["pool"].as_array().unwrap();
    let mut seen = [0; 3];
    for r in rows {
        let (w, min) = (words(&r["words"]), n(&r["words"]["minAmt"]));
        let got = match r["kind"].as_str().unwrap() {
            "candidate" => {
                seen[0] += 1;
                amounts(r, 0).check_pool(&w, min, n(&r["w"]))
            }
            // none is representable, so any `w` is answered alike
            "sum-range" => {
                seen[1] += 1;
                amounts(r, 0).check_pool(&w, min, u64::MAX)
            }
            "split-search" => {
                seen[2] += 1;
                pool_split(&w, min, n(&r["w"])).map(|(net, tax)| {
                    let f = &r["found"];
                    assert_eq!((net, tax), (n(&f["N"]), n(&f["T"])), "{}", r["id"]);
                })
            }
            k => panic!("{k}"),
        };
        let got = got.map_or_else(TaxRefusal::name, |()| "accept");
        assert_eq!(got, r["answer"], "{}", r["id"]);
    }
    assert_eq!(seen, [10, 2, 4]);
    // the pool's sum takes no public fee
    let mut a = amounts(&rows[0], 1);
    let (w, all) = (words(&rows[0]["words"]), n(&rows[0]["w"]));
    assert_eq!(a.check_pool(&w, 0, all), Err(TaxRefusal::PoolTaxSum));
    a.fee = 0;
    assert_eq!(a.check_pool(&w, 0, all), Ok(()));
}

/// Where no split of `w` exists, the ways out that do (PPX-0021).
#[test]
fn pool_ways_out_of_a_total_without_a_split() {
    let rate = |id, r| TaxClass {
        id,
        retired: false,
        words: TaxWords {
            rate_lo: r,
            floor: 0,
            rate_hi: r,
            cap: 0,
        },
    };
    let mut classes = [rate(1, 100_000), rate(2, 50_000), rate(3, 0)];
    classes[2].retired = true;
    // 10 % skips 1,110; 5 % reaches it: 1,058 + 52
    assert_eq!(pool_split(&classes[1].words, 0, 1_110), Ok((1_058, 52)));
    let ways = |min, w, fee_b, floor| pool_ways_out(&classes, 1, min, (0, floor), w, fee_b);
    let all = vec![WayOut::HiddenFeeLeg, WayOut::Class(2), WayOut::UntaxedStepB];
    assert_eq!(ways(0, 1_110, 0, 7), all);
    // a public fee kept for step B, or a floor `w` does not reach, closes the hidden leg
    assert_eq!(ways(0, 1_110, 1, 7), all[1..]);
    assert_eq!(ways(1_000, 1_110, 0, 11), all[1..]);
    assert_eq!(ways(1_000, 1_110, 0, 10), all);
    // a `minAmt` above `w` leaves the untaxed payout alone
    assert_eq!(ways(2_000, 1_110, 0, 0), all[2..]);
}
