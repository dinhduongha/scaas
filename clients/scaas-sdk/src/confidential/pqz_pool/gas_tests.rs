// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Task 18: the pool's rows by variant, over the reference table the generator writes. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::*;
use crate::op::gas::{reference_file, NATIVE_EVM, REFERENCE};

fn table() -> GasTable {
    GasTable::parse_own(reference_file()).unwrap()
}

fn on<T>(tables: &[GasTable], f: impl FnOnce(&Tables) -> T) -> T {
    let (rows, opt_in) = (GasRows::default(), [REFERENCE.to_owned()]);
    f(&Tables {
        rows: &rows,
        opt_in: &opt_in,
        tables,
        registry: None,
        precompiled: &[0x0131],
    })
}

fn pin(key: &str) -> u64 {
    let f = include_str!("../../../../../smartcontracts/evm/test/vectors/sdk_gas/PqzToken.json");
    let v: serde_json::Value = serde_json::from_str(f).unwrap();
    v[format!("pqz_pool_{key}")].as_u64().unwrap()
}

const AUDITED: Modes = Modes {
    association: false,
    creator: true,
    link: false,
    audited: true,
    poseidon2: false,
    offchain: false,
    opening: false,
    pqzh_value: false,
    assoc_step: 0,
    second: false,
};

/// Each entry's columns are the generator's, by name and order, and every reference row is one an entry here can name.
#[test]
fn variant_columns_are_the_generators() {
    let inputs: serde_json::Value =
        serde_json::from_str(include_str!("../../../gas/inputs.json")).unwrap();
    let columns = inputs["pqz_pool"]["columns"].as_object().unwrap();
    let d = Some(false);
    let second = Modes {
        second: true,
        ..AUDITED
    };
    let all = [
        (Entry::DepositHidden { delivery: d }, AUDITED),
        (Entry::DepositComplete, AUDITED),
        (Entry::DepositPublic { delivery: d }, AUDITED),
        (Entry::Withdraw { delivery: d }, AUDITED),
        (Entry::WithdrawHidden { delivery: d }, AUDITED),
        (Entry::StepA { delivery: d }, AUDITED),
        (Entry::StepB, AUDITED),
        (Entry::Link, AUDITED),
        (Entry::Ragequit { hidden: true }, AUDITED),
        (Entry::PostAspRoot, AUDITED),
        (Entry::Exclude, AUDITED),
        (Entry::WithdrawHidden { delivery: d }, second),
        (Entry::StepA { delivery: d }, second),
        (Entry::StepB, second),
    ];
    assert_eq!(all.len(), columns.len());
    for (e, m) in all {
        let v = e.variant(&m);
        let names: Vec<_> = v.split(',').map(|c| c.split('=').next().unwrap()).collect();
        assert_eq!(
            serde_json::json!(names),
            columns[e.called(&m)],
            "{}",
            e.called(&m)
        );
    }
    let rows = table().rows.base;
    // the PQZ kind's rows alone: the Zether pool's entries have variants of their own (ZAP-0080). Of a token that carries the proof's hash
    // the same forms have rows too
    let named = |r: &&crate::GasBase| columns.contains_key(&r.entry);
    let pqz = rows.iter().filter(|r| r.kind == "pqz").filter(named);
    let (hash, proof): (Vec<_>, Vec<_>) = pqz
        .filter_map(|r| Some((&*r.entry, r.variant.as_deref()?)))
        .partition(|(_, v)| v.contains("carry=hash"));
    assert_eq!((proof.len(), hash.len()), (53 + 174 + 150, 174 + 84));
    let mut can = std::collections::BTreeSet::new();
    for n in 0..1u16 << 9 {
        let on = |i: u16| n >> i & 1 == 1;
        for step in 0..3 {
            let m = Modes {
                association: on(0),
                creator: on(1),
                link: on(2),
                audited: on(3),
                poseidon2: on(4),
                offchain: on(5),
                opening: on(6),
                second: on(7),
                assoc_step: step,
                ..AUDITED
            };
            let d = Some(on(8));
            for e in [
                Entry::DepositHidden { delivery: d },
                Entry::DepositComplete,
                Entry::DepositPublic { delivery: d },
                Entry::Withdraw { delivery: d },
                Entry::WithdrawHidden { delivery: d },
                Entry::StepA { delivery: d },
                Entry::StepB,
                Entry::Link,
                Entry::Ragequit { hidden: on(8) },
                Entry::PostAspRoot,
                Entry::Exclude,
            ] {
                can.insert((e.called(&m), e.variant(&m)));
            }
        }
    }
    for (e, v) in proof {
        assert!(can.contains(&(e, v.to_owned())), "no call asks for {e} {v}");
    }
}

/// SAU-0030, SAU-0033: a payout of the pool with a second auditor is priced by its own entry's measured row, whose state is above that of the
/// same payout without, and never by that one: without its own it has none. A form nobody measured, the merged payout under Poseidon2, has none.
#[test]
fn a_payout_with_a_second_auditor_has_its_own_rows() {
    let t = [table()];
    let d = Some(false);
    let (merged, a) = (
        Entry::WithdrawHidden { delivery: d },
        Entry::StepA { delivery: d },
    );
    // an association step, which a payout in two steps has
    let first = Modes {
        association: true,
        ..AUDITED
    };
    let second = Modes {
        second: true,
        ..first
    };
    for e in [merged, a, Entry::StepB] {
        let (plain, own) = on(&t, |t| (t.row(e, &first), t.row(e, &second)));
        let (plain, own) = (plain.unwrap().0, own.unwrap().0);
        assert!(
            // the regular side follows the length of the proof each was measured with
            own.1 > plain.1 && own.0 != plain.0,
            "{e:?} {own:?} {plain:?}"
        );
        let mut none = t.clone();
        none[0].rows.base.retain(|b| b.entry != e.called(&second));
        assert!(on(&none, |t| t.row(e, &first)).is_some(), "control");
        assert!(on(&none, |t| t.row(e, &second)).is_none(), "{e:?}");
        let p2 = Modes {
            poseidon2: true,
            ..second
        };
        assert_eq!(on(&t, |t| t.row(e, &p2)).is_none(), e == merged, "{e:?}");
    }
}

/// `A=1,C=1,L=1` under Poseidon2 beside `A=0,C=1,L=0` under Cauchy: each its own run's figure.
#[test]
fn withdraw_row_picked_by_variant() {
    let t = [table()];
    let kept = Entry::Withdraw {
        delivery: Some(false),
    };
    let linked = Modes {
        association: true,
        link: true,
        poseidon2: true,
        ..AUDITED
    };
    for (m, run) in [
        (AUDITED, "mtxPoolWithdraw_k4_precompile_mds_all_A0C1L0U1"),
        (linked, "mtxPoolWithdraw_k4_precompile_p2_named_A1C1L1U1"),
    ] {
        let ((regular, total), from) = on(&t, |t| t.row(kept, &m)).unwrap();
        assert_eq!(total, pin(run).next_multiple_of(1_000), "{run}");
        assert_eq!(
            regular,
            pin(&format!("{run}_regular")).next_multiple_of(1_000)
        );
        assert_eq!(from, GasFrom::Reference);
    }
}

/// The delivery and the matrix are columns of a withdraw's and a step A's key: four keys each, and a pass never takes the kept
/// change's row.
#[test]
fn withdraw_and_step_a_rows_by_delivery_and_matrix() {
    let t = [table()];
    let entry: [fn(Option<bool>) -> Entry; 2] = [
        |delivery| Entry::Withdraw { delivery },
        |delivery| Entry::StepA { delivery },
    ];
    for of in entry {
        let mut keys = std::collections::BTreeSet::new();
        for poseidon2 in [false, true] {
            for pass in [false, true] {
                let m = Modes {
                    poseidon2,
                    ..AUDITED
                };
                keys.insert(of(Some(pass)).variant(&m));
                assert!(
                    !pass || on(&t, |t| t.row(of(Some(pass)), &m)).is_none(),
                    "no pass is measured"
                );
            }
        }
        assert_eq!(keys.len(), 4);
    }
    // an opening token's step B and value proof never take the row of a token without openings
    let off = Modes {
        offchain: true,
        ..AUDITED
    };
    let opening = Modes {
        opening: true,
        ..off
    };
    let step1 = Entry::DepositHidden {
        delivery: Some(false),
    };
    for e in [Entry::StepB, step1] {
        let (plain, own) = on(&t, |t| (t.row(e, &off), t.row(e, &opening)));
        assert!(own.unwrap().0 .1 > plain.unwrap().0 .1, "its own row");
        let mut none = t.clone();
        let form = |v: &str| v.contains("opening=1") || v.contains("pqzl-split");
        none[0]
            .rows
            .base
            .retain(|b| !b.variant.as_deref().is_some_and(form));
        assert!(on(&none, |t| t.row(e, &off)).is_some(), "the control");
        assert!(on(&none, |t| t.row(e, &opening)).is_none());
    }
    // a PQZH value proof is a class of its own
    let pqzh = Modes {
        pqzh_value: true,
        ..off
    };
    assert!(on(&t, |t| t.row(step1, &pqzh)).is_none());
}

/// CLI-SDK-0009: each part of a quote names its own table: the entry's row the chain's, the signer's check the reference table's.
#[test]
fn a_quote_names_the_source_of_each_part() {
    let t = [table()];
    let row = |r: &&crate::GasBase| r.entry == "mtxPoolWithdrawStepB";
    let mine = t[0].rows.base.iter().filter(row).cloned().collect();
    let rows = crate::op::gas::with_tx(GasRows {
        base: mine,
        ..GasRows::default()
    });
    let opt_in = [REFERENCE.to_owned()];
    let tables = Tables {
        rows: &rows,
        opt_in: &opt_in,
        tables: &t,
        registry: None,
        precompiled: &[0x0131],
    };
    let m = Modes {
        creator: false,
        link: true,
        ..AUDITED
    };
    let f = tables.quote(Entry::StepB, &m, 0x0131, 0, None).unwrap();
    let want = GasSources {
        base: GasFrom::Chain,
        verify: GasFrom::Reference,
    };
    assert_eq!(f.from, want);
}

/// PQP-0118: a delivery the quote may not read takes the dearer row, and none where one of the two is not measured.
#[test]
fn unreadable_column_takes_the_dearest_row() {
    let mut t = table();
    let open = Entry::Withdraw { delivery: None };
    let one = [table()];
    assert!(on(&one, |t| t.row(open, &AUDITED)).is_none());
    let kept = Entry::Withdraw {
        delivery: Some(false),
    };
    let v = kept.variant(&AUDITED);
    let of = |r: &&crate::GasBase| r.entry == "mtxPoolWithdraw" && r.variant.as_deref() == Some(&v);
    let mut dear = t.rows.base.iter().find(of).unwrap().clone();
    dear.variant = Some(v.replace("delivery=empty", "delivery=populated"));
    dear.gas += 5_000;
    dear.regular = dear.regular.map(|r| r - 1_000);
    t.rows.base.push(dear.clone());
    let kept = t
        .rows
        .base
        .iter()
        .find(|r| r.variant == Some(v.clone()))
        .unwrap()
        .clone();
    let t = [t];
    let read = |delivery| {
        on(&t, |t| t.row(Entry::Withdraw { delivery }, &AUDITED))
            .unwrap()
            .0
    };
    assert_eq!(read(Some(true)), (dear.regular.unwrap(), dear.gas));
    assert_eq!(read(Some(false)), (kept.regular.unwrap(), kept.gas));
    assert_eq!(
        read(None),
        (kept.regular.unwrap(), dear.gas),
        "each side by its own largest"
    );
}

#[test]
fn no_row_uses_the_estimate_rule_and_names_it() {
    let t = [table()];
    let pass = Entry::Withdraw {
        delivery: Some(true),
    };
    assert_eq!(
        on(&t, |t| t.quote(pass, &AUDITED, NATIVE_EVM, 1_000, None)),
        None
    );
    let f = on(&t, |t| {
        t.quote(pass, &AUDITED, NATIVE_EVM, 1_000, Some(9_000_000))
    })
    .unwrap();
    assert_eq!(f.from, GasSources::both(GasFrom::App));
    assert_eq!(
        f.gas,
        crate::op::gas::with_margin(9_000_000 + 21_000 + 64_000)
    );
}

#[test]
fn regular_and_state_apart_in_the_quote() {
    let t = [table()];
    let e = Entry::StepB;
    let m = Modes {
        creator: false,
        link: true,
        ..AUDITED
    };
    let ((regular, total), _) = on(&t, |t| t.row(e, &m)).unwrap();
    let f = on(&t, |t| t.quote(e, &m, NATIVE_EVM, 0, None)).unwrap();
    assert!(f.regular < f.gas, "{f:?}");
    // the envelope's own signature: 96 bytes of calldata at the standard side's price, its check in the row
    let more = 96 * 16 + 21_000;
    assert_eq!((f.regular, f.whole), (regular + more, total + more));
    assert_eq!(f.gas, crate::op::gas::with_margin(f.whole));
    assert_eq!(f.from.base, GasFrom::Reference);
    // a post-quantum envelope signer adds its verify row to both sides
    let p = on(&t, |t| t.quote(e, &m, 0x0131, 0, None)).unwrap();
    assert!(p.regular > f.regular && p.gas > f.gas);
}

/// Equal for equal length, fit >= quote otherwise (CLI-SDK-0009's Change of 2026-12-27): what admits a withdraw's transaction or a
/// hidden deposit's step 2 (`price::Tx`) and what quotes it count the same regular and whole gas, on both sides of the regular
/// figure; the admission's own length, of the longest proof, is never the shorter.
#[test]
fn admission_and_quote_count_one_figure() {
    use super::super::price::{Chain, Tx};
    let t = [table()];
    let entries = [
        Entry::Withdraw {
            delivery: Some(false),
        },
        Entry::DepositComplete,
        Entry::StepB,
        // two checks of its depositor's key, the second's signature in the calldata counted
        Entry::DepositHidden {
            delivery: Some(false),
        },
    ];
    for e in entries {
        let m = Modes {
            creator: e != Entry::StepB,
            link: e == Entry::StepB,
            ..AUDITED
        };
        on(&t, |t| {
            let ((regular, total), _) = t.row(e, &m).unwrap();
            let ((check, sig), _) = t.signatures(e, 0x0131).unwrap();
            let ((one, bytes), _) = t.signature(0x0131).unwrap();
            let hidden = matches!(e, Entry::DepositHidden { .. });
            assert_eq!((check, sig), (one * (1 + u64::from(hidden)), bytes));
            let c = Chain::of(t, None, u64::MAX).unwrap();
            let fit = |n: u64| {
                let tx = Tx {
                    bytes: n + sig,
                    regular: regular + check,
                    state: total - regular,
                    slots: 0,
                };
                tx.gas(&c, None)
            };
            let mut floors = 0;
            for n in [0, 1_000, 204_000, 400_000] {
                let f = t.quote(e, &m, 0x0131, n, None).unwrap();
                let (r, w) = fit(n as u64);
                assert_eq!((f.regular, f.whole), (r, w), "{} {n}", e.name());
                assert!(fit(n as u64 + 96) >= (r, w));
                floors += u8::from(r == 21_000 + 64 * (n as u64 + sig));
            }
            assert!((1..4).contains(&floors), "{}: both sides", e.name());
        });
    }
}

/// The table format's own names: a `variant` is read, another key refused by name.
#[test]
fn unknown_key_field_refused() {
    let of = |field: &str| {
        let row = format!(
            r#"{{"entry":"mtxPoolWithdraw","kind":"pqz",{field}"fresh":true,"gas":1000,"measured":1000,"source":"s"}}"#
        );
        let mut v: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        v["base"] = serde_json::json!([serde_json::from_str::<serde_json::Value>(&row).unwrap()]);
        GasTable::parse(&v.to_string())
    };
    let t = of(r#""variant":"A=1,C=0,L=1","#).unwrap();
    assert_eq!(t.rows.base[0].variant.as_deref(), Some("A=1,C=0,L=1"));
    assert_eq!(
        of(r#""variants":"A=1,C=0,L=1","#).unwrap_err().code(),
        "GasFieldUnknown"
    );
    assert!(of(r#""variant":"A=1 C=0","#).is_err());
}

/// CLI-SDK-0009: the pool's modules hold no gas figure (a number above 9,999 that is no length the wire or a proof bounds).
#[test]
fn no_figure_in_sdk_source() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/confidential/pqz_pool");
    let known = ["65_536", "64_512", "64_416"]; // VS-0034's result bound and §10's two assertion lengths under it
    let mut read = 0;
    for f in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
        if f.to_str().unwrap().ends_with("_tests.rs") || f.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        read += 1;
        for (n, line) in std::fs::read_to_string(&f).unwrap().lines().enumerate() {
            let code = line.split("//").next().unwrap();
            for w in code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                let digits: String = w.chars().filter(|c| *c != '_').collect();
                let figure = digits.parse::<u64>().is_ok_and(|x| x > 9_999);
                assert!(
                    !figure || known.contains(&w),
                    "{}:{}: {w}",
                    f.display(),
                    n + 1
                );
            }
        }
    }
    assert!(read >= 4, "{read}");
}
