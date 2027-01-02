// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 17: the variant of each pool entry and its figure on a fixture table whose neighbouring rows
//! differ in both parts. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::op::gas::{quoted_over, with_tx, Figure, GasFrom, OpGas, NATIVE_EVM};
use crate::{GasBase, GasRows, GasTable};

const FACTS: PoolFacts = PoolFacts {
    association: 0,
    creator: false,
    proof_system: 0,
    compact: false,
    next_index: 5,
    deposit_count: 5,
};

fn row(entry: PoolEntry, variant: Option<&str>, gas: u64, regular: u64) -> GasBase {
    GasBase {
        variant: variant.map(str::to_owned),
        entry: entry.name().into(),
        kind: "zether".into(),
        fresh: true,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: Some(regular),
    }
}

fn table(base: Vec<GasBase>) -> GasRows {
    with_tx(GasRows {
        base,
        // the reference signer adds nothing
        verify: vec![crate::GasVerify {
            line: Default::default(),
            signer: NATIVE_EVM,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        }],
    })
}

fn fig(t: &GasRows, e: PoolEntry, p: &PoolFacts, app: Option<u64>) -> Option<Figure> {
    let key = (e.name(), "zether", NATIVE_EVM, true);
    let v = e.variants(p).unwrap();
    quoted_over(
        t,
        &[],
        &[],
        app,
        key,
        &v,
        crate::op::gas::Calldata::Unsigned(0),
        &OpGas::PLAIN,
    )
    .unwrap()
}

/// Each column's value from the fact that decides it, one changed at a time; a mode outside the configuration is refused.
#[test]
fn variant_of_each_entry() {
    let v = |e: PoolEntry, p: PoolFacts| e.variants(&p).unwrap().join(" ");
    let hidden = PoolEntry::DepositHidden { delivery: true };
    let first = PoolFacts {
        next_index: 0,
        deposit_count: 0,
        ..FACTS
    };
    let derived = PoolFacts {
        association: 1,
        ..first
    };
    for (what, got, want) in [
        (
            "steady",
            v(hidden, FACTS),
            "plonk.all.delivery.bundle.note-next.no-label",
        ),
        (
            "the first",
            v(hidden, first),
            "plonk.all.delivery.bundle.note-first.no-label",
        ),
        (
            "both trees' first",
            v(hidden, derived),
            "plonk.derived.delivery.bundle.note-first.label-first",
        ),
        (
            "the note tree's alone",
            v(
                hidden,
                PoolFacts {
                    deposit_count: 1,
                    ..derived
                },
            ),
            "plonk.derived.delivery.bundle.note-first.label-next",
        ),
        (
            "the association tree's alone",
            v(
                hidden,
                PoolFacts {
                    next_index: 1,
                    ..derived
                },
            ),
            "plonk.derived.delivery.bundle.note-next.label-first",
        ),
        (
            "compact",
            v(
                hidden,
                PoolFacts {
                    compact: true,
                    ..FACTS
                },
            ),
            "plonk.all.delivery.compact.note-next.no-label",
        ),
        (
            "the creator's memo",
            v(
                hidden,
                PoolFacts {
                    creator: true,
                    ..FACTS
                },
            ),
            "plonk.all.delivery-memo.bundle.note-next.no-label",
        ),
        (
            "the other proof system",
            v(
                hidden,
                PoolFacts {
                    proof_system: 1,
                    ..FACTS
                },
            ),
            "lego.all.delivery.bundle.note-next.no-label",
        ),
        (
            "a public deposit under an ASP",
            v(
                PoolEntry::DepositPublic { delivery: false },
                PoolFacts {
                    association: 2,
                    ..FACTS
                },
            ),
            "asp.no-delivery.note-next.no-label",
        ),
        (
            "a withdraw",
            v(
                PoolEntry::Withdraw {
                    zether: false,
                    delivery: false,
                    link: false,
                },
                FACTS,
            ),
            "public.all.no-delivery.no-link",
        ),
        (
            "its ZETHER leg with the link",
            v(
                PoolEntry::Withdraw {
                    zether: true,
                    delivery: false,
                    link: true,
                },
                FACTS,
            ),
            "zether-first.all.no-delivery.link",
        ),
        (
            "a ragequit",
            v(PoolEntry::Ragequit { hidden: false }, FACTS),
            "public",
        ),
        (
            "a hidden source",
            v(PoolEntry::Ragequit { hidden: true }, FACTS),
            "hidden",
        ),
        ("an ASP root", v(PoolEntry::SetAspRoot, FACTS), ""),
    ] {
        assert_eq!(got, want, "{what}");
    }
    for bad in [
        PoolFacts {
            association: 3,
            ..FACTS
        },
        PoolFacts {
            proof_system: 2,
            ..FACTS
        },
    ] {
        assert_eq!(hidden.variants(&bad).unwrap_err().code(), "Argument");
    }
}

/// The figure is the row's of the variant that runs, both parts; a hidden withdraw takes the dearest over the recipient's
/// account state and has none without the row that bounds it; no row: the app's figure, named, then none.
#[test]
fn figure_of_the_variant_that_runs() {
    let e = PoolEntry::DepositPublic { delivery: false };
    let t = table(vec![
        row(
            e,
            Some("derived.no-delivery.note-first.label-first"),
            13_000_000,
            5_800_000,
        ),
        row(
            e,
            Some("derived.no-delivery.note-next.label-next"),
            6_000_000,
            5_700_000,
        ),
        row(
            e,
            Some("all.no-delivery.note-next.no-label"),
            3_000_000,
            2_900_000,
        ),
        // the entry's row without a variant is no variant's
        row(e, None, 1_000, 1_000),
    ]);
    let derived = PoolFacts {
        association: 1,
        ..FACTS
    };
    let first = PoolFacts {
        next_index: 0,
        deposit_count: 0,
        ..derived
    };
    let base = fig(&t, e, &FACTS, None).unwrap();
    let steady = fig(&t, e, &derived, None).unwrap();
    let begun = fig(&t, e, &first, None).unwrap();
    let above = |f: &Figure| (f.gas - base.gas, f.regular - base.regular);
    let m = crate::op::gas::with_margin;
    assert_eq!(above(&steady), (m(3_000_000), 2_800_000));
    assert_eq!(above(&begun), (m(10_000_000), 2_900_000));
    assert_eq!(base.from.base, GasFrom::Chain);
    // no row of the variant
    let asp = PoolFacts {
        association: 2,
        ..FACTS
    };
    assert_eq!(fig(&t, e, &asp, None), None, "another variant's row taken");
    let app = fig(&t, e, &asp, Some(4_000_000)).unwrap();
    assert_eq!(app.from.base, GasFrom::App);

    let h = PoolEntry::WithdrawHidden {
        delivery: false,
        link: false,
        second: false,
    };
    let name = |s: &str| format!("all.lineage.no-link.no-delivery.bundle.{s}");
    let rows = |of: &[(&str, u64, u64)]| {
        let r = of.iter().map(|(s, g, r)| row(h, Some(&name(s)), *g, *r));
        table(r.collect())
    };
    let alone = fig(&rows(&[("first", 6_800_000, 3_900_000)]), h, &FACTS, None).unwrap();
    let three = rows(&[
        ("first", 6_800_000, 3_900_000),
        ("pendc", 6_200_000, 3_950_000),
        ("full", 5_600_000, 3_800_000),
    ]);
    let all = fig(&three, h, &FACTS, None).unwrap();
    assert_eq!(all.gas, alone.gas, "the dearest total");
    assert_eq!(
        all.regular - alone.regular,
        50_000,
        "the dearest regular part"
    );
    let unbounded = rows(&[("full", 5_600_000, 3_800_000)]);
    assert_eq!(
        fig(&unbounded, h, &FACTS, None),
        None,
        "a cheaper state's row alone"
    );
}

/// Every variant any configuration and operation can run.
fn every_variant(e: impl Fn(bool, bool, bool) -> PoolEntry) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for bits in 0u16..1 << 11 {
        let on = |i: u32| bits & (1 << i) != 0;
        let f = PoolFacts {
            association: u8::from(on(0)) + u8::from(on(1)),
            creator: on(2),
            proof_system: u8::from(on(3)),
            compact: on(4),
            next_index: u64::from(on(5)),
            deposit_count: u64::from(on(6)),
        };
        out.extend(e(on(7), on(8), on(9)).variants(&f).unwrap());
    }
    out
}

/// The reference table's pool rows are named as [`PoolEntry::variants`] names what runs, each a fresh lane's with its regular
/// part, and give the figure through the lookup; a key outside the format is refused, a variant's row taken twice too.
#[test]
fn reference_pool_rows_are_variants_that_run() {
    let t = GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let mut seen = 0;
    type Of = fn(bool, bool, bool) -> PoolEntry;
    let entries: [Of; 6] = [
        |delivery, _, _| PoolEntry::DepositHidden { delivery },
        |delivery, _, _| PoolEntry::DepositPublic { delivery },
        |delivery, link, zether| PoolEntry::Withdraw {
            zether,
            delivery,
            link,
        },
        |delivery, link, _| PoolEntry::WithdrawHidden {
            delivery,
            link,
            second: false,
        },
        |hidden, _, _| PoolEntry::Ragequit { hidden },
        |_, _, _| PoolEntry::SetAspRoot,
    ];
    for e in entries {
        let runs = every_variant(e);
        let name = e(false, false, false).name();
        for r in t
            .rows
            .base
            .iter()
            .filter(|r| r.entry == name && r.kind == "zether")
        {
            assert!(r.fresh && r.regular.is_some(), "{name}");
            match &r.variant {
                Some(v) => assert!(runs.contains(v), "{name} {v}: no operation runs it"),
                None => assert!(runs.is_empty(), "{name}: a row without its variant"),
            }
            seen += 1;
        }
    }
    assert_eq!(seen, 22, "the measured pool rows");
    let tables = [t];
    let opt_in = [crate::op::gas::REFERENCE.to_string()];
    let e = PoolEntry::DepositPublic { delivery: false };
    let none = GasRows::default();
    let key = (e.name(), "zether", NATIVE_EVM, true);
    let v = e.variants(&FACTS).unwrap();
    let f = quoted_over(
        &none,
        &opt_in,
        &tables,
        None,
        key,
        &v,
        crate::op::gas::Calldata::Unsigned(0),
        &OpGas::PLAIN,
    );
    let f = f.unwrap().unwrap();
    assert_eq!(f.from.base, GasFrom::Reference);
    assert!(f.gas > 3_564_000 && f.regular > 2_977_000 && f.regular < f.gas);

    let text = |rows: &str| {
        format!(
            r#"{{"format": "scaas.gas-table", "v": 2, "name": "x", "family": "evm", "assumptions": [], "verify": [], "base": [{rows}]}}"#
        )
    };
    let row = |key: &str, v: &str| {
        format!(
            r#"{{"entry": "e", "kind": "zether", "{key}": "{v}", "fresh": true, "gas": 1000, "measured": 1000, "source": "s"}}"#
        )
    };
    let two = [row("variant", "a.b"), row("variant", "a.c")].join(",");
    assert_eq!(GasTable::parse(&text(&two)).unwrap().rows.base.len(), 2);
    let twice = [row("variant", "a.b"), row("variant", "a.b")].join(",");
    assert_eq!(
        GasTable::parse(&text(&twice)).unwrap_err().code(),
        "Argument"
    );
    let other = GasTable::parse(&text(&row("variation", "a.b")));
    assert_eq!(other.unwrap_err().code(), "GasFieldUnknown");
}
