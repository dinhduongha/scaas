// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T18 (spec §18, §21): every `(struct, domain kind)` pair of `smartcontracts/vectors/typed/typed_ops.json` and of
//! `typed_ops_second_auditor.json` beside it (SAU-0071) has exactly one
//! SDK entry point (`scaas_sdk::surface::ENTRY_POINTS`), but the named exclusions; the table names no pair the vectors lack; an
//! entry point's pairs are in one module and one feature; each function is defined in its module's source.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use scaas_sdk::surface::{ENTRY_POINTS, EXCLUDED, PLANNED};
use std::collections::{BTreeMap, BTreeSet};

fn root(p: &str) -> String {
    format!("{}/{p}", env!("CARGO_MANIFEST_DIR"))
}

/// The vectors' pairs.
fn pairs() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for file in ["typed_ops", "typed_ops_second_auditor"] {
        let path = root(&format!("../../smartcontracts/vectors/typed/{file}.json"));
        let text = std::fs::read_to_string(path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        for (name, row) in v["ops"].as_object().unwrap() {
            for kind in row["domains"].as_object().unwrap().keys() {
                assert!(out.insert((name.clone(), kind.clone())), "{name} twice");
            }
        }
    }
    out
}

/// The Rust source of `module` (its file, or every file under its directory).
fn source(module: &str) -> String {
    let file = root(&format!("src/{module}.rs"));
    let mut s = std::fs::read_to_string(&file).unwrap_or_default();
    let mut dirs = vec![std::path::PathBuf::from(root(&format!("src/{module}")))];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten() {
            let p = e.unwrap().path();
            match p.is_dir() {
                true => dirs.push(p),
                false => s.push_str(&std::fs::read_to_string(p).unwrap_or_default()),
            }
        }
    }
    s
}

#[test]
fn every_pair_has_one_entry_point() {
    let want = pairs();
    let mut by_pair: BTreeMap<(String, String), Vec<&str>> = BTreeMap::new();
    for e in ENTRY_POINTS {
        for (s, k) in e.pairs {
            by_pair
                .entry((s.to_string(), k.to_string()))
                .or_default()
                .push(e.function);
        }
    }
    let named: BTreeSet<_> = EXCLUDED
        .iter()
        .chain(PLANNED)
        .map(|(s, k)| (s.to_string(), k.to_string()))
        .collect();
    // vectors -> SDK: each pair once, or named
    for p in &want {
        match (by_pair.get(p).map(Vec::len), named.contains(p)) {
            (Some(1), false) | (None, true) => {}
            (n, x) => panic!("{p:?}: {n:?} entry points, named {x}"),
        }
    }
    // SDK -> vectors: no pair the vectors lack, no named pair also mapped
    for p in by_pair.keys().chain(&named) {
        assert!(want.contains(p), "{p:?} is not a pair of typed_ops.json");
    }
    assert_eq!(by_pair.len() + named.len(), want.len());
    // the table: functions unique, each entry's pairs in one module and one feature, defined in that module's source
    let mut seen = BTreeSet::new();
    for e in ENTRY_POINTS {
        assert!(seen.insert((e.module, e.function)), "{} twice", e.function);
        assert!(!e.pairs.is_empty(), "{} has no pair", e.function);
        let src = source(e.module);
        assert!(
            src.contains(&format!("fn {}(", e.function))
                || src.contains(&format!(" {},", e.function)),
            "{} not in src/{}",
            e.function,
            e.module
        );
        let features = [
            "evm",
            "account",
            "zether",
            "zether-anon",
            "pqz",
            "dex",
            "admin",
        ];
        assert!(
            features.contains(&e.feature),
            "{}: {}",
            e.function,
            e.feature
        );
    }
}

/// Zether and PQZ are apart (AGENTS.md): no entry point prepares a Zether pair and a PQZ pair, but a token row of every kind
/// (`token`, `zether`, `pqz` together); a confidential entry's feature is its kind's.
#[test]
fn zether_and_pqz_pairs_are_apart() {
    for e in ENTRY_POINTS {
        let kinds: BTreeSet<_> = e.pairs.iter().map(|(_, k)| *k).collect();
        if kinds.contains("zether") && kinds.contains("pqz") {
            assert!(
                kinds.contains("token"),
                "{} mixes Zether and PQZ",
                e.function
            );
        }
        if e.module == "confidential" {
            assert_eq!(kinds.len(), 1, "{} mixes domain kinds", e.function);
            let of = e.feature.trim_end_matches("-anon");
            assert_eq!(of, *kinds.iter().next().unwrap(), "{}", e.function);
        }
    }
}

/// A pair still [`PLANNED`] has no command: one whose call the CLI's table has belongs to `ENTRY_POINTS`.
#[test]
fn no_planned_pair_has_a_command() {
    let calls = std::fs::read_to_string(root("../scaas-cli/src/calls.rs")).unwrap();
    // the calls that would prepare or sign the pair, by the names the SDK gives them, of those the CLI's table has
    let made = |s: &str, kind: &str| -> Vec<String> {
        let mut name = String::new();
        for (i, c) in s.trim_start_matches("UA").chars().enumerate() {
            if c.is_ascii_uppercase() && i > 0 {
                name.push('_');
            }
            name.push(c.to_ascii_lowercase());
        }
        let name = name.replace("auditor_u_a", "auditor_ua");
        let mut all = vec![
            format!("admin_ua_{name}"),
            format!("sign_{kind}_{name}"),
            format!("prepare_{name}"),
        ];
        all.retain(|f| calls.contains(&format!("::{f}\"")));
        all
    };
    for (s, kind) in [
        ("UASetAuditorUA", "gov_router"),
        ("AuditorConsent", "zether"),
        ("UABurn", "token"),
    ] {
        assert!(!made(s, kind).is_empty(), "control: {s} has a command");
    }
    // a call the table lists is its own pair's (`prepare_pqz_roll_over` signs `UAPqzRollOver`)
    let listed = |f: &String| ENTRY_POINTS.iter().any(|e| e.function == f);
    let built: Vec<_> = PLANNED
        .iter()
        .filter(|(s, k)| made(s, k).iter().any(|f| !listed(f)))
        .collect();
    assert!(built.is_empty(), "PLANNED pairs with a command: {built:?}");
}
