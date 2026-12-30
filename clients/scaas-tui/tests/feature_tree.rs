// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The build holds the TUI to the SDK's surface (plan T1; CLI-TUI-0017, spec §3): `cargo tree -e features` of the default build
//! has none of the SDK features `native-networks`, `raw-native`, `opaque-calls`, `vectors`, no Trust Wallet Core, no app core
//! and no `matrix-sdk`, and one PQZ set; `pqvault-core` appears only under `pqvault`; `pqchat-core` and the one Matrix stack
//! (`scaas-matrix` over one `matrix-sdk`, plan T14 part B1, CLI-TUI-0001, owner G6) only under `pqchat`, never `scaas-app`'s.
//! The control: a scratch manifest that adds `raw-native` is refused by the same check.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// The crates of the build (`cargo tree`, forward) and every feature of `scaas-sdk` the build turns on (`-i scaas-sdk`: the
/// forward tree does not list a dependency feature that only the root's own features enable), one node per line.
fn tree(manifest: &Path, features: &[&str]) -> String {
    let mut out = String::new();
    for extra in [&[][..], &["-i", "scaas-sdk"][..]] {
        let mut c = Command::new(env!("CARGO"));
        c.args([
            "tree",
            "--locked",
            "--offline",
            "-e",
            "features",
            "--prefix",
            "none",
        ])
        .args(extra)
        .arg("--manifest-path")
        .arg(manifest);
        if features.contains(&"--no-default-features") {
            c.arg("--no-default-features");
        }
        let f: Vec<&str> = features
            .iter()
            .copied()
            .filter(|f| !f.starts_with("--"))
            .collect();
        if !f.is_empty() {
            c.args(["--features", &f.join(",")]);
        }
        let o = c.output().unwrap();
        assert!(
            o.status.success(),
            "cargo tree: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        out.push_str(&String::from_utf8(o.stdout).unwrap());
    }
    out
}

/// What the tree must not hold, by line: an empty list passes.
fn refused(tree: &str) -> Vec<String> {
    let mut bad: Vec<String> = Vec::new();
    for l in tree.lines() {
        for f in ["native-networks", "raw-native", "opaque-calls", "vectors"] {
            if l.starts_with("scaas-sdk feature") && l.contains(&format!("\"{f}\"")) {
                bad.push(l.into());
            }
        }
        let name = l.split_whitespace().next().unwrap_or_default();
        if [
            "matrix-sdk",
            "pqchat-core",
            "wallet-core",
            "trust-wallet-core",
        ]
        .contains(&name)
            || name.contains("wallet-core")
            || name.contains("wallet_core")
        {
            bad.push(l.into());
        }
    }
    bad.sort();
    bad.dedup();
    bad
}

fn sets(tree: &str) -> Vec<String> {
    let mut s: Vec<String> = tree
        .lines()
        .filter(|l| l.starts_with("scaas-sdk feature \"pqz-set-"))
        .map(|l| l.split('"').nth(1).unwrap_or_default().to_string())
        .collect();
    s.sort();
    s.dedup();
    s
}

fn has_crate(tree: &str, name: &str) -> bool {
    tree.lines()
        .any(|l| l.split_whitespace().next() == Some(name))
}

#[test]
fn feature_tree() {
    let m = Path::new(DIR).join("Cargo.toml");
    let default = tree(&m, &[]);
    assert_eq!(refused(&default), Vec::<String>::new());
    assert_eq!(sets(&default), vec!["pqz-set-n2304-kmax4096"]);
    assert!(!has_crate(&default, "pqvault-core"));
    // the features off by default stay out of it
    for f in ["admin", "dev-chain-profiles", "test-hooks"] {
        assert!(
            !default.contains(&format!("scaas-tui feature \"{f}\"")),
            "{f}"
        );
    }
    // the smallest build: still nothing refused, no set
    let min = tree(&m, &["--no-default-features"]);
    // the user profile in every build (plan T15), its test KDF set in none but the tests'
    for t in [&default, &min] {
        assert!(t.contains("scaas-sdk feature \"user-profile\"") && has_crate(t, "scaas-profile"));
        assert!(!t.contains("scaas-sdk feature \"test-hooks\""));
    }
    assert_eq!(refused(&min), Vec::<String>::new());
    assert_eq!(sets(&min), Vec::<String>::new());
    // pqvault-core only under `pqvault`, still nothing refused
    let vault = tree(&m, &["pqvault"]);
    assert!(has_crate(&vault, "pqvault-core"));
    assert_eq!(refused(&vault), Vec::<String>::new());
    // pqchat-core and the one Matrix stack only under `pqchat`: nothing else refused, one matrix-sdk version, under
    // scaas-matrix, no crate of scaas-app
    let chat = tree(&m, &["pqchat"]);
    assert!(has_crate(&chat, "pqchat-core"));
    assert!(has_crate(&chat, "scaas-matrix"));
    let bad: Vec<String> = refused(&chat)
        .into_iter()
        .filter(|l| !l.starts_with("pqchat-core") && !l.starts_with("matrix-sdk "))
        .collect();
    assert_eq!(bad, Vec::<String>::new());
    let mut sdks: Vec<&str> = chat
        .lines()
        .filter(|l| l.split_whitespace().next() == Some("matrix-sdk"))
        .filter_map(|l| l.split_whitespace().nth(1))
        // the `-e features` tree also lists `matrix-sdk feature "..."` lines: count the `v<version>` ones
        .filter(|v| v.starts_with('v'))
        .collect();
    sdks.sort();
    sdks.dedup();
    assert_eq!(sdks.len(), 1, "one matrix-sdk: {sdks:?}");
    assert!(
        !chat.lines().any(|l| l
            .split_whitespace()
            .next()
            .is_some_and(|n| n.starts_with("app-matrix") || n.starts_with("scaas-app"))),
        "no scaas-app crate"
    );
    let matrix = |t: &str| {
        t.lines().any(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|n| n.starts_with("matrix") || n == "scaas-matrix")
        })
    };
    for t in [&default, &min, &vault] {
        assert!(!has_crate(t, "pqchat-core"));
        assert!(!matrix(t), "no Matrix crate outside pqchat");
    }
    // the control: a scratch manifest adding `raw-native` fails the same check
    let d = tempfile::tempdir().unwrap();
    let scratch = scratch_manifest(d.path(), "raw-native");
    let bad = refused(&tree(&scratch, &[]));
    assert!(bad.iter().any(|l| l.contains("\"raw-native\"")), "{bad:?}");
}

/// The `.rs` files at or under `p` whose text names a log subscriber.
fn subscribers(p: &Path, found: &mut Vec<PathBuf>) {
    if p.is_dir() {
        for e in std::fs::read_dir(p).unwrap() {
            subscribers(&e.unwrap().path(), found);
        }
    } else if p.extension().is_some_and(|x| x == "rs") {
        let t = std::fs::read_to_string(p).unwrap();
        if t.contains("tracing_subscriber") || t.contains("set_global_default") {
            found.push(p.into());
        }
    }
}

/// RUSTSEC-2025-0055's reason in deny.toml: neither the TUI nor an in-repo crate of its widest build installs a log
/// subscriber, so tracing-subscriber 0.2.25 (in the graph through ark-relations) formats nothing for the terminal.
#[test]
fn no_log_subscriber() {
    let t = tree(
        &Path::new(DIR).join("Cargo.toml"),
        &[
            "pqvault",
            "pqchat",
            "admin",
            "dev-chain-profiles",
            "test-hooks",
        ],
    );
    // an in-repo crate's line carries its path: `scaas-sdk v0.1.0 (/…/clients/scaas-sdk)`
    let mut crates: Vec<(&str, &Path)> = t
        .lines()
        .filter_map(|l| {
            let path = l[l.find(" (/")? + 2..].split(')').next()?;
            Some((l.split_whitespace().next()?, Path::new(path)))
        })
        .collect();
    crates.sort();
    crates.dedup();
    for name in [
        "scaas-tui",
        "scaas-sdk",
        "scaas-rpc",
        "scaas-ua",
        "zether-pool",
        "pqvault-core",
        "pqchat-core",
        "scaas-matrix",
    ] {
        assert!(
            crates.iter().any(|(n, _)| *n == name),
            "{name} is not in the tree"
        );
    }
    let mut found = Vec::new();
    for (_, dir) in &crates {
        assert!(dir.join("src").is_dir(), "{dir:?}");
        subscribers(&dir.join("src"), &mut found);
        if dir.join("build.rs").exists() {
            subscribers(&dir.join("build.rs"), &mut found);
        }
    }
    assert_eq!(found, Vec::<PathBuf>::new());
    // the control: this file names both
    subscribers(&Path::new(DIR).join("tests/feature_tree.rs"), &mut found);
    assert_eq!(found.len(), 1);
}

/// This crate's manifest with `extra` added to the SDK's features, every path absolute, in `dir` (with the lockfile).
fn scratch_manifest(dir: &Path, extra: &str) -> PathBuf {
    let abs = |p: &str| Path::new(DIR).join(p).to_string_lossy().into_owned();
    let mut t: toml::Table =
        toml::from_str(&std::fs::read_to_string(Path::new(DIR).join("Cargo.toml")).unwrap())
            .unwrap();
    let pkg = t["package"].as_table_mut().unwrap();
    pkg.insert("build".into(), abs("build.rs").into());
    pkg.remove("license-file");
    for k in ["autobins", "autotests", "autoexamples", "autobenches"] {
        pkg.insert(k.into(), false.into());
    }
    t["lib"]
        .as_table_mut()
        .unwrap()
        .insert("path".into(), abs("src/lib.rs").into());
    for b in t["bin"].as_array_mut().unwrap() {
        b.as_table_mut()
            .unwrap()
            .insert("path".into(), abs("src/main.rs").into());
    }
    t.remove("test");
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = t.get_mut(section).and_then(|d| d.as_table_mut()) {
            for (_, d) in deps.iter_mut() {
                if let Some(path) = d.get("path").and_then(|p| p.as_str()).map(str::to_owned) {
                    d.as_table_mut()
                        .unwrap()
                        .insert("path".into(), abs(&path).into());
                }
            }
        }
    }
    t["dependencies"]["scaas-sdk"]["features"]
        .as_array_mut()
        .unwrap()
        .push(extra.into());
    let m = dir.join("Cargo.toml");
    std::fs::write(&m, toml::to_string(&t).unwrap()).unwrap();
    std::fs::copy(Path::new(DIR).join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();
    m
}
