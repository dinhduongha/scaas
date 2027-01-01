// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T1 `feature_tree`: `scaas-ua` is taken without its defaults, so the build carries exactly the PQZ set it asks for
//! (none without `pqz`), read from `cargo tree -e features` of this build's own feature list.

use std::process::Command;

const SETS: [&str; 4] = [
    "n2048-kmax1024",
    "n2304-kmax4096",
    "n2560-kmax16384",
    "n2816-kmax65536",
];

fn this_build() -> Vec<&'static str> {
    let all = [
        (cfg!(feature = "vault"), "vault"),
        (cfg!(feature = "account"), "account"),
        (cfg!(feature = "wallet"), "wallet"),
        (cfg!(feature = "evm"), "evm"),
        (cfg!(feature = "zether"), "zether"),
        (cfg!(feature = "zether-anon"), "zether-anon"),
        (cfg!(feature = "pqz"), "pqz"),
        (
            cfg!(feature = "pqz-set-n2048-kmax1024"),
            "pqz-set-n2048-kmax1024",
        ),
        (
            cfg!(feature = "pqz-set-n2304-kmax4096"),
            "pqz-set-n2304-kmax4096",
        ),
        (
            cfg!(feature = "pqz-set-n2560-kmax16384"),
            "pqz-set-n2560-kmax16384",
        ),
        (
            cfg!(feature = "pqz-set-n2816-kmax65536"),
            "pqz-set-n2816-kmax65536",
        ),
        (cfg!(feature = "dex"), "dex"),
        (cfg!(feature = "admin"), "admin"),
        (cfg!(feature = "mlock"), "mlock"),
        (cfg!(feature = "file-store"), "file-store"),
        (cfg!(feature = "classical-roots"), "classical-roots"),
        (cfg!(feature = "app-core"), "app-core"),
        (cfg!(feature = "pqchat-records"), "pqchat-records"),
        (cfg!(feature = "vectors"), "vectors"),
        (cfg!(feature = "soroban"), "soroban"),
        (cfg!(feature = "solana"), "solana"),
        (cfg!(feature = "near"), "near"),
        (cfg!(feature = "algorand"), "algorand"),
        (cfg!(feature = "aptos"), "aptos"),
        (cfg!(feature = "sui"), "sui"),
        (cfg!(feature = "cosmos"), "cosmos"),
        (cfg!(feature = "ton"), "ton"),
        (cfg!(feature = "substrate"), "substrate"),
        (cfg!(feature = "native-networks"), "native-networks"),
        (cfg!(feature = "arweave"), "arweave"),
        (cfg!(feature = "user-profile"), "user-profile"),
        (cfg!(feature = "test-hooks"), "test-hooks"),
    ];
    all.iter().filter(|(on, _)| *on).map(|(_, f)| *f).collect()
}

/// The features of `scaas-ua` the resolved graph enables for this build.
fn ua_features() -> Vec<String> {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "-e",
            "features",
            "-i",
            "scaas-ua",
            "--no-default-features",
            "--features",
        ])
        .arg(this_build().join(","))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let mut f: Vec<String> = text
        .lines()
        .filter_map(|l| l.split("scaas-ua feature \"").nth(1))
        .filter_map(|t| t.split('"').next())
        .map(String::from)
        .collect();
    f.sort();
    f.dedup();
    f
}

#[test]
fn feature_tree() {
    let f = ua_features();
    assert!(
        f.iter().any(|x| x == "wallet"),
        "control: the graph was read: {f:?}"
    );
    assert!(
        !f.iter().any(|x| x == "default"),
        "scaas-ua's defaults are on: {f:?}"
    );
    let sets: Vec<_> = SETS
        .iter()
        .filter(|s| f.contains(&format!("pqz-set-{s}")))
        .collect();
    let asked: Vec<_> = SETS
        .iter()
        .filter(|s| this_build().contains(&format!("pqz-set-{s}").as_str()))
        .collect();
    assert_eq!(sets, asked, "scaas-ua's PQZ sets: {f:?}");
    assert!(sets.len() <= 1);
    assert_eq!(f.iter().any(|x| x == "pqz"), cfg!(feature = "pqz"), "{f:?}");
    // pqchat-core T1: scaas-ua's test feature comes only with the SDK's own `vectors`
    assert_eq!(
        f.iter().any(|x| x == "vectors"),
        cfg!(feature = "vectors"),
        "{f:?}"
    );
    // user-profiles UP4: scaas-ua's profile arena and its test hooks come only with the SDK's features of those names
    for (ua, on) in [
        ("user-profile", cfg!(feature = "user-profile")),
        ("test-hooks", cfg!(feature = "test-hooks")),
    ] {
        assert_eq!(f.iter().any(|x| x == ua), on, "{ua}: {f:?}");
    }
}

/// Plan T42: each SDK family feature and the `scaas-ua` `fam-<row>` features it enables (CLI-SDK-0033 (31)); EVM is
/// `evm`'s (T41.evm step 0; `account` and `wallet` enable no row), Bitcoin, NEAR and Polkadot's native keys `native-networks`', the native keys of every build
/// (spec §8.5) `vault`'s (CLI-SDK-0033 (37)).
const FAMILY: [(&str, &[&str]); 15] = [
    (
        "vault",
        &[
            "fam-evm",
            "fam-hedera",
            "fam-cosmos",
            "fam-sui",
            "fam-soroban",
            "fam-ton",
            "fam-aptos",
            "fam-solana",
        ],
    ),
    ("account", &[]),
    ("wallet", &[]),
    ("evm", &["fam-evm"]),
    ("arweave", &["fam-arweave"]),
    ("soroban", &["fam-soroban"]),
    ("solana", &["fam-solana"]),
    ("near", &["fam-near"]),
    ("algorand", &["fam-algorand"]),
    ("aptos", &["fam-aptos"]),
    ("sui", &["fam-sui"]),
    ("cosmos", &["fam-cosmos"]),
    ("ton", &["fam-ton"]),
    ("substrate", &["fam-dot"]),
    ("native-networks", &["fam-btc", "fam-near", "fam-dot"]),
];
/// Every `fam-<row>` of `scaas-ua` (one per row of chain-support).
const ROWS: [&str; 13] = [
    "fam-evm",
    "fam-hedera",
    "fam-near",
    "fam-algorand",
    "fam-cosmos",
    "fam-aptos",
    "fam-solana",
    "fam-soroban",
    "fam-sui",
    "fam-ton",
    "fam-dot",
    "fam-btc",
    "fam-arweave",
];

/// The `[features]` table of a Cargo.toml as (name, entries), read line by line (one entry per line or one line).
fn features_of(path: &str) -> Vec<(String, Vec<String>)> {
    let text = std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let body = text.split("[features]").nth(1).unwrap();
    let body = body.split("\n[").next().unwrap();
    let mut out: Vec<(String, Vec<String>)> = vec![];
    let mut open = false;
    for l in body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if !open {
            let (k, v) = l.split_once(" = ").unwrap();
            out.push((k.to_string(), vec![]));
            open = !v.contains(']');
            out.last_mut().unwrap().1.extend(entries(v));
        } else {
            open = !l.contains(']');
            out.last_mut().unwrap().1.extend(entries(l));
        }
    }
    out
}
fn entries(l: &str) -> Vec<String> {
    l.split('"').skip(1).step_by(2).map(String::from).collect()
}

/// The SDK's family features each enable exactly their `scaas-ua` rows (and no other feature enables a row); in the
/// resolved graph of this build too.
#[test]
fn family_features_enable_their_rows() {
    let sdk = features_of("Cargo.toml");
    for (name, list) in &sdk {
        let rows: Vec<&str> = list
            .iter()
            .filter_map(|e| e.strip_prefix("scaas-ua/"))
            .filter(|e| e.starts_with("fam-") || e.starts_with("xcheck-"))
            .collect();
        let want = FAMILY
            .iter()
            .find(|(f, _)| f == name)
            .map_or(&[][..], |(_, r)| *r);
        assert_eq!(rows, want, "SDK feature {name}");
    }
    for (f, _) in FAMILY {
        assert!(sdk.iter().any(|(n, _)| n == f), "{f}");
    }
    let mut want: Vec<String> = FAMILY
        .iter()
        .filter(|(f, _)| this_build().contains(f))
        .flat_map(|(_, r)| r.iter().map(|x| x.to_string()))
        .collect();
    want.sort();
    want.dedup();
    let got: Vec<String> = ua_features()
        .into_iter()
        .filter(|x| x.starts_with("fam-") || x.starts_with("xcheck-"))
        .collect();
    assert_eq!(got, want, "the graph's scaas-ua rows");
}

/// `scaas-ua`'s placement (CLI-SDK-0033 (31)): every row a feature, all on by default, no `xcheck-*` by default; RLP is
/// `fam-evm`'s and sr25519 `fam-dot`'s, never the core's; the core (`wallet` with `signers`, `pq`) keeps BIP-39, BIP-32, HKDF,
/// ML-KEM, AEAD, the KDFs and MuSig2 / FROST.
#[test]
fn ua_rows_and_the_core() {
    let ua = features_of("../ua-rs/Cargo.toml");
    let get = |n: &str| {
        ua.iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("scaas-ua feature {n}"))
    };
    let default = get("default");
    for r in ROWS {
        get(r);
        assert!(default.iter().any(|d| d == r), "{r} on by default");
    }
    for (k, _) in &ua {
        assert!(
            !(k.starts_with("xcheck-") && default.contains(k)),
            "{k} by default"
        );
        if k.starts_with("fam-") {
            assert!(ROWS.contains(&k.as_str()), "{k}: not a row");
        }
    }
    let wallet = get("wallet");
    for chain in ["dep:alloy-rlp", "dep:schnorrkel", "dep:pbkdf2"] {
        assert!(!wallet.iter().any(|d| d == chain), "{chain} in the core");
    }
    assert!(get("fam-evm").iter().any(|d| d == "dep:alloy-rlp"));
    assert!(get("fam-dot").iter().any(|d| d == "dep:schnorrkel"));
    for core in [
        "dep:bip39",
        "dep:bip32",
        "dep:hkdf",
        "dep:ml-kem",
        "dep:aes-gcm",
        "dep:scrypt",
        "signers",
        "pq",
    ] {
        assert!(wallet.iter().any(|d| d == core), "{core} not in the core");
    }
    assert!(get("signers").iter().any(|d| d == "dep:frost-secp256k1"));
}

/// Plan T42: `scaas-ua`'s `FeatureMissing` (a family this build leaves out) is the SDK's own, never `Ua(..)`.
#[test]
fn ua_feature_missing_is_the_sdks() {
    use scaas_sdk::SdkError;
    use scaas_ua::wallet::Error;
    assert!(matches!(
        SdkError::from(Error::FeatureMissing),
        SdkError::FeatureMissing
    ));
    assert!(
        matches!(
            SdkError::from(Error::Argument),
            SdkError::Ua(Error::Argument)
        ),
        "control"
    );
}

/// T41.evm step 0: alloy's provider, network and rpc-types are in this build's graph exactly when `evm` is on (the
/// `account`, `wallet` and family features pull none of them), and the SDK names `alloy` only under `evm`.
#[test]
fn alloy_only_under_evm() {
    let tree = |pkg: &str| {
        let out = Command::new(env!("CARGO"))
            .args([
                "tree",
                "--offline",
                "--locked",
                "-e",
                "normal",
                "-i",
                pkg,
                "--no-default-features",
                "--features",
            ])
            .arg(this_build().join(","))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            out.status.success() || err.contains("did not match any packages"),
            "{err}"
        );
        out.status.success()
    };
    for pkg in [
        "alloy-provider",
        "alloy-network",
        "alloy-rpc-types-eth",
        "alloy-sol-types",
        "alloy-primitives",
    ] {
        assert_eq!(tree(pkg), cfg!(feature = "evm"), "{pkg} in the graph");
    }
    // control: a crate every build has is found
    assert!(tree("serde_json"));
    let sdk = features_of("Cargo.toml");
    for (name, list) in &sdk {
        assert_eq!(
            list.iter().any(|e| e == "dep:alloy"),
            name == "evm",
            "SDK feature {name} names alloy"
        );
    }
}

/// Zether anonymity L4 Task 1 (ZAP-0077's feature sentence): `zether-anon` takes the SDK's `zether` and no dependency of its
/// own, its bit is the next free one after `test-hooks` and is set exactly in a build with it, and no call of the pool's
/// (`zether_anon_*`) is compiled without it: each sits under `feature = "zether-anon"` on itself or on its module.
#[test]
fn zether_anon_feature() {
    let sdk = features_of("Cargo.toml");
    let anon = sdk
        .iter()
        .find(|(n, _)| n == "zether-anon")
        .expect("feature zether-anon");
    assert_eq!(anon.1, ["zether"], "zether-anon takes zether alone");
    assert_eq!(
        scaas_sdk::bits::ZETHER_ANON,
        scaas_sdk::bits::TEST_HOOKS << 1
    );
    assert_eq!(
        scaas_sdk::features() & scaas_sdk::bits::ZETHER_ANON != 0,
        cfg!(feature = "zether-anon")
    );
    let (calls, control) = calls_ungated("zether_", "anon_", "zether-anon");
    assert!(
        control > 0,
        "control: the scan found the plain Zether calls"
    );
    assert!(
        calls.is_empty(),
        "pool calls without zether-anon: {calls:?}"
    );
}

/// PQP-0116 (PQZ anonymity L4 Task 35): every `pqz_anon_*` call needs the feature `pqz`; a build without it has none.
#[test]
fn pool_absent_without_pqz() {
    let (calls, control) = calls_ungated("pqz_", "anon_", "pqz");
    assert!(control > 0, "control: the scan found the plain PQZ calls");
    assert!(calls.is_empty(), "pool calls without pqz: {calls:?}");
}

/// The `pqz` features a manifest's `scaas-sdk = { … }` line takes, in its order.
fn pqz_linked(manifest: &str) -> Vec<String> {
    let dep = manifest.split("\nscaas-sdk = {").nth(1).unwrap();
    entries(dep.split("] }").next().unwrap())
        .into_iter()
        .filter(|f| f.starts_with("pqz"))
        .collect()
}

/// The PQZ pool's L6 plan, Task 1 (§28.8): the CLI, the reference library and the JS binding link `pqz` with the design set and no
/// other, and the SDK's defaults, which the library keeps, bring none.
#[test]
fn the_three_builds_link_one_pqz_set() {
    let want = ["pqz", "pqz-set-n2304-kmax4096"];
    for at in ["../scaas-cli", "ffi", "bindings/js"] {
        let p = format!("{}/{at}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            pqz_linked(&std::fs::read_to_string(&p).unwrap()),
            want,
            "{at}"
        );
    }
    let sdk = features_of("Cargo.toml");
    let default = &sdk.iter().find(|(n, _)| n == "default").unwrap().1;
    assert!(!default.iter().any(|f| f.starts_with("pqz")), "{default:?}");
    // the control: a second set, and a build without the pool, are seen
    let of = |f: &str| {
        pqz_linked(&format!(
            "\nscaas-sdk = {{ path = \"..\", features = [\n{f}\n] }}\n"
        ))
    };
    let two = of(r#""pqz", "pqz-set-n2304-kmax4096", "pqz-set-n2048-kmax1024", "dex""#);
    assert_eq!(two.len(), 3, "{two:?}");
    assert!(of(r#""zether", "dex""#).is_empty());
}

/// The `fn <plain><pool>*` of `src/` not gated by `feature` (on the item, on the `impl` block it stands in, or on the `mod` line
/// of its file in the parent), and the count of the other `fn <plain>*` found (the scan's control).
fn calls_ungated(plain: &str, pool: &str, feature: &str) -> (Vec<String>, usize) {
    let (plain, gate) = (format!("fn {plain}"), format!("feature = \"{feature}\""));
    let pool = format!("{plain}{pool}");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut bad, mut control) = (vec![], 0);
    for (p, text) in sources(&root) {
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.contains(&pool) {
                control += usize::from(l.contains(&plain));
                continue;
            }
            let block = (0..i)
                .rev()
                .find(|&j| lines[j].starts_with(|c: char| !c.is_whitespace()));
            let of_block = block
                .is_some_and(|j| lines[j].starts_with("impl ") && attributed(&lines, j, &gate));
            if !attributed(&lines, i, &gate) && !of_block && !module_gated(&root, &p, &gate) {
                bad.push(format!("{}:{}", p.display(), i + 1));
            }
        }
    }
    (bad, control)
}

/// The Rust files under `dir`, with their text.
fn sources(dir: &std::path::Path) -> Vec<(std::path::PathBuf, String)> {
    let (mut out, mut stack) = (vec![], vec![dir.to_path_buf()]);
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                out.push((p, text));
            }
        }
    }
    out
}

/// A confidential read stands at the chain profile's final block (`op::final_block`), never at the `finalized` tag itself: a chain
/// whose chain profile says `Finality::Depth` may serve none (found on the PQZ pool's own chain copies).
#[test]
fn no_confidential_read_names_the_finalized_tag() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let tagged = |dir: &str| -> Vec<String> {
        let own = |p: &std::path::Path| !p.to_string_lossy().ends_with("_tests.rs");
        let files = sources(&src.join(dir)).into_iter().filter(|f| own(&f.0));
        let at = |(p, text): (std::path::PathBuf, String)| {
            let hits = text.lines().enumerate().filter(|(_, l)| {
                // `scaas-ua`'s own word of an account, by its name: that the words were read at the final block
                let l = l.replace(r#"("finalized", json!(true))"#, "");
                l.replace("Finality::Finalized", "").contains("::Finalized")
                    || l.contains("\"finalized\"")
            });
            let hits = hits.map(|(i, _)| format!("{}:{}", p.display(), i + 1));
            hits.collect::<Vec<_>>()
        };
        files.flat_map(at).collect()
    };
    let control = tagged("op");
    assert!(
        control.iter().any(|l| l.contains("mod.rs")),
        "control: `final_block` itself is found: {control:?}"
    );
    assert_eq!(tagged("confidential"), Vec::<String>::new());
}

/// Whether an attribute of the item at line `i` holds `gate`: its own alone, never the item's before it, and never one of several an
/// `any` takes.
fn attributed(lines: &[&str], i: usize, gate: &str) -> bool {
    let own = |l: &&&str| ["#[", "//"].iter().any(|p| l.trim_start().starts_with(p));
    lines[..i]
        .iter()
        .rev()
        .take_while(own)
        .any(|l| l.contains(gate) && !l.contains("any("))
}

/// Whether `file`'s module, or a module above it, is declared under `gate` (its `mod` line in the parent
/// module's file: `lib.rs`, `mod.rs` or the directory's own `.rs`).
fn module_gated(root: &std::path::Path, file: &std::path::Path, gate: &str) -> bool {
    let is_mod = file.file_name().is_some_and(|n| n == "mod.rs");
    let (stem, dir) = if is_mod {
        let d = file.parent().unwrap();
        (
            d.file_name().unwrap().to_str().unwrap().to_string(),
            d.parent().unwrap(),
        )
    } else {
        (
            file.file_stem().unwrap().to_str().unwrap().to_string(),
            file.parent().unwrap(),
        )
    };
    if file == root.join("lib.rs") {
        return false;
    }
    let parent = if dir == root {
        root.join("lib.rs")
    } else if dir.join("mod.rs").exists() {
        dir.join("mod.rs")
    } else {
        dir.with_extension("rs")
    };
    let Ok(t) = std::fs::read_to_string(&parent) else {
        return false;
    };
    let l: Vec<&str> = t.lines().collect();
    let own = l.iter().enumerate().any(|(i, x)| {
        let x = x.trim_start();
        (x.starts_with(&format!("mod {stem};")) || x.contains(&format!(" mod {stem};")))
            && attributed(&l, i, gate)
    });
    own || module_gated(root, &parent, gate)
}
