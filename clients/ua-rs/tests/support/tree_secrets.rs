// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The reader of smartcontracts/vectors/pqchat/tree-secrets/ (ARCH-POS-0041), included (`include!`) by every Rust reader:
// ua-rs tests/tree.rs, pqchat-core tests/tree_scenarios.rs, scaas-node src/tree_set.rs. The layout, the slug and the
// refusals are those of the writer's clients/clientkeys/scripts/tree-secrets-files.mjs: fixtures.json, then
// scenarios/NN-<slug>.json and lies/NNN-<slug>.json in file-name order, merged into the table's one document; a file whose
// name is not its index and its row's slug (a gap, a duplicate number, a renamed row) and any other entry are refused.

/// A row's file-name part: ASCII letters lower-cased, digits kept, every other run of bytes one `-`, none at either end.
fn tree_secrets_slug(name: &str) -> String {
    let mut s = String::new();
    for b in name.bytes().map(|b| b.to_ascii_lowercase()) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            s.push(b as char);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    s.trim_matches('-').to_string()
}

/// The table of `dir` (a `tree-secrets/` directory) as one document.
fn tree_secrets_at(dir: &std::path::Path) -> serde_json::Value {
    let read = |p: std::path::PathBuf| -> serde_json::Value {
        let t = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        serde_json::from_str(&t).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let names = |d: std::path::PathBuf| -> Vec<String> {
        let mut n: Vec<String> = std::fs::read_dir(&d)
            .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        n.sort();
        n
    };
    assert_eq!(
        names(dir.to_path_buf()),
        ["fixtures.json", "lies", "scenarios"],
        "tree-secrets/: its entries"
    );
    let serde_json::Value::Object(mut doc) = read(dir.join("fixtures.json")) else {
        panic!("tree-secrets/fixtures.json: not an object")
    };
    for (part, width) in [("scenarios", 2usize), ("lies", 3)] {
        let rows = names(dir.join(part))
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let r = read(dir.join(part).join(f));
                let name = r["name"].as_str().expect("a row's name");
                let want = format!("{i:0width$}-{}.json", tree_secrets_slug(name));
                assert_eq!(f, &want, "tree-secrets/{part}: file {i}");
                r
            })
            .collect();
        doc.insert(part.into(), serde_json::Value::Array(rows));
    }
    serde_json::Value::Object(doc)
}
