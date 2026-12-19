// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 24 (ZAP-0076; S4's BCF-0001: "the `ua-rs` facades … make no request at all"): the pool's code
//! links no socket, HTTP or filesystem crate and names no network, file or process API. `pool_facade_links_no_io`
//! reads `cargo tree` of this crate at the pool's features (`zether`, nothing else) against a deny table; the
//! source half reads the pool's modules for `std::net`, `std::fs` and `std::process`. Positive controls: the deny
//! table matches a tree that holds `tokio`, the source scan matches this repository's test reader (`std::fs`), and the
//! tree read holds the pool's own crates (an empty or failed `cargo tree` does not pass). UNAUDITED.
use std::path::Path;
use std::process::Command;

/// Crates that open a socket, speak HTTP or touch the file system, by name.
const DENY: &[&str] = &[
    "async-std",
    "attohttpc",
    "curl",
    "dirs",
    "directories",
    "fs-err",
    "fs_extra",
    "h2",
    "http",
    "hyper",
    "isahc",
    "memmap2",
    "mio",
    "notify",
    "reqwest",
    "rusqlite",
    "smol",
    "socket2",
    "surf",
    "tempfile",
    "tokio",
    "tungstenite",
    "ureq",
    "walkdir",
];
/// The source forms of a network, file or process API.
const DENY_SRC: &[&str] = &[
    "std::net",
    "std::fs",
    "std::process",
    "File::open",
    "TcpStream",
];

/// The package names of a `cargo tree --prefix none --format {p}` output.
fn packages(tree: &str) -> Vec<&str> {
    tree.lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}
fn denied(tree: &str) -> Vec<&str> {
    packages(tree)
        .into_iter()
        .filter(|p| DENY.contains(p))
        .collect()
}
fn denied_src(text: &str) -> Vec<&'static str> {
    DENY_SRC
        .iter()
        .copied()
        .filter(|d| text.contains(d))
        .collect()
}

/// A module's text up to its unit tests (`#[cfg(test)]` or `#[cfg(all(test, …))]` at the line start): what a build
/// without `test` compiles. `ragequit.rs`'s test reads `proofs.json` from the file system.
fn product(text: &str) -> &str {
    ["\n#[cfg(test)]", "\n#[cfg(all(test"]
        .iter()
        .filter_map(|m| text.find(m))
        .min()
        .map_or(text, |i| &text[..i])
}

#[test]
fn pool_facade_links_no_io() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(env!("CARGO"))
        .current_dir(dir)
        .args([
            "tree",
            "--offline",
            "--locked",
            "--no-default-features",
            "--features",
            "zether",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8(out.stdout).unwrap();
    let pk = packages(&tree);
    for own in ["scaas-ua", "zether-prover", "zether-pool"] {
        assert!(pk.contains(&own), "the tree read holds {own}");
    }
    assert_eq!(
        denied(&tree),
        Vec::<&str>::new(),
        "an I/O crate in the pool's closure"
    );
    // Positive control: the table matches a tree that holds one.
    assert_eq!(
        denied("scaas-ua v0.1.0\ntokio v1.47.0\nserde v1.0.0 (*)"),
        ["tokio"]
    );
}

#[test]
fn pool_source_names_no_io() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut read = 0;
    // every file under both directories, a submodule directory included (`cmd/`, Task 25)
    let mut todo = vec![
        dir.join("src/facade/zether_pool"),
        dir.join("src/wallet/pool"),
    ];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            assert_eq!(
                denied_src(product(&text)),
                Vec::<&str>::new(),
                "{}",
                p.display()
            );
            read += 1;
        }
    }
    assert!(read >= 20, "the pool's modules read ({read})");
    // Positive control: a test reader of this crate opens its vector files.
    let reader = std::fs::read_to_string(dir.join("tests/zether_pool_derive.rs")).unwrap();
    assert!(denied_src(&reader).contains(&"std::fs"));
    let rq = std::fs::read_to_string(dir.join("src/facade/zether_pool/ragequit.rs")).unwrap();
    assert_eq!(
        denied_src(&rq),
        ["std::fs"],
        "the unit test's read, cut by `product`"
    );
}
