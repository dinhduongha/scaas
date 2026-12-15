// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 controller call 25d: the shipped library still refuses scaas-ua's `vectors`. A build that turns it on without
//! this crate's own test feature (`--features scaas-ua/vectors`, as a dependency's unification would) fails at lib.rs's
//! assert; the same check with the test feature compiles (the positive control). Each in its own target directory, so the
//! product build's is never touched. UNAUDITED.
use std::path::Path;
use std::process::Command;

fn check(features: &str, dir: &str) -> (bool, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target = root.join("target").join(dir);
    let out = Command::new(env!("CARGO"))
        .current_dir(root)
        .args([
            "check",
            "--locked",
            "--lib",
            "--features",
            features,
            "--target-dir",
        ])
        .arg(&target)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn release_build_refuses_vectors() {
    let (ok, err) = check("scaas-ua/vectors", "refuse-vectors");
    assert!(!ok, "a build with scaas-ua's vectors compiled");
    assert!(
        err.contains("ua-c must not build scaas-ua with feature `vectors`"),
        "{err}"
    );
    let (ok, err) = check("vectors", "vectors");
    assert!(ok, "the test-only build: {err}");
}
