// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 controller call 25d: the shipped library still refuses scaas-ua's `vectors`. A build that turns it on without
//! this crate's own test feature (`--features scaas-ua/vectors`, as a dependency's unification would) fails at lib.rs's
//! assert; the same check with the test feature compiles (the positive control). Each in its own target directory, so the
//! product build's is never touched. UNAUDITED.
use std::path::Path;
use std::process::Command;

fn check(release: bool, features: &str, dir: &str) -> (bool, String) {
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
        .args(release.then_some("--release"))
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn release_build_refuses_vectors() {
    let (ok, err) = check(false, "scaas-ua/vectors", "refuse-vectors");
    assert!(!ok, "a build with scaas-ua's vectors compiled");
    assert!(
        err.contains("ua-c must not build scaas-ua with feature `vectors`"),
        "{err}"
    );
    let (ok, err) = check(false, "vectors", "vectors");
    assert!(ok, "the test-only build: {err}");
}

/// Review B-4: the test feature builds a debug library only. A release build with it (the product's file name, exporting
/// `scaas_ua_vectors_pool_call`) does not compile; a C or C++ caller has no load check of its own.
#[test]
fn release_build_refuses_the_test_feature() {
    let (ok, err) = check(true, "vectors", "vectors-release");
    assert!(
        !ok,
        "a release build with the test feature `vectors` compiled"
    );
    assert!(
        err.contains("ua-c's feature `vectors` is test-only: never in a release build"),
        "{err}"
    );
}
