// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! pqz-vectors' command line (cx A-8): `--check` on a directory that does not exist fails by name and leaves it absent
//! (it never creates one; a typo is not a write). Only with the binary's features (prove, hazmat).
#![cfg(all(feature = "prove", feature = "hazmat"))]

#[test]
fn check_never_creates_the_directory() {
    let t = std::env::temp_dir().join(format!("pqz-vectors-absent-{}", std::process::id()));
    let d = t.join("no").join("such");
    let _ = std::fs::remove_dir_all(&t);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pqz-vectors"))
        .arg(&d)
        .arg("--check")
        .output()
        .unwrap();
    let created = t.exists();
    let _ = std::fs::remove_dir_all(&t);
    assert!(!created, "--check created {}", t.display());
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no such directory"),
        "{out:?}"
    );
}
