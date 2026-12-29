// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pinned chain profiles (plan T1; CLI-TUI-0011): the compiled-in text is checked against the build's digest; another digest is
//! refused; `--chain-profiles` exists only in a `dev-chain-profiles` build, which draws the file's digest as a banner.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/pty.rs"]
mod pty;

use scaas_tui::chain_profiles::{pinned, sha256_hex, RELEASE, RELEASE_SHA256};

#[test]
fn profiles_pinned() {
    // the control: the compiled-in chain profiles under the build's digest
    assert!(pinned(RELEASE, RELEASE_SHA256).is_ok());
    assert_eq!(sha256_hex(RELEASE), RELEASE_SHA256);
    // a chain profile file whose digest differs from the build's, two ways
    let other = RELEASE.replace("[]", "[ ]");
    assert_ne!(other, RELEASE);
    assert_eq!(
        pinned(&other, RELEASE_SHA256).unwrap_err().code,
        "ChainProfilesDigest"
    );
    assert_eq!(
        pinned(RELEASE, &sha256_hex(&other)).unwrap_err().code,
        "ChainProfilesDigest"
    );
    dev_option();
}

/// Without `dev-chain-profiles` the option does not exist: the start stops before the terminal is touched.
#[cfg(not(feature = "dev-chain-profiles"))]
fn dev_option() {
    let d = pty::dirs();
    let f = d.path().join("p.json");
    std::fs::write(&f, RELEASE).unwrap();
    let o = std::process::Command::new(pty::BIN)
        .arg("--chain-profiles")
        .arg(&f)
        .env_clear()
        .env("XDG_CONFIG_HOME", d.path().join("config"))
        .env("XDG_DATA_HOME", d.path().join("data"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("ArgumentUnknown"));
    assert!(o.stdout.is_empty());
}

/// With `dev-chain-profiles` the option takes a file and the screen carries its digest.
#[cfg(feature = "dev-chain-profiles")]
fn dev_option() {
    let d = pty::dirs();
    let f = d.path().join("p.json");
    let text = r#"{"chain_profiles":[]}"#;
    std::fs::write(&f, text).unwrap();
    let mut p = pty::Pty::spawn(&["--chain-profiles", f.to_str().unwrap()], &[], d);
    p.wait_for("DEVELOPMENT BUILD (dev-chain-profiles): chain profiles from a file");
    p.wait_for(&format!("sha256 {}", sha256_hex(text)));
    p.write(b"q");
    assert!(p.wait_exit().success());
}
