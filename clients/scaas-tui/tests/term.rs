// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The start check and the hardening (plan T1; CLI-TUI-0017, spec §8).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/pty.rs"]
mod pty;

use scaas_sdk::{bits, Sdk};
use scaas_tui::check_features;

#[test]
fn start_refuses_feature_bits() {
    for (bit, name) in [
        (bits::RAW_NATIVE, "raw-native"),
        (bits::OPAQUE_CALLS, "opaque-calls"),
        (bits::NATIVE_NETWORKS, "native-networks"),
    ] {
        let r = check_features(Sdk::features() | bit).unwrap_err();
        assert_eq!((r.code, r.what.as_str()), ("FeatureRefused", name));
    }
    // the control: this build's own bits start
    assert_eq!(check_features(Sdk::features()), Ok(()));
}

/// The running binary has `RLIMIT_CORE` 0 and is not dumpable (its `/proc/<pid>/environ` closed to its own user); the
/// control: this test process's own is readable.
#[cfg(target_os = "linux")]
#[test]
fn core_dumps_off() {
    let mut p = pty::Pty::spawn(&[], &[], pty::dirs());
    p.wait_for("q quit");
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", p.pid)).unwrap();
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let v: Vec<&str> = core.split_whitespace().collect();
    assert_eq!((v[4], v[5]), ("0", "0"), "{core}");
    assert!(std::fs::read("/proc/self/environ").is_ok());
    let e = std::fs::read(format!("/proc/{}/environ", p.pid)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
    p.write(b"q");
    assert!(p.wait_exit().success());
}
