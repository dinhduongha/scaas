// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The terminal guard on a real pseudo-terminal (plan T1; CLI-TUI-10, CLI-TUI-16): every handled exit restores the mode
//! (echo off as before), clears the cells and leaves the alternate screen; a panic on the UI thread or a worker, and an
//! `Internal`, end the process after the restore with nothing drawn or read after, and no panic message in the stream.
//! Feature `test-hooks` (the injected faults).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/pty.rs"]
mod pty;

use pty::{aborted, after_last, contains, dirs, foreign_sequences, same_mode, screen, Pty};
use std::time::Duration;

const LEAVE: &[u8] = b"\x1b[?1049l";
const CANARY: &[u8] = b"scaas-tui-canary-panic-5f1d";

/// The checks after an exit: the mode as before the start, the alternate screen blank when it was left, the main screen
/// back, nothing foreign in the stream, nothing drawn after leaving, and no echo of a later byte.
fn restored(p: &mut Pty, how: &str) {
    assert!(
        same_mode(&p.termios(), &p.original),
        "{how}: the mode was not restored"
    );
    let b = p.bytes();
    let end = after_last(&b, LEAVE)
        .unwrap_or_else(|| panic!("{how}: the alternate screen was never left"));
    let before = screen(&b[..end - LEAVE.len()]);
    assert!(
        before.alternate_screen(),
        "{how}: the clear ran outside the alternate screen"
    );
    assert!(
        before.contents().trim().is_empty(),
        "{how}: the cells were not cleared before leaving: {:?}",
        before.contents()
    );
    assert!(
        !screen(&b).alternate_screen(),
        "{how}: still in the alternate screen"
    );
    assert_eq!(foreign_sequences(&b), Vec::<String>::new(), "{how}");
    assert!(
        !contains(&b[end..], b"\x1b"),
        "{how}: drawn after the restore: {:?}",
        String::from_utf8_lossy(&b[end..])
    );
    assert!(
        !contains(&b, CANARY),
        "{how}: the panic message reached the terminal"
    );
    p.write(b"zz-after\n");
    assert!(
        p.quiet_for(Duration::from_millis(300)),
        "{how}: a byte was echoed after the exit"
    );
}

fn started(env: &[(&str, &str)]) -> Pty {
    let p = Pty::spawn(&[], env, dirs());
    p.wait_for("q quit");
    // the positive control of the clear check: the screen had our text, in the alternate screen
    let s = screen(&p.bytes());
    assert!(s.alternate_screen() && s.contents().contains("scaas-tui"));
    p
}

#[test]
fn guard_restores_on_handled_exits() {
    for how in ["quit", "SIGHUP", "SIGTERM"] {
        let mut p = started(&[]);
        match how {
            "quit" => p.write(b"q"),
            "SIGHUP" => p.signal(libc::SIGHUP),
            _ => p.signal(libc::SIGTERM),
        }
        let s = p.wait_exit();
        assert!(s.success(), "{how}: {s:?}");
        restored(&mut p, how);
    }
}

#[test]
fn panic_aborts() {
    for fault in ["panic-ui", "panic-worker", "internal"] {
        let mut p = started(&[("SCAAS_TUI_TEST_FAULT", fault)]);
        p.write(b"!");
        let s = p.wait_exit();
        let b = p.bytes();
        if fault == "internal" {
            assert_eq!(s.code(), Some(1), "{fault}: {s:?}");
            assert!(contains(&b, b"scaas-tui: Internal"), "{fault}");
        } else {
            assert!(aborted(&s), "{fault}: not aborted: {s:?}");
            // the hook ran: its location line
            assert!(
                contains(&b, b"scaas-tui: internal error at src/"),
                "{fault}"
            );
        }
        restored(&mut p, fault);
    }
}

/// The start check as the process runs it (the pure check is tests/term.rs): a refused bit stops the start with its message,
/// before the terminal is touched; the real bits start.
#[test]
fn start_refuses_feature_bits_process() {
    for (bit, name) in scaas_tui::REFUSED_FEATURES {
        let d = dirs();
        let o = std::process::Command::new(pty::BIN)
            .env_clear()
            .env("XDG_CONFIG_HOME", d.path().join("config"))
            .env("XDG_DATA_HOME", d.path().join("data"))
            .env("SCAAS_TUI_TEST_FEATURES", bit.to_string())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{name}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains(&format!("FeatureRefused: {name}")),
            "{name}: {err}"
        );
        assert!(o.stdout.is_empty(), "{name}: the terminal was touched");
    }
    let mut p = started(&[("SCAAS_TUI_TEST_FEATURES", "0")]);
    p.write(b"q");
    assert!(p.wait_exit().success());
}
