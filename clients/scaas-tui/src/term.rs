// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The terminal guard (CLI-TUI-10, CLI-TUI-16, spec §8): raw mode, the alternate screen and bracketed paste on entry; on every
//! exit the process handles (quit, `SIGHUP`, `SIGTERM`, `Internal`, a panic) the cells overwritten with spaces in two full
//! frames, the cursor homed, then the modes left. The panic hook restores, prints only the panic's location and aborts: no
//! unwind, nothing drawn or read after. [`harden`] turns core dumps off (`RLIMIT_CORE` 0; Linux `PR_SET_DUMPABLE` 0). UNAUDITED.
//!
//! Restoring writes its bytes to a duplicate of stdout's descriptor, past std's buffer: a frame half-written by another thread
//! never flushes after it (the panic path aborts, the others flush the frame first).

use crate::Refused;
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the terminal is set up now (raw mode, alternate screen): the panic hook restores only then.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether the terminal is set up now.
pub fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

/// Core dumps off (spec §8): `RLIMIT_CORE` 0 (soft and hard); on Linux the process not dumpable, which also blocks a same-user
/// `ptrace` and `/proc/<pid>/mem`. A failure refuses the start (`HardenFailed`).
pub fn harden() -> Result<(), Refused> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| Refused::new("HardenFailed", "RLIMIT_CORE"))?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| Refused::new("HardenFailed", "PR_SET_DUMPABLE"))?;
    // ponytail: macOS `ptrace(PT_DENY_ATTACH)` comes with the macOS gate (the secret rules are claimed on Linux first)
    Ok(())
}

/// Raw mode, the alternate screen, bracketed paste, the cursor hidden.
pub fn enter() -> Result<(), Refused> {
    use crossterm::{cursor, event, execute, terminal};
    let fail = |_| Refused::new("TerminalSetup", "the terminal");
    terminal::enable_raw_mode().map_err(fail)?;
    ACTIVE.store(true, Ordering::SeqCst);
    execute!(
        std::io::stdout(),
        terminal::EnterAlternateScreen,
        event::EnableBracketedPaste,
        cursor::Hide
    )
    .map_err(fail)?;
    Ok(())
}

/// The bytes that clear a `w` × `h` screen: spaces over every cell in two full frames, the cursor homed.
pub fn clear_bytes(w: u16, h: u16) -> Vec<u8> {
    let cells = usize::from(w) * usize::from(h);
    let mut b = Vec::with_capacity(2 * (cells + 8) + 32);
    for _ in 0..2 {
        b.extend_from_slice(b"\x1b[0m\x1b[H");
        b.resize(b.len() + cells, b' ');
    }
    b.extend_from_slice(b"\x1b[H");
    b
}

/// Clears and leaves: the cells overwritten, bracketed paste off, the cursor shown, the alternate screen left, raw mode off.
/// Idempotent; does nothing when the terminal is not set up.
pub fn restore() {
    if !ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let (w, h) = crossterm::terminal::size().unwrap_or((80, 24));
    let mut b = clear_bytes(w, h);
    b.extend_from_slice(b"\x1b[?2004l\x1b[?25h\x1b[?1049l");
    if let Ok(fd) = std::io::stdout().as_fd().try_clone_to_owned() {
        let mut f = std::fs::File::from(fd);
        let _ = f.write_all(&b);
        let _ = f.flush();
    }
    let _ = crossterm::terminal::disable_raw_mode();
}

/// The panic hook (CLI-TUI-10): restore, print only the location (the message may hold data), abort.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // held until the abort: another thread drawing blocks at its next write, so no frame follows the restore
        let _out = std::io::stdout().lock();
        restore();
        match info.location() {
            Some(l) => eprintln!("scaas-tui: internal error at {}:{}", l.file(), l.line()),
            None => eprintln!("scaas-tui: internal error"),
        }
        std::process::abort();
    }));
}

/// Stops the process (`SIGTSTP`'s default, which the TUI's handler replaced): the caller locked and restored first.
pub fn stop_self() {
    let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP);
}
