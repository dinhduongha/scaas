// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The terminal guard (CLI-TUI-0010, CLI-TUI-0016, spec §8): raw mode, the alternate screen and bracketed paste on entry; on every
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

/// The scrollback purge (CSI 3 J): only after a reveal where the alternate screen was not confirmed, on consent (CLI-TUI-0016).
pub const PURGE: &[u8] = b"\x1b[3J";

/// OSC 52: `text` onto the clipboard (CLI-TUI-0014; the App gives it public values only, and only when turned on).
pub fn osc52(text: &str) -> Vec<u8> {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(text);
    format!("\x1b]52;c;{b}\x07").into_bytes()
}

/// Whether the terminal confirms the alternate screen (spec §5.3): a DECRQM query of mode 1049 (`CSI ? 1049 $ p`) then DA1
/// (`CSI c`), read off the terminal before the input thread starts; confirmed only by `CSI ? 1049 ; 1 $ y` or `; 2 $ y`
/// before DA1's answer. No DA1 answer within a second also means "not confirmed" (the T1 verify record: tmux answers DA1,
/// not the DECRQM). Bytes after DA1's answer in the same read are dropped (typed during the start).
pub fn alt_screen_confirmed() -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut out = std::io::stdout();
    if out
        .write_all(b"\x1b[?1049$p\x1b[c")
        .and_then(|_| out.flush())
        .is_err()
    {
        return false;
    }
    let stdin = std::io::stdin();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    while got.len() < 256 && !da1_answered(&got) {
        let left = end.saturating_duration_since(std::time::Instant::now());
        let t = Timespec {
            tv_sec: left.as_secs() as _,
            tv_nsec: left.subsec_nanos() as _,
        };
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&t)) {
            Ok(n) if n > 0 => {}
            _ => break,
        }
        match rustix::io::read(&stdin, &mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(buf.get(..n).unwrap_or_default()),
            _ => break,
        }
    }
    let has = |p: &[u8]| got.windows(p.len()).any(|w| w == p);
    has(b"\x1b[?1049;1$y") || has(b"\x1b[?1049;2$y")
}

/// Whether `b` holds a DA1 answer: `CSI ?` digits and `;`, then `c`.
fn da1_answered(b: &[u8]) -> bool {
    b.windows(3).enumerate().any(|(i, w)| {
        w == b"\x1b[?"
            && b.get(i + 3..)
                .unwrap_or_default()
                .iter()
                .find(|c| !(c.is_ascii_digit() || **c == b';'))
                == Some(&b'c')
    })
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

/// The panic hook (CLI-TUI-0010): restore, print only the location (the message may hold data), abort.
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
