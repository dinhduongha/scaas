// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PTY harness (spec §14, Fable U16): the real binary on a pseudo-terminal, so crossterm's parser, raw mode and echo are
//! real. `openpty`, the child a session leader with the slave as its controlling terminal and stdio, a reader thread keeping
//! every byte of the master, writes, resizes, waits with deadlines (a condition variable on the collected bytes, never a sleep
//! loop), the screen replayed through `vt100`, the sequence kinds scanned through `vte`. Like tmux (the T1 verify record), the
//! harness answers the TUI's DA1 query and not its DECRQM of mode 1049, unless spawned with `alt` (then it confirms the
//! alternate screen). Unsafe here only (tests).
#![allow(
    dead_code,
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::cell::Cell;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_scaas-tui");
/// What the footer shows once a user profile is open (the picker shows no such action).
pub const OPEN: &str = "U lock user profile";
/// The longest any wait of a test takes.
pub const DEADLINE: Duration = Duration::from_secs(30);

type Out = Arc<(Mutex<Vec<u8>>, Condvar)>;

pub struct Pty {
    master: File,
    slave: Option<OwnedFd>,
    child: Option<Child>,
    pub pid: i32,
    out: Out,
    /// the slave's mode before the child started: canonical input, echo off (so a restore that leaves echo on, or raw mode,
    /// shows)
    pub original: libc::termios,
    /// the configuration and data directories (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`), removed on drop
    pub dirs: tempfile::TempDir,
    /// the input marks counted before the last write or resize: the next one waits for a mark past it
    pending: Cell<Option<usize>>,
    size: Cell<(u16, u16)>,
}

/// A fresh temporary directory for one run's configuration and data.
pub fn dirs() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// One binary at a time for the tests whose binary seals and opens vaults (scrypt, 128 MiB each): the memory stays bounded.
pub fn heavy() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const DECRQM: &[u8] = b"\x1b[?1049$p";
const DA1: &[u8] = b"\x1b[c";

fn count(b: &[u8], pat: &[u8]) -> usize {
    b.windows(pat.len()).filter(|w| *w == pat).count()
}

impl Pty {
    /// The binary on an 80 × 24 pseudo-terminal, with `args` and `env` (beside `TERM` and the XDG directories in `dirs`); the
    /// alternate screen not confirmed.
    pub fn spawn(args: &[&str], env: &[(&str, &str)], dirs: tempfile::TempDir) -> Pty {
        Pty::spawn_with(args, env, dirs, false)
    }

    /// As [`Pty::spawn`]; `alt`: the DECRQM query of mode 1049 answered "set" (the alternate screen confirmed).
    pub fn spawn_with(
        args: &[&str],
        env: &[(&str, &str)],
        dirs: tempfile::TempDir,
        alt: bool,
    ) -> Pty {
        let (mut m, mut s) = (0, 0);
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), &ws) },
            0
        );
        let (master, slave) = unsafe { (File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(s, &mut t) }, 0);
        t.c_lflag |= libc::ICANON | libc::ISIG;
        t.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ECHONL);
        assert_eq!(unsafe { libc::tcsetattr(s, libc::TCSANOW, &t) }, 0);
        let original = termios_of(s);

        let io = |fd: &OwnedFd| Stdio::from(fd.try_clone().unwrap());
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env_clear()
            .env("TERM", "xterm-256color")
            .env("XDG_CONFIG_HOME", dirs.path().join("config"))
            .env("XDG_DATA_HOME", dirs.path().join("data"))
            .stdin(io(&slave))
            .stdout(io(&slave))
            .stderr(io(&slave));
        for (k, v) in env {
            cmd.env(k, v);
        }
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let pid = child.id() as i32;

        let out: Out = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let (o, mut r) = (out.clone(), master.try_clone().unwrap());
        let mut answer = master.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (mut decrqm, mut da1) = (0, 0);
            // EIO once every slave descriptor is closed: the end
            while let Ok(n @ 1..) = r.read(&mut buf) {
                let mut g = o.0.lock().unwrap();
                g.extend_from_slice(&buf[..n]);
                // the answers, in the order a terminal gives them: DECRQM's (when `alt`), then DA1's
                for _ in decrqm..count(&g, DECRQM) {
                    if alt {
                        let _ = answer.write_all(b"\x1b[?1049;1$y");
                    }
                }
                decrqm = count(&g, DECRQM);
                for _ in da1..count(&g, DA1) {
                    let _ = answer.write_all(b"\x1b[?1;2c");
                }
                da1 = count(&g, DA1);
                drop(g);
                o.1.notify_all();
            }
        });
        Pty {
            master,
            slave: Some(slave),
            child: Some(child),
            pid,
            out,
            original,
            dirs,
            pending: Cell::new(None),
            size: Cell::new((24, 80)),
        }
    }

    /// Writes `bytes` as one piece, the TUI's input batch of its own: first waits until the TUI took the last piece (or
    /// resize) in a batch and drew the frame after it (its [`scaas_tui::INPUT_MARK`], a `test-hooks` build), so pieces never
    /// meet in one batch however late its input thread runs (it takes more than 8 keys in one batch as a paste, where no Enter
    /// acts: CLI-TUI-0008 (4)). One piece of more than 8 keys is a burst, as a test means it. No wait once the child is reaped,
    /// nor in a build without the hooks (whose PTY tests write `q` alone).
    pub fn write(&mut self, bytes: &[u8]) {
        self.taken();
        self.master.write_all(bytes).unwrap();
    }

    #[cfg(feature = "test-hooks")]
    fn taken(&self) {
        let marks = |b: &[u8]| count(b, scaas_tui::INPUT_MARK);
        if let Some(n) = self.pending.take().filter(|_| self.child.is_some()) {
            let ok = self.wait_until(DEADLINE, |b| marks(b) > n);
            assert!(ok, "the TUI drew no frame after the last piece of input");
        }
        self.pending.set(Some(marks(&self.bytes())));
    }

    #[cfg(not(feature = "test-hooks"))]
    fn taken(&self) {}

    /// A new size: the kernel sends `SIGWINCH` to the foreground process group (a piece of input, as [`Pty::write`]; the same
    /// size sends nothing).
    pub fn resize(&self, rows: u16, cols: u16) {
        if self.size.replace((rows, cols)) != (rows, cols) {
            self.taken();
        }
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) },
            0
        );
    }

    pub fn signal(&self, sig: i32) {
        assert_eq!(unsafe { libc::kill(self.pid, sig) }, 0);
    }

    /// Every byte the child wrote so far.
    pub fn bytes(&self) -> Vec<u8> {
        self.out.0.lock().unwrap().clone()
    }

    /// Waits until `cond` holds over the bytes, or `d` passed: whether it held.
    pub fn wait_until(&self, d: Duration, cond: impl Fn(&[u8]) -> bool) -> bool {
        let end = Instant::now() + d;
        let mut g = self.out.0.lock().unwrap();
        loop {
            if cond(&g) {
                return true;
            }
            let now = Instant::now();
            if now >= end {
                return false;
            }
            g = self.out.1.wait_timeout(g, end - now).unwrap().0;
        }
    }

    /// Waits until the replayed screen shows `text` (panics after [`DEADLINE`]).
    pub fn wait_for(&self, text: &str) {
        let ok = self.wait_until(DEADLINE, |b| screen(b).contents().contains(text));
        assert!(
            ok,
            "screen never showed {text:?}: {:?}",
            screen(&self.bytes()).contents()
        );
    }

    /// The picker's passphrase prompt answered; until the user profile is open.
    pub fn open_with(&mut self, pass: &str) {
        self.wait_for("Open the user profile");
        self.write(pass.as_bytes());
        self.write(b"\r");
        self.wait_for(OPEN);
    }

    /// Whether any byte arrives within `d` (no new byte: false).
    pub fn quiet_for(&self, d: Duration) -> bool {
        let n = self.bytes().len();
        !self.wait_until(d, |b| b.len() > n)
    }

    /// Waits for the child's exit (killed and a panic after [`DEADLINE`]), then for its last bytes.
    pub fn wait_exit(&mut self) -> ExitStatus {
        let mut child = self.child.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait());
        });
        let s = match rx.recv_timeout(DEADLINE) {
            Ok(s) => s.unwrap(),
            Err(_) => {
                unsafe { libc::kill(self.pid, libc::SIGKILL) };
                panic!("the child did not exit within {DEADLINE:?}");
            }
        };
        self.settle();
        s
    }

    /// Until no byte comes for 200 ms: the reader thread has read what the child wrote before it exited or stopped.
    pub fn settle(&self) {
        while !self.quiet_for(Duration::from_millis(200)) {}
    }

    /// Waits until the child stopped (`SIGSTOP`, `SIGTSTP`'s default): whether it did within [`DEADLINE`].
    pub fn stopped(&self) -> bool {
        let pid = self.pid;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut st = 0;
            let r = unsafe { libc::waitpid(pid, &mut st, libc::WUNTRACED) };
            let _ = tx.send(r == pid && libc::WIFSTOPPED(st));
        });
        let stopped = rx.recv_timeout(DEADLINE).unwrap_or(false);
        self.settle();
        stopped
    }

    /// The slave's mode now.
    pub fn termios(&self) -> libc::termios {
        termios_of(self.slave.as_ref().unwrap().as_raw_fd())
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.slave.take();
    }
}

fn termios_of(fd: i32) -> libc::termios {
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
    t
}

/// The modes that matter for a restore: the four flag words and the control characters.
pub fn same_mode(a: &libc::termios, b: &libc::termios) -> bool {
    a.c_iflag == b.c_iflag
        && a.c_oflag == b.c_oflag
        && a.c_cflag == b.c_cflag
        && a.c_lflag == b.c_lflag
        && a.c_cc == b.c_cc
}

/// The bytes replayed on an 80 × 24 terminal.
pub fn screen(bytes: &[u8]) -> vt100::Screen {
    replay(bytes, &[])
}

/// The bytes replayed from 80 × 24, the size changed to (rows, cols) at each byte offset of `sizes` (in order).
pub fn replay(bytes: &[u8], sizes: &[(usize, u16, u16)]) -> vt100::Screen {
    let nz = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    let mut p = vt100::Parser::new(nz(24), nz(80), 0);
    let mut at = 0;
    for &(off, rows, cols) in sizes {
        let off = off.min(bytes.len());
        p.process(&bytes[at..off]);
        p.set_size(nz(rows), nz(cols));
        at = off;
    }
    p.process(&bytes[at..]);
    p.screen().clone()
}

/// The index just past the last occurrence of `pat`.
pub fn after_last(bytes: &[u8], pat: &[u8]) -> Option<usize> {
    bytes
        .windows(pat.len())
        .rposition(|w| w == pat)
        .map(|i| i + pat.len())
}

pub fn contains(bytes: &[u8], pat: &[u8]) -> bool {
    bytes.windows(pat.len()).any(|w| w == pat)
}

/// Whether the screen replayed from `b` showed `what` at an input mark in `from..=to` (or at the end, when `to` is it).
#[cfg(feature = "test-hooks")]
pub fn on_screen(b: &[u8], from: usize, to: usize, what: &str) -> bool {
    let nz = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    let mut v = vt100::Parser::new(nz(24), nz(80), 0);
    let mark = scaas_tui::INPUT_MARK;
    let mut at = 0;
    for (i, w) in b.windows(mark.len()).enumerate() {
        if w == mark {
            v.process(&b[at..i]);
            at = i;
            if (from..=to).contains(&i) && v.screen().contents().contains(what) {
                return true;
            }
        }
    }
    v.process(&b[at..]);
    to >= b.len() && v.screen().contents().contains(what)
}

/// `what` in the stream: its bytes, or a screen that held it (ratatui skips a cell that did not change, so a value drawn over
/// another, its hyphens over an ASCII border, need not be contiguous).
#[cfg(feature = "test-hooks")]
pub fn drawn(b: &[u8], what: &str) -> bool {
    contains(b, what.as_bytes()) || on_screen(b, 0, b.len(), what)
}

/// The sequences outside the allow-list (spec §14): any OSC, DCS, APC, PM or SOS; a CSI other than cursor moves, erases,
/// SGR, the private modes 25, 1049 and 2004, and the start's DECRQM of mode 1049 and DA1 (spec §5.3).
pub fn foreign_sequences(bytes: &[u8]) -> Vec<String> {
    struct Scan(Vec<String>);
    impl vte::Perform for Scan {
        fn osc_dispatch(&mut self, _: &[&[u8]], _: bool) {
            self.0.push("OSC".into());
        }
        fn hook(&mut self, _: &vte::Params, _: &[u8], _: bool, c: char) {
            self.0.push(format!("DCS {c}"));
        }
        fn csi_dispatch(&mut self, params: &vte::Params, inter: &[u8], _: bool, c: char) {
            let ps: Vec<u16> = params.iter().flat_map(|p| p.iter().copied()).collect();
            let ok = match (inter, c) {
                ([], 'A' | 'B' | 'C' | 'D' | 'G' | 'H' | 'd' | 'f' | 'J' | 'K' | 'm') => true,
                ([b'?'], 'h' | 'l') => ps.iter().all(|p| matches!(p, 25 | 1049 | 2004)),
                // the start's two queries (spec §5.3): DECRQM of mode 1049, DA1
                ([b'?', b'$'], 'p') => ps == [1049],
                ([], 'c') => ps.iter().all(|p| *p == 0),
                _ => false,
            };
            if !ok {
                self.0.push(format!("CSI {inter:?} {ps:?} {c}"));
            }
        }
    }
    let mut s = Scan(Vec::new());
    let mut p = vte::Parser::new();
    p.advance(&mut s, bytes);
    // vte consumes APC, PM and SOS strings without a callback: their 7-bit introducers by bytes
    for (intro, name) in [(b"\x1b_", "APC"), (b"\x1b^", "PM"), (b"\x1bX", "SOS")] {
        if contains(bytes, intro) {
            s.0.push(name.into());
        }
    }
    s.0
}

pub fn aborted(s: &ExitStatus) -> bool {
    s.signal() == Some(libc::SIGABRT)
}
