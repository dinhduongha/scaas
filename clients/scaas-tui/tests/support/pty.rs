// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PTY harness (spec §14, Fable U16): the real binary on a pseudo-terminal, so crossterm's parser, raw mode and echo are
//! real. `openpty`, the child a session leader with the slave as its controlling terminal and stdio, a reader thread keeping
//! every byte of the master, writes, resizes, waits with deadlines (a condition variable on the collected bytes, never a sleep
//! loop), the screen replayed through `vt100`, the sequence kinds scanned through `vte`. Unsafe here only (tests).
#![allow(
    dead_code,
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_scaas-tui");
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
}

/// A fresh temporary directory for one run's configuration and data.
pub fn dirs() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

impl Pty {
    /// The binary on an 80 × 24 pseudo-terminal, with `args` and `env` (beside `TERM` and the XDG directories in `dirs`).
    pub fn spawn(args: &[&str], env: &[(&str, &str)], dirs: tempfile::TempDir) -> Pty {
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
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // EIO once every slave descriptor is closed: the end
            while let Ok(n @ 1..) = r.read(&mut buf) {
                o.0.lock().unwrap().extend_from_slice(&buf[..n]);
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
        }
    }

    pub fn write(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }

    /// A new size: the kernel sends `SIGWINCH` to the foreground process group.
    pub fn resize(&self, rows: u16, cols: u16) {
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

    /// Whether any byte arrives within `d` (no new byte: false).
    pub fn quiet_for(&self, d: Duration) -> bool {
        let n = self.bytes().len();
        !self.wait_until(d, |b| b.len() > n)
    }

    /// Waits for the child's exit (killed and a panic after [`DEADLINE`]).
    pub fn wait_exit(&mut self) -> ExitStatus {
        let mut child = self.child.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait());
        });
        match rx.recv_timeout(DEADLINE) {
            Ok(s) => s.unwrap(),
            Err(_) => {
                unsafe { libc::kill(self.pid, libc::SIGKILL) };
                panic!("the child did not exit within {DEADLINE:?}");
            }
        }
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
    let mut p = vt100::Parser::new(
        std::num::NonZeroU16::new(24).unwrap(),
        std::num::NonZeroU16::new(80).unwrap(),
        0,
    );
    p.process(bytes);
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

/// The sequences outside the allow-list (spec §14): any OSC, DCS, APC, PM or SOS; a CSI other than cursor moves, erases,
/// SGR and the private modes 25, 1049 and 2004.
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
