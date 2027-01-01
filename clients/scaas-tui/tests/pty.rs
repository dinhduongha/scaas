// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The terminal guard on a real pseudo-terminal (plan T1; CLI-TUI-0010, CLI-TUI-0016): every handled exit restores the mode
//! (echo off as before), clears the cells and leaves the alternate screen; a panic on the UI thread or a worker, and an
//! `Internal`, end the process after the restore with nothing drawn or read after, and no panic message in the stream.
//! Feature `test-hooks` (the injected faults).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/pty.rs"]
mod pty;
#[path = "support/user_profile.rs"]
mod user_profile;

use pty::{aborted, after_last, contains, dirs, foreign_sequences, same_mode, screen, Pty, OPEN};
use std::time::Duration;
use user_profile::PROFILE_PASS;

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
    p.wait_for(OPEN);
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

// ---- plan T3: the seed screens on the real binary (spec §5.3, §8, §14; CLI-TUI-0015, CLI-TUI-0016) ----

use pty::{heavy, replay};

/// high-entropy canaries (no dictionary word)
const PASS: &str = "Kq7Zt9Vx3Rm2Pw8L";
const BIP: &str = "Hd5Wq2Xn9Ty4Bk7M";
const IMPORT_PASS: &str = "Vb3Jm8Qs1Xe6Ny4D";
const WRONG_WORD: &str = "Xj4Qp8Lz";
const TWELVE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn start_seeds(env: &[(&str, &str)], d: tempfile::TempDir, alt: bool) -> Pty {
    let mut p = Pty::spawn_with(&[], env, d, alt);
    p.wait_for(OPEN);
    // the first secret asks the user profile's passphrase first (CLI-UPR-0002)
    p.write(b"n");
    p.wait_for("Set the user profile's passphrase");
    p.write(PROFILE_PASS.as_bytes());
    p.write(b"\t");
    p.write(PROFILE_PASS.as_bytes());
    p.write(b"\r");
    p.wait_for("A new seed");
    p.write(b"\x1b");
    p.wait_for(OPEN);
    p
}

/// The screen's rows, one per line (vt100's `contents` joins a row filled to its last column with the next).
fn rows_of(s: &vt100::Screen) -> String {
    s.rows(0, s.size().1.get()).collect::<Vec<_>>().join("\n")
}

fn contents(p: &Pty) -> String {
    rows_of(&screen(&p.bytes()))
}

/// A new seed through its form, up to the gate (the seed unlocked, its backup pending).
fn to_gate(p: &mut Pty, label: &str) {
    p.write(b"n");
    p.wait_for("A new seed");
    p.write(label.as_bytes());
    p.write(b"\t");
    p.write(PASS.as_bytes());
    p.write(b"\t");
    p.write(PASS.as_bytes());
    p.write(b"\r");
    p.wait_for("Type reveal and press Enter");
}

/// The words on a screen: `n word` pairs, 1 to 24.
fn words_on(text: &str) -> Vec<String> {
    let mut found = std::collections::BTreeMap::new();
    for line in text.lines() {
        let t: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || c == '|')
            .filter(|s| !s.is_empty())
            .collect();
        for w in t.windows(2) {
            if let Ok(n @ 1..=24) = w[0].parse::<usize>() {
                if w[1].chars().all(|c| c.is_ascii_lowercase()) {
                    found.insert(n, w[1].to_string());
                }
            }
        }
    }
    found.into_values().collect()
}

/// The gate passed: the words as the reveal frame shows them.
fn reveal(p: &mut Pty) -> Vec<String> {
    p.write(b"reveal");
    p.write(b"\r");
    p.wait_for("shown once");
    let ok = p.wait_until(pty::DEADLINE, |b| {
        words_on(&rows_of(&screen(b))).len() == 24
    });
    assert!(ok, "{}", contents(p));
    words_on(&contents(p))
}

/// The reveal left (the purge offer answered when `purge` says), the three asked words typed: back on the list.
fn leave_and_check(p: &mut Pty, words: &[String], purge: Option<bool>) {
    p.write(b"\r");
    if let Some(consent) = purge {
        p.wait_for("did not confirm its alternate screen");
        p.write(if consent { b"\r" } else { b"\x1b" });
    }
    p.wait_for("(secret)");
    let text = contents(p);
    let asked: Vec<usize> = text
        .lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            let i = t.iter().position(|x| *x == "word")?;
            t.get(i + 1)?.parse().ok()
        })
        .collect();
    assert_eq!(asked.len(), 3, "{text}");
    for n in asked {
        p.write(words[n - 1].as_bytes());
        p.write(b"\r");
    }
    p.wait_for("q quit");
}

fn find(b: &[u8], pat: &[u8]) -> Option<usize> {
    b.windows(pat.len()).position(|w| w == pat)
}

/// Three consecutive words of the phrase, in order, on one line of `text`.
fn visible(text: &str, words: &[String]) -> bool {
    text.lines().any(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        words.windows(3).any(|w3| {
            let mut at = 0;
            w3.iter()
                .all(|w| match t.iter().skip(at).position(|x| x == w) {
                    Some(i) => {
                        at += i + 1;
                        true
                    }
                    None => false,
                })
        })
    })
}

/// The bytes `from..to` replayed after every escape sequence's start (the screen as it was at each step of every frame):
/// the first offset where three consecutive words show, and that screen.
fn shown_between(
    b: &[u8],
    sizes: &[(usize, u16, u16)],
    from: usize,
    to: usize,
    words: &[String],
) -> Option<(usize, String)> {
    let nz = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    let mut p = vt100::Parser::new(nz(24), nz(80), 0);
    let mut sizes = sizes.iter().peekable();
    let mut at = 0;
    let mut feed = |p: &mut vt100::Parser, end: usize, at: &mut usize| {
        while let Some(&&(off, r, c)) = sizes.peek() {
            if off > end {
                break;
            }
            p.process(&b[*at..off.max(*at)]);
            *at = off.max(*at);
            p.set_size(nz(r), nz(c));
            sizes.next();
        }
        p.process(&b[*at..end]);
        *at = end;
    };
    feed(&mut p, from, &mut at);
    let cuts: Vec<usize> = (from + 1..to)
        .filter(|i| b[*i] == 0x1b)
        .chain([to])
        .collect();
    for c in cuts {
        feed(&mut p, c, &mut at);
        let t = rows_of(p.screen());
        if visible(&t, words) {
            return Some((c, t));
        }
    }
    None
}

#[test]
fn reveal_shown_only_in_reveal() {
    let _h = heavy();
    let mut p = start_seeds(&[], dirs(), true);
    to_gate(&mut p, "replay");
    let before = p.bytes().len();
    let words = reveal(&mut p);
    assert_eq!(words.len(), 24);
    let mut sizes = vec![];
    // a resize during the reveal: drawn again at the new size, still the reveal
    for (rows, cols) in [(30, 100), (24, 80)] {
        sizes.push((p.bytes().len(), rows, cols));
        p.resize(rows, cols);
        let s = sizes.clone();
        let w = words.clone();
        let ok = p.wait_until(pty::DEADLINE, |b| {
            let t = rows_of(&replay(b, &s));
            t.contains(&format!("24 {}", w[23])) && visible(&t, &w)
        });
        assert!(
            ok,
            "{rows}x{cols}: {}",
            rows_of(&replay(&p.bytes(), &sizes))
        );
    }
    // the reveal frame drawn whole before the leave's offset is taken
    p.settle();
    let leave = p.bytes().len();
    // positive control of the check: the reveal frame shows them
    assert!(visible(&rows_of(&replay(&p.bytes(), &sizes)), &words));
    leave_and_check(&mut p, &words, None);
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    assert_eq!(
        shown_between(&b, &sizes, 0, before, &words),
        None,
        "before the reveal"
    );
    // left: the first bytes after the Enter are the overwrite; from its end on, never again
    let clear = scaas_tui::term::clear_bytes(80, 24);
    let gone = b[leave..]
        .windows(clear.len())
        .position(|w| w == clear.as_slice())
        .map(|i| leave + i + clear.len())
        .expect("no overwrite after the reveal");
    // ... the first thing after the Enter: before the check's first frame
    let check = find(&b[leave..], b"Check the backup").map(|i| leave + i);
    assert!(
        check.is_some_and(|c| gone <= c),
        "the check drawn before the overwrite"
    );
    assert_eq!(
        shown_between(&b, &sizes, gone, b.len(), &words),
        None,
        "after the reveal"
    );
}

#[test]
fn purge_only_when_unconfirmed() {
    let _h = heavy();
    // the alternate screen confirmed: no offer and no CSI 3 J at any point, exit included
    let mut p = start_seeds(&[], dirs(), true);
    to_gate(&mut p, "confirmed");
    let w = reveal(&mut p);
    leave_and_check(&mut p, &w, None);
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    assert!(
        !contains(&b, scaas_tui::term::PURGE),
        "a purge with the alternate screen confirmed"
    );
    assert!(!String::from_utf8_lossy(&b).contains("did not confirm"));
    // not confirmed: offered after the reveal; refused: none; consented: one, after the consent
    let mut p = start_seeds(&[], dirs(), false);
    to_gate(&mut p, "first");
    let w = reveal(&mut p);
    leave_and_check(&mut p, &w, Some(false));
    assert!(
        !contains(&p.bytes(), scaas_tui::term::PURGE),
        "a purge without consent"
    );
    to_gate(&mut p, "second");
    reveal(&mut p);
    p.write(b"\r");
    p.wait_for("did not confirm its alternate screen");
    let at = p.bytes().len();
    p.write(b"\r");
    p.wait_for("(secret)");
    let b = p.bytes();
    assert!(
        contains(&b[at..], scaas_tui::term::PURGE),
        "no purge after consent"
    );
    assert_eq!(
        b.windows(4)
            .filter(|x| *x == scaas_tui::term::PURGE)
            .count(),
        1
    );
    p.write(b"\x1b");
    p.wait_for("q quit");
    p.write(b"q");
    assert!(p.wait_exit().success());
    assert_eq!(
        p.bytes()
            .windows(4)
            .filter(|x| *x == scaas_tui::term::PURGE)
            .count(),
        1,
        "a purge at exit"
    );
}

/// A seed unlocked, on the list: the start of the hang-up and suspend tests.
fn unlocked(report: &std::path::Path) -> Pty {
    unlocked_under(report, "")
}

fn unlocked_under(report: &std::path::Path, fault: &str) -> Pty {
    let d = dirs();
    let r = report.to_str().unwrap().to_owned();
    let env = [
        ("SCAAS_TUI_TEST_REPORT", r.as_str()),
        ("SCAAS_TUI_TEST_FAULT", fault),
    ];
    let mut p = start_seeds(&env, d, true);
    to_gate(&mut p, "held");
    p.write(b"\x1b");
    p.wait_for("> unlocked");
    p
}

#[test]
fn hangup_locks() {
    let _h = heavy();
    let r = tempfile::tempdir().unwrap();
    let report = r.path().join("report");
    let mut p = unlocked(&report);
    p.signal(libc::SIGHUP);
    assert!(p.wait_exit().success());
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        "unlocked=0\n",
        "the hang-up did not lock all first"
    );
    restored(&mut p, "SIGHUP after an unlock");
}

/// A failed draw (the terminal gone, its `SIGHUP` not read yet) is the hang-up: the same way out, every seed locked first.
#[test]
fn draw_error_locks() {
    let _h = heavy();
    let r = tempfile::tempdir().unwrap();
    let report = r.path().join("report");
    let mut p = unlocked_under(&report, "draw");
    p.write(b"!");
    assert!(p.wait_exit().success(), "left by an error, not a quit");
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        "unlocked=0\n",
        "a failed draw did not lock all first"
    );
}

#[test]
fn suspend_locks() {
    suspended(|p| p.signal(libc::SIGTSTP));
}

/// `Ctrl-Z`, which raw mode takes from the terminal, is the same suspend.
#[test]
fn ctrl_z_locks() {
    suspended(|p| p.write(b"\x1a"));
}

fn suspended(by: impl Fn(&mut Pty)) {
    let _h = heavy();
    let r = tempfile::tempdir().unwrap();
    let report = r.path().join("report");
    let mut p = unlocked(&report);
    let at = p.bytes().len();
    by(&mut p);
    assert!(p.stopped(), "not stopped");
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        "unlocked=0\n",
        "stopped before lock_all"
    );
    let b = p.bytes();
    assert!(
        contains(&b[at..], &scaas_tui::term::clear_bytes(80, 24)),
        "not cleared"
    );
    let s = screen(&b);
    assert!(!s.alternate_screen() && s.contents().trim().is_empty());
    p.signal(libc::SIGCONT);
    p.wait_for("> locked");
    assert!(screen(&p.bytes()).alternate_screen());
    p.write(b"q");
    assert!(p.wait_exit().success());
}

fn files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return vec![];
    };
    rd.flat_map(|e| {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p)
        } else {
            vec![p]
        }
    })
    .collect()
}

#[test]
fn secret_scan() {
    let _h = heavy();
    let d = dirs();
    let (config, data) = (d.path().join("config"), d.path().join("data"));
    let mut p = start_seeds(&[], d, true);
    let clear = scaas_tui::term::clear_bytes(80, 24);
    let mut cleared = vec![];
    // generate, the reveal, the check
    to_gate(&mut p, "scan");
    let words = reveal(&mut p);
    let at = p.bytes().len();
    leave_and_check(&mut p, &words, None);
    let b = p.bytes();
    let first_clear = find(&b[at..], &clear);
    let check = find(&b[at..], b"Check the backup");
    cleared.push((
        "after the reveal, before the check",
        first_clear.zip(check).is_some_and(|(c, k)| c < k),
    ));
    // lock, unlock with the canary
    let at = p.bytes().len();
    p.write(b"L");
    p.wait_for("> locked");
    cleared.push(("at lock", contains(&p.bytes()[at..], &clear)));
    p.write(b"\r");
    p.wait_for("The seed's vault passphrase");
    p.write(PASS.as_bytes());
    p.write(b"\r");
    p.wait_for("> unlocked");
    // a hidden set
    p.write(b"H");
    p.wait_for("Open a hidden set");
    for s in [PASS, BIP, BIP] {
        p.write(s.as_bytes());
        p.write(b"\t");
    }
    // the Tabs went round to the first field again: Enter walks to the last and submits
    p.write(b"\r\r\r");
    p.wait_for("hidden set, this session only");
    // an import: a wrong word typed and deleted first, then the twelve, then the passphrase twice
    p.write(b"i");
    p.wait_for("Import a seed");
    p.write(b"imported\t");
    p.write(WRONG_WORD.as_bytes());
    p.write(&[0x7f; 8]);
    for w in TWELVE.split(' ') {
        p.write(w.as_bytes());
        p.write(b"\t");
    }
    p.write(&[b'\t'; 12]);
    p.write(IMPORT_PASS.as_bytes());
    p.write(b"\t");
    p.write(IMPORT_PASS.as_bytes());
    p.write(b"\r");
    p.wait_for("short_seed");
    // suspend and continue
    let at = p.bytes().len();
    p.signal(libc::SIGTSTP);
    assert!(p.stopped());
    cleared.push(("at suspend", contains(&p.bytes()[at..], &clear)));
    p.signal(libc::SIGCONT);
    p.wait_for("q quit");
    // exit
    let at = p.bytes().len();
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    cleared.push(("at exit", contains(&b[at..], &clear)));
    for (when, ok) in cleared {
        assert!(ok, "no overwrite and two full frames {when}");
    }
    // the typed secrets: never in the stream (the drawn words are, the scan's positive control)
    assert!(contains(&b, words[0].as_bytes()));
    for c in [PASS, BIP, IMPORT_PASS, WRONG_WORD, PROFILE_PASS] {
        assert!(!contains(&b, c.as_bytes()), "{c} reached the terminal");
    }
    if !words.iter().any(|w| w == "abandon" || w == "about") {
        assert!(
            !contains(&b, b"abandon") && !contains(&b, b"about"),
            "an imported word drawn"
        );
    }
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
    // nothing written under the configuration directory; no canary in the data directory
    assert_eq!(files(&config), Vec::<std::path::PathBuf>::new());
    let stored = files(&data);
    assert!(!stored.is_empty(), "the keystore was written (control)");
    for f in stored {
        let bytes = std::fs::read(&f).unwrap();
        for c in [PASS, BIP, IMPORT_PASS, WRONG_WORD, PROFILE_PASS] {
            assert!(!contains(&bytes, c.as_bytes()), "{c} in {f:?}");
        }
    }
    restored(&mut p, "secret_scan exit");
}

// ---- plan T5, first half: the confirm gate on the real binary (CLI-TUI-0008 (4), (5), (6); spec §6, §14) ----
// No chain runs here: the hook (feature `test-hooks`, key `!`) opens a fixed prepared value with its quote (`review`), or a
// filled pay form (`form`); `SCAAS_TUI_TEST_OPS` names a file the Runner writes `ops=<n>` to, the prepare and submit
// commands it ran. The hook's submit reaches no SDK object ("nothing was signed: PreparedUnknown"): the controls' sign.

const SIGNED_NOTHING: &str = "nothing was signed: PreparedUnknown";
const PROMPT: &str = "Ctrl-Y: sign and send";

fn hooked(fault: &str) -> (Pty, std::path::PathBuf) {
    let d = dirs();
    let ops = d.path().join("ops");
    let o = ops.to_str().unwrap().to_string();
    let p = Pty::spawn(
        &[],
        &[("SCAAS_TUI_TEST_FAULT", fault), ("SCAAS_TUI_TEST_OPS", &o)],
        d,
    );
    p.wait_for(OPEN);
    (p, ops)
}

/// A fixed wait on the wall clock (the settle interval is time, not quiet: a tick's frame writes a few bytes each second).
fn pause(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn ops(f: &std::path::Path) -> usize {
    std::fs::read_to_string(f)
        .ok()
        .and_then(|s| s.trim().strip_prefix("ops=")?.parse().ok())
        .unwrap_or(0)
}

/// Pages down, one key and one frame at a time, until the prompt is drawn.
fn page_to_prompt(p: &mut Pty) {
    for _ in 0..10 {
        if contents(p).contains(PROMPT) {
            return;
        }
        p.write(b"\x1b[6~");
        p.settle();
    }
    panic!("the prompt was never drawn: {}", contents(p));
}

/// The hook's review open and read to its prompt.
fn review_read(p: &mut Pty) {
    p.write(b"!");
    p.wait_for("Every line below");
    page_to_prompt(p);
}

/// Neither a burst of keys nor a bracketed paste of `<id>\n…\x19` confirms on the review, or submits a form by its newline;
/// the controls: one `Ctrl-Y`, one Enter.
#[test]
fn paste_never_confirms() {
    let (mut p, f) = hooked("review");
    review_read(&mut p);
    pause(700);
    // unbracketed: 13 keys in one batch, a newline and Ctrl-Y among them
    p.write(b"0xabcdef0123\n\x19");
    p.settle();
    p.write(b"\x1b[200~0xabcdef\n\x19\x1b[201~");
    p.settle();
    pause(700);
    assert!(!contents(&p).contains(SIGNED_NOTHING), "{}", contents(&p));
    assert_eq!(ops(&f), 0, "a paste confirmed");
    p.write(b"\x19");
    p.wait_for(SIGNED_NOTHING);
    assert_eq!(ops(&f), 1, "the control");
    p.write(b"\x1b");
    p.settle();
    p.write(b"q");
    assert!(p.wait_exit().success());

    // a form: a bracketed paste of a newline, then a burst ending in Enter, into its last field
    let (mut p, f) = hooked("form");
    p.write(b"!");
    p.wait_for("Pay (with its PayMeta)");
    // the hook's `!` was typed into the field it opened on
    p.write(&[0x7f]);
    p.settle();
    p.write(b"\x1b[200~\r\x1b[201~");
    p.settle();
    p.write(&[0x7f; 4]);
    p.settle();
    p.write(b"0123456789\r");
    p.settle();
    pause(300);
    assert_eq!(
        ops(&f),
        0,
        "a newline in a paste submitted: {}",
        contents(&p)
    );
    p.write(&[0x7f; 20]);
    p.settle();
    p.write(b"\r");
    assert!(
        p.wait_until(pty::DEADLINE, |_| ops(&f) == 1),
        "the control: Enter alone prepares"
    );
    p.settle();
    p.write(b"\x1b");
    p.settle();
    p.write(b"q");
    assert!(p.wait_exit().success());
}

/// A held `Ctrl-Y` (a key every 100 ms, from before the prompt settled) never confirms: without the kitty protocol the
/// terminal reports no repeat, and a `Ctrl-Y` within 500 ms of the last one is ignored. The control: one press after a pause.
#[test]
fn repeat_never_confirms() {
    let (mut p, f) = hooked("review");
    review_read(&mut p);
    for _ in 0..15 {
        p.write(b"\x19");
        std::thread::sleep(Duration::from_millis(100));
    }
    p.settle();
    assert!(!contents(&p).contains(SIGNED_NOTHING), "{}", contents(&p));
    assert_eq!(ops(&f), 0, "a repeat confirmed");
    pause(700);
    p.write(b"\x19");
    p.wait_for(SIGNED_NOTHING);
    assert_eq!(ops(&f), 1);
    p.write(b"\x1b");
    p.settle();
    p.write(b"q");
    assert!(p.wait_exit().success());
}

/// Below 80 × 24 on the review `Ctrl-Y` does nothing; back at 80 × 24 every line is drawn again before it counts.
#[test]
fn resize_kills_confirm() {
    let (mut p, f) = hooked("review");
    review_read(&mut p);
    pause(700);
    p.resize(24, 79);
    p.wait_for("too small");
    pause(700);
    p.write(b"\x19");
    p.settle();
    pause(300);
    assert_eq!(ops(&f), 0, "confirmed below 80 x 24");
    p.resize(24, 80);
    p.wait_for(PROMPT);
    pause(700);
    p.write(b"\x19");
    p.settle();
    pause(300);
    assert_eq!(ops(&f), 0, "the lines drawn before the resize counted");
    // the control: the document again from its top, then confirmed
    for _ in 0..4 {
        p.write(b"\x1b[5~");
        p.settle();
    }
    page_to_prompt(&mut p);
    pause(700);
    p.write(b"\x19");
    p.wait_for(SIGNED_NOTHING);
    assert_eq!(ops(&f), 1);
    p.write(b"\x1b");
    p.settle();
    p.write(b"q");
    assert!(p.wait_exit().success());
}

/// Quit and hang-up with a signed row whose send is never reported (the hook's `signed` row): the wait is said on screen,
/// bounded (the hook shortens the 30 s to 3 s: `SCAAS_TUI_TEST_QUIT_MS`, read only in a `test-hooks` build), then every
/// seed locked and the process exits restored. The control: without the row, `q` exits at once. The 30 s itself is held by
/// tests/activity.rs `quit_waits_at_most_30_s`.
#[test]
fn quit_waits_for_sent() {
    for how in ["quit", "SIGHUP", "control"] {
        let r = tempfile::tempdir().unwrap();
        let report = r.path().join("report");
        let rep = report.to_str().unwrap().to_owned();
        let mut p = Pty::spawn(
            &[],
            &[
                ("SCAAS_TUI_TEST_FAULT", "signed"),
                ("SCAAS_TUI_TEST_QUIT_MS", "3000"),
                ("SCAAS_TUI_TEST_REPORT", rep.as_str()),
            ],
            dirs(),
        );
        p.wait_for(OPEN);
        if how != "control" {
            p.write(b"!");
            p.settle();
        }
        let t0 = std::time::Instant::now();
        match how {
            "SIGHUP" => p.signal(libc::SIGHUP),
            _ => p.write(b"q"),
        }
        if how == "control" {
            assert!(p.wait_exit().success());
            assert!(
                t0.elapsed() < Duration::from_millis(2500),
                "the control waited"
            );
        } else {
            p.wait_for("Quitting: waiting at most 3 s for 1 signed");
            assert!(p.wait_exit().success(), "{how}");
            let took = t0.elapsed();
            assert!(
                took >= Duration::from_millis(2800),
                "{how}: no wait ({took:?})"
            );
            assert!(
                took < Duration::from_secs(10),
                "{how}: unbounded ({took:?})"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&report).unwrap(),
            "unlocked=0\n",
            "{how}: not locked before the exit"
        );
        restored(&mut p, how);
    }
}

// ---- plan T14 part A: the vault's secrets on the real binary (CLI-PQV-0004, CLI-TUI-0004, CLI-TUI-0016; spec §14) ----
// No chain: the hook (`fault` `vault`, key `!`) opens the operations list of a fixed UA row; the Runner answers the vault's
// commands with one vault and one login (`SCAAS_TUI_TEST_VAULT_PW` its password) once the passphrase typed is
// `SCAAS_TUI_TEST_VAULT_PASS`.

#[cfg(feature = "pqvault")]
const VAULT_PASS: &str = "Wq8Lm3Zt6Rk1Vy9X";
#[cfg(feature = "pqvault")]
const VAULT_PW: &str = "Pz4Nc7Hs2Qj5Tb8G";

/// The vault passphrase and an item's `password` as high-entropy canaries through unlock (a wrong one first), the reveal,
/// leaving the item and the lock: the passphrase never in the raw bytes; the password only between its reveal and the
/// overwrite that leaving the item writes (the positive control: it is there), never after; neither in the `--log` file; no
/// foreign sequence.
#[cfg(feature = "pqvault")]
#[test]
fn secret_scan_vault() {
    let _h = heavy();
    let d = dirs();
    let log = d.path().join("tui.log");
    let l = log.to_str().unwrap().to_string();
    let mut p = Pty::spawn(
        &["--log", &l],
        &[
            ("SCAAS_TUI_TEST_FAULT", "vault"),
            ("SCAAS_TUI_TEST_VAULT_PASS", VAULT_PASS),
            ("SCAAS_TUI_TEST_VAULT_PW", VAULT_PW),
        ],
        d,
    );
    p.wait_for(OPEN);
    p.write(b"!");
    p.wait_for("PqVault: your vaults");
    p.write(b"\r");
    p.wait_for("offers    unlock");
    p.write(b"\r");
    p.wait_for("Unlock the vault");
    p.write(b"Wrong4Pass7Here2");
    p.write(b"\r");
    p.wait_for("PassphraseWrong");
    p.write(&[0x7f; 16]);
    p.write(VAULT_PASS.as_bytes());
    p.write(b"\r");
    p.wait_for("Items");
    p.write(b"\r");
    p.wait_for("(secret)");
    let before = p.bytes().len();
    p.write(b"v");
    p.wait_for(VAULT_PW);
    p.settle();
    let shown = p.bytes().len();
    // leaving the item: the overwrite, then the items again
    p.write(b"\x1b");
    let ok = p.wait_until(pty::DEADLINE, |b| {
        let s = pty::screen(b).contents();
        s.contains("Items") && !s.contains(VAULT_PW)
    });
    assert!(ok, "{}", pty::screen(&p.bytes()).contents());
    p.settle();
    let left = p.bytes().len();
    // the lock: the view closed (the seed list shown)
    p.write(b"L");
    let ok = p.wait_until(pty::DEADLINE, |b| {
        !pty::screen(b).contents().contains("Items")
    });
    assert!(ok, "{}", pty::screen(&p.bytes()).contents());
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    assert!(
        !contains(&b, VAULT_PASS.as_bytes()),
        "the passphrase reached the terminal"
    );
    assert!(
        !contains(&b[..before], VAULT_PW.as_bytes()),
        "before the reveal"
    );
    assert!(
        contains(&b[before..shown], VAULT_PW.as_bytes()),
        "the control: the reveal drew it"
    );
    let clear = scaas_tui::term::clear_bytes(80, 24);
    let gone = find(&b[shown..], &clear)
        .map(|i| shown + i + clear.len())
        .expect("no overwrite after the reveal");
    assert!(gone <= left);
    assert!(
        !contains(&b[gone..], VAULT_PW.as_bytes()),
        "after the overwrite"
    );
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
    let logged = std::fs::read(&log).unwrap();
    assert!(!logged.is_empty(), "the log was written (control)");
    for c in [VAULT_PASS, VAULT_PW, "mail"] {
        assert!(!contains(&logged, c.as_bytes()), "{c} in the log");
    }
}

// ---- plan T14 part C: the public topics on the real binary (CLI-TUI-0005, CLI-TUI-0031; spec §14) ----
// No chain: the hook (`fault` `topics`, key `!`) opens the operations list of a fixed UA row; the Runner answers the topics'
// reads with 40 topics, each with one post whose body is `SCAAS_TUI_TEST_TOPIC_BODY`.

/// An OSC 52 (a clipboard write), an erase-display, U+202E and a link, in a Markdown body.
#[cfg(feature = "pqchat")]
const TOPIC_BODY: &str =
    "osc-body \u{1b}]52;c;Zm9v\u{7} \u{1b}[2J a\u{202e}b [x](https://x.example)";

/// The topics view opened, a page scrolled (the view moves, a later topic drawn and the first gone), a topic opened whose
/// post's body carries an OSC: the body drawn escaped, and no OSC, DCS, APC or PM in the raw bytes (the positive control:
/// the body itself holds an OSC).
#[cfg(feature = "pqchat")]
#[test]
fn topics_pty() {
    let _h = heavy();
    let osc = |b: &[u8]| {
        struct S(usize);
        impl vte::Perform for S {
            fn osc_dispatch(&mut self, _: &[&[u8]], _: bool) {
                self.0 += 1;
            }
        }
        let mut s = S(0);
        vte::Parser::new().advance(&mut s, b);
        s.0
    };
    assert_eq!(
        osc(TOPIC_BODY.as_bytes()),
        1,
        "the control: the body holds an OSC"
    );
    let mut p = Pty::spawn(
        &[],
        &[
            ("SCAAS_TUI_TEST_FAULT", "topics"),
            ("SCAAS_TUI_TEST_TOPIC_BODY", TOPIC_BODY),
        ],
        dirs(),
    );
    p.wait_for(OPEN);
    p.write(b"!");
    p.wait_for("Public topics (pqchat-core, UNAUDITED)");
    p.write(b"\r");
    p.wait_for("topics 1-16 of 40");
    p.wait_for("t-name-00");
    assert!(!screen(&p.bytes()).contents().contains("t-name-05"));
    // PgDn
    p.write(b"\x1b[6~");
    let ok = p.wait_until(pty::DEADLINE, |b| {
        let s = screen(b).contents();
        s.contains("t-name-05") && !s.contains("t-name-00")
    });
    assert!(ok, "the page: {}", screen(&p.bytes()).contents());
    // Enter opens the selected topic (the first: a page key moves the view alone)
    p.write(b"\r");
    p.wait_for("osc-body");
    let s = screen(&p.bytes()).contents();
    assert!(s.contains("name   t-name-00"), "{s}");
    assert!(
        s.contains("\\u{001B}]52") && s.contains("\\u{202E}"),
        "drawn escaped: {s}"
    );
    assert!(!s.contains("://"), "no link: {s}");
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    assert!(!contains(&b, b"\x1b]52"), "the OSC reached the terminal");
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
}

// ---- plan B3 (owner 2026-11-28, 1): the seed lifecycle across two instances ----

/// The line of the seed list whose label is `label`: its tokens (marks and label).
fn seed_line(p: &Pty, label: &str) -> Vec<String> {
    contents(p)
        .lines()
        .find(|l| l.split_whitespace().any(|t| t == label))
        .map(|l| l.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Whether the row of `label` shows the mark `word` (a token: `locked` is not `unlocked`).
fn marked(p: &Pty, label: &str, word: &str) -> bool {
    seed_line(p, label).iter().any(|t| t == word)
}

fn wait_marked(p: &Pty, label: &str, word: &str) {
    wait_mark(p, label, word, true);
}

/// Until the row of `label` shows (`on`) or no longer shows the mark `word`.
fn wait_mark(p: &Pty, label: &str, word: &str, on: bool) {
    let ok = p.wait_until(pty::DEADLINE, |b| {
        rows_of(&screen(b))
            .lines()
            .find(|l| l.split_whitespace().any(|t| t == label))
            .is_some_and(|l| l.split_whitespace().any(|t| t == word) == on)
    });
    assert!(ok, "{label}: {word} never {on}: {}", contents(p));
}

/// Down until the selected row (`>` first) is `label`.
fn select_seed(p: &mut Pty, label: &str) {
    let on = |b: &[u8]| {
        rows_of(&screen(b)).lines().any(|l| {
            l.trim_start_matches(['|', ' ']).starts_with('>')
                && l.split_whitespace().any(|t| t == label)
        })
    };
    for key in [&b"\x1b[H"[..], b"\x1b[B", b"\x1b[B", b"\x1b[B"] {
        if on(&p.bytes()) {
            return;
        }
        p.write(key);
        p.wait_until(Duration::from_millis(800), on);
    }
    assert!(on(&p.bytes()), "{label} never selected: {}", contents(p));
}

/// The native EVM key 0 of the seed labelled `label` in the data directory under `dirs`, unlocked by `pass` (the SDK over the
/// instance's own keystore, after the instance quit).
fn evm0(rt: &tokio::runtime::Runtime, dirs: &std::path::Path, label: &str, pass: &str) -> String {
    use scaas_sdk::{account::AddNative, vault::Unlock};
    rt.block_on(async {
        let (up, sdk) = user_profile::default_open(dirs, vec![]).await;
        let seed = sdk
            .vault()
            .seeds()
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.label == label)
            .unwrap_or_else(|| panic!("no seed {label}"))
            .id;
        let secret = scaas_ua::wallet::SecretBytes::from_zeroizing(zeroize::Zeroizing::new(
            pass.as_bytes().to_vec(),
        ))
        .unwrap();
        sdk.vault()
            .unlock(
                seed.clone(),
                Unlock::Passphrase(std::sync::Arc::new(secret)),
            )
            .await
            .unwrap();
        let a = sdk
            .account()
            .add_native(AddNative {
                seed,
                network: "evm".into(),
                index: 0,
                name: "check".into(),
            })
            .await
            .unwrap()
            .id_text;
        let _ = sdk.vault().lock_all().await;
        drop(sdk);
        up.lock().await;
        a
    })
}

/// A generates a seed: its 24 words shown once under the reveal gate, the backup checked. B, its own data directory and
/// passphrase, restores it from those words typed into the import form, then generates a second seed; the two are locked and
/// unlocked apart (one locked, the other still open; the other's passphrase does not open it, its own does). After both quit,
/// the SDK over each keystore derives the same native EVM key 0 from A's seed and B's restored one, another from B's second.
#[test]
fn seed_lifecycle() {
    let _h = heavy();
    let mut a = start_seeds(&[], dirs(), true);
    to_gate(&mut a, "origin");
    let words = reveal(&mut a);
    leave_and_check(&mut a, &words, None);
    wait_marked(&a, "origin", "unlocked");
    // the backup checked: its mark gone
    wait_mark(&a, "origin", "pending", false);
    a.write(b"q");
    assert!(a.wait_exit().success());
    // B: A's words typed into the import form
    let mut b = start_seeds(&[], dirs(), true);
    b.write(b"i");
    b.wait_for("Import a seed");
    b.write(b"restored\t");
    for w in &words {
        b.write(w.as_bytes());
        b.write(b"\t");
    }
    b.write(IMPORT_PASS.as_bytes());
    b.write(b"\t");
    b.write(IMPORT_PASS.as_bytes());
    b.write(b"\r");
    wait_marked(&b, "restored", "unlocked");
    assert!(
        !marked(&b, "restored", "short_seed") && !marked(&b, "restored", "pending"),
        "{}",
        contents(&b)
    );
    // a second seed beside it (its backup left pending)
    to_gate(&mut b, "second");
    b.write(b"\x1b");
    wait_marked(&b, "second", "unlocked");
    // apart: the restored one locked, the second still open
    select_seed(&mut b, "restored");
    b.write(b"x");
    wait_marked(&b, "restored", "locked");
    assert!(marked(&b, "second", "unlocked"), "{}", contents(&b));
    // the second's passphrase does not open it; its own does
    b.write(b"\r");
    b.wait_for("The seed's vault passphrase");
    b.write(PASS.as_bytes());
    b.write(b"\r");
    b.wait_for("the passphrase is wrong");
    b.write(b"\x1b");
    b.wait_for("q quit");
    wait_marked(&b, "restored", "locked");
    select_seed(&mut b, "restored");
    b.write(b"\r");
    b.wait_for("The seed's vault passphrase");
    b.write(IMPORT_PASS.as_bytes());
    b.write(b"\r");
    wait_marked(&b, "restored", "unlocked");
    assert!(marked(&b, "second", "unlocked"));
    // and the second locked alone
    select_seed(&mut b, "second");
    b.write(b"x");
    wait_marked(&b, "second", "locked");
    assert!(marked(&b, "restored", "unlocked"), "{}", contents(&b));
    b.write(b"q");
    assert!(b.wait_exit().success());
    // the streams: no typed passphrase, nothing foreign (A's words drawn in A's reveal only: B never drew them)
    for (who, p) in [("A", &a), ("B", &b)] {
        let s = p.bytes();
        for c in [PASS, IMPORT_PASS] {
            assert!(
                !contains(&s, c.as_bytes()),
                "{who}: {c} reached the terminal"
            );
        }
        assert_eq!(foreign_sequences(&s), Vec::<String>::new(), "{who}");
    }
    assert!(
        contains(&a.bytes(), words[0].as_bytes()),
        "the control: A drew its words"
    );
    let bb = b.bytes();
    assert_eq!(
        shown_between(&bb, &[], 0, bb.len(), &words),
        None,
        "B drew the words"
    );
    let rt = tokio::runtime::Runtime::new().unwrap();
    let origin = evm0(&rt, a.dirs.path(), "origin", PASS);
    let restored = evm0(&rt, b.dirs.path(), "restored", IMPORT_PASS);
    let second = evm0(&rt, b.dirs.path(), "second", PASS);
    assert_eq!(restored, origin, "the restored seed derives A's key");
    assert_ne!(second, origin, "the second seed is another");
}

// ---- plan T15: the user profile on the real binary (CLI-UPR-0002, CLI-UPR-0016) ----

/// A hidden user profile opened by its name and passphrase, locked by the action, then "default" opened from the picker (a
/// wrong passphrase first): neither the name nor a passphrase reaches the terminal or the log, no store key's temporary home is
/// in the binary, and the lock overwrites the screen.
#[test]
fn user_profile_pty() {
    const NAME: &str = "Zq8Hidden4Name";
    const WRONG: &str = "Tn5Wrong9Pass2Kd";
    let _h = heavy();
    let d = dirs();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let (p, sdk) = user_profile::default_open(d.path(), vec![]).await;
        drop(sdk);
        p.lock().await;
        let all = user_profile::root(d.path()).await;
        let sec = user_profile::sec;
        let h = all
            .create_hidden(sec(NAME), sec(PROFILE_PASS), user_profile::kdf())
            .await
            .unwrap();
        h.lock().await;
    });
    let log = d.path().join("tui.log");
    let l = log.to_str().unwrap().to_string();
    let mut p = Pty::spawn(&["--profile-hidden", "--log", &l], &[], d);
    p.wait_for("Open a hidden user profile");
    p.write(NAME.as_bytes());
    p.write(b"\t");
    p.write(PROFILE_PASS.as_bytes());
    p.write(b"\r");
    p.wait_for(OPEN);
    assert!(contents(&p).contains("Hidden profile"), "{}", contents(&p));
    let at = p.bytes().len();
    p.write(b"U");
    p.wait_for("> passphrase     default");
    assert!(
        contains(&p.bytes()[at..], &scaas_tui::term::clear_bytes(80, 24)),
        "the lock overwrote nothing"
    );
    p.write(b"\r");
    p.wait_for("Open the user profile");
    p.write(WRONG.as_bytes());
    p.write(b"\r");
    p.wait_for("ProfileOpen");
    p.write(&[0x7f; 16]);
    p.open_with(PROFILE_PASS);
    assert!(contents(&p).contains(" default "), "{}", contents(&p));
    p.write(b"q");
    assert!(p.wait_exit().success());
    let (b, logged) = (p.bytes(), std::fs::read(&log).unwrap());
    assert!(
        contains(&logged, b"profile open-hidden"),
        "the log's control"
    );
    for c in [NAME, PROFILE_PASS, WRONG] {
        assert!(!contains(&b, c.as_bytes()), "{c} reached the terminal");
        assert!(!contains(&logged, c.as_bytes()), "{c} in the log");
    }
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
    let bin = std::fs::read(pty::BIN).unwrap();
    assert!(contains(&bin, b"open-hidden") && !contains(&bin, b"store-key.sealed"));
}
