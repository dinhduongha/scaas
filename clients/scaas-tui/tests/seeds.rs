// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T3 headless (spec §5.3, §8; CLI-TUI-0004, CLI-TUI-0015, CLI-TUI-0016): the secret fields, the seed and backup dialogs, the
//! idle lock and forgetting at lock, the App driven with the Runner over a real `Sdk` (no chain profiles, a memory store: the vault
//! needs no chain). The SDK has no fixed-entropy hook for `generate`: a test reads the new words from the reveal it drew.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_sdk::vault::{MemoryStore, SeedInfo};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig, SecretBytes, Subscription};
use scaas_tui::app::{App, Cmd, Msg, DIFFER, LABEL_AGAIN, TYPE_REVEAL, WRONG_WORD};
use scaas_tui::config::Keymap;
use scaas_tui::idle::Idle;
use scaas_tui::input::secret::{wipe, Check, Field, Sec, WORD};
use scaas_tui::input::Mode;
use scaas_tui::runner::Runner;
use scaas_tui::ui::text::inert_label;
use scaas_tui::ui::Look;
use scaas_tui::vm::backup::{remote, WARNING};
use scaas_tui::vm::seeds::{Dialog, Form, HiddenSet, Kind, Mark};
use scaas_tui::vm::{Held, Screen};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
/// high-entropy canaries (no dictionary word)
const PASS: &str = "Kq7Zt9Vx3Rm2Pw8L";
const BIP: &str = "Hd5Wq2Xn9Ty4Bk7M";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const TWELVE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// One test at a time seals and opens vaults (scrypt, 128 MiB each).
static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn chars(s: &str) -> Vec<Event> {
    s.chars().map(|c| key(KeyCode::Char(c))).collect()
}

fn frame(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(app.render(f))).unwrap();
    app.frame_done(d.unwrap(), Instant::now());
    golden::frame(t.backend().buffer())
}

fn text(app: &mut App) -> String {
    frame(app, 80, 24)
        .split("\n-- styles")
        .next()
        .unwrap()
        .to_string()
}

fn sec(s: &str) -> Sec {
    Sec(Arc::new(
        SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap(),
    ))
}

fn read(s: &Sec) -> String {
    s.0.with(|b| String::from_utf8(b.to_vec()).unwrap())
}

/// The App, the Runner over a real `Sdk`, its results and events; the event loop's own commands kept in `local`.
struct D {
    app: App,
    r: Runner,
    rx: UnboundedReceiver<Msg>,
    sub: Arc<Subscription>,
    local: Vec<Cmd>,
    sent: Vec<Cmd>,
}

async fn drive() -> D {
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let sub = sdk.subscribe();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut d = D {
        app: App::new(vec![], LOOK, Keymap::Basic),
        r: Runner::new(sdk, tx),
        rx,
        sub,
        local: vec![],
        sent: vec![],
    };
    d.app.alt_confirmed = true;
    let c = d.app.start();
    d.go(c).await;
    d
}

impl D {
    /// Runs the commands, feeds every result and every event back, until nothing is pending and no event comes.
    async fn go(&mut self, cmds: Vec<Cmd>) {
        let (mut q, mut pending) = (cmds, 0usize);
        loop {
            for c in std::mem::take(&mut q) {
                self.sent.push(c.clone());
                if c.local() {
                    self.local.push(c);
                } else {
                    pending += 1;
                    self.r.run(c);
                }
            }
            if pending > 0 {
                let m = tokio::time::timeout(Duration::from_secs(120), self.rx.recv())
                    .await
                    .expect("no answer to a command")
                    .unwrap();
                pending -= 1;
                q = self.app.msg(m);
                continue;
            }
            match self.sub.next(50).await {
                Some(e) => q = self.app.event(&e),
                None => return,
            }
        }
    }

    async fn input(&mut self, batch: Vec<Event>) -> Vec<Cmd> {
        let c = self.app.input(&batch, Instant::now());
        self.go(c.clone()).await;
        c
    }

    async fn typed(&mut self, s: &str) {
        self.input(chars(s)).await;
    }

    async fn key(&mut self, k: KeyCode) -> Vec<Cmd> {
        self.input(vec![key(k)]).await
    }

    fn row(&self, label: &str) -> Vec<Mark> {
        let id = self.id(label);
        let r = self.app.seeds.rows.iter().find(|r| r.id == id).unwrap();
        r.marks.clone()
    }

    fn id(&self, label: &str) -> String {
        let (id, _) = self
            .app
            .seeds
            .labels
            .iter()
            .find(|(_, l)| *l == label)
            .unwrap();
        id.clone()
    }

    fn select(&mut self, label: &str) {
        self.app.seeds.selected = Some(self.id(label));
    }

    fn form(&self) -> &Form {
        match &self.app.dialog {
            Some(Dialog::Form(f)) => f,
            o => panic!("no form: {o:?}"),
        }
    }

    /// An import of `words` by typing one per field, then the passphrase twice.
    async fn import(&mut self, label: &str, words: &str) {
        self.key(KeyCode::Char('i')).await;
        self.typed(label).await;
        for w in words.split_whitespace() {
            self.key(KeyCode::Tab).await;
            self.typed(w).await;
        }
        for _ in 0..64 {
            if self.form().focus == 25 {
                break;
            }
            self.key(KeyCode::Tab).await;
        }
        assert_eq!(self.form().focus, 25, "the passphrase field never reached");
        self.typed(PASS).await;
        self.key(KeyCode::Tab).await;
        self.typed(PASS).await;
        self.key(KeyCode::Enter).await;
        assert!(self.app.dialog.is_none(), "{:?}", self.app.dialog);
    }

    /// A new seed: the form, then the gate open on it.
    async fn generate(&mut self, label: &str) -> String {
        self.key(KeyCode::Char('n')).await;
        self.typed(label).await;
        self.key(KeyCode::Tab).await;
        self.typed(PASS).await;
        self.key(KeyCode::Tab).await;
        self.typed(PASS).await;
        self.key(KeyCode::Enter).await;
        assert_eq!(self.form().kind, Kind::Gate);
        self.id(label)
    }

    /// Past the gate: the words as the reveal holds them.
    async fn reveal(&mut self) -> Vec<String> {
        self.typed("reveal").await;
        self.key(KeyCode::Enter).await;
        match &self.app.dialog {
            Some(Dialog::Reveal { words, .. }) => {
                read(words).split(' ').map(str::to_owned).collect()
            }
            o => panic!("no reveal: {o:?}"),
        }
    }

    /// The three asked words typed (`wrong`: the first one wrong), then Enter.
    async fn answer(&mut self, words: &[String], wrong: bool) {
        let asked: Vec<u32> = self
            .form()
            .fields
            .iter()
            .map(|f| f.number.unwrap())
            .collect();
        assert_eq!(asked.len(), 3);
        for (i, p) in asked.iter().enumerate() {
            let w = &words[*p as usize - 1];
            self.typed(if wrong && i == 0 { "zzzz" } else { w }).await;
            self.key(KeyCode::Enter).await;
        }
    }
}

fn info(id: &str, label: &str, unlocked: bool, backup: &str) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: label.into(),
        words: 24,
        origin: "generated".into(),
        class: "full".into(),
        warnings: vec![],
        backup: backup.into(),
        unlocked,
        verified: unlocked,
    }
}

/// An App over fixed rows (no SDK).
fn fixed() -> App {
    let mut a = App::new(vec![], LOOK, Keymap::Basic);
    a.alt_confirmed = true;
    a.msg(Msg::Seeds(Ok(vec![
        info("s1", "daily", true, "verified"),
        info("s2", "savings", false, "pending"),
    ])));
    a
}

#[test]
fn buffer_fixed_capacity() {
    for (mut f, n) in [
        (Field::secret("p"), WORD),
        (Field::new("phrase", None, true, 4096), 4096),
    ] {
        let (cap, addr) = (f.capacity(), f.addr());
        assert!(cap >= n);
        for _ in 0..cap {
            assert!(f.push('a'));
        }
        // past the capacity: refused, nothing added, the buffer never moved or grew
        assert!(!f.push('b'));
        assert!(!f.paste("cd"));
        f.pop();
        assert!(!f.push('é'), "two bytes into one free byte");
        assert!(f.push('a'));
        assert_eq!((f.capacity(), f.addr()), (cap, addr));
    }
    // control: a field with room takes a paste whole
    let mut f = Field::secret("p");
    assert!(f.paste("cd") && f.push('é'));
    let s = f.take().unwrap();
    assert_eq!(read(&s), "cdé");
    assert!(f.is_empty() && f.capacity() >= WORD);
}

#[test]
fn paste_zeroized() {
    let mut a = fixed();
    a.dialog = Some(Dialog::Form(Form::unlock("s2")));
    let canary = String::from("Zp4Nq8Wx2Lt6Rv9K");
    let (ptr, cap, len) = (canary.as_ptr(), canary.capacity(), canary.len());
    let mut batch = vec![Event::Paste(canary)];
    assert_eq!(a.input(&batch, Instant::now()), vec![]);
    wipe(&mut batch);
    let Event::Paste(s) = &batch[0] else { panic!() };
    assert!(s.is_empty());
    assert_eq!(
        (s.as_ptr(), s.capacity()),
        (ptr, cap),
        "the same allocation, kept"
    );
    // the hook: the pasted String's own buffer read back after the wipe (it is still allocated, held by `batch`)
    let bytes = unsafe { std::slice::from_raw_parts(ptr, cap) };
    assert!(bytes.iter().all(|b| *b == 0), "{bytes:?}");
    // the copy reached the field: the unlock carries it
    let c = a.input(&[key(KeyCode::Enter)], Instant::now());
    let [Cmd::VaultUnlock { passphrase, .. }] = c.as_slice() else {
        panic!("{c:?}")
    };
    assert_eq!(read(passphrase).len(), len);
    assert_eq!(read(passphrase), "Zp4Nq8Wx2Lt6Rv9K");
}

#[test]
fn secret_field_shows_nothing() {
    for (w, h) in [(80, 24), (120, 40)] {
        let mut a = fixed();
        a.dialog = Some(Dialog::Form(Form::unlock("s2")));
        assert!(frame(&mut a, w, h).contains("(empty)"));
        a.input(&chars("x"), Instant::now());
        let one = frame(&mut a, w, h);
        a.input(
            &chars("Kq7Zt9Vx3Rm2Pw8LKq7Zt9Vx3Rm2Pw8L1234567"),
            Instant::now(),
        );
        let forty = frame(&mut a, w, h);
        assert_eq!(
            one, forty,
            "{w}x{h}: the field's frame changed with its input"
        );
        assert!(one.contains("(filled)") && !one.contains("Kq7Z") && !one.contains('*'));
    }
    // control: a text field (the gate's word) does show what is typed, so the comparison can see a change
    let mut a = fixed();
    a.dialog = Some(Dialog::Form(Form::gate("s2")));
    a.input(&chars("r"), Instant::now());
    let one = frame(&mut a, 80, 24);
    a.input(&chars("eveal"), Instant::now());
    assert_ne!(one, frame(&mut a, 80, 24));
}

#[test]
fn secret_field_is_modal() {
    let mut a = fixed();
    a.input(&chars("n"), Instant::now());
    assert_eq!(a.mode(), Mode::Field);
    let t = text(&mut a);
    let foot = t.lines().rev().find(|l| l.contains('[')).unwrap();
    assert!(foot.contains("[field]"), "{foot}");
    // q, L, ? are input in a text field and in a secret field
    for _ in 0..2 {
        assert_eq!(a.input(&chars("qL?"), Instant::now()), vec![]);
        assert!(!a.help && a.dialog.is_some());
        a.input(&[key(KeyCode::Tab)], Instant::now());
    }
    let Some(Dialog::Form(f)) = &a.dialog else {
        panic!()
    };
    assert_eq!(f.fields[0].text_value(), "qL?");
    assert_eq!(f.focus, 2, "Tab left each field");
    // Enter leaves a field (to the next), Shift-Tab back, Esc leaves the form, overwriting it
    a.input(&[key(KeyCode::BackTab)], Instant::now());
    a.input(&[key(KeyCode::Enter)], Instant::now());
    let Some(Dialog::Form(f)) = &a.dialog else {
        panic!()
    };
    assert_eq!(f.focus, 2);
    assert_eq!(
        a.input(&[key(KeyCode::Esc)], Instant::now()),
        vec![Cmd::Overwrite]
    );
    assert!(a.dialog.is_none());
    // control: outside a field the same keys act
    assert_eq!(a.mode(), Mode::Keys);
    assert_eq!(
        a.input(&chars("L"), Instant::now()),
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generate_reveal_check() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    // the passphrases differ: typed again, nothing sent
    d.key(KeyCode::Char('n')).await;
    d.typed("t3 seed").await;
    d.key(KeyCode::Tab).await;
    d.typed(PASS).await;
    d.key(KeyCode::Tab).await;
    d.typed("Kq7Zt9Vx3Rm2Pw8M").await;
    assert_eq!(d.key(KeyCode::Enter).await, vec![]);
    assert_eq!((d.form().note, d.form().focus), (Some(DIFFER), 1));
    d.key(KeyCode::Esc).await;
    let seed = d.generate("t3 seed").await;
    assert!(d.row("t3 seed").contains(&Mark::BackupPending));
    assert!(
        d.local.contains(&Cmd::Overwrite),
        "the generate form was overwritten"
    );
    let words = d.reveal().await;
    assert_eq!(words.len(), 24);
    let f = text(&mut d.app);
    assert!(f.contains(&format!(" 1 {}", words[0])) && f.contains(&format!("24 {}", words[23])));
    // leaving: overwritten, the alternate screen confirmed: straight to the check, no purge
    d.local.clear();
    d.key(KeyCode::Enter).await;
    assert_eq!(d.local, vec![Cmd::Overwrite]);
    assert_eq!(d.form().kind, Kind::Check);
    let t = text(&mut d.app);
    for (i, w) in words.iter().enumerate() {
        // numbered as the reveal draws them (a bare word may be an ordinary one: `open`, `word`)
        assert!(
            !t.contains(&format!("{:>2} {w}", i + 1)),
            "{w} drawn after the reveal"
        );
    }
    // a wrong word: asked again, still pending
    d.answer(&words, true).await;
    assert_eq!(
        (d.form().kind, d.form().note),
        (Kind::Check, Some(WRONG_WORD))
    );
    assert!(d.row("t3 seed").contains(&Mark::BackupPending));
    d.answer(&words, false).await;
    assert!(d.app.dialog.is_none());
    assert!(d
        .sent
        .contains(&Cmd::VaultConfirmBackup { seed: seed.clone() }));
    assert!(!d.row("t3 seed").contains(&Mark::BackupPending));
    assert!(!text(&mut d.app).contains("backup pending"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reveal_needs_typed_word() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.generate("gate").await;
    // the warning: shown when remote or the alternate screen unconfirmed; not without them (control)
    for (rem, alt, warn) in [
        (false, true, false),
        (true, true, true),
        (false, false, true),
        (true, false, true),
    ] {
        d.app.remote = rem;
        d.app.alt_confirmed = alt;
        assert_eq!(text(&mut d.app).contains(WARNING[0]), warn, "{rem} {alt}");
    }
    d.app.alt_confirmed = true;
    // without the word: no reveal asked, no word drawn
    for wrong in ["", "revea", "Reveal", "reveal "] {
        d.typed(wrong).await;
        let c = d.key(KeyCode::Enter).await;
        assert!(c.is_empty(), "{wrong:?}: {c:?}");
        assert_eq!(
            (d.form().kind, d.form().note),
            (Kind::Gate, Some(TYPE_REVEAL))
        );
    }
    let gate = text(&mut d.app);
    let words = d.reveal().await;
    assert!(words
        .iter()
        .enumerate()
        .all(|(i, w)| !gate.contains(&format!("{:>2} {w}", i + 1))));
    // control: the reveal frame has them so
    assert!(text(&mut d.app).contains(&format!("{:>2} {}", 1, words[0])));
    assert!(
        d.sent
            .iter()
            .filter(|c| c.name() == "backup reveal")
            .count()
            == 1
    );
    // the environment's hints, each alone, and none (control)
    for v in ["SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"] {
        assert!(remote(|k| k == v), "{v}");
    }
    assert!(!remote(|_| false));
    assert!(!remote(|k| k == "DISPLAY"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_per_word() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.key(KeyCode::Char('i')).await;
    d.typed("imported").await;
    d.key(KeyCode::Tab).await;
    d.typed("bench").await;
    d.key(KeyCode::Tab).await;
    d.typed("xqzvk").await;
    d.key(KeyCode::Tab).await;
    assert_eq!(d.form().fields[1].check, Check::InList);
    assert_eq!(d.form().fields[2].check, Check::NotInList);
    let t = text(&mut d.app);
    assert!(t.contains("word  1  (filled)  in the list"), "{t}");
    assert!(t.contains("word  2  (filled)  not in the list"), "{t}");
    assert!(!t.contains("bench") && !t.contains("xqzvk"));
    // editing a word forgets its verdict
    d.key(KeyCode::BackTab).await;
    d.key(KeyCode::Backspace).await;
    assert_eq!(d.form().fields[2].check, Check::None);
    // a 24-word paste into word 1 fills the fields in order, each checked
    d.key(KeyCode::BackTab).await;
    assert_eq!(d.form().focus, 1);
    let mut batch = vec![Event::Paste(REPO.to_string())];
    let c = d.app.input(&batch, Instant::now());
    wipe(&mut batch);
    assert_eq!(c.len(), 24, "{c:?}");
    d.go(c).await;
    for (i, f) in d.form().fields[1..=24].iter().enumerate() {
        assert_eq!(f.check, Check::InList, "word {}", i + 1);
    }
    for _ in 0..64 {
        if d.form().focus == 25 {
            break;
        }
        d.key(KeyCode::Tab).await;
    }
    assert_eq!(d.form().focus, 25, "the passphrase field never reached");
    d.typed(PASS).await;
    d.key(KeyCode::Tab).await;
    d.typed(PASS).await;
    d.key(KeyCode::Enter).await;
    assert!(d.app.dialog.is_none());
    let m = d.row("imported");
    assert!(!m.contains(&Mark::BackupPending) && !m.contains(&Mark::ShortSeed));
    // a paste of 2 to 11 words is refused, the fields unchanged
    d.key(KeyCode::Char('i')).await;
    d.key(KeyCode::Tab).await;
    d.app
        .input(&[Event::Paste("bench hurt jump".into())], Instant::now());
    assert!(d.form().fields[1..=24].iter().all(|f| f.is_empty()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_short_seed_marked() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("twelve", TWELVE).await;
    assert!(d.row("twelve").contains(&Mark::ShortSeed));
    for look in [
        LOOK,
        Look {
            colour: false,
            ascii: true,
        },
    ] {
        d.app.look = look;
        for (w, h) in [(80, 24), (120, 40)] {
            let f = frame(&mut d.app, w, h);
            let row = f.lines().find(|l| l.contains("twelve")).unwrap();
            assert!(row.contains("short_seed"), "{w}x{h}: {row}");
        }
    }
    // read again (an event's re-read): still marked
    d.go(vec![Cmd::VaultSeeds]).await;
    assert!(text(&mut d.app).contains("short_seed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_lock() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    assert!(d.row("one").contains(&Mark::Unlocked));
    d.select("one");
    assert_eq!(
        d.key(KeyCode::Char('x')).await,
        vec![Cmd::Overwrite, Cmd::VaultLock { seed: d.id("one") }]
    );
    assert!(d.row("one").contains(&Mark::Locked));
    // a wrong passphrase: the SDK's code on the form, still locked
    d.key(KeyCode::Enter).await;
    assert_eq!(d.form().kind, Kind::Unlock);
    d.typed("Wrong7Pass9Word").await;
    d.key(KeyCode::Enter).await;
    assert_eq!(d.form().note, Some("VaultOpen"));
    assert!(d.row("one").contains(&Mark::Locked));
    d.typed(PASS).await;
    d.local.clear();
    d.key(KeyCode::Enter).await;
    assert!(d.app.dialog.is_none());
    assert_eq!(d.local, vec![Cmd::Overwrite]);
    assert!(d.row("one").contains(&Mark::Unlocked));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_all() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    d.import("two", TWELVE).await;
    assert!(d.row("one").contains(&Mark::Unlocked) && d.row("two").contains(&Mark::Unlocked));
    // from another screen, with a form open over the list: the form goes, the list shows
    d.key(KeyCode::Char('n')).await;
    d.typed("half typed").await;
    let c = d.app.input(&[key(KeyCode::Esc)], Instant::now());
    assert_eq!(c, vec![Cmd::Overwrite]);
    d.key(KeyCode::Tab).await;
    assert_eq!(d.app.screen, Screen::Accounts);
    assert_eq!(
        d.key(KeyCode::Char('L')).await,
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    );
    assert_eq!(d.app.screen, Screen::Seeds);
    assert!(d.row("one").contains(&Mark::Locked) && d.row("two").contains(&Mark::Locked));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_locks() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    let s = |n: u64| Duration::from_secs(10_000 + n);
    d.app.idle = Idle::new(300);
    d.key(KeyCode::Tab).await;
    assert_eq!(d.app.screen, Screen::Accounts);
    // the key's deadline: 300 s from this tick
    assert_eq!(d.app.tick(s(0)), vec![]);
    // SDK events never move it
    d.app.event(&scaas_sdk::Event::Lagged { missed: 1 });
    d.app
        .event(&scaas_sdk::Event::SeedUnlocked { seed: d.id("one") });
    assert_eq!(d.app.tick(s(299)), vec![]);
    let c = d.app.tick(s(300));
    assert_eq!(c, vec![Cmd::Overwrite, Cmd::VaultLockAll]);
    assert_eq!(d.app.screen, Screen::Seeds, "back to the seed list");
    d.go(c).await;
    assert!(d.row("one").contains(&Mark::Locked));
    // fired once: nothing more until a key
    assert_eq!(d.app.tick(s(900)), vec![]);
    // control: a key press before the deadline moves it
    d.key(KeyCode::Down).await;
    assert_eq!(d.app.tick(s(1_000)), vec![]);
    d.key(KeyCode::Down).await;
    assert_eq!(d.app.tick(s(1_200)), vec![]);
    assert_eq!(
        d.app.tick(s(1_400)),
        vec![],
        "the key at 1200 s moved the deadline"
    );
    assert_eq!(
        d.app.tick(s(1_500)),
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    );
}

#[test]
fn idle_after_clock_jump() {
    let t0 = Duration::from_secs(50_000);
    // stopped (SIGSTOP: no handler ran) while the clock ran past the deadline: locked at SIGCONT, from one reading
    let mut a = fixed();
    a.idle = Idle::new(300);
    assert_eq!(a.tick(t0), vec![]);
    a.dialog = Some(Dialog::Form(Form::unlock("s2")));
    let c = a.cont(t0 + Duration::from_secs(3_600));
    assert!(c.contains(&Cmd::VaultLockAll), "{c:?}");
    assert!(a.dialog.is_none() && a.screen == Screen::Seeds);
    // control: a short stop does not lock
    let mut b = fixed();
    b.idle = Idle::new(300);
    b.tick(t0);
    assert!(!b
        .cont(t0 + Duration::from_secs(10))
        .contains(&Cmd::VaultLockAll));
    // and one tick after the jump locks as well (the clock, not a count of ticks)
    assert!(b
        .tick(t0 + Duration::from_secs(3_600))
        .contains(&Cmd::VaultLockAll));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_forgets_view_models() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    d.import("two", TWELVE).await;
    let (one, two) = (d.id("one"), d.id("two"));
    for s in [&one, &two] {
        d.app.held.insert(
            s.clone(),
            Held {
                decrypted: vec![scaas_tui::vm::Decrypted {
                    account: "acct".into(),
                    chain: "a-chain".into(),
                    family: "Zether",
                    part: inert_label("spendable"),
                    token: inert_label("tok"),
                    amount: inert_label("12.5"),
                    block: 1,
                }],
                ..Held::default()
            },
        );
        d.app.seeds.hidden.push(HiddenSet {
            seed: s.clone(),
            id: format!("set-{s}"),
        });
    }
    // a form on `one` holding typed secrets
    d.select("one");
    d.key(KeyCode::Char('H')).await;
    d.typed(PASS).await;
    d.local.clear();
    d.go(vec![Cmd::VaultLock { seed: one.clone() }]).await;
    assert!(
        !d.app.held.contains_key(&one),
        "a decrypted value kept after lock"
    );
    assert!(d.app.seeds.hidden.iter().all(|h| h.seed != one));
    assert!(d.app.dialog.is_none(), "the form on the locked seed kept");
    assert_eq!(d.local, vec![Cmd::Overwrite]);
    // control: the other seed's models stay
    assert!(d.app.held.contains_key(&two));
    assert!(d.app.seeds.hidden.iter().any(|h| h.seed == two));
    // a form not on the locked seed stays too
    d.select("two");
    d.key(KeyCode::Char('d')).await;
    d.go(vec![Cmd::VaultLock { seed: one.clone() }]).await;
    assert!(d.app.dialog.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hidden_set_twice() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    d.select("one");
    d.key(KeyCode::Char('H')).await;
    assert_eq!(d.form().fields.len(), 3, "the BIP-39 passphrase twice");
    d.typed(PASS).await;
    d.key(KeyCode::Tab).await;
    d.typed(BIP).await;
    d.key(KeyCode::Tab).await;
    d.typed("Hd5Wq2Xn9Ty4Bk7N").await;
    assert_eq!(d.key(KeyCode::Enter).await, vec![]);
    // every passphrase typed again (S9A-1), the vault's too
    assert_eq!((d.form().note, d.form().focus), (Some(DIFFER), 0));
    assert!(d.form().fields.iter().all(Field::is_empty));
    d.typed(PASS).await;
    d.key(KeyCode::Tab).await;
    d.typed(BIP).await;
    d.key(KeyCode::Tab).await;
    d.typed(BIP).await;
    let c = d.key(KeyCode::Enter).await;
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].name(), "vault open-hidden");
    let Cmd::VaultOpenHidden {
        passphrase, bip39, ..
    } = &c[0]
    else {
        panic!()
    };
    assert_eq!(
        (read(passphrase), read(bip39)),
        (PASS.to_string(), BIP.to_string())
    );
    assert!(d.app.dialog.is_none());
    assert_eq!(d.app.seeds.hidden.len(), 1);
    // a second open asks twice again: the SDK can store no check value and the TUI keeps none
    d.key(KeyCode::Char('H')).await;
    assert_eq!(d.form().fields.len(), 3);
    d.key(KeyCode::Esc).await;
    // at lock: HiddenOpsAbandoned shown
    d.key(KeyCode::Char('x')).await;
    let t = text(&mut d.app);
    assert!(t.contains("A hidden set was locked"), "{t}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hidden_rows_marked() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    d.import("one", REPO).await;
    d.import("two", TWELVE).await;
    d.select("one");
    d.key(KeyCode::Char('H')).await;
    d.typed(PASS).await;
    for _ in 0..2 {
        d.key(KeyCode::Tab).await;
        d.typed(BIP).await;
    }
    d.key(KeyCode::Enter).await;
    let t = text(&mut d.app);
    let lines: Vec<&str> = t.lines().collect();
    let i = lines.iter().position(|l| l.contains(" one")).unwrap();
    assert!(
        lines[i + 1].contains("hidden set") && lines[i + 1].contains("not followed after lock"),
        "{t}"
    );
    assert_eq!(
        t.matches("not followed after lock").count(),
        1,
        "only under its seed"
    );
    // after lock: the row gone, the abandoned note in its place
    d.key(KeyCode::Char('x')).await;
    let t = text(&mut d.app);
    assert!(!t.contains("hidden set, this session only"));
    assert!(t.contains("not followed after lock"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_pending_needs_two() {
    let _g = HEAVY.lock().await;
    let mut d = drive().await;
    let seed = d.generate("pending one").await;
    d.key(KeyCode::Esc).await;
    d.import("backed", REPO).await;
    d.select("pending one");
    // a wrong label: refused
    d.key(KeyCode::Char('d')).await;
    d.typed("pending on").await;
    assert_eq!(d.key(KeyCode::Enter).await, vec![]);
    // the label: a second confirmation asked, nothing sent
    d.typed("pending one").await;
    assert_eq!(d.key(KeyCode::Enter).await, vec![]);
    assert_eq!(d.form().note, Some(LABEL_AGAIN));
    d.typed("pending one").await;
    assert_eq!(
        d.key(KeyCode::Enter).await,
        vec![Cmd::VaultRemove {
            seed,
            unbacked: true
        }]
    );
    assert!(d.app.dialog.is_none());
    assert!(d.app.seeds.labels.values().all(|l| l != "pending one"));
    // control: a verified seed goes on one confirmation
    d.select("backed");
    d.key(KeyCode::Char('d')).await;
    d.typed("backed").await;
    let c = d.key(KeyCode::Enter).await;
    assert_eq!(c.len(), 1);
    assert!(matches!(
        &c[0],
        Cmd::VaultRemove {
            unbacked: false,
            ..
        }
    ));
    assert!(d.app.seeds.rows.is_empty());
}

/// The dialogs headless against golden frames (fixed data; the reveal of a test phrase).
#[test]
fn dialog_goldens() {
    let mut errs = vec![];
    let mut check = |name: &str, a: &mut App, w: u16, h: u16| {
        if let Err(e) = golden::check(&format!("seeds-{name}-{w}x{h}"), &frame(a, w, h)) {
            errs.push(e);
        }
    };
    let form = |f: Form| Some(Dialog::Form(f));
    let mut a = fixed();
    a.dialog = form(Form::generate());
    a.input(&chars("daily 2"), Instant::now());
    check("generate", &mut a, 80, 24);
    let mut a = fixed();
    a.dialog = form(Form::import());
    a.input(&chars("restored"), Instant::now());
    if let Some(Dialog::Form(f)) = &mut a.dialog {
        f.fields[1].check = Check::InList;
        f.fields[2].check = Check::NotInList;
        f.fields[13].check = Check::Asked;
        f.focus = 2;
    }
    check("import", &mut a, 80, 24);
    check("import", &mut a, 120, 40);
    let mut a = fixed();
    a.dialog = form(Form::unlock("s2"));
    check("unlock", &mut a, 80, 24);
    let mut a = fixed();
    a.dialog = form(Form::hidden("s1"));
    check("hidden", &mut a, 80, 24);
    let mut a = fixed();
    let mut f = Form::remove("s2");
    f.second = true;
    f.note = Some(LABEL_AGAIN);
    a.dialog = form(f);
    check("remove-pending", &mut a, 80, 24);
    let mut a = fixed();
    a.dialog = form(Form::gate("s2"));
    check("gate", &mut a, 80, 24);
    a.remote = true;
    check("gate-warn", &mut a, 80, 24);
    let mut a = fixed();
    let mut f = Form::check("s2");
    f.ask(&[3, 11, 20]);
    a.dialog = form(f);
    check("check", &mut a, 80, 24);
    let mut a = fixed();
    a.dialog = Some(Dialog::Reveal {
        seed: "s2".into(),
        words: sec(REPO),
    });
    check("reveal", &mut a, 80, 24);
    check("reveal", &mut a, 120, 40);
    let mut a = fixed();
    a.dialog = Some(Dialog::Purge { seed: "s2".into() });
    check("purge", &mut a, 80, 24);
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// A-1 of the review of 2026-12-31: a seed's entropy held for its backup is gone at its lock: the words can be shown after
/// that by nothing. The control: before the lock the backup is still there to check.
#[tokio::test(flavor = "multi_thread")]
async fn entropy_gone_at_lock() {
    for all in [false, true] {
        let mut d = drive().await;
        let id = d.generate("held").await;
        let words = d.reveal().await;
        assert_eq!(words.len(), 24);
        let lock = if all {
            Cmd::VaultLockAll
        } else {
            Cmd::VaultLock { seed: id.clone() }
        };
        for (locked, c) in [(false, None), (true, Some(lock))] {
            if let Some(c) = c {
                d.r.run(c);
                d.rx.recv().await.unwrap();
            }
            d.r.run(Cmd::BackupChallenge { seed: id.clone() });
            let r = loop {
                if let Msg::Challenge(_, r) = d.rx.recv().await.unwrap() {
                    break r;
                }
            };
            assert_eq!(r.is_err(), locked, "after the lock of all: {all}");
        }
    }
}

/// A-8: after the App took what it needed, no key of the batch is left in it.
#[test]
fn typed_keys_wiped() {
    let mut batch = chars("secret");
    wipe(&mut batch);
    assert!(
        !batch.iter().any(|e| matches!(e, Event::Key(_))),
        "{batch:?}"
    );
}

/// A-1: a seed opened by an answer that comes after a lock is locked again at once.
#[test]
fn opened_after_a_lock_is_locked_again() {
    let mut a = fixed();
    a.dialog = Some(Dialog::Form(Form::unlock("s2")));
    a.input(&chars("pass"), Instant::now());
    let c = a.input(&[key(KeyCode::Enter)], Instant::now());
    assert!(matches!(&c[..], [Cmd::VaultUnlock { .. }]), "{c:?}");
    a.suspend();
    let c = a.msg(Msg::Unlocked("s2".into(), Ok(())));
    assert!(c.contains(&Cmd::VaultLock { seed: "s2".into() }), "{c:?}");
    // the control: its form still waits
    let mut a = fixed();
    a.dialog = Some(Dialog::Form(Form::unlock("s2")));
    a.input(&chars("pass"), Instant::now());
    a.input(&[key(KeyCode::Enter)], Instant::now());
    let c = a.msg(Msg::Unlocked("s2".into(), Ok(())));
    assert!(!c.contains(&Cmd::VaultLock { seed: "s2".into() }), "{c:?}");
}

/// A-2: that the words are shown once, and that leaving means a new seed, is said before Generate, at the gate, and after a
/// gate left without them.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_are_said_to_be_shown_once() {
    let mut d = drive().await;
    d.key(KeyCode::Char('n')).await;
    let squeezed = |a: &mut App| text(a).split_whitespace().collect::<Vec<_>>().join(" ");
    let before = squeezed(&mut d.app);
    assert!(before.contains("shown once"), "{before}");
    d.key(KeyCode::Esc).await;
    d.generate("left").await;
    let gate = squeezed(&mut d.app);
    assert!(gate.contains("once"), "{gate}");
    d.key(KeyCode::Esc).await;
    let after = squeezed(&mut d.app);
    assert!(after.contains("new seed"), "{after}");
}

/// A-3: a pasted secret's one trailing newline is not part of it; a paste with a control character inside it is refused by a
/// note and adds nothing. The control: the characters themselves are taken whole.
#[test]
fn a_pasted_newline_is_not_in_the_passphrase() {
    for (pasted, taken) in [
        ("river otter", Some("river otter")),
        ("river otter\n", Some("river otter")),
        ("river otter\r\n", Some("river otter")),
        ("river\notter", None),
        ("river\totter", None),
    ] {
        let mut a = fixed();
        a.dialog = Some(Dialog::Form(Form::unlock("s2")));
        a.input(&[Event::Paste(pasted.into())], Instant::now());
        let c = a.input(&[key(KeyCode::Enter)], Instant::now());
        match (&c[..], taken) {
            ([Cmd::VaultUnlock { passphrase, .. }], Some(t)) => assert_eq!(read(passphrase), t),
            // nothing of it in the field: what Enter sends is empty
            ([Cmd::VaultUnlock { passphrase, .. }], None) => assert_eq!(read(passphrase), ""),
            c => panic!("{pasted:?}: {c:?}"),
        }
    }
}

/// S9A-1, the class: every older form with a secret field, refused on itself (two entries that differ, a field left empty) or
/// by the SDK's answer, holds no secret when it takes keys again, and its plain fields stay; an import's words stay too, drawn
/// as filled.
#[test]
fn a_form_that_comes_back_holds_no_secret() {
    let forms: [fn() -> Form; 8] = [
        Form::generate,
        Form::import,
        || Form::unlock("s1"),
        || Form::hidden("s1"),
        Form::profile_open,
        Form::profile_hidden,
        || Form::profile_protect(None),
        || {
            let mut f = Form::check("s1");
            f.ask(&[1, 2, 3]);
            f
        },
    ];
    for make in forms {
        let n = make().fields.len();
        // `short`: the last field left empty; else every field another text
        for short in [false, true] {
            let mut app = App::new(vec![], LOOK, Keymap::Basic);
            app.seeds.read(Ok(vec![info("s1", "one", false, "done")]));
            // the picker's row, which the form of a user profile's passphrase opens
            app.user_profile.rows = Some(scaas_tui::vm::user_profile::Picker::rows_of(vec![
                scaas_sdk::user_profile::UserProfileInfo {
                    id: "a".into(),
                    name: "Work".into(),
                    protected: true,
                    hidden: false,
                },
            ]));
            let mut f = make();
            let kind = f.kind;
            for (i, x) in f.fields.iter_mut().enumerate() {
                if !(short && i + 1 == n) {
                    assert!(x.paste(&format!("typed{i}")));
                }
            }
            f.focus = n - 1;
            app.dialog = Some(Dialog::Form(f));
            app.input(&[key(KeyCode::Enter)], Instant::now());
            // sent: the answer refuses it
            let no = Err("VaultOpen");
            for m in [
                Msg::Generated(Err("VaultOpen")),
                Msg::Imported(Err("VaultOpen")),
                Msg::Unlocked("s1".into(), no),
                Msg::Hidden("s1".into(), Err("VaultOpen")),
                Msg::ProfileOpened(Err("VaultOpen")),
                Msg::ProfileProtected(Err("VaultOpen")),
                Msg::Verified("s1".into(), Err("VaultOpen")),
            ] {
                app.msg(m);
            }
            let Some(Dialog::Form(f)) = &app.dialog else {
                panic!("{kind:?}: {:?}", app.dialog)
            };
            assert!(!f.busy && f.note.is_some(), "{kind:?} {short}");
            let word = |x: &Field| kind == Kind::Import && x.number.is_some();
            for (i, x) in f.fields.iter().enumerate() {
                let wiped = x.secret && !word(x);
                assert_eq!(x.is_empty(), wiped, "{kind:?} {short}: field {i}");
                if x.secret {
                    let state = if wiped { "(empty)" } else { "(filled)" };
                    assert_eq!(x.state(), state, "{kind:?} {short}: field {i}");
                }
            }
            let first = f.fields.iter().position(|x| x.secret && !word(x));
            assert_eq!(Some(f.focus), first, "{kind:?} {short}");
        }
    }
}

/// S9A-1, the path of a busy lane: the form it gives back holds no secret either (a vault write's may have one).
#[test]
fn a_busy_lanes_form_holds_no_secret() {
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.seeds.read(Ok(vec![info("s1", "one", false, "done")]));
    let mut f = Form::hidden("s1");
    for x in &mut f.fields {
        assert!(x.paste("typed"));
    }
    f.focus = 2;
    app.dialog = Some(Dialog::Blocked {
        seed: "s1".into(),
        ops: vec![],
        form: Box::new(f),
    });
    app.input(&[key(KeyCode::Esc)], Instant::now());
    let Some(Dialog::Form(f)) = &app.dialog else {
        panic!("{:?}", app.dialog)
    };
    assert!(f.fields.iter().all(Field::is_empty) && f.focus == 0);
    assert!(f.note.is_some());
}

/// CLI-TUI-0016: a lock leaves no typed secret in a form, one of no seed yet included, with no seed unlocked: the idle lock
/// and a suspend close every form; one seed's lock closes an import and wipes the other forms' secrets. The control: a form
/// with no secret stays as it is at one seed's lock.
#[test]
fn a_lock_wipes_every_open_form() {
    let forms: [fn() -> Form; 6] = [
        Form::import,
        Form::generate,
        Form::profile_create_hidden,
        Form::profile_import,
        || Form::unlock("s1"),
        || Form::remove("s1"),
    ];
    for make in forms {
        for how in ["idle", "suspend", "one seed"] {
            let mut app = App::new(vec![], LOOK, Keymap::Basic);
            app.seeds.read(Ok(vec![info("s1", "one", false, "done")]));
            let mut f = make();
            let kind = f.kind;
            for x in &mut f.fields {
                assert!(x.paste("typed"));
            }
            app.dialog = Some(Dialog::Form(f));
            app.input(&[key(KeyCode::Char('x'))], Instant::now());
            match how {
                "idle" => {
                    let at = Duration::from_secs(1_000);
                    app.tick(at);
                    app.tick(at + Duration::from_secs(app.idle.secs + 1));
                }
                "suspend" => app.suspend(),
                _ => {
                    app.event(&scaas_sdk::Event::SeedLocked { seed: "s2".into() });
                }
            }
            match &app.dialog {
                None => assert!(how != "one seed" || kind == Kind::Import, "{kind:?}"),
                Some(Dialog::Form(f)) => {
                    assert_eq!(how, "one seed", "{kind:?}: still open");
                    assert_ne!(kind, Kind::Import, "the words of an import");
                    for x in &f.fields {
                        assert_eq!(x.is_empty(), x.secret, "{kind:?}: {}", x.name);
                    }
                }
                d => panic!("{d:?}"),
            }
        }
    }
}

/// What the last action came to is on the frame whatever is selected, after a page key too, and with no seed listed.
#[test]
fn a_seed_note_is_on_the_frame() {
    use scaas_tui::vm::seeds::Note;
    const SAID: &str = "the words were not written down";
    let info = |n: usize| scaas_sdk::vault::SeedInfo {
        id: format!("s{n}"),
        label: format!("seed {n}"),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        unlocked: false,
        verified: false,
        backup: "verified".into(),
        warnings: vec![],
    };
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.msg(Msg::Seeds(Ok((0..40).map(info).collect())));
    app.seeds.note = Some(Note::Said(SAID));
    let s = text(&mut app);
    assert!(s.contains("> ") && s.contains("seed 0"), "{s}");
    assert!(s.contains(SAID), "the first selected\n{s}");
    for _ in 0..4 {
        app.input(&[key(KeyCode::PageDown)], Instant::now());
        text(&mut app);
    }
    let s = text(&mut app);
    assert!(s.contains("seed 39"), "the control: {s}");
    assert!(s.contains(SAID), "the last selected\n{s}");
    app.msg(Msg::Seeds(Ok(vec![])));
    app.seeds.note = Some(Note::Said(SAID));
    let s = text(&mut app);
    assert!(s.contains("No seed in this data directory."), "{s}");
    assert!(s.contains(SAID), "no seed\n{s}");
}
