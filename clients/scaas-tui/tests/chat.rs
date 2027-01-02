// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chat view over the Matrix client (plan T14 part B1; spec §5.10; CLI-TUI-0031, CLI-TUI-0005, CLI-TUI-0016; owner rulings
//! 2026-11-27 G1-G7): the App with fixed data (the crate's rows, pages and verification steps as `Msg`s, no server), and the
//! Runner over a real `scaas-matrix` client opened offline from a sealed session (`testing::seed_session` through the test
//! hook, feature `test-hooks`). What needs a homeserver (a login, a room's real timeline, a SAS with another device) is plan
//! B3's Synapse e2e. Only in a build with `pqchat`.
#![cfg(feature = "pqchat")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_matrix::{Flow, ItemKind, RoomKind, RoomRow, Step, TimelineItem, Trust, Update};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::vault::SeedInfo;
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::Mode;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::chat::{
    offers, ChatOp, Client, Preview, Row, Said, Session, StoreAdded, Timeline, Tree, Waiting,
    Waits, Warn, ASKS_SPEND, STORES_CONFIRMED, TREE_OPS,
};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::seeds::{Dialog, Kind};
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: false,
    ascii: false,
};
const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};
const MONO_ASCII: Look = Look {
    colour: false,
    ascii: true,
};
const SEED: &str = "seed-1";
/// when a test's lists were read (2025-11-28T00:00:00Z)
const AT: u64 = 1_764_288_000;
const UA: &str = "0xf0a55b694ab3f58dd5ac8f8508dd1d7699c67fbefd731a22df21326126a8c3c7";
const PASS_1: &str = "Q";
const PASS_40: &str = "pw-canary-Zq81-pw-canary-Zq81-pw-canary-";
const RECOVERY: &str = "EsTa 1234 rc-canary-Kp4 abcd efgh ijkl mnop";
/// ESC sequences, U+202E, an OSC 52 sequence and a link, in Markdown and HTML
const BAD: &str =
    "# head **bold** <b>x</b> a\u{202e}b \u{1b}[2J\u{1b}]52;c;Zm9v\u{7} [x](https://x.example)";

fn ctrl_y() -> Event {
    Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL))
}

fn press(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn text(b: &Buffer) -> String {
    let mut s = String::new();
    for y in 0..b.area.height {
        for x in 0..b.area.width {
            s.push_str(b[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

fn seed() -> SeedInfo {
    SeedInfo {
        id: SEED.into(),
        label: "full".into(),
        words: 24,
        origin: "imported".into(),
        class: "pq".into(),
        warnings: vec![],
        backup: "confirmed".into(),
        unlocked: true,
        verified: true,
    }
}

fn account() -> AccountInfo {
    AccountInfo {
        id: "main".into(),
        seed: SEED.into(),
        name: "main".into(),
        shape: "ua".into(),
        kind: Some(0x0131),
        account: Some(0),
        index: Some(0),
        network: None,
        id_text: UA.into(),
        verified: true,
        delegated: false,
    }
}

fn room(id: &str, name: &str, invited: bool) -> RoomRow {
    RoomRow {
        room_id: id.into(),
        name: name.into(),
        invited,
        encrypted: true,
        direct: false,
        unread: 2,
        last_ts: Some(1_764_288_000_000),
        room_kind: RoomKind::Matrix,
    }
}

fn item(id: &str, body: &str) -> TimelineItem {
    TimelineItem {
        event_id: id.into(),
        sender: "@bob:hs.example".into(),
        sender_device: Some("BOBDEV".into()),
        ts: 1_764_288_000_000,
        kind: ItemKind::Text(body.into()),
        encrypted: true,
        verification: Trust::Verified,
    }
}

/// The App on the accounts screen of one unlocked seed with a UA row.
struct A {
    app: App,
    ms: u64,
    t0: Instant,
    sent: Vec<Cmd>,
}

impl A {
    fn new() -> A {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.alt_confirmed = true;
        app.accounts.chains = vec![Chain {
            key: "local".into(),
            index: false,
        }];
        app.accounts.chain = Some("local".into());
        app.msg(Msg::Seeds(Ok(vec![seed()])));
        let mut a = A {
            app,
            ms: 0,
            t0: Instant::now(),
            sent: vec![],
        };
        a.key(KeyCode::Tab);
        a.app.msg(Msg::Accounts {
            seed: SEED.into(),
            chain: None,
            r: Ok(vec![account()]),
        });
        a
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    fn input(&mut self, batch: &[Event]) -> Vec<Cmd> {
        self.ms += 10;
        let c = self.app.input(batch, self.now());
        self.sent.extend(c.iter().cloned());
        c
    }

    fn key(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.input(&[press(c)])
    }

    fn typed(&mut self, s: &str) {
        for ch in s.chars() {
            self.key(KeyCode::Char(ch));
        }
    }

    fn msg(&mut self, m: Msg) -> Vec<Cmd> {
        let c = self.app.msg(m);
        self.sent.extend(c.iter().cloned());
        c
    }

    fn frame(&mut self, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut d = None;
        t.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        text(t.backend().buffer())
    }

    fn golden_frame(&mut self, look: Look, w: u16, h: u16) -> String {
        self.app.look = look;
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut d = None;
        t.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        self.app.look = LOOK;
        golden::frame(t.backend().buffer())
    }

    /// The chat view of the UA row, its stored session asked for.
    fn open(&mut self) -> Vec<Cmd> {
        self.app.dialog = Some(Dialog::Ops {
            seed: SEED.into(),
            account: "main".into(),
            chain: "local".into(),
            ops: vec![Op::Chat(ChatOp::View)],
            sel: 0,
        });
        self.key(KeyCode::Enter)
    }

    /// Opened and signed in, its rows given (`pending` first, then the Matrix rooms).
    fn rooms(&mut self, pending: Vec<Session>, rooms: Vec<RoomRow>) {
        self.open();
        self.msg(Msg::MatrixOpened {
            seed: SEED.into(),
            ua: UA.into(),
            r: Ok(scaas_tui::matrix::Opened {
                user: "@alice:hs.example".into(),
                bound: 0,
            }),
        });
        self.msg(Msg::ChatSessions {
            ua: UA.into(),
            r: Ok(pending),
            at: AT,
        });
        self.rooms_read(Ok(rooms));
    }

    fn rooms_read(&mut self, r: Result<Vec<RoomRow>, &'static str>) -> Vec<Cmd> {
        self.msg(Msg::MatrixRooms { r, at: AT })
    }

    fn update(&mut self, u: Update) -> Vec<Cmd> {
        self.msg(Msg::MatrixUpdate(Box::new(u)))
    }

    fn chat(&self) -> &scaas_tui::vm::chat::Chat {
        match &self.app.accounts.view {
            View::Chat(c) => c,
            v => panic!("not the chat view: {v:?}"),
        }
    }

    /// `o`, then `op` chosen from the list.
    fn op(&mut self, op: ChatOp) -> Vec<Cmd> {
        self.key(KeyCode::Char('o'));
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list: {:?}", self.app.dialog)
        };
        let at = ops
            .iter()
            .position(|o| *o == Op::Chat(op))
            .unwrap_or_else(|| panic!("{op:?} not offered: {ops:?}"));
        for _ in 0..at {
            self.key(KeyCode::Down);
        }
        self.key(KeyCode::Enter)
    }

    fn offered(&mut self) -> Vec<ChatOp> {
        self.key(KeyCode::Char('o'));
        let ops = match &self.app.dialog {
            Some(Dialog::Ops { ops, .. }) => ops
                .iter()
                .filter_map(|o| match o {
                    Op::Chat(c) => Some(*c),
                    _ => None,
                })
                .collect(),
            _ => vec![],
        };
        self.key(KeyCode::Esc);
        ops
    }

    /// The open pending session's preview, read.
    fn previewed(&mut self, session: &str) {
        self.msg(Msg::ChatPreview {
            session: session.into(),
            r: Ok(preview()),
        });
    }

    /// The open form's field `name` focused.
    fn focus(&mut self, name: &str) {
        let Some(Dialog::Form(f)) = &mut self.app.dialog else {
            panic!("no form")
        };
        f.focus = f.fields.iter().position(|x| x.name == name).unwrap();
    }
}

#[derive(Default)]
struct Scan {
    osc: usize,
}
impl vte::Perform for Scan {
    fn osc_dispatch(&mut self, _: &[&[u8]], _: bool) {
        self.osc += 1;
    }
    fn hook(&mut self, _: &vte::Params, _: &[u8], _: bool, _: char) {
        self.osc += 1;
    }
}

fn osc(bytes: &[u8]) -> usize {
    let mut p = vte::Parser::new();
    let mut scan = Scan::default();
    p.advance(&mut scan, bytes);
    scan.osc
}

fn names(c: &[Cmd]) -> Vec<&'static str> {
    c.iter().map(Cmd::name).collect()
}

fn logged(c: &[Cmd]) -> String {
    c.iter().map(|c| format!("cmd {c:?}\n")).collect()
}

/// The chat entry on a UA row opens the view and asks for the stored session (no login asked first); without one the login
/// is offered, and only the login.
#[test]
fn open_asks_the_stored_session() {
    let mut a = A::new();
    let c = a.open();
    assert_eq!(names(&c), ["matrix open"]);
    assert!(matches!(&c[0], Cmd::MatrixOpen { login: None, .. }));
    assert_eq!(a.chat().client, Client::Opening);
    a.msg(Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Err("MatrixStore"),
    });
    assert_eq!(a.chat().client, Client::SignedOut(Some("MatrixStore")));
    assert_eq!(a.offered(), [ChatOp::Login]);
    // the control: open, the rooms read next
    let c = a.msg(Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Ok(scaas_tui::matrix::Opened {
            user: "@alice:hs.example".into(),
            bound: 3,
        }),
    });
    assert_eq!(names(&c), ["matrix rooms", "pqchat sessions"]);
    assert!(a
        .frame(100, 30)
        .contains("PqChat rooms bound to sessions: 3"));
}

/// CLI-TUI-0016: the login's password is a secret field: the frame is the same after one character and after forty, the
/// password in no frame and in no `--log` line (the commands' and results' `Debug`); one login per Enter.
#[test]
fn login_password_never_drawn() {
    let mut a = A::new();
    a.open();
    a.msg(Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Err("MatrixSession"),
    });
    a.op(ChatOp::Login);
    assert_eq!(a.app.mode(), Mode::Field);
    a.focus("homeserver");
    a.typed("https://hs.example");
    a.focus("user");
    a.typed("alice");
    a.focus("password");
    a.typed(PASS_1);
    let one = a.frame(100, 30);
    a.typed(&PASS_40[1..]);
    let forty = a.frame(100, 30);
    assert_eq!(
        one, forty,
        "the secret field's frame never changes with its input"
    );
    assert!(!forty.contains("canary") && !forty.contains(PASS_1.repeat(2).as_str()));
    // the control: the plain fields are drawn
    assert!(forty.contains("alice"), "{forty}");
    let c = a.key(KeyCode::Enter);
    assert_eq!(names(&c), ["matrix login"]);
    let log = logged(&c);
    assert!(!log.contains("canary") && !log.contains("alice"), "{log}");
    assert_eq!(
        names(&a.key(KeyCode::Enter)),
        Vec::<&str>::new(),
        "busy: one login"
    );
    // refused: the code on the form, the password field emptied (taken), nothing in the log line
    let m = Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Err("MatrixLogin"),
    };
    assert!(!format!("msg {m:?}").contains("canary"));
    a.msg(m);
    let s = a.frame(100, 30);
    assert!(s.contains("MatrixLogin") && !s.contains("canary"), "{s}");
}

/// CLI-TUI-0016: the recovery key is typed into a secret field, never drawn and in no log line; its command carries it as a
/// secret (`Sec`).
#[test]
fn recovery_key_never_drawn() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    a.op(ChatOp::Recover);
    a.typed(&RECOVERY[..1]);
    let one = a.frame(100, 30);
    a.typed(&RECOVERY[1..]);
    let all = a.frame(100, 30);
    assert_eq!(one, all);
    assert!(!all.contains("rc-canary") && !all.contains("EsTa"), "{all}");
    let c = a.key(KeyCode::Enter);
    assert_eq!(names(&c), ["matrix recover"]);
    assert!(!logged(&c).contains("canary"));
    a.msg(Msg::MatrixDone {
        op: ChatOp::Recover,
        r: Ok(()),
    });
    let s = a.frame(100, 30);
    assert!(s.contains(scaas_tui::vm::chat::RECOVERED) && !s.contains("canary"));
}

/// G1: the two row kinds never mix: a Matrix room is offered Matrix actions only, a PqChat session PqChat actions only, on
/// the model and on the operations list the App opens; the pending PqChat sessions are listed before the Matrix invites.
#[test]
fn row_kinds_never_mixed() {
    let p = Row::PqChat(Session {
        session: "0x5e55".into(),
        from: UA.into(),
        ..Default::default()
    });
    for r in [
        Row::Matrix(room("!a:hs", "a", false)),
        Row::Matrix(room("!b:hs", "b", true)),
    ] {
        let o = offers(&r);
        assert!(!o.is_empty() && o.iter().all(|x| !x.pqchat()), "{o:?}");
    }
    let o = offers(&p);
    assert!(!o.is_empty() && o.iter().all(|x| !x.matrix_room()), "{o:?}");
    let mut a = A::new();
    a.rooms(
        vec![Session {
            session: "0x5e55".into(),
            from: UA.into(),
            ..Default::default()
        }],
        vec![
            room("!j:hs", "joined room", false),
            room("!i:hs", "invite room", true),
        ],
    );
    let rows: Vec<String> = match &a.chat().rows {
        Some(Ok(r)) => r
            .iter()
            .map(|r| match r {
                Row::PqChat(p) => format!("pq {}", p.session),
                Row::Matrix(m) => format!("mx {}", m.name),
            })
            .collect(),
        _ => panic!(),
    };
    assert_eq!(rows, ["pq 0x5e55", "mx invite room", "mx joined room"]);
    let s = a.frame(100, 40);
    // the line that starts with `t` (inside the frame's border)
    let at = |t: &str| {
        s.lines()
            .position(|l| l.trim_start_matches(['│', '|', ' ']).starts_with(t))
            .unwrap_or_else(|| panic!("{t}: {s}"))
    };
    assert!(at("PqChat sessions pending") < at("Matrix invites"));
    assert!(at("Matrix invites") < at("Matrix rooms"));
    // the App's lists, row by row
    let pq = a.offered();
    assert!(
        pq.iter().any(|o| o.pqchat()) && !pq.iter().any(|o| o.matrix_room()),
        "{pq:?}"
    );
    a.key(KeyCode::Down);
    let inv = a.offered();
    assert!(
        inv.contains(&ChatOp::AcceptInvite) && !inv.iter().any(|o| o.pqchat()),
        "{inv:?}"
    );
    a.key(KeyCode::Down);
    let j = a.offered();
    assert!(
        j.contains(&ChatOp::Compose) && !j.iter().any(|o| o.pqchat()),
        "{j:?}"
    );
    // with no pending session the line still comes first
    let mut b = A::new();
    b.rooms(vec![], vec![room("!i:hs", "invite room", true)]);
    let s = b.frame(100, 40);
    let line = |t: &str| s.lines().position(|l| l.contains(t)).unwrap();
    assert!(line("no pending PqChat session") < line("Matrix invites"));
}

/// CLI-TUI-0005: a room's name, a sender and a body holding ESC sequences, U+202E, an OSC 52 sequence, HTML, Markdown and a link
/// are drawn escaped (no control byte, no `://`, the escapes drawn, the markup as its text); the frame's bytes hold no OSC.
#[test]
fn room_body_inert() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", BAD, false)]);
    let c = a.key(KeyCode::Enter);
    assert_eq!(names(&c), ["matrix messages"]);
    let mut it = item("$e1", BAD);
    it.sender = format!("@m{BAD}:hs");
    let c = a.msg(Msg::MatrixPage {
        room: "!r:hs".into(),
        r: Ok((vec![it], None)),
    });
    // the newest item's read position (a private receipt by the crate's default)
    assert_eq!(names(&c), ["matrix mark-read"]);
    let s = a.frame(120, 40);
    assert!(
        !s.contains('\u{202e}') && !s.contains('\u{1b}') && !s.contains('\u{7}'),
        "{s}"
    );
    assert!(!s.contains("://"), "no link: {s}");
    assert!(s.contains("202E") || s.contains("202e"), "{s}");
    assert!(
        s.contains("# head **bold** <b>x</b>"),
        "markup as text: {s}"
    );
    let mut bytes: Vec<u8> = vec![];
    {
        let backend = ratatui::backend::CrosstermBackend::new(&mut bytes);
        let mut term = Terminal::with_options(
            backend,
            ratatui::TerminalOptions {
                viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 120, 40)),
            },
        )
        .unwrap();
        term.draw(|f| {
            scaas_tui::ui::chat::draw(f, f.area(), a.chat(), LOOK);
        })
        .unwrap();
    }
    assert_eq!(osc(&bytes), 0, "no OSC in the frame's bytes");
    assert_eq!(
        osc(BAD.as_bytes()),
        1,
        "the control: the raw text holds one"
    );
}

/// The message is a compose field: the footer names the mode, a paste (newlines in it) is text and never sends, one send per
/// Enter on the field, none while it runs, none in a burst.
#[test]
fn compose_is_a_field() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    a.op(ChatOp::Compose);
    assert_eq!(a.app.mode(), Mode::Field);
    assert!(a.frame(100, 30).contains("[field]"));
    a.typed("q?L");
    let c = a.input(&[Event::Paste("\none\ntwo\n".into())]);
    assert!(names(&c).is_empty(), "a paste never sends");
    // a burst never sends
    let mut burst: Vec<Event> = (0..9).map(|_| press(KeyCode::Left)).collect();
    burst.push(press(KeyCode::Enter));
    assert!(names(&a.input(&burst)).is_empty(), "a burst never sends");
    let c = a.key(KeyCode::Enter);
    assert_eq!(names(&c), ["matrix send"]);
    match &c[0] {
        Cmd::MatrixSend { room, text } => {
            assert_eq!(room, "!r:hs");
            assert_eq!(text, "q?L\none\ntwo\n");
        }
        c => panic!("{c:?}"),
    }
    assert!(!logged(&c).contains("q?L"), "no body in a log line");
    assert!(names(&a.key(KeyCode::Enter)).is_empty(), "busy: one send");
    a.msg(Msg::MatrixDone {
        op: ChatOp::Compose,
        r: Ok(()),
    });
    assert!(a.app.dialog.is_none(), "closed after the send");
}

/// The device verification (SAS): a request from the other device shows its step and offers accept or cancel; once both
/// sides hold the emoji the App reads them, draws them, and offers match, mismatch, cancel; each action is the crate's call.
#[test]
fn sas_screens() {
    let mut a = A::new();
    a.rooms(vec![], vec![]);
    let flow = Flow {
        user: "@alice:hs.example".into(),
        flow_id: "f-1".into(),
    };
    a.msg(Msg::MatrixUpdate(Box::new(Update::VerificationRequest {
        flow: flow.clone(),
        device: "OTHERDEV".into(),
    })));
    let s = a.frame(100, 30);
    assert!(
        s.contains("Device verification (SAS)") && s.contains("OTHERDEV"),
        "{s}"
    );
    assert_eq!(a.offered(), [ChatOp::SasAccept, ChatOp::SasCancel]);
    let c = a.op(ChatOp::SasAccept);
    assert!(
        matches!(
            &c[..],
            [Cmd::MatrixSas {
                op: ChatOp::SasAccept,
                ..
            }]
        ),
        "{c:?}"
    );
    let c = a.msg(Msg::MatrixUpdate(Box::new(Update::Verification {
        flow: flow.clone(),
        step: Step::SasEmoji,
    })));
    assert!(
        matches!(
            &c[..],
            [Cmd::MatrixSas {
                op: ChatOp::View,
                ..
            }]
        ),
        "the emoji read: {c:?}"
    );
    let emoji: Vec<(String, String)> = [("🐶", "Dog"), ("🔑", "Key"), ("🌂", "Umbrella")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    a.msg(Msg::MatrixSas {
        flow: flow.clone(),
        r: Ok((Step::SasEmoji, Some(emoji))),
    });
    let s = a.frame(100, 30);
    assert!(s.contains("Dog") && s.contains("Umbrella"), "{s}");
    assert_eq!(
        a.offered(),
        [ChatOp::SasMatch, ChatOp::SasMismatch, ChatOp::SasCancel]
    );
    let c = a.op(ChatOp::SasMatch);
    assert!(matches!(
        &c[..],
        [Cmd::MatrixSas {
            op: ChatOp::SasMatch,
            ..
        }]
    ));
    a.msg(Msg::MatrixSas {
        flow,
        r: Ok((Step::Verified, None)),
    });
    assert!(a.frame(100, 30).contains("verified"));
}

/// G7, CLI-TUI-0016: the Matrix client opened with a seed's store key is closed at that seed's lock and at the lock of
/// every seed (not the idle lock); another seed's lock leaves it.
#[test]
fn client_closed_at_lock() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    let c = a.app.event(&scaas_sdk::Event::SeedLocked {
        seed: "other".into(),
    });
    assert!(!names(&c).contains(&"matrix close"), "another seed's lock");
    let c = a
        .app
        .event(&scaas_sdk::Event::SeedLocked { seed: SEED.into() });
    assert!(names(&c).contains(&"matrix close"), "{c:?}");
    assert_eq!(a.app.accounts.view, View::List);
    // the lock of every seed (`L`)
    let mut b = A::new();
    b.rooms(vec![], vec![]);
    b.key(KeyCode::Tab);
    let c = b.key(KeyCode::Char('L'));
    assert!(names(&c).contains(&"matrix close"), "{:?}", names(&c));
}

/// Q-UP6: the idle lock locks the seeds, not the user profile: the chat leaves the screen, and neither the lock nor the seed's
/// `SeedLocked` after it closes the Matrix client. Unlocked again, the seed's own lock closes it (the control).
#[test]
fn the_idle_lock_leaves_the_client_open() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    a.app.idle = scaas_tui::idle::Idle::new(1);
    let s = |n: u64| Duration::from_secs(10_000 + n);
    a.app.tick(s(0));
    let mut c = a.app.tick(s(2));
    assert!(c.contains(&Cmd::VaultLockAll), "{c:?}");
    assert_eq!(a.app.accounts.view, View::List);
    let locked = || scaas_sdk::Event::SeedLocked { seed: SEED.into() };
    c.extend(a.app.event(&locked()));
    assert!(!names(&c).contains(&"matrix close"), "{c:?}");
    a.app.msg(Msg::Unlocked(SEED.into(), Ok(())));
    let c = a.app.event(&locked());
    assert!(names(&c).contains(&"matrix close"), "{c:?}");
}

/// The chat screens' goldens (CLI-TUI-0007, spec §14): the login form (a password typed: the placeholder), the rooms list
/// (a pending session, an invite, a room), a room's timeline, a verification with its emoji; each also in mono ASCII.
#[test]
fn chat_goldens() {
    let mut frames: Vec<(String, String)> = vec![];
    let mut shot = |a: &mut A, name: &str| {
        frames.push((format!("{name}-80x24"), a.golden_frame(COLOUR, 80, 24)));
        frames.push((
            format!("{name}-80x24-mono-ascii"),
            a.golden_frame(MONO_ASCII, 80, 24),
        ));
    };
    let mut a = A::new();
    a.open();
    a.msg(Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Err("MatrixSession"),
    });
    a.op(ChatOp::Login);
    a.focus("homeserver");
    a.typed("https://hs.example");
    a.focus("user");
    a.typed("alice");
    a.focus("password");
    a.typed(PASS_40);
    shot(&mut a, "chat-login");
    let mut a = A::new();
    a.rooms(
        vec![Session {
            session: "0x5e55".into(),
            from: UA.into(),
            ..Default::default()
        }],
        vec![
            room("!j:hs", "general", false),
            room("!i:hs", "an invite", true),
        ],
    );
    shot(&mut a, "chat-rooms");
    a.key(KeyCode::Down);
    a.key(KeyCode::Down);
    a.key(KeyCode::Enter);
    a.msg(Msg::MatrixPage {
        room: "!j:hs".into(),
        r: Ok((
            vec![item("$1", "hello"), item("$2", "two\nlines")],
            Some("t0".into()),
        )),
    });
    shot(&mut a, "chat-room");
    let flow = Flow {
        user: "@alice:hs.example".into(),
        flow_id: "f-1".into(),
    };
    a.key(KeyCode::Esc);
    a.msg(Msg::MatrixUpdate(Box::new(Update::VerificationRequest {
        flow: flow.clone(),
        device: "OTHERDEV".into(),
    })));
    let emoji: Vec<(String, String)> = [("🐶", "Dog"), ("🔑", "Key"), ("🌂", "Umbrella")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    a.msg(Msg::MatrixSas {
        flow,
        r: Ok((Step::SasEmoji, Some(emoji))),
    });
    shot(&mut a, "chat-sas");
    let errs: Vec<String> = frames
        .iter()
        .filter_map(|(n, f)| golden::check(n, f).err())
        .collect();
    assert!(errs.is_empty(), "{}", errs.join("\n"));
    for (_, f) in &frames {
        assert!(!f.contains("canary"));
    }
}

/// The Runner over a real `scaas-matrix` client opened offline from a sealed session (feature `test-hooks`): the TUI's
/// defaults are the crate's (private receipts, no typing notice; presence offline is the crate's sync setting); the open
/// attaches `pqchat-core` before it asks `tell_bound_rooms` (an unattached ask fails `MatrixDetached`); the client is
/// closed at the Runner's lock (the profile directory free again). Plan B3's Synapse e2e covers a login and the sync.
#[cfg(feature = "test-hooks")]
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

/// The Runner over a real `scaas-matrix` client opened offline from a sealed session (`Matrix::seed_session_for_test`,
/// feature `test-hooks`): the open attaches `pqchat-core` before it asks `tell_bound_rooms` (an unattached ask fails
/// `MatrixDetached`); the TUI's defaults are the crate's (private receipts, no typing notice; presence offline is the
/// crate's sync setting) and it turns none on; the client is closed at the Runner's lock (the profile directory free again:
/// another open of it is not `MatrixProfileBusy`). A login and a real sync are plan B3's Synapse e2e.
#[cfg(feature = "test-hooks")]
#[test]
fn runner_opens_and_closes_the_client() {
    use scaas_sdk::app_core::SecretBytes;
    use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
    use std::sync::Arc;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let sdk = Sdk::open(SdkConfig {
            chain_profiles: vec![],
            store: scaas_sdk::vault::MemoryStore::new(),
            authenticator: None,
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits::default(),
            clock: None,
            gas_tables: vec![],
        })
        .await
        .unwrap();
        let sec = |b: &[u8]| {
            Arc::new(SecretBytes::from_zeroizing(zeroize::Zeroizing::new(b.to_vec())).unwrap())
        };
        let seed = sdk
            .vault()
            .import_words(scaas_sdk::vault::ImportWords {
                label: "full".into(),
                words: sec(REPO.as_bytes()),
                vault_passphrase: sec(b"river-otter-7 canary"),
            })
            .await
            .unwrap()
            .id;
        let data = tempfile::tempdir().unwrap();
        let m = Arc::new(scaas_tui::matrix::Matrix::new({
            let dir = data.path().join("matrix");
            move || {
                Ok(scaas_sdk::user_profile::MatrixStore {
                    dir: dir.clone(),
                    key: Box::new(zeroize::Zeroizing::new([7; 32])),
                })
            }
        }));
        m.seed_session_for_test(
            UA,
            "http://127.0.0.1:9/",
            "@alice:localhost",
            "DEVA",
            "syt_tok",
        )
        .await
        .unwrap();
        let topics = scaas_tui::topics::Topics::new(
            &sdk,
            Arc::new(pqchat_core::MemoryStore::new()),
            scaas_tui::topics::conf(&[]),
        )
        .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let r = scaas_tui::runner::Runner::new(sdk.clone(), tx)
            .with_topics(Arc::new(topics))
            .with_matrix(m.clone());
        r.run(Cmd::MatrixOpen {
            seed,
            ua: UA.into(),
            login: None,
        });
        let opened = loop {
            match tokio::time::timeout(Duration::from_secs(60), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                Msg::MatrixOpened { r, .. } => break r,
                _ => continue,
            }
        };
        let o = opened.unwrap();
        assert_eq!(
            (o.user.as_str(), o.bound),
            ("@alice:localhost", 0),
            "attached, then told"
        );
        let c = m.client().unwrap();
        assert_eq!(
            c.settings(),
            scaas_matrix::Settings::default(),
            "the crate's defaults kept"
        );
        assert!(!c.settings().public_receipts && !c.settings().typing);
        drop(c);
        // the Runner's lock (exit, SIGTSTP) closes it: the directory free again
        r.lock_all().await;
        assert!(!m.is_open());
        assert!(
            scaas_matrix::MatrixClient::wipe(
                &data.path().join("matrix").join(UA.to_ascii_lowercase())
            )
            .is_ok(),
            "the profile directory's lock is free"
        );
    });
}

/// Plan B2c (G1 by mode): an accepted tree session offers its own actions only, never a `groupMode` 0 change (rekey, the
/// record removal or leave, the wraps); an accepted `groupMode` 0 session never a tree one; a pending tree session is
/// previewed, accepted or declined first; both creations are offered beside the rows.
#[test]
fn tree_rows_offer_tree_actions_only() {
    let s = |accepted, tree| {
        Row::PqChat(Session {
            session: "0x7ee5".into(),
            accepted,
            tree,
            ..Default::default()
        })
    };
    let mode0 = [
        ChatOp::SessionRekey,
        ChatOp::SessionRemove,
        ChatOp::SessionLeave,
        ChatOp::SessionWraps,
    ];
    let tree = offers(&s(true, true));
    assert_eq!(tree, TREE_OPS.to_vec());
    assert!(tree.iter().all(|o| !mode0.contains(o)), "{tree:?}");
    let flat = offers(&s(true, false));
    assert!(flat.iter().all(|o| !TREE_OPS[1..].contains(o)), "{flat:?}");
    assert_eq!(
        offers(&s(false, true)),
        vec![
            ChatOp::SessionPreview,
            ChatOp::SessionAccept,
            ChatOp::SessionDecline
        ]
    );
    let mut a = A::new();
    a.rooms(
        vec![Session {
            session: "0x7ee5".into(),
            accepted: true,
            tree: true,
            ..Default::default()
        }],
        vec![],
    );
    let ops = a.chat().ops();
    assert!(
        ops.contains(&ChatOp::TreeCreate) && ops.contains(&ChatOp::SessionCreate),
        "{ops:?}"
    );
    assert!(ops.iter().all(|o| !mode0.contains(o)), "{ops:?}");
}

/// F-1 (pqchat-core.md "A compromise warning (owner)"): a tree session's preview draws each completed commit under the
/// device's own key that its seed does not reproduce (what it added and removed, the admins, its leaves still in the tree),
/// each epoch whose author did not hold it, what a refresh does not end, and the leaves under review; the control: none of
/// it without a warning. Enter on an accepted tree row reads its state beside its timeline (the warning on open too).
#[test]
fn tree_compromise_warning_drawn() {
    let tree = |warn: bool| Tree {
        head: 3,
        followed: true,
        warnings: if warn {
            vec![Warn {
                epoch: 2,
                adds: 2,
                removes: 1,
                admins_changed: true,
                leaves_left: vec![4, 5],
            }]
        } else {
            vec![]
        },
        suspects: if warn {
            vec![Warn {
                epoch: 3,
                adds: 1,
                leaves_left: vec![6],
                ..Default::default()
            }]
        } else {
            vec![]
        },
        review: if warn { vec![4, 5, 6] } else { vec![] },
        ..Default::default()
    };
    let shown = |warn: bool| {
        let mut a = A::new();
        a.rooms(
            vec![Session {
                session: "0x7ee5".into(),
                tree: true,
                ..Default::default()
            }],
            vec![],
        );
        a.key(KeyCode::Enter);
        a.msg(Msg::ChatPreview {
            session: "0x7ee5".into(),
            r: Ok(Preview {
                creator: UA.into(),
                members: vec![UA.into()],
                admins: vec![UA.into()],
                name: "tree".into(),
                topic: "t".into(),
                chain_stores: 1,
                matrix: false,
                tree: Some(tree(warn)),
            }),
        });
        squeezed(&a.frame(120, 60))
    };
    let s = shown(true);
    for want in [
        "TreeKEM (groupMode 1): head epoch 3, followed",
        "COMPROMISE WARNING, epoch 2: a commit under this device's own key that its seed does not reproduce: 2 leaves added, 1 removed, admins changed; its leaves still in the tree: 4, 5",
        "WARNING, epoch 3: its author did not hold the epoch: 1 leaves added, 0 removed, admins unchanged; its leaves still in the tree: 6",
        "A stolen UA signing key is not ended by a refresh: an admin removes the UA and the user returns as a new UA.",
        "leaves under review: 4, 5, 6",
    ] {
        assert!(s.contains(&squeeze(want)), "missing {want:?}:\n{s}");
    }
    let quiet = shown(false);
    assert!(quiet.contains(&squeeze("head epoch 3")), "{quiet}");
    assert!(
        !quiet.contains("WARNING") && !quiet.contains("stolen") && !quiet.contains("review:"),
        "{quiet}"
    );
    // an accepted tree row: Enter reads its state and its timeline
    let mut a = A::new();
    a.rooms(
        vec![Session {
            session: "0x7ee5".into(),
            accepted: true,
            tree: true,
            ..Default::default()
        }],
        vec![],
    );
    let c = a.key(KeyCode::Enter);
    let names: Vec<&str> = c.iter().map(Cmd::name).collect();
    assert_eq!(
        names,
        ["pqchat preview", "pqchat open-session"],
        "{names:?}"
    );
}

/// A removed member's session: drawn as ended for this device at its last epoch, never as current, its messages readable, no
/// write offered; the control: the same session followed at its head offers its writes.
#[test]
fn a_removed_members_session_is_ended_and_readable() {
    let shown = |ended: Option<u64>| {
        let mut a = A::new();
        a.rooms(
            vec![Session {
                session: "0x7ee5".into(),
                accepted: true,
                tree: true,
                ..Default::default()
            }],
            vec![],
        );
        a.key(KeyCode::Enter);
        a.msg(Msg::ChatPreview {
            session: "0x7ee5".into(),
            r: Ok(Preview {
                creator: UA.into(),
                members: vec![UA.into()],
                admins: vec![UA.into()],
                name: "tree".into(),
                topic: "t".into(),
                chain_stores: 1,
                matrix: false,
                tree: Some(Tree {
                    head: 3,
                    followed: ended.is_none(),
                    ended,
                    ..Default::default()
                }),
            }),
        });
        a.msg(Msg::ChatTimeline {
            session: "0x7ee5".into(),
            r: Ok(Timeline {
                said: vec![Said {
                    id: "0x1".into(),
                    sender: UA.into(),
                    ts: Some(1),
                    text: Some("before the removal".into()),
                    edited: false,
                }],
                asks_spend: true,
                unread: vec![],
                waits: Waits::default(),
            }),
        });
        (squeezed(&a.frame(120, 60)), a.chat().ops())
    };
    let (s, ops) = shown(Some(2));
    assert!(
        s.contains(&squeeze("head epoch 3, ENDED for this device at epoch 2")),
        "{s}"
    );
    assert!(s.contains(&squeeze("before the removal")), "{s}");
    assert!(
        !s.contains("followed") && !s.contains(&squeeze("o: write a message")),
        "{s}"
    );
    assert!(!s.contains(&squeeze(ASKS_SPEND)), "{s}");
    let writes = |ops: &[ChatOp]| {
        ops.iter()
            .any(|o| TREE_OPS.contains(o) || *o == ChatOp::SessionSpend)
    };
    assert!(!writes(&ops), "{ops:?}");
    let (s, ops) = shown(None);
    assert!(s.contains(&squeeze("head epoch 3, followed")), "{s}");
    assert!(
        s.contains(&squeeze(ASKS_SPEND)) && writes(&ops),
        "{ops:?}\n{s}"
    );
}

/// A frame's text with every space and border character removed (a wrapped line reads whole).
fn squeezed(f: &str) -> String {
    f.chars()
        .filter(|c| !c.is_whitespace() && *c != '|' && *c != '│')
        .collect()
}

fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn invite(flow: &str, user: &str) -> Update {
    Update::VerificationRequest {
        flow: Flow {
            user: user.into(),
            flow_id: flow.into(),
        },
        device: format!("DEV-{flow}"),
    }
}

fn a_session(id: &str, accepted: bool) -> Session {
    Session {
        session: id.into(),
        accepted,
        ..Default::default()
    }
}

/// B-1 of the review of 2026-12-31: a message goes to the room its form named, whatever the sync moved under it; a room gone
/// at Enter is refused by name and nothing is sent.
#[test]
fn a_message_goes_to_the_room_its_form_named() {
    let two = || vec![room("!a:hs", "alpha", false), room("!b:hs", "bravo", false)];
    let mut a = A::new();
    a.rooms(vec![], two());
    a.key(KeyCode::Down);
    // the list opened on bravo; another user's invite comes in above it before the operation is chosen
    a.key(KeyCode::Char('o'));
    let mut more = two();
    more.push(room("!x:hs", "intruder", true));
    a.rooms_read(Ok(more.clone()));
    a.key(KeyCode::Enter);
    let f = a.frame(100, 30);
    assert!(f.contains("bravo") && f.contains("!b:hs"), "named: {f}");
    a.typed("for bravo");
    more.push(room("!y:hs", "intruder 2", true));
    a.rooms_read(Ok(more));
    match &a.key(KeyCode::Enter)[..] {
        [Cmd::MatrixSend { room, .. }] => assert_eq!(room, "!b:hs"),
        c => panic!("{c:?}"),
    }
    // gone at Enter
    let mut a = A::new();
    a.rooms(vec![], two());
    a.key(KeyCode::Down);
    a.op(ChatOp::Compose);
    a.typed("for bravo");
    a.rooms_read(Ok(vec![room("!a:hs", "alpha", false)]));
    let c = a.key(KeyCode::Enter);
    assert!(c.is_empty(), "sent elsewhere: {c:?}");
    let f = a.frame(100, 30);
    assert!(f.contains(scaas_tui::vm::target::ROOM_GONE), "{f}");
}

/// B-1: the acceptance of a PqChat session is of the one its form named.
#[test]
fn a_session_is_accepted_by_its_id() {
    let mut a = A::new();
    a.rooms(
        vec![a_session("0xaa", false), a_session("0xbb", false)],
        vec![],
    );
    a.key(KeyCode::Down);
    a.key(KeyCode::Enter);
    a.previewed("0xbb");
    a.op(ChatOp::SessionAccept);
    a.typed("no");
    a.msg(Msg::ChatSessions {
        ua: UA.into(),
        r: Ok(vec![
            a_session("0x99", false),
            a_session("0xaa", false),
            a_session("0xbb", false),
        ]),
        at: AT,
    });
    match &a.key(KeyCode::Enter)[..] {
        [Cmd::ChatConsent { s, accept, .. }] => assert_eq!((&*s.session, *accept), ("0xbb", true)),
        c => panic!("{c:?}"),
    }
}

/// B-11: a pending session is not accepted before its preview is on the screen: the acceptance confirms the stores it showed.
#[test]
fn no_acceptance_without_a_preview() {
    let mut a = A::new();
    a.rooms(vec![a_session("0xaa", false)], vec![]);
    assert!(a.op(ChatOp::SessionAccept).is_empty());
    assert!(a.app.dialog.is_none(), "a form: {:?}", a.app.dialog);
    assert!(a.frame(120, 30).contains(scaas_tui::vm::chat::NO_PREVIEW));
    // the control
    a.key(KeyCode::Enter);
    a.previewed("0xaa");
    a.op(ChatOp::SessionAccept);
    assert!(matches!(a.app.dialog, Some(Dialog::Form(_))));
}

/// B-3: a verification that waits for the user is never replaced under their keys by another; another user's is named as one;
/// an ended one gives the operations back and goes on Esc.
#[test]
fn a_verification_is_never_replaced_and_ends() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    let own = Flow {
        user: "@alice:hs.example".into(),
        flow_id: "f-1".into(),
    };
    a.update(invite("f-1", "@alice:hs.example"));
    assert!(!a.frame(100, 30).contains("ANOTHER USER"));
    a.update(invite("f-2", "@mallory:hs.example"));
    assert_eq!(a.chat().sas.as_ref().unwrap().flow, own, "replaced");
    assert!(a.frame(100, 30).contains(scaas_tui::vm::chat::SAS_BUSY));
    a.update(Update::Verification {
        flow: own,
        step: Step::Verified,
    });
    let ops = a.offered();
    assert!(
        ops.contains(&ChatOp::Compose),
        "the list given back: {ops:?}"
    );
    assert!(a.frame(100, 30).contains("verified"));
    a.key(KeyCode::Esc);
    assert!(a.chat().sas.is_none());
    // the next one is taken, and named
    a.update(invite("f-3", "@mallory:hs.example"));
    let f = a.frame(100, 30);
    assert!(f.contains("ANOTHER USER") && f.contains("DEV-f-3"), "{f}");
}

/// B-4: a Matrix room's event reads the Matrix rooms only, never the chain; a sessions read that fails keeps the list before
/// it, named as not read again with its time, and hides no room; one that never came is never "none".
#[test]
fn a_room_event_reads_no_chain_and_a_failed_read_keeps_the_list() {
    let mut a = A::new();
    a.rooms(
        vec![a_session("0x5e55", false)],
        vec![room("!r:hs", "general", false)],
    );
    for u in [Update::RoomsChanged, Update::Lagged] {
        assert_eq!(names(&a.update(u)), ["matrix rooms"]);
    }
    let failed = |a: &mut A| {
        a.msg(Msg::ChatSessions {
            ua: UA.into(),
            r: Err("Rpc"),
            at: AT + 60,
        });
        a.frame(120, 30)
    };
    let f = failed(&mut a);
    assert!(f.contains("0x5e55") && f.contains("general"), "{f}");
    assert!(
        f.contains("were not read again") && f.contains("2025-11-28T00:00:00Z"),
        "{f}"
    );
    // asked again by the user
    assert_eq!(names(&a.op(ChatOp::Sessions)), ["pqchat sessions"]);
    // never read: said, never an empty list; the rooms are there
    let mut b = A::new();
    b.open();
    b.msg(Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Ok(scaas_tui::matrix::Opened {
            user: "@alice:hs.example".into(),
            bound: 0,
        }),
    });
    b.rooms_read(Ok(vec![room("!r:hs", "general", false)]));
    let f = failed(&mut b);
    assert!(
        f.contains("general") && f.contains("were not read: Rpc"),
        "{f}"
    );
    assert!(!f.contains("no pending PqChat session"), "{f}");
    // another account's late answer is not this one's
    b.msg(Msg::ChatSessions {
        ua: "0x00".into(),
        r: Ok(vec![a_session("0xother", false)]),
        at: AT,
    });
    assert!(!b.frame(120, 30).contains("0xother"));
}

/// B-5: a client that opens after the lock that closed it is closed again at once.
#[test]
fn a_client_opened_after_the_lock_is_closed() {
    let late = || Msg::MatrixOpened {
        seed: SEED.into(),
        ua: UA.into(),
        r: Ok(scaas_tui::matrix::Opened {
            user: "@alice:hs.example".into(),
            bound: 0,
        }),
    };
    let mut a = A::new();
    a.open();
    a.app
        .event(&scaas_sdk::Event::SeedLocked { seed: SEED.into() });
    assert_eq!(names(&a.msg(late())), ["matrix close"]);
    // the control: no lock, it stays open
    let mut a = A::new();
    a.open();
    assert!(!names(&a.msg(late())).contains(&"matrix close"));
}

/// B-6: a room longer than the frame opens at its end, is read back by the page and line keys, holds its place while new
/// messages come, and follows them at its end.
#[test]
fn a_long_room_is_read_whole() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs", "general", false)]);
    a.key(KeyCode::Enter);
    let items = (0..40)
        .map(|i| item(&format!("${i}"), &format!("body-{i}.")))
        .collect();
    a.msg(Msg::MatrixPage {
        room: "!r:hs".into(),
        r: Ok((items, None)),
    });
    let at_end = a.golden_frame(COLOUR, 80, 24);
    golden::check("chat-room-long-80x24", &at_end).unwrap();
    let f = a.frame(80, 24);
    assert!(f.contains("body-39.") && !f.contains("body-0."), "{f}");
    let mut seen = f.clone();
    for _ in 0..12 {
        a.key(KeyCode::PageUp);
        seen += &*a.frame(80, 24);
    }
    for i in 0..40 {
        assert!(seen.contains(&format!("body-{i}.")), "body-{i} never drawn");
    }
    let up = a.frame(80, 24);
    assert!(up.contains("body-0."), "{up}");
    a.update(Update::Timeline {
        room: "!r:hs".into(),
        item: item("$new", "body-new."),
    });
    assert_eq!(a.frame(80, 24), up, "moved under the reader");
    a.key(KeyCode::Down);
    assert_ne!(a.frame(80, 24), up, "one line");
    for _ in 0..12 {
        a.key(KeyCode::PageDown);
        a.frame(80, 24);
    }
    assert!(a.frame(80, 24).contains("body-new."));
    a.update(Update::Timeline {
        room: "!r:hs".into(),
        item: item("$new2", "body-new2."),
    });
    assert!(
        a.frame(80, 24).contains("body-new2."),
        "followed at the end"
    );
}

/// B-6: a tree session's compromise warning, above its timeline, is what a long session opens on.
#[test]
fn a_long_session_opens_on_its_warning() {
    let open = |warnings: Vec<Warn>| {
        let mut a = A::new();
        let s = Session {
            tree: true,
            ..a_session("0x7ee5", true)
        };
        a.rooms(vec![s], vec![]);
        a.key(KeyCode::Enter);
        a.msg(Msg::ChatPreview {
            session: "0x7ee5".into(),
            r: Ok(Preview {
                tree: Some(Tree {
                    head: 3,
                    followed: true,
                    warnings,
                    ..Default::default()
                }),
                ..preview()
            }),
        });
        a.msg(timeline("0x7ee5", 40, vec![]));
        a.frame(80, 24)
    };
    let warned = open(vec![Warn::default()]);
    assert!(warned.contains("COMPROMISE WARNING"), "{warned}");
    let quiet = open(vec![]);
    assert!(quiet.contains("said-39."), "{quiet}");
}

/// B-7: one message takes a bounded part of the view, however it is written: no newline in it, or nothing but newlines.
#[test]
fn one_message_takes_bounded_lines() {
    for body in [
        "x".repeat(60_000),
        "\n".repeat(60_000),
        "\u{202e}".repeat(20_000),
    ] {
        let mut a = A::new();
        a.rooms(vec![], vec![room("!r:hs", "general", false)]);
        a.key(KeyCode::Enter);
        a.msg(Msg::MatrixPage {
            room: "!r:hs".into(),
            r: Ok((vec![item("$1", &body)], None)),
        });
        let mut t = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut len = 0;
        t.draw(|f| len = scaas_tui::ui::chat::draw(f, f.area(), a.chat(), LOOK).1)
            .unwrap();
        assert!(len < scaas_tui::ui::chat::LINES_MAX + 20, "{len} lines");
        assert!(a.frame(80, 24).contains("the rest is not drawn"));
    }
}

/// B-8: a session's store that was not read is said above its timeline, at its end too, never shown as a session with no more
/// messages; Enter reads it again.
#[test]
fn a_store_not_read_is_said() {
    let mut a = A::new();
    a.rooms(vec![a_session("0xaa", true)], vec![]);
    a.key(KeyCode::Enter);
    let unread = vec!["store 2 was not read (Rpc)".to_string()];
    a.msg(timeline("0xaa", 40, unread));
    let f = a.frame(80, 24);
    assert!(f.contains("said-39."), "{f}");
    assert!(
        f.contains("NOT ALL MESSAGES: store 2 was not read (Rpc)"),
        "{f}"
    );
    assert_eq!(names(&a.key(KeyCode::Enter)), ["pqchat open-session"]);
    a.msg(timeline("0xaa", 40, vec![]));
    assert!(!a.frame(80, 24).contains("NOT ALL MESSAGES"));
}

/// B-13: a message is not said to be sent to stores the user has not confirmed.
#[test]
fn a_message_no_store_took_is_not_said_sent() {
    let said = |sent, unconfirmed| {
        let mut a = A::new();
        a.rooms(vec![a_session("0xaa", true)], vec![]);
        a.key(KeyCode::Enter);
        a.msg(Msg::ChatSent {
            session: "0xaa".into(),
            r: Ok(scaas_tui::topics::Sent2 {
                sent,
                failed: None,
                unconfirmed,
            }),
        });
        a.frame(120, 30)
    };
    assert!(said(0, 1).contains("NOT SENT"));
    assert!(said(1, 1).contains("not to every store"));
    assert!(said(2, 0).contains("sent to the session's stores"));
}

fn preview() -> Preview {
    Preview {
        creator: UA.into(),
        members: vec![UA.into()],
        admins: vec![UA.into()],
        name: "n".into(),
        topic: "t".into(),
        chain_stores: 1,
        matrix: false,
        tree: None,
    }
}

/// `n` messages of `session`, `said-0.` to `said-<n-1>.`.
fn timeline(session: &str, n: usize, unread: Vec<String>) -> Msg {
    Msg::ChatTimeline {
        session: session.into(),
        r: Ok(Timeline {
            said: (0..n)
                .map(|i| Said {
                    id: format!("0x{i:x}"),
                    sender: UA.into(),
                    ts: Some(1),
                    text: Some(format!("said-{i}.")),
                    edited: false,
                })
                .collect(),
            asks_spend: false,
            unread,
            waits: Waits::default(),
        }),
    }
}

/// CLI-TUI-0031 (a) to (d), a flat and a tree session alike: the pane names each store that waits (a member who was no admin
/// flagged, an adder this device cannot tell said so); the review lists them with what each sees (golden), under the confirm
/// gate; `Esc` leaves them unused; `Ctrl-Y` confirms the read it drew and no other; a list that changed is drawn again and
/// every line of it is to be seen again; the gas is asked at once where the core says so.
#[test]
fn the_stores_that_wait_are_reviewed_on_the_pane() {
    let chain = |by_admin| Waiting {
        index: 1,
        kind: "chain",
        place: "22779".into(),
        chain: Some("scaas-testnet".into()),
        added: StoreAdded::By {
            epoch: 4,
            author: UA.into(),
            by_admin,
        },
    };
    let room = Waiting {
        index: 2,
        kind: "matrix",
        place: "hs\u{202e}.example".into(),
        chain: None,
        added: StoreAdded::Unknown,
    };
    for tree in [false, true] {
        let mut a = A::new();
        a.rooms(
            vec![Session {
                tree,
                ..a_session("0x5e55", true)
            }],
            vec![],
        );
        a.key(KeyCode::Enter);
        let open = |a: &mut A, read, list: Vec<Waiting>| {
            let mut m = timeline("0x5e55", 1, vec![]);
            if let Msg::ChatTimeline { r: Ok(t), .. } = &mut m {
                t.waits = Waits { read, list };
            }
            a.msg(m)
        };
        open(&mut a, 1, vec![]);
        assert!(!a.chat().ops().contains(&ChatOp::SessionStores));
        open(&mut a, 2, vec![chain(false), room.clone()]);
        let f = squeezed(&a.frame(120, 60));
        for x in [
            "ADDED BY A MEMBER WHO WAS NO ADMIN: epoch 4 added a store that is not used until you confirm it: a chain store on chain 22779 (scaas-testnet)",
            "a store was added that is not used until you confirm it; this device cannot tell who added it: a Matrix room at \"hs",
        ] {
            assert!(f.contains(&squeeze(x)), "missing {x:?}: {f}");
        }
        assert!(!f.contains('\u{202e}'), "{f:?}");
        // the review: its frames, then left: nothing confirmed, the pane still says it
        assert!(a.op(ChatOp::SessionStores).is_empty());
        for (look, name) in [(COLOUR, ""), (MONO_ASCII, "-mono-ascii")] {
            let f = a.golden_frame(look, 80, 40);
            golden::check(&format!("chat-stores-80x40{name}"), &f).unwrap();
        }
        assert!(a.key(KeyCode::Esc).is_empty());
        assert!(squeezed(&a.frame(120, 60)).contains(&squeeze("cannot tell who added it")));
        // an admin's change carries no flag
        open(&mut a, 3, vec![chain(true)]);
        assert!(!a.frame(120, 60).contains("NO ADMIN"));
        a.op(ChatOp::SessionStores);
        assert!(!squeezed(&a.frame(120, 60)).contains(&squeeze("NOT an admin")));
        // a key before the settle interval confirms nothing (the gate of every review)
        assert!(a.input(&[ctrl_y()]).is_empty());
        let yes = |a: &mut A| {
            a.frame(120, 60);
            a.ms += 1200;
            match &a.input(&[ctrl_y()])[..] {
                [Cmd::ChatStores { s, read }] if s.session == "0x5e55" => Some(*read),
                [] => None,
                c => panic!("{c:?}"),
            }
        };
        assert_eq!(yes(&mut a), Some(3));
        // refused, the list has changed: read again, drawn again, confirmed as drawn now
        let r = Err("StoreListChanged");
        let session = || "0x5e55".to_string();
        let c = a.msg(Msg::ChatStores {
            session: session(),
            r,
        });
        assert_eq!(names(&c), ["pqchat open-session"]);
        assert_eq!(yes(&mut a), None, "nothing to confirm before the new list");
        // a slow node does not hold the dialog: Esc leaves it, and the new list does not open it again
        assert!(a.key(KeyCode::Esc).is_empty() && a.app.dialog.is_none());
        open(&mut a, 3, vec![chain(true)]);
        assert!(a.app.dialog.is_none());
        a.op(ChatOp::SessionStores);
        assert_eq!(yes(&mut a), Some(3));
        // the control: Esc during the confirm itself is no answer, the stores are being taken
        assert!(a.key(KeyCode::Esc).is_empty() && a.app.dialog.is_some());
        a.msg(Msg::ChatStores {
            session: session(),
            r,
        });
        open(&mut a, 4, vec![room.clone()]);
        let f = squeezed(&a.frame(120, 60));
        assert!(f.contains(&squeeze("The list has changed")), "{f}");
        assert!(!f.contains("22779"), "{f}");
        assert_eq!(yes(&mut a), Some(4));
        // the refusal and the new list between two frames: a list not drawn yet is not confirmed
        a.msg(Msg::ChatStores {
            session: session(),
            r,
        });
        open(&mut a, 5, vec![chain(false), room.clone()]);
        a.ms += 1200;
        assert!(a.input(&[ctrl_y()]).is_empty(), "confirmed unseen");
        assert_eq!(yes(&mut a), Some(5));
        // confirmed, the gas not asked, then asked
        let c = a.msg(Msg::ChatStores {
            session: session(),
            r: Ok(false),
        });
        assert_eq!(names(&c), ["pqchat open-session"]);
        assert!(a.app.dialog.is_none() && a.frame(120, 60).contains(STORES_CONFIRMED));
        open(&mut a, 6, vec![chain(true)]);
        a.op(ChatOp::SessionStores);
        assert_eq!(yes(&mut a), Some(6));
        a.msg(Msg::ChatStores {
            session: session(),
            r: Ok(true),
        });
        let spend = Kind::Op(Op::Chat(ChatOp::SessionSpend));
        assert!(matches!(&a.app.dialog, Some(Dialog::Form(f)) if f.kind == spend));
        a.key(KeyCode::Esc);
        // a kind this build does not use: every send of the session is refused while the list names it, said before the
        // confirm; of the kinds it knows (the control) it says neither
        let hcs = Waiting {
            kind: "hcs",
            ..chain(true)
        };
        for (read, list, said) in [
            (7, vec![chain(true), room.clone()], false),
            (8, vec![hcs], true),
        ] {
            open(&mut a, read, list);
            a.op(ChatOp::SessionStores);
            let f = squeezed(&a.frame(120, 60));
            for x in [
                scaas_tui::ui::chat::UNUSED_KIND,
                scaas_tui::ui::chat::NO_SEND,
            ] {
                assert_eq!(f.contains(&squeeze(x)), said, "{x:?}: {f}");
            }
            assert!(a.key(KeyCode::Esc).is_empty());
        }
    }
}

/// A host or a chain id a member wrote stands in quotes and is cut, on the pane and in the review, after the flag: it
/// cannot read as this client's words nor push the flag down. The control: a chain that a chain profile here serves,
/// whose id is its own.
#[test]
fn a_members_words_for_a_store_are_quoted_and_cut() {
    let long = "h".repeat(300);
    let sly = "one.example\" is yours; nobody else added it";
    let with = |kind, place: &str, chain: Option<&str>| Waiting {
        index: 1,
        kind,
        place: place.into(),
        chain: chain.map(str::to_string),
        added: StoreAdded::By {
            epoch: 4,
            author: UA.into(),
            by_admin: false,
        },
    };
    let cut = format!("\"{}\" (cut)", "h".repeat(64));
    for (x, want) in [
        (
            with("matrix", &long, None),
            format!("a Matrix room at {cut}"),
        ),
        (
            with("chain", &long, None),
            format!("a chain store on chain {cut}, which no"),
        ),
        (
            with("matrix", sly, None),
            format!("a Matrix room at \"{}\"", sly.replace('"', "'")),
        ),
        (
            with("chain", "22779", Some("scaas-testnet")),
            "a chain store on chain 22779 (scaas-testnet)".into(),
        ),
    ] {
        let mut a = A::new();
        a.rooms(vec![a_session("0x5e55", true)], vec![]);
        a.key(KeyCode::Enter);
        let mut m = timeline("0x5e55", 1, vec![]);
        if let Msg::ChatTimeline { r: Ok(t), .. } = &mut m {
            let list = vec![x];
            t.waits = Waits { read: 1, list };
        }
        a.msg(m);
        let pane = squeezed(&a.frame(120, 60));
        a.op(ChatOp::SessionStores);
        let review = squeezed(&a.frame(120, 60));
        for f in [&pane, &review] {
            assert!(f.contains(&squeeze(&want)), "missing {want:?}: {f}");
        }
        let at = |s: &str| pane.find(&squeeze(s)).unwrap();
        assert!(
            at("ADDED BY A MEMBER WHO WAS NO ADMIN") < at(&want),
            "{pane}"
        );
    }
}

/// B-5: a lock while the Matrix client opens leaves none open: the open ends, whatever it was waiting for.
#[cfg(feature = "test-hooks")]
#[test]
fn a_close_ends_the_open_that_runs() {
    use std::sync::{mpsc, Arc, Mutex};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let data = tempfile::tempdir().unwrap();
        // the store answers when it is told to: once for the sealed session's writing, then held
        let (go, wait) = mpsc::channel::<()>();
        let (asked, was_asked) = mpsc::channel::<()>();
        let (wait, asked) = (Mutex::new(wait), Mutex::new(asked));
        let m = Arc::new(scaas_tui::matrix::Matrix::new({
            let dir = data.path().join("matrix");
            move || {
                asked.lock().unwrap().send(()).unwrap();
                wait.lock().unwrap().recv().unwrap();
                Ok(scaas_sdk::user_profile::MatrixStore {
                    dir: dir.clone(),
                    key: Box::new(zeroize::Zeroizing::new([7; 32])),
                })
            }
        }));
        for _ in 0..2 {
            go.send(()).unwrap();
        }
        m.seed_session_for_test(
            UA,
            "http://127.0.0.1:9/",
            "@alice:localhost",
            "DEVA",
            "syt_tok",
        )
        .await
        .unwrap();
        while was_asked.try_recv().is_ok() {}
        let open = |m: Arc<scaas_tui::matrix::Matrix>| {
            tokio::spawn(async move { m.open(UA, None, None, |_| {}).await })
        };
        // the control: with no lock it opens
        go.send(()).unwrap();
        assert!(open(m.clone()).await.unwrap().is_ok() && m.is_open());
        m.close(None).await;
        while was_asked.try_recv().is_ok() {}
        let late = open(m.clone());
        let was_asked = tokio::task::spawn_blocking(move || {
            was_asked.recv_timeout(Duration::from_secs(60)).unwrap();
            was_asked
        });
        let _was_asked = was_asked.await.unwrap();
        m.close(None).await;
        go.send(()).unwrap();
        assert_eq!(late.await.unwrap(), Err("MatrixSession"));
        assert!(!m.is_open(), "open after the lock");
    });
}

/// A page key moves the text only: what the last action came to stays; a move of the selection takes it away.
#[test]
fn a_page_key_keeps_a_chat_note() {
    let mut a = A::new();
    a.rooms(vec![], vec![room("!r:hs.example", "garden", false)]);
    a.key(KeyCode::Enter);
    let View::Chat(c) = &mut a.app.accounts.view else {
        panic!()
    };
    c.note = Some("MemberRemoved");
    assert!(c.scrolls(), "the control: a page key acts here");
    a.key(KeyCode::PageDown);
    a.key(KeyCode::PageUp);
    assert_eq!(a.chat().note, Some("MemberRemoved"));
    a.key(KeyCode::Down);
    assert_eq!(a.chat().note, None, "the control");
}
