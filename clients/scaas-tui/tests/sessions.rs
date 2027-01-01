// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T14 part B2 (sessions of `groupMode` 0; CLI-PQC-0008, CLI-PQC-0009, CLI-PQC-0004, CLI-SDK-0036, CLI-TUI-0005): the chat view over
//! the real Runner and `pqchat-core`, on `pqchat-core`'s own test world (`clients/pqchat-core/tests/common`, by `#[path]`: the
//! SDK on a fake chain, the crate on a recording chain port, three UAs of the repository seed). alice's session with bob,
//! found by bob from contract state alone: listed pending, previewed (nothing read from its stores, nothing written or
//! signed), accepted on this device, opened (alice's message read from its chain store and drawn inert), a message written;
//! a new session built for its review with nothing signed, signed once on the confirm. The Matrix client is opened offline
//! from a seeded session (feature `test-hooks`). UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../pqchat-core/tests/common/mod.rs"]
mod common;

use common::epochs::{chain_entry, info, ready, signed, Signed};
use common::sdk::{sealed, World, CHAIN, FACTORY, HOME, KIND};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use pqchat_core::model::hex;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::runner::Runner;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::chat::{ChatOp, Row, ASKS_SPEND, NO_GAS_FIGURE};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::seeds::Dialog;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
/// the seed's native EVM row (the payer); its address is the row's text only
const PAYER: &str = "0x00000000000000000000000000000000000000a1";
/// alice's message: an escape sequence, a bidi override and a link (drawn inert)
const BODY: &str = "hello \u{1b}[31mred\u{202e} https://x.example";

fn press(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn ctrl_y() -> Event {
    Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL))
}

fn row(id: &str, seed: &str, shape: &str, account: u32, id_text: &str) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: seed.into(),
        name: id.into(),
        shape: shape.into(),
        kind: (shape == "ua").then_some(KIND),
        account: (shape == "ua").then_some(account),
        index: Some(0),
        network: (shape == "native").then(|| "evm".into()),
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

/// The factory's index (HOME, version 1), `ua`'s sessions at HOME, the session's epochs at home.
fn discoverable(w: &World, s: &Signed, uas: &[&str]) {
    let i = json!({"addr": HOME, "creatorId": hex(&[0; 32]), "contractClass": "3", "kind": "0",
        "version": "1", "createdBlock": "1", "createdAt": "1"});
    w.net.answer(
        FACTORY,
        "IOpenFactory.contractsPage",
        json!({"contractClass": "3", "from": "0", "n": "64"}),
        json!({"page": [i], "total": "1"}),
    );
    for ua in uas {
        w.net.answer(
            HOME,
            "IPqChat.sessionCount",
            json!({ "ua": ua }),
            json!({"0": "1"}),
        );
        w.net.answer(
            HOME,
            "IPqChat.sessionsOf",
            json!({"ua": ua, "offset": "0", "limit": "64"}),
            json!({ "0": [s.e.id] }),
        );
    }
    w.net.answer(
        HOME,
        "IPqChat.epochCount",
        json!({"sessionId": s.e.session_id}),
        json!({"0": "1"}),
    );
    w.net.answer(
        HOME,
        "IPqChat.latestEpoch",
        json!({"sessionId": s.e.session_id}),
        json!({ "epochId": s.e.id }),
    );
}

/// The App on bob's UA row and the Runner over the world's `pqchat-core`, a Matrix client seeded offline.
struct D {
    app: App,
    r: Runner,
    rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
    w: World,
    topics: Arc<scaas_tui::topics::Topics>,
    ms: u64,
    t0: Instant,
    _data: tempfile::TempDir,
}

impl D {
    async fn new(w: World) -> D {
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
            &w.bob.ua,
            "http://127.0.0.1:9/",
            "@bob:localhost",
            "DEVB",
            "syt_tok",
        )
        .await
        .unwrap();
        let topics = Arc::new(scaas_tui::topics::Topics::with(w.pq.clone()));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let r = Runner::new(w.sdk.clone(), tx)
            .with_topics(topics.clone())
            .with_matrix(m);
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.alt_confirmed = true;
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        let mut d = D {
            app,
            r,
            rx,
            w,
            topics,
            ms: 0,
            t0: Instant::now(),
            _data: data,
        };
        let seeds = d.w.sdk.vault().seeds().await.unwrap();
        d.app.msg(Msg::Seeds(Ok(seeds)));
        d.key(KeyCode::Tab).await;
        let seed = d.w.seed.clone();
        let bob = d.w.bob.ua.clone();
        d.app.msg(Msg::Accounts {
            seed: seed.clone(),
            chain: None,
            r: Ok(vec![
                row("bob", &seed, "ua", 1, &bob),
                row("pay", &seed, "native", 0, PAYER),
            ]),
        });
        d
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    /// Runs the commands, every result fed back, until nothing is pending.
    async fn go(&mut self, cmds: Vec<Cmd>) -> Vec<Cmd> {
        let mut all = vec![];
        let (mut q, mut pending) = (cmds, 0usize);
        loop {
            for c in std::mem::take(&mut q) {
                all.push(c.clone());
                if c.local() {
                    continue;
                }
                pending += 1;
                self.r.run(c);
            }
            if pending == 0 {
                return all;
            }
            let m = tokio::time::timeout(Duration::from_secs(120), self.rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(m, Msg::Seen { .. }) {
                pending -= 1;
            }
            q = self.app.msg(m);
        }
    }

    async fn input(&mut self, batch: &[Event]) -> Vec<Cmd> {
        self.ms += 10;
        let c = self.app.input(batch, self.now());
        self.go(c).await
    }

    async fn key(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.input(&[press(c)]).await
    }

    async fn typed(&mut self, s: &str) {
        for ch in s.chars() {
            self.key(KeyCode::Char(ch)).await;
        }
    }

    fn frame(&mut self, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut d = None;
        t.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        let b = t.backend().buffer();
        (0..b.area.height)
            .map(|y| {
                (0..b.area.width)
                    .map(|x| b[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The chat view of bob's row: the Matrix client opened, then the list read.
    async fn open_chat(&mut self) {
        self.app.dialog = Some(Dialog::Ops {
            seed: self.w.seed.clone(),
            account: "bob".into(),
            chain: CHAIN.into(),
            ops: vec![Op::Chat(ChatOp::View)],
            sel: 0,
        });
        self.key(KeyCode::Enter).await;
    }

    fn rows(&self) -> Vec<Row> {
        match &self.app.accounts.view {
            View::Chat(c) => match &c.rows {
                Some(Ok(r)) => r.clone(),
                r => panic!("no rows: {r:?}"),
            },
            v => panic!("not the chat view: {v:?}"),
        }
    }

    /// `o`, then `op` chosen from the list.
    async fn op(&mut self, op: ChatOp) -> Vec<Cmd> {
        self.key(KeyCode::Char('o')).await;
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list: {:?}", self.app.dialog)
        };
        let at = ops
            .iter()
            .position(|o| *o == Op::Chat(op))
            .unwrap_or_else(|| panic!("{op:?} not offered: {ops:?}"));
        for _ in 0..at {
            self.key(KeyCode::Down).await;
        }
        self.key(KeyCode::Enter).await
    }

    /// The open form's fields typed in order (Tab between them), then Enter.
    async fn submit(&mut self, values: &[&str]) -> Vec<Cmd> {
        let mut all = vec![];
        for (i, v) in values.iter().enumerate() {
            self.typed(v).await;
            all.extend(if i + 1 < values.len() {
                self.key(KeyCode::Tab).await
            } else {
                self.key(KeyCode::Enter).await
            });
        }
        all
    }

    /// The selected pending session previewed, then accepted with the answer `gas`; the list again.
    async fn preview_accept(&mut self, gas: &str) {
        self.key(KeyCode::Enter).await;
        self.op(ChatOp::SessionAccept).await;
        self.submit(&[gas]).await;
    }

    /// The operations list's entries here (`o`), the list closed again.
    async fn offered(&mut self) -> Vec<Op> {
        self.key(KeyCode::Char('o')).await;
        let ops = match &self.app.dialog {
            Some(Dialog::Ops { ops, .. }) => ops.clone(),
            d => panic!("no operations list: {d:?}"),
        };
        self.app.dialog = None;
        ops
    }

    /// The open review read to its end (the gate needs it), then `Ctrl-Y`.
    async fn confirm(&mut self) -> Vec<Cmd> {
        let mut f = self.frame(120, 60);
        for _ in 0..40 {
            if f.contains("Ctrl-Y") {
                break;
            }
            self.ms += 10;
            self.key(KeyCode::PageDown).await;
            f = self.frame(120, 60);
        }
        self.ms += 600;
        self.input(&[ctrl_y()]).await
    }

    /// The payer picked on the open form's focused payer field, then Enter.
    async fn pay_enter(&mut self) -> Vec<Cmd> {
        self.key(KeyCode::Right).await;
        self.key(KeyCode::Enter).await
    }

    fn writes(&self) -> usize {
        self.w.net.writes.lock().unwrap().len()
    }

    fn signs(&self) -> u64 {
        self.w.net.signs.load(Ordering::SeqCst)
    }
}

/// One test at a time: the scope's labels are claimed once per process (pqchat-core's own tests hold such a lock too).
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run(f: impl std::future::Future<Output = ()>) {
    let _one = ONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f);
}

fn names(c: &[Cmd]) -> Vec<&'static str> {
    c.iter().map(Cmd::name).collect()
}

/// alice's session with bob over a chain store at HOME, found by bob from contract state alone: listed pending (before any
/// Matrix row), previewed with its creator, name and the chain stores a message writes, nothing read from its store and
/// nothing written or signed; accepted on this device (local); then listed accepted, opened: alice's message read from the
/// chain store, drawn inert (no ESC byte, no bidi override, the link escaped). The control of the pending state: before the
/// acceptance the open is the preview, never the store read.
#[test]
fn session_found_previewed_accepted_opened() {
    run(async {
        let w = ready().await;
        let (alice, bob) = (w.alice.clone(), w.bob.clone());
        let s = signed(
            &w,
            &alice,
            None,
            1,
            &[&alice, &bob],
            &[&alice],
            info(vec![chain_entry(HOME)], &[]),
        )
        .await;
        discoverable(&w, &s, &[&bob.ua]);
        let content = json!({"type": "text", "body": BODY}).to_string();
        let m0 = sealed(&w, &alice, &s.e, &s.k, 0, &content).await;
        let hint = w.app.pqchat_hint(s.k.clone()).unwrap();
        w.net.answer(
            HOME,
            "IPqChat.storedRange",
            json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
            json!({"0": [hex(&m0.payload)]}),
        );
        let mut d = D::new(w).await;
        d.open_chat().await;
        let rows = d.rows();
        assert!(
            matches!(&rows[..], [Row::PqChat(x)] if x.session == s.e.session_id && !x.accepted),
            "{rows:?}"
        );
        let f = d.frame(100, 40);
        assert!(f.contains("PqChat sessions pending"), "{f}");
        let (writes, signs) = (d.writes(), d.signs());
        // Enter on the pending row: its preview, nothing read from its stores, nothing written or signed
        let c = d.key(KeyCode::Enter).await;
        assert_eq!(names(&c), ["pqchat preview"], "{:?}", names(&c));
        let f = d.frame(120, 40);
        for x in [
            "pending: nothing is read",
            "name t8",
            "topic plan T8",
            "chain stores: 1",
        ] {
            assert!(f.contains(x), "{x}: {f}");
        }
        assert!(f.contains(&alice.ua[..20]), "the creator: {f}");
        assert!(
            !f.contains("hello"),
            "no message read before the acceptance: {f}"
        );
        assert_eq!((d.writes(), d.signs()), (writes, signs));
        let reads = d.w.net.reads.lock().unwrap().clone();
        assert!(
            !reads
                .iter()
                .any(|(_, item, _)| item == "IPqChat.storedRange"),
            "no store read before the acceptance"
        );
        // accepted (the chain-spend consent typed), listed accepted
        d.op(ChatOp::SessionAccept).await;
        let f = d.frame(80, 24);
        assert!(f.contains(NO_GAS_FIGURE), "the cost on the form: {f}");
        d.submit(&["yes"]).await;
        let rows = d.rows();
        assert!(
            matches!(&rows[..], [Row::PqChat(x)] if x.accepted),
            "{rows:?}"
        );
        assert_eq!(
            (d.writes(), d.signs()),
            (writes, signs),
            "an acceptance is local"
        );
        // opened: alice's message read from the chain store, drawn inert
        let c = d.key(KeyCode::Enter).await;
        assert_eq!(names(&c)[0], "pqchat open-session", "{:?}", names(&c));
        let f = d.frame(120, 40);
        assert!(f.contains("hello"), "{f}");
        assert!(!f.contains('\u{1b}') && !f.contains('\u{202e}'), "{f:?}");
        assert!(!f.contains("https://"), "{f}");
        // a message written: its chain store paid by the payer, the timeline read again
        d.op(ChatOp::SessionCompose).await;
        d.typed("hi bob").await;
        d.key(KeyCode::Tab).await;
        // the payer picked on its field (the picker's list: the seed's one native row)
        d.key(KeyCode::Right).await;
        let c = d.key(KeyCode::Enter).await;
        assert!(names(&c).contains(&"pqchat send"), "{:?}", names(&c));
        assert!(
            d.writes() > writes,
            "the message's chain write: {:?}",
            d.w.net.writes.lock().unwrap()
        );
    });
}

/// A session's creation is built for its review with nothing signed (CLI-SDK-0036): its review lists the record's fields,
/// the home and the path; the gate then signs once on `Ctrl-Y` (`pqchat confirm`). The control: before the confirm, no
/// signature at all.
#[test]
fn session_created_reviewed_signed_on_confirm() {
    run(async {
        let w = ready().await;
        let carol = w.carol.ua.clone();
        let i = json!({"addr": HOME, "creatorId": hex(&[0; 32]), "contractClass": "3", "kind": "0",
            "version": "1", "createdBlock": "1", "createdAt": "1"});
        w.net.answer(
            FACTORY,
            "IOpenFactory.contractsPage",
            json!({"contractClass": "3", "from": "0", "n": "64"}),
            json!({"page": [i], "total": "1"}),
        );
        let mut d = D::new(w).await;
        // the chain profile's pins (the fake chain's: chain id 31337, block 0 the tests' `chain_uid`)
        d.app
            .chat_chains
            .insert(CHAIN.into(), (31337, common::sdk::uid()));
        d.open_chat().await;
        d.op(ChatOp::SessionCreate).await;
        let f = d.frame(80, 24);
        assert!(f.contains(NO_GAS_FIGURE), "the cost on the form: {f}");
        // members, name, topic, the answer on the gas of a message (needed: none is refused), then the payer picked
        d.submit(&[&carol, "ours", "plan B2"]).await;
        d.key(KeyCode::Tab).await;
        let c = d.pay_enter().await;
        assert!(names(&c).is_empty(), "no answer: {:?}", names(&c));
        // round the form back to the answer, then on to the payer
        for _ in 0..4 {
            d.key(KeyCode::Tab).await;
        }
        d.typed("yes").await;
        d.key(KeyCode::Tab).await;
        d.key(KeyCode::Right).await;
        let c = d.key(KeyCode::Enter).await;
        assert!(
            names(&c).contains(&"pqchat prepare-create-session"),
            "{:?}",
            names(&c)
        );
        assert!(
            matches!(&d.app.dialog, Some(Dialog::Review { .. })),
            "{:?}",
            d.app.dialog
        );
        assert_eq!(d.signs(), 0, "nothing signed at build");
        // the review read to its end, then the confirm: one signature
        let mut f = d.frame(120, 60);
        for _ in 0..40 {
            if f.contains("Ctrl-Y") {
                break;
            }
            d.ms += 10;
            d.key(KeyCode::PageDown).await;
            f = d.frame(120, 60);
        }
        assert!(f.contains(HOME), "the home in the review: {f}");
        assert!(
            f.contains("pay gas per message"),
            "the answer in the review: {f}"
        );
        assert!(
            f.contains(NO_GAS_FIGURE),
            "the cost in the review, in words: {f}"
        );
        let first = d.app.review().unwrap().prepared.id.clone();
        d.ms += 600;
        let c = d.input(&[ctrl_y()]).await;
        assert!(names(&c).contains(&"pqchat confirm"), "{:?}", names(&c));
        assert_eq!(d.signs(), 1, "signed once, on the confirm");
        // the reviewed quote held no figure (the fake's): the fresh createSession is not within it, so it waits for its
        // second review (CLI-PQV-0018); nothing sent on the first confirm
        let again = d.app.review().map(|r| r.prepared.id.clone());
        assert!(
            again.as_ref().is_some_and(|id| *id != first),
            "a new review of the fresh call: {again:?} after {first}"
        );
        assert!(d.frame(120, 60).contains("the fresh quote is not within"));
        assert!(
            !names(&c).contains(&"op submit"),
            "nothing sent on the first confirm"
        );
    });
}

/// A pending session declined on this device: nothing written or signed, and the list read again no longer shows it.
#[test]
fn session_declined_not_listed() {
    run(async {
        let w = ready().await;
        let (alice, bob) = (w.alice.clone(), w.bob.clone());
        let s = signed(
            &w,
            &alice,
            None,
            1,
            &[&alice, &bob],
            &[&alice],
            info(vec![chain_entry(HOME)], &[]),
        )
        .await;
        discoverable(&w, &s, &[&bob.ua]);
        let mut d = D::new(w).await;
        d.open_chat().await;
        assert_eq!(d.rows().len(), 1);
        let (writes, signs) = (d.writes(), d.signs());
        let c = d.op(ChatOp::SessionDecline).await;
        assert!(names(&c).contains(&"pqchat decline"), "{:?}", names(&c));
        assert!(d.rows().is_empty(), "{:?}", d.rows());
        assert_eq!((d.writes(), d.signs()), (writes, signs));
        assert!(d.frame(100, 30).contains("declined on this device"));
    });
}

/// The answer on the gas of a message that the device's store did not take (it fails once the creation is signed): the
/// creation is not lost, it goes on to its send (here its second review, the fake's quote holding no figure) with its wraps
/// kept; no answer stands, so the session asks. The control: the same store took the epoch.
#[test]
fn a_signed_creation_outlives_its_answer() {
    run(async {
        let mut w = ready().await;
        let store = Arc::new(common::Locking::default());
        w.pq = pqchat_core::PqChat::with_net(
            w.app.clone(),
            w.net.clone(),
            store.clone(),
            common::sdk::conf(),
        );
        let carol = w.carol.ua.clone();
        let i = json!({"addr": HOME, "creatorId": hex(&[0; 32]), "contractClass": "3", "kind": "0",
            "version": "1", "createdBlock": "1", "createdAt": "1"});
        w.net.answer(
            FACTORY,
            "IOpenFactory.contractsPage",
            json!({"contractClass": "3", "from": "0", "n": "64"}),
            json!({"page": [i], "total": "1"}),
        );
        *w.net.wrap_cap.lock().unwrap() = Some(1);
        let mut d = D::new(w).await;
        d.app
            .chat_chains
            .insert(CHAIN.into(), (31337, common::sdk::uid()));
        d.open_chat().await;
        d.op(ChatOp::SessionCreate).await;
        d.submit(&[&carol, "ours", "plan B2", "yes"]).await;
        d.pay_enter().await;
        let first = d.app.review().unwrap().prepared.id.clone();
        store.arm(Some("prefs/"));
        d.confirm().await;
        store.arm(None);
        assert_eq!(d.signs(), 1, "signed");
        let again = d.app.review().map(|r| r.prepared.id.clone());
        assert!(
            again.as_ref().is_some_and(|id| *id != first),
            "the signed creation goes on: {again:?} after {first}, {:?}",
            d.app.dialog
        );
        let sid = d.topics.built.lock().unwrap().keys().next().cloned();
        let sid = sid.expect("the epoch kept: a wrap left");
        let prefs: Option<serde_json::Value> = pqchat_core::Items(&*store)
            .get(&format!("prefs/{sid}"))
            .await
            .unwrap();
        assert!(prefs.is_none(), "no answer stands: {prefs:?}");
    });
}

/// An open session that writes to a chain without a yes to its gas asks for it (a no, or an answer its store lost): the
/// question drawn, answered from its list, asked no more after a yes; the control: a session answered yes never asks.
#[test]
fn an_open_session_asks_for_its_gas() {
    run(async {
        let (mut d, _) = bobs_open_session().await;
        d.preview_accept("no").await;
        d.key(KeyCode::Enter).await;
        let f = d.frame(200, 40);
        assert!(f.contains(ASKS_SPEND), "asked at the open: {f}");
        let c = d.op(ChatOp::SessionSpend).await;
        assert!(names(&c).is_empty(), "a form first: {:?}", names(&c));
        let c = d.submit(&["yes"]).await;
        assert_eq!(
            names(&c),
            ["pqchat chain-spend", "pqchat open-session"],
            "answered, read again"
        );
        let f = d.frame(200, 40);
        assert!(!f.contains(ASKS_SPEND), "asked no more: {f}");
        let ops = d.offered().await;
        assert!(!ops.contains(&Op::Chat(ChatOp::SessionSpend)), "{ops:?}");
        // the release has a figure now: the yes was given without one, so the next open asks again, once (message-cost, point 4)
        d.w.net.figure.store(true, Ordering::SeqCst);
        for (asked, when) in [(true, "a figure exists"), (false, "answered again")] {
            d.key(KeyCode::Esc).await;
            d.key(KeyCode::Enter).await;
            let f = d.frame(200, 40);
            assert_eq!(f.contains(ASKS_SPEND), asked, "{when}: {f}");
            if asked {
                d.op(ChatOp::SessionSpend).await;
                d.submit(&["yes"]).await;
            }
        }
        assert_eq!(d.signs(), 0, "nothing signed");
    });
}

/// alice's session with bob, accepted and opened on bob's device.
async fn bobs_open_session() -> (D, Signed) {
    let w = ready().await;
    let (alice, bob) = (w.alice.clone(), w.bob.clone());
    let s = signed(
        &w,
        &alice,
        None,
        1,
        &[&alice, &bob],
        &[&alice],
        info(vec![chain_entry(HOME)], &[]),
    )
    .await;
    discoverable(&w, &s, &[&bob.ua]);
    let hint = w.app.pqchat_hint(s.k.clone()).unwrap();
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({ "0": [] }),
    );
    // the session's slot after its epoch 0 is free (a rekey's parent)
    common::sdk::child(&w.net, HOME, &s.e.id, pqchat_core::model::ZERO32);
    let mut d = D::new(w).await;
    d.open_chat().await;
    (d, s)
}

/// Plan B2, groupMode 0: an accepted session's changes are its own actions (a pending one offers none of them): a removal
/// by bob, who is no admin, is refused by name with nothing built or signed; a plain rekey and a leave are built for
/// their review with nothing signed, the leave signed once on its confirm. The control of the refusal: the same form
/// path built the rekey and the leave.
#[test]
fn session_exits_reviewed_signed_on_confirm() {
    run(async {
        let (mut d, s) = bobs_open_session().await;
        let exits = [
            ChatOp::SessionRekey,
            ChatOp::SessionRemove,
            ChatOp::SessionLeave,
            ChatOp::SessionWraps,
        ];
        let pending = d.offered().await;
        assert!(
            exits.iter().all(|x| !pending.contains(&Op::Chat(*x))),
            "a pending session offers no change: {pending:?}"
        );
        d.preview_accept("yes").await;
        d.key(KeyCode::Enter).await;
        let open = d.offered().await;
        assert!(
            exits.iter().all(|x| open.contains(&Op::Chat(*x))),
            "an accepted session offers its changes: {open:?}"
        );
        let signs = d.signs();
        // bob is no admin: his removal of alice refused by name, nothing built or signed
        d.op(ChatOp::SessionRemove).await;
        let alice = d.w.alice.ua.clone();
        d.typed(&alice).await;
        d.key(KeyCode::Tab).await;
        let c = d.pay_enter().await;
        assert!(
            names(&c).contains(&"pqchat prepare-remove"),
            "{:?}",
            names(&c)
        );
        assert!(
            matches!(&d.app.dialog, Some(Dialog::Form(_))),
            "{:?}",
            d.app.dialog
        );
        assert!(d.frame(120, 40).contains("NotAdmin"));
        assert_eq!(d.signs(), signs);
        d.app.dialog = None;
        // a plain rekey by a member: built for its review, nothing signed
        d.op(ChatOp::SessionRekey).await;
        let c = d.pay_enter().await;
        assert!(
            names(&c).contains(&"pqchat prepare-rekey"),
            "{:?}",
            names(&c)
        );
        assert!(
            matches!(&d.app.dialog, Some(Dialog::Review { .. })),
            "{:?}",
            d.app.dialog
        );
        assert!(d.frame(120, 60).contains(&s.e.id[..18]), "the parent named");
        assert_eq!(d.signs(), signs, "a rekey built: nothing signed");
        d.app.dialog = None;
        // bob's leave: built, nothing signed; signed once on the confirm
        d.op(ChatOp::SessionLeave).await;
        let c = d.pay_enter().await;
        assert!(
            names(&c).contains(&"pqchat prepare-leave"),
            "{:?}",
            names(&c)
        );
        assert!(
            matches!(&d.app.dialog, Some(Dialog::Review { .. })),
            "{:?}",
            d.app.dialog
        );
        assert_eq!(d.signs(), signs, "a leave built: nothing signed");
        let c = d.confirm().await;
        assert!(names(&c).contains(&"pqchat confirm"), "{:?}", names(&c));
        assert_eq!(d.signs(), signs + 1, "signed once, on the confirm");
    });
}

/// Plan B2: a creation whose wraps do not all fit its first write (the quote takes one of two) keeps its epoch; the session's
/// `wraps left` then builds the next `addWraps` (from the second wrap) as the payer's call for its review, and once every
/// wrap went it is refused by name (`NoWrapsLeft`), nothing built.
#[test]
fn session_wraps_left_after_creation() {
    run(async {
        let w = ready().await;
        let carol = w.carol.ua.clone();
        let i = json!({"addr": HOME, "creatorId": hex(&[0; 32]), "contractClass": "3", "kind": "0",
            "version": "1", "createdBlock": "1", "createdAt": "1"});
        w.net.answer(
            FACTORY,
            "IOpenFactory.contractsPage",
            json!({"contractClass": "3", "from": "0", "n": "64"}),
            json!({"page": [i], "total": "1"}),
        );
        *w.net.wrap_cap.lock().unwrap() = Some(1);
        let mut d = D::new(w).await;
        d.app
            .chat_chains
            .insert(CHAIN.into(), (31337, common::sdk::uid()));
        d.open_chat().await;
        d.op(ChatOp::SessionCreate).await;
        d.submit(&[&carol, "ours", "plan B2", "yes"]).await;
        d.pay_enter().await;
        let c = d.confirm().await;
        assert!(names(&c).contains(&"pqchat confirm"), "{:?}", names(&c));
        let sid = {
            let b = d.topics.built.lock().unwrap();
            let (sid, b) = b.iter().next().expect("the epoch kept: a wrap left");
            assert_eq!((b.sent, b.wraps.len()), (1, 2));
            sid.clone()
        };
        // the creator's answer is kept with the signed creation (pqchat-core §7): their own messages may pay
        let prefs: serde_json::Value = pqchat_core::Items(&*d.w.store)
            .get(&format!("prefs/{sid}"))
            .await
            .unwrap()
            .expect("the session's choices");
        assert_eq!(prefs["chain_spend"], json!(true));
        d.app.dialog = None;
        // the session open in the view (it lands first: the fake answers the call)
        if let View::Chat(c) = &mut d.app.accounts.view {
            c.pane = Some(scaas_tui::vm::chat::Pane::new(
                scaas_tui::vm::chat::Session {
                    session: sid.clone(),
                    from: String::new(),
                    chain: CHAIN.into(),
                    home: HOME.into(),
                    accepted: true,
                    tree: false,
                },
            ));
        }
        landed(&d, &sid, 1);
        d.op(ChatOp::SessionWraps).await;
        let c = d.pay_enter().await;
        assert!(names(&c).contains(&"pqchat next-wraps"), "{:?}", names(&c));
        assert!(
            matches!(&d.app.dialog, Some(Dialog::Review { .. })),
            "{:?}",
            d.app.dialog
        );
        let a = d.w.net.writes_of("IPqChat.addWraps");
        assert_eq!(a.len(), 1, "one addWraps prepared");
        assert_eq!(a[0]["first"], json!("1"));
        // the review left without a confirm: nothing went, the same wraps are offered again (B-10)
        d.app.dialog = None;
        d.op(ChatOp::SessionWraps).await;
        d.pay_enter().await;
        let a = d.w.net.writes_of("IPqChat.addWraps");
        assert_eq!(a.len(), 2, "offered again");
        assert_eq!(a[1]["first"], json!("1"), "from the wrap that is missing");
        // it landed: none left
        landed(&d, &sid, 2);
        d.app.dialog = None;
        d.op(ChatOp::SessionWraps).await;
        d.pay_enter().await;
        // refused with the way out
        let f = d.frame(120, 40);
        assert!(
            f.contains("NoWrapsLeft: all went") && f.contains("rekey again"),
            "{f}"
        );
        assert_eq!(d.w.net.writes_of("IPqChat.addWraps").len(), 2);
        assert!(d.topics.built.lock().unwrap().is_empty(), "every wrap went");
    });
}

/// The first `n` wraps of the epoch kept for the session `sid` in state at its home, the next one not.
fn landed(d: &D, sid: &str, n: usize) {
    let b = d.topics.built.lock().unwrap();
    let b = &b[sid];
    for i in 0..b.wraps.len() {
        let ct = if i < n { "0xaa" } else { "0x" };
        d.w.net.answer(
            HOME,
            "IPqChat.wrapAt",
            json!({"epochId": b.epoch_id, "i": i.to_string()}),
            json!({"0": {"mlkemCt": ct}}),
        );
    }
}

/// CLI-TUI-0031's Change of 2026-12-31, a flat session on the real crate: a chain store a later epoch adds is neither read nor
/// written to by an open, a send, the review or its `Esc` (the recorder on the chain port names no request to it); after
/// `Ctrl-Y`, local and unsigned, it is read, its gas is asked at once and a send reaches it (the control).
#[test]
fn a_store_a_later_epoch_adds_waits_for_the_user() {
    use common::sdk::{child, REPLICA};
    run(async {
        let (mut d, s) = bobs_open_session().await;
        d.preview_accept("yes").await;
        d.key(KeyCode::Enter).await;
        assert!(!d.frame(200, 40).contains("not used until"), "the control");
        let (alice, bob) = (d.w.alice.clone(), d.w.bob.clone());
        let two = info(vec![chain_entry(HOME), chain_entry(REPLICA)], &[]);
        let e1 = signed(&d.w, &alice, Some(&s.e), 2, &[&alice, &bob], &[&alice], two).await;
        child(&d.w.net, HOME, &s.e.id, &e1.e.id);
        discoverable(&d.w, &e1, &[]);
        let hint = d.w.app.pqchat_hint(e1.k.clone()).unwrap();
        for at in [HOME, REPLICA] {
            d.w.net.answer(
                at,
                "IPqChat.storedRange",
                json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
                json!({ "0": [] }),
            );
        }
        let asked = |d: &D| {
            let on = |v: &std::sync::Mutex<Vec<(String, String, serde_json::Value)>>| {
                let v = v.lock().unwrap();
                v.iter()
                    .filter(|x| x.0.eq_ignore_ascii_case(REPLICA))
                    .count()
            };
            (on(&d.w.net.reads), on(&d.w.net.writes))
        };
        d.key(KeyCode::Enter).await;
        let f = d.frame(200, 40);
        let says = "epoch 1 added a store that is not used until you confirm it: a chain store";
        assert!(f.contains(says) && !f.contains("NOT ALL MESSAGES"), "{f}");
        d.op(ChatOp::SessionCompose).await;
        d.typed("one").await;
        d.key(KeyCode::Tab).await;
        let c = d.pay_enter().await;
        assert!(names(&c).contains(&"pqchat send"), "{:?}", names(&c));
        assert!(d.frame(200, 40).contains("not to every store"));
        // the review, and Esc
        let signs = d.signs();
        let c = d.op(ChatOp::SessionStores).await;
        assert!(names(&c).is_empty(), "{:?}", names(&c));
        let f = d.frame(200, 60);
        assert!(
            f.contains("added in epoch 1 by") && f.contains(&alice.ua[..20]),
            "{f}"
        );
        d.key(KeyCode::Esc).await;
        d.key(KeyCode::Enter).await;
        assert!(d.frame(200, 40).contains(says));
        assert_eq!(asked(&d), (0, 0), "nothing asked of a store that waits");
        // confirmed: read, its gas asked at once, then written to
        d.op(ChatOp::SessionStores).await;
        let writes = d.writes();
        let c = d.confirm().await;
        assert_eq!(names(&c), ["pqchat confirm-stores", "pqchat open-session"]);
        assert_eq!((d.writes(), d.signs()), (writes, signs), "local, unsigned");
        assert!(asked(&d).0 > 0, "read once confirmed");
        let c = d.submit(&["yes"]).await;
        assert_eq!(names(&c), ["pqchat chain-spend", "pqchat open-session"]);
        d.op(ChatOp::SessionCompose).await;
        d.typed("two").await;
        d.key(KeyCode::Tab).await;
        d.pay_enter().await;
        assert!(asked(&d).1 > 0, "written to once confirmed");
        assert!(!d.frame(200, 40).contains("not used until"));
    });
}

/// A confirmation names the list its review drew: after a read of another list it confirms nothing (`StoreListChanged`); a
/// read of the same list again changes nothing; the control: the newest list's is taken.
#[test]
fn a_confirmation_is_of_the_list_it_drew() {
    use common::sdk::{child, REPLICA};
    run(async {
        let (d, s) = bobs_open_session().await;
        let (alice, bob) = (d.w.alice.clone(), d.w.bob.clone());
        let (me, at) = (common::epochs::me(&bob), common::epochs::sref(&s.e));
        d.topics.preview(&at, &me, false).await.unwrap();
        d.topics.consent(&at, true, false).await.unwrap();
        let us = [&alice, &bob];
        let mut stores = vec![chain_entry(HOME), chain_entry(REPLICA)];
        let e1 = info(stores.clone(), &[]);
        let e1 = signed(&d.w, &alice, Some(&s.e), 2, &us, &[&alice], e1).await;
        child(&d.w.net, HOME, &s.e.id, &e1.e.id);
        discoverable(&d.w, &e1, &[]);
        let old = d.topics.open(&at, &me, false).await.unwrap().waits;
        let again = d.topics.open(&at, &me, false).await.unwrap().waits;
        assert_eq!((old.list.len(), &again), (1, &old), "the same list");
        stores.push(json!({"kind": "matrix", "room": "!r:x"}));
        let e2 = info(stores, &[]);
        let e2 = signed(&d.w, &alice, Some(&e1.e), 3, &us, &[&alice], e2).await;
        child(&d.w.net, HOME, &e1.e.id, &e2.e.id);
        discoverable(&d.w, &e2, &[]);
        let new = d.topics.open(&at, &me, false).await.unwrap().waits;
        assert_eq!(new.list.len(), 2);
        let r = d.topics.confirm_stores(&at.session_id, old.read).await;
        assert_eq!(r, Err("StoreListChanged"));
        let still = d.topics.open(&at, &me, false).await.unwrap().waits;
        assert_eq!(still, new, "nothing confirmed");
        let r = d.topics.confirm_stores(&at.session_id, new.read).await;
        assert_eq!(r, Ok(true));
    });
}

/// B-8: a chain store an open could not read is said beside the timeline, never drawn as a session without messages.
#[test]
fn an_open_says_the_store_it_did_not_read() {
    run(async {
        let (mut d, _) = bobs_open_session().await;
        d.preview_accept("yes").await;
        d.key(KeyCode::Enter).await;
        assert!(
            !d.frame(120, 40).contains("NOT ALL MESSAGES"),
            "the control"
        );
        d.w.net.forget("IPqChat.storedCount");
        d.key(KeyCode::Enter).await;
        let f = d.frame(120, 40);
        assert!(f.contains("NOT ALL MESSAGES: store 1 was not read"), "{f}");
    });
}

/// B-9 of the review of 2026-12-31: a tree session's preview counts the stores its acceptance confirms as the flat one does: a
/// `PqChatStore` is a store on a chain, and a Matrix room is said.
#[test]
fn a_preview_counts_every_store() {
    let stores = |v: serde_json::Value| -> Vec<pqchat_core::session::StoreEntry> {
        serde_json::from_value(v).unwrap()
    };
    let chain =
        |t: &str| json!({"kind": t, "chainId": "1", "chainUid": "0x01", "contract": "0x02"});
    let all = stores(json!([
        chain("chain"),
        chain("chainstore"),
        {"kind": "matrix", "room": "!r:x"},
        {"kind": "libp2p"}
    ]));
    assert_eq!(scaas_tui::topics::counted(&all), (2, true));
    assert_eq!(scaas_tui::topics::counted(&all[1..2]), (1, false));
    assert_eq!(scaas_tui::topics::counted(&[]), (0, false));
}
