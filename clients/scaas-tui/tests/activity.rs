// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The activity list and the operations in flight (plan T5, second half; spec §5.5, §8, §13, §14; CLI-TUI-0003, CLI-TUI-0008 (7),
//! CLI-TUI-0009): a second operation on a busy lane or `payNo` refused with wait, resend and cancel offered; the rows `op resume`
//! sent at open listed first; in flight never drawn as an end; nothing sent without a key; resend showing the stored fields
//! beside the new quote, cancel as a reviewed operation, both through the confirm gate; the selection by id; quit's bounded
//! wait. The App is driven headless with fixed results on a virtual clock; the restart and the re-read on focus run the App
//! and the Runner over a real `Sdk` on a temporary `FileStore`, its chain the SDK's own fake (local only). The quit wait on a
//! real terminal is tests/pty.rs `quit_waits_for_sent`.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::expect_used
)]

#[path = "../../scaas-sdk/tests/common/fake_chain.rs"]
mod fake_chain;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_sdk::account::{AccountInfo, AddWatch};
use scaas_sdk::events::Basis;
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath, SubmitQuote};
use scaas_sdk::vault::{FileStore, ImportWords, SecureStore, SeedInfo, StorePolicy};
use scaas_sdk::wallet::OpItem;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Event as E, Family, Finality, InFlight, Limits, OpState,
    RuntimeChoice, Sdk, SdkConfig, Subscription,
};
use scaas_tui::app::{App, Cmd, Exit, Msg, BUSY_LANE, NO_RESEND, QUIT_WAIT};
use scaas_tui::config::Keymap;
use scaas_tui::input::Action;
use scaas_tui::runner::Runner;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::Chain;
use scaas_tui::vm::review::{Note, Shown};
use scaas_tui::vm::seeds::{Dialog, Kind};
use scaas_tui::vm::Screen;
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

const LOOK: Look = Look {
    colour: false,
    ascii: false,
};
const CHAIN: &str = "local";
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
const TO: &str = "0x00000000000000000000000000112233445566778899aabbccddeeff00112233";
const TOKEN: &str = "0x5ca00000000000000000000000000000000000a1";
const PAYER: &str = "0x00112233445566778899aabbccddeeff00112233";
const PAYNO: &str = "0x01890a5dac96774bbcceb302099a805700000000000000000000000000000000";
const PAYNO_2: &str = "0x01890a5dac96774bbcceb302099a805800000000000000000000000000000000";

fn f(name: &str, value: &str) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source: if name == "contract" {
            Source::Derived
        } else {
            Source::Signed
        },
    }
}

/// A prepared value of `entry` on lane `batch` (and `pay_no` for a pay), `value` its amount: the fields the busy check reads.
fn shown(id: &str, entry: &str, batch: &str, pay_no: Option<&str>, value: &str) -> Shown {
    let mut fields = vec![
        f("batch", batch),
        f("fee", "0"),
        f("from", UA),
        f("nonce", "3"),
        f("to", TO),
        f("validUntil", "4102444800"),
        f("value", value),
    ];
    if let Some(p) = pay_no {
        fields.push(f("payNo", p));
    }
    fields.push(f("contract", TOKEN));
    Shown {
        id: id.into(),
        chain: CHAIN.into(),
        entry: entry.into(),
        fields,
        signer: KeyRef::Ua {
            seed: "s1".into(),
            kind: 0x0101,
            account: 0,
            index: 0,
        },
        expires_at: 4_102_444_800,
        opaque: false,
    }
}

/// The cancel's prepared value: `UACancelNonce` of lane `lane`, signed on lane `batch`.
fn cancel_shown(id: &str, batch: &str, lane: &str) -> Shown {
    let mut s = shown(id, "mtxCancelNonce", batch, None, "0");
    s.fields
        .retain(|x| !["to", "value"].contains(&x.name.as_str()));
    s.fields.push(f("lane", lane));
    s
}

fn quote() -> SubmitQuote {
    SubmitQuote {
        path: SubmitPath::SelfRelay {
            payer: KeyRef::Native {
                seed: "s1".into(),
                network: "evm".into(),
                index: 0,
            },
        },
        payer: Some(PAYER.into()),
        gas_limit: 123_457,
        regular_gas: 100_000,
        gas: Some(110_000),
        gas_from: None,
        max_fee_per_gas: "30000000017".into(),
        max_priority_fee_per_gas: "1500000003".into(),
        max_cost: "3703713098725769".into(),
        fee_to_relayer: "0".into(),
        gateways: vec![0],
        tx_nonce: 4,
        tx_type: 2,
    }
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

/// The commands that sign, send or start an operation: a prepare, a submit, a resend.
fn writes(c: &[Cmd]) -> usize {
    c.iter()
        .filter(|c| {
            matches!(
                c,
                Cmd::OpSubmit { .. }
                    | Cmd::OpResend { .. }
                    | Cmd::WalletPrepareTransfer { .. }
                    | Cmd::WalletPreparePay { .. }
                    | Cmd::WalletPrepareCancelNonce { .. }
            )
        })
        .count()
}

fn quoted(c: &[Cmd]) -> Option<(String, u64)> {
    c.iter().find_map(|c| match c {
        Cmd::OpQuote { id, serial, .. } => Some((id.clone(), *serial)),
        _ => None,
    })
}

fn seed(id: &str) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: "daily".into(),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        warnings: vec![],
        backup: "verified".into(),
        unlocked: true,
        verified: true,
    }
}

fn account(id: &str, shape: &str, id_text: &str) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: "s1".into(),
        name: id.into(),
        shape: shape.into(),
        kind: (shape == "ua").then_some(0x0101),
        account: (shape == "ua").then_some(0),
        index: Some(0),
        network: (shape == "native").then(|| "evm".into()),
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

/// An App on a virtual clock.
struct T {
    app: App,
    t0: Instant,
    ms: u64,
}

impl T {
    /// The accounts screen with the UA row selected (and a native row of the same seed).
    fn new() -> T {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        let mut t = T {
            app,
            t0: Instant::now(),
            ms: 0,
        };
        t.app.msg(Msg::Seeds(Ok(vec![seed("s1")])));
        t.press(KeyCode::Tab);
        t.app.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: None,
            r: Ok(vec![
                account("a1", "ua", UA),
                account("a2", "native", PAYER),
            ]),
        });
        t.draw();
        t
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    fn wait(&mut self, ms: u64) {
        self.ms += ms;
    }

    fn draw(&mut self) -> String {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut d = None;
        term.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn press(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.app.input(&[key(c)], self.now())
    }

    fn confirm(&mut self) -> Vec<Cmd> {
        let y = Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL));
        self.app.input(&[y], self.now())
    }

    fn actions(&self) -> Vec<Action> {
        self.app.actions(false)
    }

    /// A form's fields typed from its focus on, Tab between them, one key per batch.
    fn fill(&mut self, values: &[&str]) {
        for (i, v) in values.iter().enumerate() {
            for c in v.chars() {
                self.press(KeyCode::Char(c));
            }
            if i + 1 < values.len() {
                self.press(KeyCode::Tab);
            }
        }
    }

    /// The review's document read by pages to its prompt, then the settle interval.
    fn read_review(&mut self) -> String {
        let mut all = self.draw();
        for _ in 0..40 {
            if self.app.last.as_ref().is_some_and(|(d, _)| d.prompt) {
                break;
            }
            self.wait(10);
            self.press(KeyCode::PageDown);
            all.push_str(&self.draw());
        }
        assert!(
            self.app.last.as_ref().unwrap().0.prompt,
            "never at the prompt"
        );
        self.wait(600);
        all
    }

    /// From the accounts list: a form (`s` transfer, `p` pay) filled and sent to prepare; its request command.
    fn form(&mut self, k: char, values: &[&str]) -> Vec<Cmd> {
        assert_eq!(self.app.screen, Screen::Accounts);
        self.press(KeyCode::Char(k));
        self.fill(values);
        self.press(KeyCode::Enter)
    }

    /// The prepared value `s` arrives for the form: the review opens and its quote is answered (`None`: no review opened).
    fn prepared(&mut self, s: Shown) -> Option<String> {
        let c = self.app.msg(Msg::Prepared {
            seed: "s1".into(),
            r: Ok(s),
        });
        let (id, serial) = quoted(&c)?;
        let c = self.app.msg(Msg::Quoted {
            id: id.clone(),
            serial,
            r: Ok(quote()),
        });
        assert_eq!(
            writes(&c),
            0,
            "sent on its quote, before its review was read"
        );
        Some(id)
    }

    /// The open review read, confirmed and submitted: the activity row `op`.
    fn submit(&mut self, op: &str) {
        self.read_review();
        let c = self.confirm();
        let Some(Cmd::OpSubmit { id, .. }) = c.first() else {
            panic!("{c:?}")
        };
        let entry = self.app.review().unwrap().prepared.entry.clone();
        self.app.msg(Msg::Submitted {
            id: id.clone(),
            chain: CHAIN.into(),
            entry,
            r: Ok(op.into()),
        });
        assert_eq!(self.app.screen, Screen::Activity);
    }

    /// Back to the accounts list from the activity screen.
    fn back_to_accounts(&mut self) {
        self.press(KeyCode::BackTab);
        assert_eq!(self.app.screen, Screen::Accounts);
        self.draw();
    }
}

/// token, to, value, lane, valid until, fee mode, fee, relayer, fee recipient, path, payer
fn transfer(lane: &str) -> Vec<&str> {
    vec![
        TOKEN,
        TO,
        "1",
        lane,
        "4102444800",
        "0",
        "0",
        "",
        "",
        "gateway",
        "",
    ]
}

/// token, to, value, pay number, save, note, valid until, fee mode, fee, relayer, fee recipient, path, payer
fn pay(pay_no: &str) -> Vec<&str> {
    vec![
        TOKEN,
        TO,
        "2",
        pay_no,
        "no",
        "",
        "4102444800",
        "0",
        "0",
        "",
        "",
        "",
        "",
    ]
}

/// A transfer on lane 7 submitted through its form and review: the row `0xop1` in flight.
fn one_in_flight() -> T {
    let mut t = T::new();
    assert_eq!(writes(&t.form('s', &transfer("7"))), 1);
    t.prepared(shown("0xprep1", "mtxExecuteTransfer", "7", None, "1"))
        .unwrap();
    t.submit("0xop1");
    t
}

/// A second transfer on the busy lane is refused before its review: the in-flight operation listed, wait, resend and cancel
/// offered, nothing quoted or signed; wait goes back to the form with its fields. The controls: another lane, and the same
/// lane once the first landed, open their reviews.
#[test]
fn busy_lane_blocked() {
    let mut t = one_in_flight();
    t.back_to_accounts();
    assert_eq!(writes(&t.form('s', &transfer("7"))), 1);
    let c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown("0xprep2", "mtxExecuteTransfer", "7", None, "1")),
    });
    assert_eq!(c, vec![], "quoted on a busy lane");
    assert!(
        matches!(&t.app.dialog, Some(Dialog::Blocked { ops, .. }) if ops == &["0xop1".to_string()])
    );
    for a in [Action::Wait, Action::Resend, Action::Cancel] {
        assert!(t.actions().contains(&a), "{a:?} not offered");
    }
    let frame = t.draw();
    assert!(frame.contains("Refused: nothing was signed."), "{frame}");
    assert!(frame.contains("op 0xop1"), "{frame}");
    for k in ["w wait", "R resend", "C cancel"] {
        assert!(frame.contains(k), "{k}: {frame}");
    }
    // wait: back to the form, its fields kept, the note
    t.press(KeyCode::Char('w'));
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("{:?}", t.app.dialog)
    };
    assert_eq!(f.note, Some(BUSY_LANE));
    assert_eq!(f.fields[3].text_value(), "7");
    // the control: another lane opens its review
    assert_eq!(writes(&t.press(KeyCode::Enter)), 1);
    assert!(t
        .prepared(shown("0xprep3", "mtxExecuteTransfer", "8", None, "1"))
        .is_some());
    assert!(matches!(t.app.dialog, Some(Dialog::Review { .. })));
    // the control: the first landed, its lane is free
    t.draw();
    t.wait(10);
    t.press(KeyCode::Esc);
    t.app.event(&E::OpState {
        op: "0xop1".into(),
        state: OpState::Landed {
            block: 9,
            hash: "0xabc".into(),
        },
    });
    assert_eq!(writes(&t.press(KeyCode::Enter)), 1);
    assert!(t
        .prepared(shown("0xprep4", "mtxExecuteTransfer", "7", None, "1"))
        .is_some());
}

/// A pay with a `payNo` in flight is refused on any lane; the controls: another `payNo` on another lane, and two pays without
/// a `payNo` (zeros) on other lanes.
#[test]
fn same_payno_blocked() {
    let mut t = T::new();
    assert_eq!(
        writes(&t.form('p', &pay("01890a5d-ac96-774b-bcce-b302099a8057"))),
        1
    );
    t.prepared(shown("0xprep1", "mtxPay", "86412", Some(PAYNO), "2"))
        .unwrap();
    t.submit("0xpay1");
    t.back_to_accounts();
    t.form('p', &pay("01890a5d-ac96-774b-bcce-b302099a8057"));
    let c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown("0xprep2", "mtxPay", "99", Some(PAYNO), "2")),
    });
    assert_eq!(c, vec![]);
    assert!(
        matches!(&t.app.dialog, Some(Dialog::Blocked { ops, .. }) if ops == &["0xpay1".to_string()])
    );
    for a in [Action::Wait, Action::Resend, Action::Cancel] {
        assert!(t.actions().contains(&a), "{a:?}");
    }
    // the control: another pay number on another lane
    t.press(KeyCode::Char('w'));
    t.press(KeyCode::Enter);
    assert!(t
        .prepared(shown("0xprep3", "mtxPay", "100", Some(PAYNO_2), "2"))
        .is_some());
    // the control: no pay number (zeros) is no pay number in flight
    let zeros = format!("0x{}", "0".repeat(64));
    let mut t = T::new();
    t.form('p', &pay(""));
    t.prepared(shown("0xprep1", "mtxPay", "5", Some(&zeros), "2"))
        .unwrap();
    t.submit("0xpay1");
    t.back_to_accounts();
    t.form('p', &pay(""));
    assert!(t
        .prepared(shown("0xprep2", "mtxPay", "6", Some(&zeros), "2"))
        .is_some());
}

fn item(op: &str, entry: &str, state: &str) -> OpItem {
    OpItem {
        op: op.into(),
        entry: entry.into(),
        state: state.into(),
        landed_block: None,
    }
}

fn sent(op: &str) -> E {
    E::OpState {
        op: op.into(),
        state: OpState::InFlight {
            detail: InFlight::Sent,
        },
    }
}

/// The rows the SDK's `op resume` sends at open are listed first, in the order it sent them, marked `sent at open`, before
/// the rows the list already held; an event of an unknown operation after it finished adds nothing. The selection stays.
#[test]
fn sent_at_open_listed_first() {
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    assert_eq!(app.resume(), vec![Cmd::OpResume]);
    let c = app.msg(Msg::History {
        account: UA.into(),
        chain: CHAIN.into(),
        r: Ok(vec![
            item("0xa", "mtxPay", "sent"),
            item("0xb", "mtxPay", "landed"),
        ]),
    });
    assert_eq!(
        c,
        vec![
            Cmd::OpState { op: "0xa".into() },
            Cmd::OpState { op: "0xb".into() }
        ]
    );
    app.event(&sent("0xx"));
    app.msg(Msg::Resumed(Ok(2)));
    app.event(&sent("0xy"));
    app.event(&sent("0xz"));
    let order: Vec<&str> = app.activity.rows.iter().map(|r| r.op.as_str()).collect();
    assert_eq!(order, ["0xx", "0xy", "0xa", "0xb"]);
    assert_eq!(app.activity.selected.as_deref(), Some("0xa"));
    app.screen = Screen::Activity;
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| {
        app.render(f);
    })
    .unwrap();
    let buf = term.backend().buffer().clone();
    let lines: Vec<String> = (0..24)
        .map(|y| (0..80).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect();
    let at = |op: &str| {
        lines
            .iter()
            .position(|l| l.contains(&format!("op {op}")))
            .unwrap()
    };
    assert!(at("0xx") < at("0xy") && at("0xy") < at("0xa") && at("0xa") < at("0xb"));
    assert_eq!(
        lines.iter().filter(|l| l.contains("sent at open")).count(),
        2
    );
}

/// Every in-flight detail is drawn as in flight with its words, never as an end, never "failed", "dead" or an error, and
/// resend and cancel stay offered; the ends (`Landed`, `Consumed`, `Expired`, a native send's `Reverted`) are drawn as their
/// facts, with neither offered: the control.
#[test]
fn in_flight_never_an_end() {
    let details = [
        InFlight::Signed,
        InFlight::Queued,
        InFlight::GivenUpByEveryNode,
        InFlight::Sent,
        InFlight::BroadcastRejected,
        InFlight::TxIncluded,
        InFlight::TxFinalFailed,
        InFlight::TxReplaced,
        InFlight::SimRefused,
        InFlight::VerdictPending,
        InFlight::VerdictCommitted,
    ];
    for d in details {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.screen = Screen::Activity;
        app.activity
            .add("0xop".into(), CHAIN.into(), "mtxPay".into(), None, None);
        app.event(&E::OpState {
            op: "0xop".into(),
            state: OpState::InFlight { detail: d },
        });
        let frame = text(&app);
        let row = frame.lines().find(|l| l.contains("mtxPay")).unwrap();
        assert!(row.contains("> in flight: "), "{d:?}: {row}");
        for bad in ["failed", "dead", "error", "landed", "expired", "consumed"] {
            assert!(
                !frame.to_lowercase().contains(bad),
                "{d:?}: {bad} in {frame}"
            );
        }
        let a = app.actions(false);
        assert!(
            a.contains(&Action::Resend) && a.contains(&Action::Cancel),
            "{d:?}"
        );
    }
    let ends = [
        (
            OpState::Landed {
                block: 77,
                hash: "0xfeed".into(),
            },
            "landed",
            "block 77  tx 0xfeed",
        ),
        (
            OpState::Consumed {
                basis: Basis::Majority,
            },
            "consumed",
            "decided by a majority",
        ),
        (
            OpState::Expired {
                basis: Basis::OneEndpoint,
            },
            "expired",
            "decided by one endpoint",
        ),
        (
            OpState::Reverted {
                block: 5,
                hash: "0xdead1".into(),
            },
            "reverted",
            "block 5  tx 0xdead1",
        ),
    ];
    for (s, w, fact) in ends {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.screen = Screen::Activity;
        app.activity
            .add("0xop".into(), CHAIN.into(), "mtxPay".into(), None, None);
        app.event(&E::OpState {
            op: "0xop".into(),
            state: s.clone(),
        });
        let frame = text(&app);
        assert!(frame.contains(&format!("> {w}  mtxPay")), "{s:?}: {frame}");
        assert!(frame.contains(fact), "{s:?}: {frame}");
        assert!(!frame.contains("in flight"), "{s:?}");
        let a = app.actions(false);
        assert!(
            !a.contains(&Action::Resend) && !a.contains(&Action::Cancel),
            "{s:?}"
        );
    }
}

fn text(app: &App) -> String {
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| {
        app.render(f);
    })
    .unwrap();
    let buf = term.backend().buffer().clone();
    (0..24)
        .map(|y| (0..80).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

/// An hour of virtual ticks over rows in flight that could be resent and cancelled, with `OpState`, `StateChanged`,
/// `HistoryAdded`, `Lagged` events and the reads they ask answered: no prepare, submit or resend, only reads. The control: one
/// key, `R`, gives the resend's prepare.
#[test]
fn nothing_without_a_key() {
    let mut t = one_in_flight();
    t.back_to_accounts();
    t.form('s', &transfer("9"));
    t.prepared(shown("0xprep2", "mtxExecuteTransfer", "9", None, "1"))
        .unwrap();
    t.submit("0xop2");
    let (mut n, mut reads) = (0, 0);
    let mut answer = |app: &mut App, c: Vec<Cmd>| {
        n += writes(&c);
        for c in c {
            if let Cmd::OpState { op } = c {
                reads += 1;
                n += writes(&app.msg(Msg::OpRead {
                    op,
                    r: Ok(OpState::InFlight {
                        detail: InFlight::Queued,
                    }),
                }));
            }
        }
    };
    for s in 0..3600u64 {
        let c = t.app.tick(Duration::from_secs(s));
        answer(&mut t.app, c);
        if s % 60 == 0 {
            for e in [
                sent("0xop1"),
                E::StateChanged { rev: s },
                E::HistoryAdded {
                    account: UA.into(),
                    chain: CHAIN.into(),
                    items: vec![],
                },
                E::Lagged { missed: 1 },
            ] {
                let c = t.app.event(&e);
                answer(&mut t.app, c);
            }
            let c = t.app.msg(Msg::Seeds(Ok(vec![seed("s1")])));
            answer(&mut t.app, c);
        }
    }
    assert_eq!(n, 0, "an operation sent without a key");
    assert!(reads > 0, "the rows in flight were never read");
    // the one automatic action, the idle lock, showed the seed list
    assert_eq!(t.app.screen, Screen::Seeds);
    t.app.screen = Screen::Activity;
    // the control: the user's key
    assert_eq!(writes(&t.press(KeyCode::Char('R'))), 1);
}

/// Resend shows the stored operation's fields (not the values of the request prepared again for its quote) beside the new
/// quote, through the same gate; then `op resend` of the operation, once, never a submit. Its refusal says nothing was sent;
/// a row read from the SDK's state (no request kept) says resend is not possible.
#[test]
fn resend_shows_stored_fields() {
    let mut t = one_in_flight();
    let c = t.press(KeyCode::Char('R'));
    let Some(Cmd::WalletPrepareTransfer { seed, req, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!(seed, "s1");
    assert_eq!(
        (req.batch.as_str(), req.value.as_str()),
        ("7", "1"),
        "the same request"
    );
    assert!(matches!(t.app.dialog, Some(Dialog::Resending { .. })));
    assert!(t.draw().contains("preparing the same request again"));
    // the request prepared again: its own values never shown
    let again = shown("0xprep-again", "mtxExecuteTransfer", "7", None, "424242");
    let id = t.prepared(again).expect("its quote asked");
    assert_eq!(
        id, "0xprep-again",
        "the new quote is of the value prepared again"
    );
    assert_eq!(t.app.review().unwrap().resend.as_deref(), Some("0xop1"));
    // the gate: nothing before every line was drawn
    t.draw();
    t.wait(600);
    assert_eq!(writes(&t.confirm()), 0, "resent before reading");
    let doc = t.read_review();
    assert!(doc.contains("A resend: the same signed bytes"), "{doc}");
    assert!(doc.contains("0xop1"));
    assert!(
        !doc.contains("424242"),
        "the value prepared again was shown"
    );
    for s in [
        "123457",
        "30000000017 wei",
        "3703713098725769 wei",
        "Ctrl-Y: send the same signed bytes again",
    ] {
        assert!(doc.contains(s), "{s}: {doc}");
    }
    let c = t.confirm();
    assert_eq!(
        c,
        vec![Cmd::OpResend {
            op: "0xop1".into(),
            quote: Box::new(quote())
        }]
    );
    t.wait(1200);
    assert_eq!(writes(&t.confirm()), 0, "one resend per confirm");
    t.app.msg(Msg::Resent {
        op: "0xop1".into(),
        r: Err("FeeAboveCap"),
    });
    assert!(t.draw().contains("nothing was sent: FeeAboveCap"));
    t.press(KeyCode::Up);
    t.draw();
    t.press(KeyCode::Down);
    t.draw();
    t.wait(600);
    assert_eq!(writes(&t.confirm()), 1, "the review takes keys again");
    t.app.msg(Msg::Resent {
        op: "0xop1".into(),
        r: Ok(()),
    });
    assert!(t.app.dialog.is_none());
    assert_eq!(t.app.screen, Screen::Activity);
    // a row read from the SDK: no request kept, no resend
    t.app.msg(Msg::History {
        account: UA.into(),
        chain: CHAIN.into(),
        r: Ok(vec![item("0xold", "mtxPay", "sent")]),
    });
    t.press(KeyCode::Down);
    assert_eq!(t.app.activity.selected.as_deref(), Some("0xold"));
    assert_eq!(writes(&t.press(KeyCode::Char('R'))), 0);
    assert_eq!(t.app.activity.note, Some(NO_RESEND));
}

/// Cancel opens the cancel's form (the token and the lane to cancel from the operation's row), a new operation through
/// prepare and the same review and gate: nothing submitted before every line was drawn, one submit after. The control: a
/// cancel signed on the busy lane itself is refused as a second operation there.
#[test]
fn cancel_is_reviewed() {
    let mut t = one_in_flight();
    assert_eq!(writes(&t.press(KeyCode::Char('C'))), 0);
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("{:?}", t.app.dialog)
    };
    assert_eq!(f.kind, Kind::Cancel);
    let v = |n: &str| {
        f.fields
            .iter()
            .find(|x| x.name == n)
            .unwrap()
            .text_value()
            .to_string()
    };
    assert_eq!(
        (v("contract"), v("lane to cancel")),
        (TOKEN.to_string(), "7".to_string())
    );
    // to the cancel's own lane: lane, valid until, fee mode, fee, relayer, fee recipient, path, payer
    t.press(KeyCode::Tab);
    t.press(KeyCode::Tab);
    t.fill(&["8", "4102444800", "0", "0", "", "", "gateway", ""]);
    let c = t.press(KeyCode::Enter);
    let Some(Cmd::WalletPrepareCancelNonce { req, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!(
        (req.contract.as_str(), req.lane.as_str(), req.batch.as_str()),
        (TOKEN, "7", "8")
    );
    assert_eq!(writes(&c), 1);
    let id = t.prepared(cancel_shown("0xprep-cancel", "8", "7")).unwrap();
    assert!(matches!(t.app.dialog, Some(Dialog::Review { .. })));
    t.draw();
    t.wait(600);
    assert_eq!(
        writes(&t.confirm()),
        0,
        "a cancel submitted before its review was read"
    );
    let doc = t.read_review();
    assert!(doc.contains("mtxCancelNonce"), "{doc}");
    let c = t.confirm();
    assert!(
        matches!(c.as_slice(), [Cmd::OpSubmit { id: i, .. }] if *i == id),
        "{c:?}"
    );
    // the control: the cancel's own lane the busy one
    let mut t = one_in_flight();
    t.press(KeyCode::Char('C'));
    t.press(KeyCode::Tab);
    t.press(KeyCode::Tab);
    t.fill(&["7", "4102444800", "0", "0", "", "", "gateway", ""]);
    t.press(KeyCode::Enter);
    assert_eq!(
        t.app.msg(Msg::Prepared {
            seed: "s1".into(),
            r: Ok(cancel_shown("0xprep-cancel", "7", "7")),
        }),
        vec![]
    );
    assert!(matches!(t.app.dialog, Some(Dialog::Blocked { .. })));
}

/// The selection is the operation, not its place: rows listed first by `op resume` and state changes leave the selected row
/// the same operation, and keys act on it.
#[test]
fn selection_by_id() {
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.screen = Screen::Activity;
    app.resume();
    for op in ["0xa", "0xb", "0xc"] {
        app.activity
            .add(op.into(), CHAIN.into(), "mtxPay".into(), None, None);
    }
    let t0 = Instant::now();
    app.input(&[key(KeyCode::Down)], t0);
    assert_eq!(app.activity.selected.as_deref(), Some("0xb"));
    app.event(&sent("0xx"));
    app.event(&sent("0xb"));
    assert_eq!(app.activity.rows[0].op, "0xx");
    assert_eq!(
        app.activity.selected.as_deref(),
        Some("0xb"),
        "the selection moved"
    );
    app.input(&[key(KeyCode::Down)], t0);
    assert_eq!(app.activity.selected.as_deref(), Some("0xc"));
}

/// Quit with a signed row whose send is not reported waits, said on screen, at most 30 s on the clock, then exits (the exit
/// locks); the send reported ends the wait at once; an `op submit` not answered waits too. The control: nothing signed, at
/// once.
#[test]
fn quit_waits_at_most_30_s() {
    assert_eq!(QUIT_WAIT, Duration::from_secs(30));
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    let t0 = Instant::now();
    assert_eq!(
        app.input(&[key(KeyCode::Char('q'))], t0),
        vec![Cmd::Exit(Exit::Quit)]
    );
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.activity
        .add("0xop".into(), CHAIN.into(), "mtxPay".into(), None, None);
    assert_eq!(app.input(&[key(KeyCode::Char('q'))], t0), vec![]);
    let start = Duration::from_secs(1000);
    let exits = |c: Vec<Cmd>| c.contains(&Cmd::Exit(Exit::Quit));
    assert!(!exits(app.tick(start)));
    assert!(text(&app).contains("Quitting: waiting at most 30 s for 1 signed"));
    assert_eq!(
        app.input(&[key(KeyCode::Char('q'))], t0),
        vec![],
        "keys wait too"
    );
    assert!(!exits(app.tick(start + Duration::from_secs(29))));
    assert!(exits(app.tick(start + Duration::from_secs(30))));
    // the send reported: at once
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.activity
        .add("0xop".into(), CHAIN.into(), "mtxPay".into(), None, None);
    app.quit();
    assert!(!exits(app.tick(start)));
    assert_eq!(app.event(&sent("0xop")), vec![Cmd::Exit(Exit::Quit)]);
    // a resume not answered waits; its answer ends it
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.resume();
    assert_eq!(app.quit(), vec![]);
    let c = app.msg(Msg::Resumed(Ok(0)));
    assert!(c.contains(&Cmd::Exit(Exit::Quit)), "{c:?}");
}

// ---- over a real `Sdk` on a temporary `FileStore`, its chain the SDK's fake ----

const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
/// the watched account the planted rows were signed by
const ACC: &str = "0x00000000000000000000000000000000000000000000000000000000000acc01";

/// One scrypt-heavy test at a time.
static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn sec(b: &[u8]) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(b.to_vec())).unwrap())
}

async fn open(dir: &std::path::Path, rpc: &str) -> Arc<Sdk> {
    let chain_profile = ChainProfile {
        key: CHAIN.into(),
        family: Family::Evm,
        chain_id: Some(fake_chain::CHAIN_ID),
        chain_uid: fake_chain::uid(),
        rpc: vec![EndpointConfig {
            url: rpc.into(),
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: FileStore::new(dir).unwrap(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

/// A seed whose watch row names `ACC`.
async fn with_row(sdk: &Arc<Sdk>) {
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO.as_bytes()),
            vault_passphrase: sec(PASS.as_bytes()),
        })
        .await
        .unwrap()
        .id;
    sdk.account()
        .add_watch(AddWatch {
            seed,
            watch: ACC.into(),
            name: "acc".into(),
        })
        .await
        .unwrap();
}

/// An operation row of `sdk.state` as a process signing for `ACC` left it (the row's own public form), written through
/// another store handle on the same directory under the store's lock, as the SDK's own tests plant one.
async fn plant(dir: &std::path::Path, op: &str, state: &str) {
    let store = FileStore::new(dir).unwrap();
    let landed = (state == "landed").then(|| json!([5, format!("0x{}", "ab".repeat(32))]));
    let row = json!({"op": op, "chain": CHAIN, "entry": "mtxPay", "struct": "UAMetaTransfer", "kind": "token",
        "contract": TOKEN, "from": ACC, "batch": "7", "nonce": "0", "valid_until": 4_102_444_800u64,
        "digest": format!("0x{}", "11".repeat(32)), "op_json": {"entry": "mtxPay", "contract": "token", "token": TOKEN},
        "calldata": "0x", "raw": null, "tx_id": null, "tx_nonce": null, "path": "gateway", "payer": null,
        "from_block": 0, "state": state, "detail": "Signed", "landed": landed, "relayer_bound": false});
    let _lock = store.lock("sdk.state".into()).await.unwrap();
    let item = store.get("sdk.state".into(), String::new()).await.unwrap();
    let mut st: Value = item.as_ref().map_or(json!({"rev": 0, "ops": []}), |i| {
        serde_json::from_slice(&i.bytes).unwrap()
    });
    st["ops"].as_array_mut().unwrap().push(row);
    st["rev"] = json!(st["rev"].as_u64().unwrap() + 1);
    store
        .put_if(
            "sdk.state".into(),
            item.map(|i| i.rev),
            serde_json::to_vec(&st).unwrap(),
            StorePolicy::default(),
        )
        .await
        .unwrap();
}

/// The App and the Runner over `sdk`; every result and event fed back.
struct D {
    app: App,
    r: Runner,
    rx: UnboundedReceiver<Msg>,
    sub: Arc<Subscription>,
    sent: Vec<Cmd>,
}

impl D {
    fn new(sdk: Arc<Sdk>) -> D {
        let sub = sdk.subscribe();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        D {
            app,
            r: Runner::new(sdk, tx),
            rx,
            sub,
            sent: vec![],
        }
    }

    /// Runs the commands, feeds every result and every event back, until nothing is pending and no event comes.
    async fn go(&mut self, cmds: Vec<Cmd>) {
        let (mut q, mut pending) = (cmds, 0usize);
        loop {
            for c in std::mem::take(&mut q) {
                self.sent.push(c.clone());
                if !c.local() {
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
            match self.sub.next(200).await {
                Some(e) => q = self.app.event(&e),
                None => return,
            }
        }
    }

    async fn key(&mut self, c: KeyCode) {
        let cmds = self.app.input(&[key(c)], Instant::now());
        self.go(cmds).await;
    }

    fn ops(&self) -> Vec<String> {
        self.app
            .activity
            .rows
            .iter()
            .map(|r| r.op.clone())
            .collect()
    }
}

/// A restart over the same data directory: the row a cut send left `signed` is sent again by `op resume` at start and listed
/// first, `sent at open`, in flight; the list read after it names its chain and entry, and lists the landed row after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_resumes() {
    let _g = HEAVY.lock().await;
    let chain = fake_chain::fake();
    let url = fake_chain::serve(chain).await;
    let dir = tempfile::tempdir().unwrap();
    plant(dir.path(), "0f0f0f0f-0000-4000-8000-00000000aaaa", "landed").await;
    plant(dir.path(), "0f0f0f0f-0000-4000-8000-00000000bbbb", "signed").await;
    let sdk = open(dir.path(), &url).await;
    with_row(&sdk).await;
    let mut d = D::new(sdk);
    let mut c = d.app.start();
    c.extend(d.app.resume());
    d.go(c).await;
    assert!(d.sent.contains(&Cmd::OpResume));
    assert_eq!(d.app.writes, 0, "op resume never answered");
    assert_eq!(
        d.ops(),
        [
            "0f0f0f0f-0000-4000-8000-00000000bbbb",
            "0f0f0f0f-0000-4000-8000-00000000aaaa"
        ]
    );
    let first = &d.app.activity.rows[0];
    assert!(first.resumed && first.in_flight(), "{first:?}");
    assert_eq!(
        (first.chain.as_str(), first.entry.as_str()),
        (CHAIN, "mtxPay")
    );
    d.app.screen = Screen::Activity;
    let frame = text(&d.app);
    assert!(frame.contains("mtxPay  local  sent at open"), "{frame}");
    assert!(frame.contains("landed  mtxPay  local"), "{frame}");
    assert_eq!(frame.matches("sent at open").count(), 1, "{frame}");
}

/// Another process adds an operation to the same data directory: the activity list shows it when its screen gains focus,
/// and on `StateChanged`; not before (no event comes for it: the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_reread_on_focus() {
    let _g = HEAVY.lock().await;
    let chain = fake_chain::fake();
    let url = fake_chain::serve(chain).await;
    let dir = tempfile::tempdir().unwrap();
    let sdk = open(dir.path(), &url).await;
    with_row(&sdk).await;
    let mut d = D::new(sdk);
    let c = d.app.start();
    d.go(c).await;
    d.key(KeyCode::Tab).await;
    d.key(KeyCode::Tab).await;
    assert_eq!(d.app.screen, Screen::Activity);
    assert!(d.ops().is_empty());
    let one = "0f0f0f0f-0000-4000-8000-0000000000c1";
    plant(dir.path(), one, "landed").await;
    d.go(vec![]).await;
    assert!(
        d.ops().is_empty(),
        "shown with no focus change and no event"
    );
    d.key(KeyCode::Tab).await;
    assert!(d.ops().is_empty(), "read on another screen");
    d.key(KeyCode::BackTab).await;
    assert_eq!(d.ops(), [one]);
    assert!(text(&d.app).contains("landed  mtxPay  local"));
    assert!(d
        .sent
        .iter()
        .any(|c| matches!(c, Cmd::WalletHistory { account, .. } if account == ACC)));
    // `StateChanged` reads it again too
    let two = "0f0f0f0f-0000-4000-8000-0000000000c2";
    plant(dir.path(), two, "landed").await;
    let c = d.app.event(&E::StateChanged { rev: 9 });
    d.go(c).await;
    assert_eq!(d.ops(), [one, two]);
}

/// C-1 of the review of 2026-12-31: an operation whose lane is not known on this device blocks every other operation of that
/// account and chain, and never a lane's cancel, which moves no token and is the way out; the cancel's review names the lane,
/// the nonce it spends, what falls with it and the operation known in flight there.
#[test]
fn an_unknown_lane_blocks_all_but_a_cancel() {
    let unknown = |t: &mut T| {
        t.app.msg(Msg::History {
            account: UA.into(),
            chain: CHAIN.into(),
            r: Ok(vec![item("0xold", "mtxPay", "sent")]),
        });
    };
    let mut t = T::new();
    unknown(&mut t);
    t.form('s', &transfer("9"));
    assert_eq!(
        t.prepared(shown("0xp", "mtxExecuteTransfer", "9", None, "1")),
        None,
        "blocked: its lane may be the unknown one"
    );
    assert!(
        matches!(&t.app.dialog, Some(Dialog::Blocked { ops, .. }) if ops == &["0xold".to_string()])
    );
    // a cancel beside it, and beside a known operation on lane 7
    let mut t = one_in_flight();
    unknown(&mut t);
    t.app.activity.selected = Some("0xop1".into());
    t.press(KeyCode::Char('C'));
    t.press(KeyCode::Tab);
    t.press(KeyCode::Tab);
    t.fill(&["8", "4102444800", "0", "0", "", "", "gateway", ""]);
    t.press(KeyCode::Enter);
    t.prepared(cancel_shown("0xc", "8", "7"))
        .expect("the cancel passes");
    let f = t.app.review().unwrap().prepared.fields.clone();
    let v = |n: &str| f.iter().find(|x| x.name == n).map(|x| x.display.clone());
    let cancels = v("cancels").unwrap();
    assert!(
        cancels.contains("lane 7, nonce 3")
            && cancels.contains("every operation signed on this lane"),
        "{cancels}"
    );
    assert!(v("in flight there").unwrap().contains("0xop1"), "{f:?}");
    // a lane with nothing known on it: its nonce is not made up
    let mut t = one_in_flight();
    t.press(KeyCode::Char('C'));
    t.press(KeyCode::Tab);
    t.press(KeyCode::Tab);
    t.fill(&["8", "4102444800", "0", "0", "", "", "gateway", ""]);
    t.press(KeyCode::Enter);
    t.prepared(cancel_shown("0xc", "8", "5")).unwrap();
    let f = t.app.review().unwrap().prepared.fields.clone();
    let c = f.iter().find(|x| x.name == "cancels").unwrap();
    assert!(c.display.contains("not known on this device"), "{c:?}");
    assert!(!f.iter().any(|x| x.name == "in flight there"));
}

/// C-2: the lane of an operation whose message nests it (`payment.batch`: a tax or payee-fee pay) is its lane: a second
/// operation there is blocked, one on another lane is not; an order's own cancel is of its maker.
#[test]
fn a_nested_lane_is_the_operations_lane() {
    let nested = |id: &str, batch: &str| {
        let mut s = shown(id, "mtxPayWithTax", batch, None, "1");
        for x in &mut s.fields {
            if x.name != "contract" {
                x.name = format!("payment.{}", x.name);
            }
        }
        s
    };
    let mut t = T::new();
    t.form('s', &transfer("7"));
    t.prepared(nested("0xp1", "7")).unwrap();
    t.submit("0xop1");
    t.back_to_accounts();
    t.form('s', &transfer("7"));
    assert_eq!(
        t.prepared(shown("0xp2", "mtxExecuteTransfer", "7", None, "1")),
        None
    );
    t.press(KeyCode::Char('w'));
    t.press(KeyCode::Enter);
    t.prepared(nested("0xp3", "9")).expect("another lane");
    let mut o = shown("0xo", "cancelOrder", "4", None, "1");
    for x in &mut o.fields {
        x.name = format!("order.{}", x.name);
    }
    let (from, batch, _) = scaas_tui::vm::activity::lane_of(&o);
    assert_eq!((from.as_str(), batch.as_deref()), (UA, Some("order 4")));
}

/// A-6: the answer of a request whose form was left is dropped, even where another form of the seed now waits; the answer of
/// the request that waits opens its review.
#[test]
fn a_late_answer_opens_no_review() {
    let serial = |c: Vec<Cmd>| match c.first() {
        Some(Cmd::WalletPrepareTransfer { serial, .. }) => *serial,
        c => panic!("{c:?}"),
    };
    let answer = |n: u64, id: &str| {
        Msg::Asked(
            n,
            Box::new(Msg::Prepared {
                seed: "s1".into(),
                r: Ok(shown(id, "mtxExecuteTransfer", "7", None, "1")),
            }),
        )
    };
    let mut t = T::new();
    let first = serial(t.form('s', &transfer("7")));
    t.app.event(&E::SeedLocked { seed: "s1".into() });
    t.app.msg(Msg::Seeds(Ok(vec![seed("s1")])));
    t.app.dialog = None;
    t.app.screen = Screen::Accounts;
    t.draw();
    let second = serial(t.form('s', &transfer("8")));
    assert_ne!(first, second);
    assert_eq!(t.app.msg(answer(first, "0xlate")), vec![]);
    assert!(t.app.review().is_none(), "the late answer's review");
    let c = t.app.msg(answer(second, "0xmine"));
    assert_eq!(quoted(&c).unwrap().0, "0xmine");
}

/// An operation sent by the gateway keeps the payer its form named: its resend's `p` asks the quote of that payer's own
/// transaction. The controls: no payer on the form, none offered; an account gone since is said, the path kept.
#[test]
fn resend_by_gateway_keeps_the_payer() {
    for (payer, gone) in [(PAYER, false), ("", false), (PAYER, true)] {
        let mut t = T::new();
        let mut v = transfer("7");
        v[10] = payer;
        assert_eq!(writes(&t.form('s', &v)), 1);
        t.prepared(shown("0xprep1", "mtxExecuteTransfer", "7", None, "1"))
            .unwrap();
        t.submit("0xop1");
        if gone {
            t.app.msg(Msg::Accounts {
                seed: "s1".into(),
                chain: None,
                r: Ok(vec![account("a1", "ua", UA)]),
            });
        }
        t.press(KeyCode::Char('R'));
        t.prepared(shown("0xprep2", "mtxExecuteTransfer", "7", None, "1"))
            .unwrap();
        t.draw();
        assert_eq!(t.app.review().unwrap().path, SubmitPath::Gateway);
        let c = t.press(KeyCode::Char('p'));
        if gone {
            assert_eq!(c, vec![]);
            let r = t.app.review().unwrap();
            assert_eq!(r.note, Some(Note::Payer(scaas_tui::vm::send::PAYER_NOTE)));
            assert_eq!(r.path, SubmitPath::Gateway);
            continue;
        }
        let Some(Cmd::OpQuote { path, .. }) = c.first() else {
            panic!("{c:?}")
        };
        match payer {
            "" => assert_eq!(path, &SubmitPath::Auto { payer: None }),
            _ => assert!(matches!(path, SubmitPath::SelfRelay { .. }), "{path:?}"),
        }
    }
}

/// A refused resend or cancel is said on the frame whatever row is selected.
#[test]
fn an_activity_note_is_on_the_frame() {
    let mut t = one_in_flight();
    let row = t.app.activity.rows[0].clone();
    t.app.activity.rows = (0..20)
        .map(|n| scaas_tui::vm::activity::Row {
            op: format!("op-{n}"),
            ..row.clone()
        })
        .collect();
    t.app.activity.selected = Some("op-19".into());
    t.app.activity.note = Some(NO_RESEND);
    t.app.screen = Screen::Activity;
    let s = t.draw();
    assert!(s.contains("op op-19"), "the control: {s}");
    let flat = |s: &str| s.replace([' ', '\n', '│'], "");
    assert!(flat(&s).contains(&flat(NO_RESEND)), "{s}");
}
