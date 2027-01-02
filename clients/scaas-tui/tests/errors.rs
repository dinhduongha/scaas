// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Errors (plan T6; spec §11; CLI-TUI-0005, CLI-TUI-0010, CLI-SDK-0013): every code the TUI's table knows is drawn with its
//! message, an unknown code as itself; a node's own code by its pattern and its detail only after the key, framed as raw
//! text from the node and inert; no error but `Internal` ends the session.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_rpc::RpcError;
use scaas_tui::app::{App, Cmd, Exit, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::ui::messages::{message, MESSAGES, RAW};
use scaas_tui::ui::Look;
use std::time::Instant;

const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};

fn press(app: &mut App, c: KeyCode) -> Vec<Cmd> {
    app.input(
        &[Event::Key(KeyEvent::new(c, KeyModifiers::NONE))],
        Instant::now(),
    )
}

fn text(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(app.render(f))).unwrap();
    app.frame_done(d.unwrap(), Instant::now());
    golden::frame(t.backend().buffer())
}

/// The scaas-rpc codes, one value per variant.
fn rpc_codes() -> Vec<&'static str> {
    let v = [
        RpcError::EndpointScheme,
        RpcError::EndpointListEmpty,
        RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None,
        },
        RpcError::EndpointNoMajority {
            n: 2,
            need: 2,
            largest: 1,
            failures: vec![],
        },
        RpcError::NoTrustedEndpoint,
        RpcError::AgreementNeedsThree,
        RpcError::PinnedReadsUntrusted,
        RpcError::HeadMoving,
        RpcError::Revert {
            endpoint: 0,
            data: vec![],
            reason: String::new(),
        },
        RpcError::NodeRefused {
            status: 400,
            code: String::new(),
            detail: None,
            revert_data: None,
        },
        RpcError::NodeApiVersion { api: String::new() },
        RpcError::BodyTooLarge { len: 1, cap: 0 },
        RpcError::Argument(String::new()),
    ];
    v.iter().map(RpcError::code).collect()
}

/// Every code the table knows is drawn with its message (the seed list's failed read at 120 x 40, where a line fits); the
/// table knows every SDK own code and every scaas-rpc code, once each, each message short and printable ASCII; an unknown
/// code is drawn as itself.
#[test]
fn errors_by_code() {
    for c in scaas_sdk::error::OWN_CODES
        .iter()
        .copied()
        .chain(rpc_codes())
    {
        assert!(message(c).is_some(), "{c}: no message");
    }
    let mut seen = std::collections::BTreeSet::new();
    for (c, m) in MESSAGES {
        assert!(seen.insert(*c), "{c} twice");
        assert!(
            m.len() <= 72 && m.bytes().all(|b| (b' '..=b'~').contains(&b)),
            "{c}: {m}"
        );
        let mut a = App::new(vec![], COLOUR, Keymap::Basic);
        a.seeds.read(Err(c));
        let t = text(&mut a, 120, 40);
        assert!(
            t.contains(&format!("the seeds could not be read: {c}: {m}")),
            "{c}:\n{t}"
        );
    }
    let mut a = App::new(vec![], COLOUR, Keymap::Basic);
    a.seeds.read(Err("NoSuchCode_7"));
    let t = text(&mut a, 120, 40);
    let line = t.lines().find(|l| l.contains("NoSuchCode_7")).unwrap();
    let (said, rest) = line.split_once("NoSuchCode_7").unwrap();
    assert!(
        said.ends_with("the seeds could not be read: ") && rest.trim() == "│",
        "{line}"
    );
}

const EVIL: &str = "\u{1b}]52;c;aGk=\u{7} evil \u{1b}[2J https://x.example";

fn refused(code: &str, detail: Option<&str>) -> Msg {
    Msg::Seen {
        chain: None,
        node: Some((404, code.into(), detail.map(str::to_string))),
        failed: vec![],
    }
}

/// A node's refusal: its code under the pattern rule on a line, its detail only after `e`, framed as the node's raw text,
/// every escape drawn inert; `Esc` leaves it. An invalid code is `<invalid code>`.
#[test]
fn node_detail_on_request() {
    let mut a = App::new(vec![], COLOUR, Keymap::Basic);
    a.msg(Msg::Seeds(Ok(vec![])));
    let before = text(&mut a, 80, 24);
    assert!(!before.contains("e node detail"));
    assert_eq!(a.msg(refused("Rejected_1", Some(EVIL))), vec![]);
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("the node refused: Rejected_1") && t.contains("e node detail"),
        "{t}"
    );
    assert!(
        !t.contains("evil") && !t.contains(RAW),
        "the detail before the key:\n{t}"
    );
    press(&mut a, KeyCode::Char('e'));
    let t = text(&mut a, 80, 24);
    assert!(t.contains(RAW) && t.contains("evil"), "{t}");
    assert!(
        t.contains("\\u{001B}]52;c;aGk=\\u{0007}") && !t.contains('\u{1b}'),
        "{t}"
    );
    assert!(t.contains("https:\u{2044}\u{2044}x.example"), "{t}");
    let mut errs = vec![];
    if let Err(e) = golden::check("node-detail-80x24", &t) {
        errs.push(e);
    }
    press(&mut a, KeyCode::Esc);
    let t = text(&mut a, 80, 24);
    assert!(
        !t.contains("the node refused") && !t.contains("evil"),
        "{t}"
    );
    // the pattern rule; the control above drew a valid code
    a.msg(refused("bad code!", None));
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("the node refused: <invalid code>") && !t.contains("bad code!"),
        "{t}"
    );
    if let Err(e) = golden::check("node-refused-80x24", &t) {
        errs.push(e);
    }
    // none sent (an empty 404): said, never "invalid"
    a.msg(refused("", None));
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("the node refused: it gave no code (HTTP 404)") && !t.contains("invalid code"),
        "{t}"
    );
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// No error but `Internal` ends the session: every code of the table and an unknown one, through every kind of result,
/// and a node refusal; the control: `Internal` exits.
#[test]
fn error_never_exits() {
    let exits = |cmds: &[Cmd]| cmds.iter().any(|c| matches!(c, Cmd::Exit(_)));
    for c in MESSAGES.iter().map(|(c, _)| *c).chain(["NoSuchCode_7"]) {
        let results = [
            Msg::Failed(c),
            Msg::Seeds(Err(c)),
            Msg::Unlocked("s1".into(), Err(c)),
            Msg::Balances {
                id: "0x01".into(),
                chain: "local".into(),
                r: Err(c),
            },
            Msg::Submitted {
                id: "0x02".into(),
                chain: "local".into(),
                entry: "mtxPay".into(),
                r: Err(c),
            },
            Msg::History {
                account: "0x01".into(),
                chain: "local".into(),
                r: Err(c),
            },
            refused(c, Some(c)),
        ];
        for m in results {
            let mut a = App::new(vec![], COLOUR, Keymap::Basic);
            let name = format!("{m:?}");
            let out = a.msg(m);
            assert_eq!(
                exits(&out),
                c == "Internal" && !name.starts_with("Seen"),
                "{name}"
            );
            if c == "Internal" && !name.starts_with("Seen") {
                assert_eq!(out, vec![Cmd::Exit(Exit::Internal)]);
            }
        }
    }
}
