// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Accounts, balances, tokens, receive (plan T4; spec §5.4, §9; CLI-TUI-0005, CLI-TUI-0007, CLI-TUI-0008 (7) (8), CLI-TUI-0018): the
//! App driven with fixed results (no network), its frames on ratatui's `TestBackend` and, for the escape scan, through
//! crossterm's byte path into a buffer scanned by `vte`. Goldens per screen.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;
#[path = "support/pty.rs"]
mod pty;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::{Terminal, TerminalOptions, Viewport};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::vault::SeedInfo;
use scaas_sdk::wallet::{Balances, TokenBalance, TokenInfo};
use scaas_sdk::Event as E;
use scaas_tui::app::{App, Cmd, Exit, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::Mode;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, Mark, View, DELEGATED};
use scaas_tui::vm::balances::decimal;
use scaas_tui::vm::Screen;
use std::time::Instant;

const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};
const MONO_ASCII: Look = Look {
    colour: false,
    ascii: true,
};
const CHAIN: &str = "local-evm";
/// A UA: 64 hex digits, every group of four different.
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
const ADDR: &str = "0x00112233445566778899aabbccddeeff00112233";
const USD: &str = "0x1111111111111111111111111111111111111111";
/// 2^255 + 1
const BIG: &str = "57896044618658097711785492504343953926634992332820282019728792003956564819969";
const BIG_18: &str =
    "57896044618658097711785492504343953926634992332820282019728.792003956564819969";
/// Unlisted tokens' names of every class (spec §14), one token each (a name is bounded to 64 bytes): RLO, ALM and a zero-width
/// space, Hebrew letters, OSC 52, a link.
const EVIL: [(&str, &str, &str); 4] = [
    (
        "0x2222222222222222222222222222222222222221",
        "EV1",
        "\u{202E}gnp a\u{061C}b\u{200B}c",
    ),
    (
        "0x2222222222222222222222222222222222222222",
        "EV2",
        "\u{05E9}\u{05DC}\u{05D5}\u{05DD}",
    ),
    (
        "0x2222222222222222222222222222222222222223",
        "EV3",
        "\u{1b}]52;c;aGk=\u{7}",
    ),
    (
        "0x2222222222222222222222222222222222222224",
        "EV4",
        "https://evil.example",
    ),
];

fn seed(id: &str, label: &str, unlocked: bool) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: label.into(),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        warnings: vec![],
        backup: "verified".into(),
        unlocked,
        verified: unlocked,
    }
}

fn ua(id: &str, seed: &str, name: &str, id_text: &str, verified: bool) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: seed.into(),
        name: name.into(),
        shape: "ua".into(),
        kind: Some(0x0101),
        account: Some(0),
        index: Some(0),
        network: None,
        id_text: id_text.into(),
        verified,
        delegated: false,
    }
}

fn native(id: &str, seed: &str, name: &str, delegated: bool) -> AccountInfo {
    AccountInfo {
        shape: "native".into(),
        kind: None,
        account: None,
        network: Some("evm".into()),
        delegated,
        ..ua(id, seed, name, ADDR, true)
    }
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn press(a: &mut App, c: KeyCode) -> Vec<Cmd> {
    a.input(&[key(c)], Instant::now())
}

fn typed(a: &mut App, s: &str) {
    for c in s.chars() {
        press(a, KeyCode::Char(c));
    }
}

fn draw(a: &mut App, w: u16, h: u16) -> Buffer {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(a.render(f))).unwrap();
    a.frame_done(d.unwrap(), Instant::now());
    t.backend().buffer().clone()
}

fn text(a: &mut App, w: u16, h: u16) -> String {
    golden::frame(&draw(a, w, h))
}

fn body(frame: &str) -> &str {
    frame.split("\n-- styles").next().unwrap()
}

/// The frame's text without blanks and borders: wrapped values joined.
fn joined(frame: &str) -> String {
    body(frame)
        .chars()
        .filter(|c| !c.is_whitespace() && !"│|─-┌┐└┘+".contains(*c))
        .collect()
}

/// The column (in characters) where `word` starts on the first line holding `on`.
fn col(frame: &str, on: &str, word: &str) -> Option<usize> {
    let l = body(frame).lines().find(|l| l.contains(on))?;
    Some(l[..l.find(word)?].chars().count())
}

/// Seeds s1 (unlocked) and s2 (locked), with chains, on the accounts screen; the reads it asked answered.
fn app(look: Look, chains: &[&str]) -> App {
    let mut a = App::new(vec![], look, Keymap::Basic);
    a.accounts.chains = chains
        .iter()
        .map(|k| Chain {
            key: k.to_string(),
            index: true,
        })
        .collect();
    a.accounts.chain = chains.first().map(|k| k.to_string());
    a.msg(Msg::Seeds(Ok(vec![
        seed("s1", "daily", true),
        seed("s2", "savings", false),
    ])));
    assert_eq!(press(&mut a, KeyCode::Tab), vec![Cmd::VaultSeeds]);
    assert_eq!(a.screen, Screen::Accounts);
    a
}

fn rows(a: &mut App) {
    a.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        r: Ok(vec![
            ua("a1", "s1", "main", UA, true),
            native("a3", "s1", "payer", false),
        ]),
    });
    a.msg(Msg::Accounts {
        seed: "s2".into(),
        chain: None,
        r: Ok(vec![ua("a2", "s2", "cold", UA, false)]),
    });
}

fn token(addr: &str, symbol: &str, name: &str, listed: bool) -> TokenInfo {
    TokenInfo {
        address: addr.into(),
        name: name.into(),
        symbol: symbol.into(),
        decimals: 18,
        listed,
        display: if listed {
            symbol.into()
        } else {
            format!("[unlisted] {symbol}")
        },
    }
}

/// The balances view of a1, its reads answered: pqUSD (listed) holding 2^255 + 1, the [`EVIL`] tokens (unlisted, from the
/// index).
fn balances(look: Look) -> App {
    let mut a = app(look, &[CHAIN]);
    rows(&mut a);
    let cmds = press(&mut a, KeyCode::Enter);
    assert_eq!(
        cmds,
        vec![
            Cmd::WalletTokens {
                chain: CHAIN.into(),
                with_index: true
            },
            Cmd::WalletBalances {
                id: UA.into(),
                chain: CHAIN.into()
            },
        ]
    );
    a.msg(Msg::Tokens {
        chain: CHAIN.into(),
        r: Ok(std::iter::once(token(USD, "pqUSD", "pq dollar", true))
            .chain(EVIL.iter().map(|(a, s, n)| token(a, s, n, false)))
            .collect()),
    });
    a.msg(Msg::Balances {
        id: UA.into(),
        chain: CHAIN.into(),
        r: Ok(Balances {
            block: 42,
            native: None,
            tokens: vec![TokenBalance {
                address: USD.into(),
                display: "pqUSD".into(),
                decimals: 18,
                amount: BIG.into(),
                unknown: None,
            }],
        }),
    });
    a
}

/// A locked seed's rows carry `unverified` at the mark column and receive shows `AccountUnverified`, not the id; the
/// unlocked seed's row as control.
#[test]
fn unverified_rows_marked() {
    let mut a = app(COLOUR, &[]);
    rows(&mut a);
    let t = text(&mut a, 120, 40);
    // the border, the selection marker: the first mark slot at column 3
    assert_eq!(col(&t, "cold", "unverified"), Some(3), "{t}");
    assert_eq!(col(&t, "main", "unverified"), None, "{t}");
    assert_eq!(col(&t, "cold", "cold"), col(&t, "main", "main"));
    // the control: a1's receive shows the id
    assert_eq!(a.accounts.selected.as_deref(), Some("a1"));
    press(&mut a, KeyCode::Char('r'));
    let t = text(&mut a, 80, 24);
    assert!(joined(&t).contains(UA), "{t}");
    assert!(!t.contains("AccountUnverified"));
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    assert_eq!(a.accounts.selected.as_deref(), Some("a2"));
    press(&mut a, KeyCode::Char('r'));
    let t = text(&mut a, 80, 24);
    assert!(t.contains("AccountUnverified"), "{t}");
    assert!(
        !joined(&t).contains(&UA[2..10]),
        "the id drawn on an unverified row: {t}"
    );
}

/// An unlisted token's name of every class: escapes drawn, `unlisted` at its fixed column before the symbol and name, no link;
/// the bytes crossterm writes for the frame hold no OSC or other foreign sequence.
#[test]
fn unlisted_token_marked_and_inert() {
    let mut a = balances(COLOUR);
    let t = text(&mut a, 120, 40);
    for esc in [
        "\\u{202E}",
        "\\u{061C}",
        "\\u{200B}",
        "\\u{05E9}\\u{05DC}\\u{05D5}\\u{05DD}",
        "\\u{001B}]52;c;aGk=\\u{0007}",
        "https:\u{2044}\u{2044}evil.example",
    ] {
        assert!(t.contains(esc), "{esc} not drawn:\n{t}");
    }
    assert!(!t.contains("://"), "a link drawn:\n{t}");
    assert!(!t.contains('\u{05E9}'), "Hebrew drawn as letters:\n{t}");
    // the mark first, at its column; the symbols of both tokens at one column after it
    for (_, sym, _) in EVIL {
        assert_eq!(col(&t, sym, "unlisted"), Some(3), "{sym}: {t}");
        assert_eq!(col(&t, sym, sym), Some(13), "{sym}: {t}");
    }
    assert_eq!(col(&t, "pqUSD  pq dollar", "pqUSD"), Some(13), "{t}");
    assert_eq!(col(&t, "pqUSD  pq dollar", "unlisted"), None, "{t}");
    // the byte path: crossterm's output of the same frame, scanned by vte
    #[derive(Clone, Default)]
    struct Out(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);
    impl std::io::Write for Out {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let out = Out::default();
    let mut term = Terminal::with_options(
        CrosstermBackend::new(out.clone()),
        TerminalOptions {
            viewport: Viewport::Fixed(Rect::new(0, 0, 120, 40)),
        },
    )
    .unwrap();
    term.draw(|f| {
        a.render(f);
    })
    .unwrap();
    let bytes = out.0.borrow().clone();
    assert!(pty::contains(&bytes, b"unlisted"), "the frame's bytes");
    assert_eq!(pty::foreign_sequences(&bytes), Vec::<String>::new());
    // the scan's control: an OSC 52 planted in the same bytes is found
    let mut planted = bytes.clone();
    planted.extend_from_slice(b"\x1b]52;c;aGk=\x07");
    assert_eq!(pty::foreign_sequences(&planted), vec!["OSC".to_string()]);
}

/// 2^255 + 1 smallest units at 18 decimals drawn exactly: the point placed on the string, no number parsed.
#[test]
fn balances_are_the_sdks_strings() {
    assert_eq!(decimal("1", 18), "0.000000000000000001");
    assert_eq!(decimal("1000", 3), "1.000");
    assert_eq!(decimal("0", 0), "0");
    assert_eq!(decimal("12", 0), "12");
    assert_eq!(decimal(BIG, 18), BIG_18);
    let mut a = balances(COLOUR);
    let t = text(&mut a, 120, 40);
    assert!(t.contains(BIG_18), "{t}");
    assert!(joined(&t).contains(&format!("({BIG}smallestunits)")), "{t}");
    assert!(t.contains("at block 42"));
    // the index's unlisted token: no amount read, never a false 0
    assert!(t.contains("balance not read"), "{t}");
    // at 80 columns the value wraps whole
    let t = text(&mut a, 80, 24);
    assert!(joined(&t).contains(BIG_18), "{t}");
}

/// Receive at 80 columns: the id whole in groups of four (no ellipsis), wrapping; the list shows it whole too.
#[test]
fn receive_shows_whole_values() {
    let mut a = app(COLOUR, &[CHAIN]);
    rows(&mut a);
    let t = text(&mut a, 80, 24);
    assert!(joined(&t).contains(UA), "the list: {t}");
    assert!(!t.contains('…') && !t.contains("..."), "{t}");
    press(&mut a, KeyCode::Char('r'));
    let t = text(&mut a, 80, 24);
    assert!(!t.contains('…') && !t.contains("..."), "{t}");
    let groups: Vec<&str> = (0..16).map(|i| &UA[2 + 4 * i..6 + 4 * i]).collect();
    assert!(t.contains(&format!("0x {}", groups[..8].join(" "))), "{t}");
    assert!(t.contains(&format!("   {}", groups[8..].join(" "))), "{t}");
    assert!(joined(&t).contains(UA), "{t}");
}

/// `account marks` on the chosen chain marks a delegated row, with the warning; a result for another chain is dropped; the
/// row without the code as control.
#[test]
fn delegation_mark() {
    let mut a = app(COLOUR, &[CHAIN, "other-evm"]);
    rows(&mut a);
    let t = text(&mut a, 120, 40);
    assert_eq!(col(&t, "payer", "delegated"), None, "{t}");
    let marked = vec![
        ua("a1", "s1", "main", UA, true),
        native("a3", "s1", "payer", true),
    ];
    a.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: Some("other-evm".into()),
        r: Ok(marked.clone()),
    });
    assert_eq!(col(&text(&mut a, 120, 40), "payer", "delegated"), None);
    a.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: Some(CHAIN.into()),
        r: Ok(marked),
    });
    let t = text(&mut a, 120, 40);
    assert_eq!(col(&t, "payer", "delegated"), Some(14), "{t}");
    assert!(DELEGATED.iter().all(|w| t.contains(w)), "{t}");
    assert_eq!(col(&t, "main", "delegated"), None, "{t}");
    // a later plain read keeps the chain's mark
    rows(&mut a);
    assert_eq!(col(&text(&mut a, 120, 40), "payer", "delegated"), Some(14));
    // another chain: the marks read again on it, the old marks dropped
    let cmds = press(&mut a, KeyCode::Char('c'));
    assert!(cmds.contains(&Cmd::AccountMarks {
        seed: "s1".into(),
        chain: "other-evm".into()
    }));
    assert_eq!(col(&text(&mut a, 120, 40), "payer", "delegated"), None);
}

/// `Lagged`: the seed list, every seed's rows and the open balances read again; no error drawn, the values kept meanwhile.
#[test]
fn lagged_rereads() {
    let mut a = balances(COLOUR);
    let before = text(&mut a, 120, 40);
    let cmds = a.event(&E::Lagged { missed: 9 });
    assert_eq!(
        cmds,
        vec![
            Cmd::VaultSeeds,
            Cmd::WalletTokens {
                chain: CHAIN.into(),
                with_index: true
            },
            Cmd::WalletBalances {
                id: UA.into(),
                chain: CHAIN.into()
            },
        ]
    );
    let cmds = a.msg(Msg::Seeds(Ok(vec![
        seed("s1", "daily", true),
        seed("s2", "savings", false),
    ])));
    for s in ["s1", "s2"] {
        assert!(
            cmds.contains(&Cmd::AccountAccounts { seed: s.into() }),
            "{cmds:?}"
        );
    }
    let after = text(&mut a, 120, 40);
    assert_eq!(after, before);
    assert!(!after.contains("could not") && !after.contains("Lagged"));
    // a watched balance moved: that view read again; another account's event reads nothing
    assert_eq!(
        a.event(&E::BalanceChanged {
            account: UA.to_uppercase().replace("0X", "0x"),
            chain: CHAIN.into(),
            token: USD.into()
        }),
        vec![Cmd::WalletBalances {
            id: UA.into(),
            chain: CHAIN.into()
        }]
    );
    assert_eq!(
        a.event(&E::BalanceChanged {
            account: ADDR.into(),
            chain: CHAIN.into(),
            token: USD.into()
        }),
        vec![]
    );
}

/// `/` filters the rows by a substring of their drawn (inert) text, Esc clears it; the selection stays by id.
#[test]
fn search_filters_inert_text() {
    let mut a = app(COLOUR, &[]);
    a.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        r: Ok(vec![
            ua("a1", "s1", "daily", UA, true),
            ua("a4", "s1", "pay\u{202E}fdp", UA, true),
            ua("a5", "s1", "daily two", UA, true),
        ]),
    });
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    assert_eq!(a.accounts.selected.as_deref(), Some("a5"));
    assert_eq!(press(&mut a, KeyCode::Char('/')), vec![]);
    assert_eq!(a.mode(), Mode::Field);
    typed(&mut a, "daily");
    let t = text(&mut a, 80, 24);
    assert!(t.contains("search: daily") && !t.contains("pay"), "{t}");
    assert_eq!(a.accounts.selected.as_deref(), Some("a5"));
    // the escape is what is drawn, so it is what is found
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Char('/'));
    typed(&mut a, "\\u{202E}");
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("pay\\u{202E}fdp") && !t.contains("daily two"),
        "{t}"
    );
    assert_eq!(a.accounts.selected.as_deref(), Some("a4"));
    // Enter keeps the filter and leaves the field; Esc clears it, the selection kept
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.mode(), Mode::Keys);
    assert!(text(&mut a, 80, 24).contains("filter (Esc clears)"));
    press(&mut a, KeyCode::Esc);
    let t = text(&mut a, 80, 24);
    assert!(t.contains("daily two") && t.contains("pay\\u{202E}"), "{t}");
    assert_eq!(a.accounts.selected.as_deref(), Some("a4"));
    assert!(a.accounts.search.query.is_empty());
}

/// A re-read with another row in front keeps the selected row by its id, not its index.
#[test]
fn account_selection_by_id() {
    let mut a = app(COLOUR, &[]);
    rows(&mut a);
    press(&mut a, KeyCode::Down);
    assert_eq!(a.accounts.selected.as_deref(), Some("a3"));
    a.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        // a new row first: the selected row's index and the first row both differ from it
        r: Ok(vec![
            ua("a6", "s1", "new", UA, true),
            ua("a1", "s1", "main", UA, true),
            native("a3", "s1", "payer", false),
        ]),
    });
    assert_eq!(a.accounts.selected.as_deref(), Some("a3"));
    assert!(text(&mut a, 120, 40)
        .lines()
        .any(|l| l.contains("> ") && l.contains("payer")));
    assert_eq!(
        a.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: None,
            r: Err("Internal")
        }),
        vec![Cmd::Exit(Exit::Internal)]
    );
}

/// Every account and token mark is drawn with its word; colour only an extra; monochrome draws none.
#[test]
fn account_marks_have_words() {
    for look in [COLOUR, MONO_ASCII] {
        let mut a = balances(look);
        a.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: Some(CHAIN.into()),
            r: Ok(vec![
                ua("a1", "s1", "main", UA, false),
                native("a3", "s1", "payer", true),
            ]),
        });
        let mut list = a.clone();
        press(&mut list, KeyCode::Esc);
        for m in Mark::ALL {
            let on = if m == Mark::Unlisted {
                &mut a
            } else {
                &mut list
            };
            let buf = draw(on, 120, 40);
            let t = golden::frame(&buf);
            let (y, line) = body(&t)
                .lines()
                .enumerate()
                .find(|(_, l)| l.contains(m.word()))
                .unwrap_or_else(|| panic!("{m:?} without its word\n{t}"));
            let x = line[..line.find(m.word()).unwrap()].chars().count() as u16;
            let fg = buf[(x, y as u16)].fg;
            assert_eq!(fg != Color::Reset, look.colour, "{m:?} {look:?}");
        }
    }
}

/// With no chain profile the screens say so and read no balance.
#[test]
fn no_profile_said() {
    let mut a = app(COLOUR, &[]);
    rows(&mut a);
    assert!(text(&mut a, 80, 24).contains("chain: none (no chain profile in this build"));
    assert_eq!(press(&mut a, KeyCode::Enter), vec![]);
    assert!(matches!(a.accounts.view, View::Balances(_)));
    assert!(text(&mut a, 80, 24).contains("No chain profile in this build: balances need one."));
    assert_eq!(
        press(&mut a, KeyCode::Char('c')),
        vec![],
        "no chain to choose"
    );
}

/// Goldens of the accounts list, the balances and the receive views.
#[test]
fn accounts_goldens() {
    let mut errs = vec![];
    let mut check = |name: String, actual: String| {
        if let Err(e) = golden::check(&name, &actual) {
            errs.push(e);
        }
    };
    for (w, h) in [(80, 24), (120, 40)] {
        let mut a = app(COLOUR, &[CHAIN, "other-evm"]);
        check(format!("accounts-reading-{w}x{h}"), text(&mut a, w, h));
        rows(&mut a);
        a.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: Some(CHAIN.into()),
            r: Ok(vec![
                ua("a1", "s1", "main", UA, true),
                native("a3", "s1", "payer", true),
            ]),
        });
        check(format!("accounts-rows-{w}x{h}"), text(&mut a, w, h));
        let mut b = balances(COLOUR);
        check(format!("balances-ready-{w}x{h}"), text(&mut b, w, h));
        press(&mut b, KeyCode::Char('r'));
        check(format!("receive-{w}x{h}"), text(&mut b, w, h));
    }
    let mut m = app(MONO_ASCII, &[CHAIN]);
    rows(&mut m);
    check(
        "accounts-rows-80x24-mono-ascii".into(),
        text(&mut m, 80, 24),
    );
    let mut b = balances(MONO_ASCII);
    check(
        "balances-ready-80x24-mono-ascii".into(),
        text(&mut b, 80, 24),
    );
    let mut u = app(COLOUR, &[]);
    rows(&mut u);
    press(&mut u, KeyCode::Down);
    press(&mut u, KeyCode::Down);
    press(&mut u, KeyCode::Char('r'));
    check("receive-unverified-80x24".into(), text(&mut u, 80, 24));
    let mut s = app(COLOUR, &[]);
    rows(&mut s);
    press(&mut s, KeyCode::Char('/'));
    typed(&mut s, "pay");
    check("accounts-search-80x24".into(), text(&mut s, 80, 24));
    let mut f = app(COLOUR, &[CHAIN]);
    rows(&mut f);
    press(&mut f, KeyCode::Enter);
    f.msg(Msg::Balances {
        id: UA.into(),
        chain: CHAIN.into(),
        r: Err("ChainUnknown"),
    });
    check("balances-failed-80x24".into(), text(&mut f, 80, 24));
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// The Runner over a real `Sdk` with no chain profiles: the account and wallet reads come back as messages with the SDK's codes.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn runner_reads_accounts_and_balances() {
    let sdk = scaas_sdk::Sdk::open(scaas_sdk::SdkConfig {
        chain_profiles: vec![],
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: scaas_sdk::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let r = scaas_tui::runner::Runner::new(sdk, tx);
    r.run(Cmd::AccountAccounts { seed: "s9".into() });
    assert_eq!(
        rx.recv().await.unwrap(),
        Msg::Accounts {
            seed: "s9".into(),
            chain: None,
            r: Err("SeedUnknown")
        }
    );
    r.run(Cmd::WalletBalances {
        id: UA.into(),
        chain: CHAIN.into(),
    });
    assert_eq!(
        rx.recv().await.unwrap(),
        Msg::Balances {
            id: UA.into(),
            chain: CHAIN.into(),
            r: Err("ChainUnknown")
        }
    );
    r.run(Cmd::WalletTokens {
        chain: CHAIN.into(),
        with_index: false,
    });
    assert_eq!(
        rx.recv().await.unwrap(),
        Msg::Tokens {
            chain: CHAIN.into(),
            r: Err("ChainUnknown")
        }
    );
}

/// C-6 of the review of 2026-12-31: marks one seed could not be read of stay said while another seed's read succeeds; that
/// seed's own good read ends it.
#[test]
fn a_failed_mark_read_is_not_hidden_by_another_seeds() {
    let mut a = app(COLOUR, &[CHAIN]);
    rows(&mut a);
    let marks = |seed: &str, r| Msg::Accounts {
        seed: seed.into(),
        chain: Some(CHAIN.into()),
        r,
    };
    const SAID: &str = "delegation marks not read on this chain";
    a.msg(marks("s1", Err("EndpointUnreachable")));
    a.msg(marks("s2", Ok(vec![])));
    assert!(text(&mut a, 120, 40).contains(SAID));
    a.msg(marks("s1", Ok(vec![])));
    assert!(!text(&mut a, 120, 40).contains(SAID));
}
