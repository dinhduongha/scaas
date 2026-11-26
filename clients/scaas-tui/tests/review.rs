// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The review, its confirm gate, the quote, the send and pay forms and the two outcomes (plan T5, first half; spec §5.5, §6,
//! §14; CLI-TUI-02, CLI-TUI-03, CLI-TUI-05, CLI-TUI-08, CLI-TUI-09, CLI-TUI-12). The App is driven headless with fixed
//! results on a virtual clock (no chain, no network): the prepared values are the fields the SDK's `prepare_pay` and
//! `prepare_transfer` give (`clients/scaas-sdk/src/op/prepared.rs`, `src/wallet/ops.rs`), as data; frames on ratatui's
//! `TestBackend`. The PTY half (paste, repeat, resize) is in tests/pty.rs.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath, SubmitQuote};
use scaas_sdk::vault::SeedInfo;
use scaas_sdk::{Event as E, InFlight, Limits, OpState};
use scaas_tui::app::{App, Cmd, Msg, STALE};
use scaas_tui::config::Keymap;
use scaas_tui::input::{table, Action, Mode};
use scaas_tui::ui::text::inert_name;
use scaas_tui::ui::{review as ui_review, Look};
use scaas_tui::vm::accounts::Chain;
use scaas_tui::vm::review::Shown;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::send::OFFERED;
use scaas_tui::vm::Screen;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
const CHAIN: &str = "local-evm";
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
const TO: &str = "0x00000000000000000000000000112233445566778899aabbccddeeff00112233";
const TOKEN: &str = "0x1111111111111111111111111111111111111111";
const UNLISTED: &str = "0x2222222222222222222222222222222222222221";
const RELAYER: &str = "0x3333333333333333333333333333333333333333";
const PAYER: &str = "0x00112233445566778899aabbccddeeff00112233";
const ZERO20: &str = "0x0000000000000000000000000000000000000000";
const PAYNO_UUID: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
const PAYNO_HEX: &str = "0x01890a5dac96774bbcceb302099a805700000000000000000000000000000000";
const ENTRY_REF: &str = "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn f(name: &str, value: &str, display: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: display.into(),
        source,
    }
}

/// What `prepare_pay` lists for a pay with `PayMeta` (payNo, save, a note): the signed `UAMetaTransfer` flattened, the meta's
/// rows, the fee due, the contract and the token touched.
fn pay_fields() -> Vec<ReviewField> {
    use Source::{Derived, Signed};
    vec![
        f("batch", "86412", "86412", Signed),
        f("entryRef", ENTRY_REF, ENTRY_REF, Signed),
        f("fee", "0", "0", Signed),
        f("feeRecipient", ZERO20, ZERO20, Signed),
        f("from", UA, UA, Signed),
        f("mode", "1", "1", Signed),
        f("nonce", "0", "0", Signed),
        f("relayer", RELAYER, RELAYER, Signed),
        f("to", TO, TO, Signed),
        f("validUntil", "4102444800", "4102444800", Signed),
        f(
            "value",
            "2500000000000000000",
            "2500000000000000000",
            Signed,
        ),
        f("payNo", PAYNO_HEX, PAYNO_UUID, Signed),
        f("save", "true", "true", Signed),
        f("schema", "1", "1", Signed),
        f("body.note", "invoice 42", "invoice 42", Signed),
        f("fee.due", "0", "0", Derived),
        f("contract", TOKEN, TOKEN, Derived),
        f("token", TOKEN, "listed pqUSD", Derived),
    ]
}

/// What `prepare_transfer` lists for the transfer on ids (`entryRef` 0, the lane named).
fn transfer_fields() -> Vec<ReviewField> {
    use Source::{Derived, Signed};
    let zero32 = format!("0x{}", "0".repeat(64));
    vec![
        f("batch", "7", "7", Signed),
        f("entryRef", &zero32, &zero32, Signed),
        f("fee", "12", "12", Signed),
        f("feeRecipient", ZERO20, ZERO20, Signed),
        f("from", UA, UA, Signed),
        f("mode", "0", "0", Signed),
        f("nonce", "3", "3", Signed),
        f("relayer", ZERO20, ZERO20, Signed),
        f("to", TO, TO, Signed),
        f("validUntil", "4102444800", "4102444800", Signed),
        f("value", "1", "1", Signed),
        f("fee.due", "12", "12", Derived),
        f("contract", UNLISTED, UNLISTED, Derived),
        f("token", UNLISTED, "unlisted", Derived),
    ]
}

fn shown(entry: &str, fields: Vec<ReviewField>, opaque: bool) -> Shown {
    Shown {
        id: format!("0xprep-{entry}"),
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
        opaque,
    }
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
        gateways: vec![0, 1],
        tx_nonce: 4,
        tx_type: 2,
    }
}

fn limits() -> Limits {
    Limits {
        max_fee_per_gas: "90000000001".into(),
        max_gas: 7_000_003,
        max_cost: "500000000000000007".into(),
        ..Limits::default()
    }
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn ctrl_y() -> Event {
    Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL))
}

fn submits(c: &[Cmd]) -> usize {
    c.iter()
        .filter(|c| matches!(c, Cmd::OpSubmit { .. }))
        .count()
}

/// An App on a virtual clock, its frames recorded: each document line's text by its index, as the frames drew it.
struct T {
    app: App,
    t0: Instant,
    ms: u64,
    w: u16,
    h: u16,
    doc: BTreeMap<usize, String>,
}

impl T {
    fn new() -> T {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.limits = limits();
        app.gateways.insert(
            CHAIN.into(),
            vec![inert_name("gw-alpha"), inert_name("gw-beta")],
        );
        T {
            app,
            t0: Instant::now(),
            ms: 0,
            w: 80,
            h: 24,
            doc: BTreeMap::new(),
        }
    }

    /// The review of `s` open (as a prepared value's arrives) and its quote answered.
    fn review(s: Shown) -> T {
        let mut t = T::new();
        t.open(s);
        t
    }

    fn open(&mut self, s: Shown) {
        let id = s.id.clone();
        let c = self.app.open_review("s1", s, SubmitPath::Gateway, None);
        let serial = quoted(&c);
        self.answer(&id, serial);
    }

    fn answer(&mut self, id: &str, serial: u64) {
        self.app.msg(Msg::Quoted {
            id: id.into(),
            serial,
            r: Ok(quote()),
        });
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    fn wait(&mut self, ms: u64) {
        self.ms += ms;
    }

    fn draw(&mut self) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(self.w, self.h)).unwrap();
        let mut d = None;
        term.draw(|f| d = Some(self.app.render(f))).unwrap();
        let d = d.unwrap();
        let buf = term.backend().buffer().clone();
        if self.app.review().is_some() && !d.too_small && !d.covered {
            for (k, i) in d.lines.clone().enumerate() {
                self.doc.insert(i, inner_row(&buf, 2 + k as u16));
            }
        }
        self.app.frame_done(d, self.now());
        buf
    }

    fn text(&mut self) -> String {
        frame_text(&self.draw())
    }

    fn input(&mut self, batch: &[Event]) -> Vec<Cmd> {
        self.app.input(batch, self.now())
    }

    fn press(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.input(&[key(c)])
    }

    fn confirm(&mut self) -> Vec<Cmd> {
        self.input(&[ctrl_y()])
    }

    fn prompt(&self) -> bool {
        self.app.last.as_ref().is_some_and(|(d, _)| d.prompt)
    }

    /// Frames down the document by pages, 10 ms apart, until the prompt is on one.
    fn read_to_end(&mut self) {
        self.draw();
        while !self.prompt() {
            self.wait(10);
            self.press(KeyCode::PageDown);
            self.draw();
        }
    }

    /// The recorded document with whitespace and borders removed (wrapped values joined).
    fn flat(&self) -> String {
        let all: Vec<&str> = self.doc.values().map(String::as_str).collect();
        squash(&all.join(""))
    }
}

fn quoted(c: &[Cmd]) -> u64 {
    c.iter()
        .find_map(|c| match c {
            Cmd::OpQuote { serial, .. } => Some(*serial),
            _ => None,
        })
        .expect("an op quote")
}

fn inner_row(buf: &Buffer, y: u16) -> String {
    (1..buf.area.width - 1)
        .map(|x| buf[(x, y)].symbol().to_string())
        .collect()
}

fn frame_text(buf: &Buffer) -> String {
    (0..buf.area.height)
        .map(|y| {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Every `ReviewField` of a pay with `PayMeta` and of the transfer on ids, by name and display (and the value as signed when it
/// differs), is drawn in the frames before confirm: `payNo` as its UUID, `save`, `fee`, `relayer`; then exactly one submit.
#[test]
fn review_shows_every_field() {
    for (entry, fields) in [
        ("mtxPay", pay_fields()),
        ("mtxExecuteTransfer", transfer_fields()),
    ] {
        for (w, h) in [(80, 24), (120, 40)] {
            let mut t = T::review(shown(entry, fields.clone(), false));
            (t.w, t.h) = (w, h);
            t.read_to_end();
            let flat = t.flat();
            for x in &fields {
                for s in [&x.name, &x.display, &x.value] {
                    assert!(flat.contains(&squash(s)), "{entry} {w}x{h}: {s} not drawn");
                }
            }
            for s in [CHAIN, entry, "0x0101", "2100-01-01T00:00:00Z"] {
                assert!(flat.contains(&squash(s)), "{entry}: {s}");
            }
            if entry == "mtxPay" {
                // payNo as UUID text beside its signed bytes; save; fee 0; the relayer bound
                let doc: Vec<&String> = t.doc.values().collect();
                let at = doc.iter().position(|l| l.contains("payNo")).unwrap();
                assert!(doc[at + 1].contains(PAYNO_UUID), "{doc:?}");
                for name in ["save", "fee", "relayer"] {
                    assert!(
                        doc.iter().any(|l| squash(l) == format!("signed{name}")),
                        "{name}"
                    );
                }
            }
            t.wait(600);
            assert_eq!(submits(&t.confirm()), 1, "{entry} {w}x{h}");
        }
    }
}

/// The SDK's entry list (`scaas-ua` `entry_rows`, what `Op::prepare` builds) against what the TUI offers, both ways. Offered
/// now (plan T5): `mtxPay` and the transfer on ids `mtxExecuteTransfer` (the SDK's `prepare_transfer`, `Draft::ids`: no row of
/// its own, signed as the `UAMetaTransfer` struct). Every other row is named by the plan task that offers it: T5's second half
/// (the lane's cancel), T7 (mandate wallet, `SmartKeyAccount`), T8 (Zether, PQZ), T9 (DEX, orders), T10 (admin, the router);
/// the token rows no plan task names are listed in `UNASSIGNED` (the controller assigns them). Each task moves its rows from
/// here into `OFFERED`.
#[test]
fn review_complete_both_ways() {
    use scaas_ua::wallet::entries::entry_rows;
    const UNASSIGNED: &[&str] = &[
        "UABurn",
        "Wrap",
        "WrapLeg",
        "UAUnwrap",
        "UAUnwrapLeg",
        "AddReserve",
        "WrapToUA",
        "UAUnwrapToUA",
        "UAPayeeFee",
        "UAPayWithTax",
        "UARelayFee",
    ];
    let rows = entry_rows();
    // the TUI's offers are the SDK's: a row, or the transfer on ids over the struct of a row
    for (name, entry) in OFFERED {
        let row = rows.iter().any(|r| r.name == name && r.entry == entry);
        let ids = entry == "mtxExecuteTransfer" && rows.iter().any(|r| r.name == name);
        assert!(row || ids, "{name} {entry} is not an SDK entry");
    }
    let later = |r: &scaas_ua::wallet::entries::EntryRow| -> Option<&'static str> {
        let k = |x: &str| r.kinds.contains(&x);
        Some(match r.name {
            "UACancelNonce" | "CancelNonce" => "T5 second half",
            "UAWrapOrder" | "CancelUAOrder" | "CancelUAWrapOrder" | "UAInvalidateNonces" => "T9",
            n if UNASSIGNED.contains(&n) => "unassigned",
            _ if k("wallet") || k("account") => "T7",
            _ if k("zether") || k("pqz") => "T8",
            _ if k("dex") => "T9",
            _ if k("gov_router") => "T10",
            _ => return None,
        })
    };
    // every SDK row is offered or named by its task
    for r in &rows {
        let offered = OFFERED.iter().any(|(n, e)| *n == r.name && *e == r.entry);
        assert!(
            offered || later(r).is_some(),
            "{} {} {:?}: neither offered nor named",
            r.name,
            r.entry,
            r.kinds
        );
    }
    // the named ones exist (no stale name)
    for n in UNASSIGNED {
        assert!(rows.iter().any(|r| r.name == *n), "{n}");
    }
}

/// A small generator (a seeded LCG): no crate added.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn text(&mut self, max: u64) -> String {
        const POOL: &[char] = &[
            'a', 'Z', '0', '9', ' ', '-', '.', '\\', '\u{202E}', '\u{200B}', '\u{061C}', '\u{1b}',
            '\n', '\u{0301}', '\u{05E9}', '\u{4E2D}', '/', ':',
        ];
        let n = self.below(max + 1);
        (0..n)
            .map(|_| POOL[self.below(POOL.len() as u64) as usize])
            .collect()
    }
}

/// Any review of 0 to 200 fields with long values and hidden characters, at widths 80 to 200: every document line fits the
/// width, every line is drawn by paging (by page or line only), and `Ctrl-Y` is refused at every step until every line was
/// drawn and the prompt is on the last frame; then it confirms once.
#[test]
fn any_review_is_drawn_and_gated() {
    let mut g = Rng(0x5ca4_5eed);
    let mut sizes = vec![0, 1, 200];
    sizes.extend((0..27).map(|_| g.below(201) as usize));
    for (case, n) in sizes.into_iter().enumerate() {
        let src = [Source::Signed, Source::Request, Source::Derived];
        let fields: Vec<ReviewField> = (0..n)
            .map(|_| {
                let s = src[g.below(3) as usize];
                f(&g.text(30), &g.text(120), &g.text(120), s)
            })
            .collect();
        let mut t = T::review(shown("mtxPay", fields, false));
        t.w = 80 + g.below(121) as u16;
        t.h = 24 + g.below(17) as u16;
        let width = usize::from(t.w) - 2;
        let r = t.app.review().unwrap().clone();
        let (lines, _) = ui_review::doc(&r, &limits(), &[], LOOK, width);
        for l in &lines {
            assert!(
                l.width() <= width,
                "case {case}: a line of {} > {width}",
                l.width()
            );
        }
        let len = lines.len();
        let mut drawn = std::collections::BTreeSet::new();
        t.draw();
        let mut steps = 0;
        loop {
            drawn.extend(t.app.last.as_ref().unwrap().0.lines.clone());
            let all = drawn.len() == len;
            t.wait(600);
            let c = t.confirm();
            if all && t.prompt() {
                assert_eq!(submits(&c), 1, "case {case}: refused with every line seen");
                break;
            }
            assert_eq!(submits(&c), 0, "case {case}: confirmed with lines unseen");
            t.wait(10);
            t.press(if g.below(10) < 7 {
                KeyCode::PageDown
            } else {
                KeyCode::Down
            });
            t.draw();
            steps += 1;
            assert!(steps < 100_000, "case {case}: the end never drawn");
        }
        assert_eq!(drawn, (0..len).collect(), "case {case}");
    }
}

/// What was seen is a set of lines, not the furthest one: two pages in one batch draw one frame, so a page is never drawn;
/// at the end confirm is refused until it is. No jump to the end exists (End does nothing here).
#[test]
fn confirm_needs_every_line() {
    let fields: Vec<ReviewField> = (0..40)
        .map(|i| f(&format!("field{i}"), "v", "v", Source::Signed))
        .collect();
    let mut t = T::review(shown("mtxPay", fields, false));
    t.draw();
    // no jump: End, Home, G under either map leave the view where it is
    for map in [Keymap::Basic, Keymap::Vim] {
        assert!(table(map, Mode::Confirm).all(|b| b.action != Action::Last));
    }
    for k in [KeyCode::End, KeyCode::Home, KeyCode::Char('G')] {
        t.press(k);
        t.draw();
        assert_eq!(t.app.review().unwrap().top, 0, "{k:?} moved the view");
    }
    // the gate is closed on open
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "confirmed on open");
    // a page skipped: two in one batch, one frame
    t.wait(10);
    t.input(&[key(KeyCode::PageDown), key(KeyCode::PageDown)]);
    t.draw();
    while !t.prompt() {
        t.wait(10);
        t.press(KeyCode::PageDown);
        t.draw();
    }
    let r = t.app.review().unwrap();
    assert!(!r.all_seen(r.len), "the skipped page counted as seen");
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "confirmed past an unseen page");
    // the control: back over the skipped page, down again: confirmed
    for _ in 0..10 {
        t.wait(10);
        t.press(KeyCode::PageUp);
        t.draw();
    }
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
}

/// A value taller than the view scrolls in sub-pages, each drawn, and can be confirmed at 80 × 24.
#[test]
fn tall_field_scrolls() {
    let tall = "0123456789abcdef".repeat(250);
    let mut t = T::review(shown(
        "mtxPay",
        vec![f("body.ciphertext", &tall, &tall, Source::Signed)],
        false,
    ));
    let mut ranges = vec![];
    t.draw();
    ranges.push(t.app.last.as_ref().unwrap().0.lines.clone());
    while !t.prompt() {
        t.wait(10);
        t.press(KeyCode::PageDown);
        t.draw();
        ranges.push(t.app.last.as_ref().unwrap().0.lines.clone());
    }
    assert!(ranges.len() > 3, "the value fit one view: {ranges:?}");
    for w in ranges.windows(2) {
        assert!(w[1].start <= w[0].end, "a gap between pages: {ranges:?}");
    }
    assert!(t.flat().contains(&tall));
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
}

/// Keys read before the review's first frame are drained: queued pages and a `Ctrl-Y` do nothing; a key after it acts.
#[test]
fn typeahead_drained() {
    let fields: Vec<ReviewField> = (0..40)
        .map(|i| f(&format!("field{i}"), "v", "v", Source::Signed))
        .collect();
    let mut t = T::new();
    let early = t.now();
    t.wait(5);
    t.open(shown("mtxPay", fields, false));
    t.draw();
    // read before the review's first frame (stamped earlier), handled after it
    let c = t.app.input(
        &[
            key(KeyCode::PageDown),
            key(KeyCode::PageDown),
            key(KeyCode::PageDown),
            ctrl_y(),
        ],
        early,
    );
    assert_eq!(c, vec![]);
    t.draw();
    assert_eq!(t.app.review().unwrap().top, 0, "a queued key scrolled");
    // the control: a key read after the frame acts
    t.wait(10);
    t.press(KeyCode::PageDown);
    t.draw();
    assert!(t.app.review().unwrap().top > 0);
}

/// `Ctrl-Y` within 500 ms of the frame that opened the gate is ignored; after it, it confirms.
#[test]
fn settle_interval() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    t.wait(100);
    assert_eq!(
        submits(&t.confirm()),
        0,
        "confirmed 100 ms after the prompt"
    );
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
}

/// Confirm is dead while help, an error line or the too-small message covers the prompt; the control after each.
#[test]
fn covered_prompt_is_dead() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    // help
    t.press(KeyCode::Char('?'));
    t.draw();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "under help");
    t.press(KeyCode::Esc);
    t.draw();
    t.wait(600);
    let c = t.confirm();
    assert_eq!(submits(&c), 1, "the control after help");
    // an error line: the submit refused before the row
    t.app.msg(Msg::Submitted {
        id: "0xprep-mtxPay".into(),
        chain: CHAIN.into(),
        entry: "mtxPay".into(),
        r: Err("WalletLocked"),
    });
    let frame = t.text();
    assert!(
        frame.contains("nothing was signed: WalletLocked"),
        "{frame}"
    );
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "under the error line");
    t.press(KeyCode::Up);
    t.draw();
    t.press(KeyCode::Down);
    t.draw();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1, "the control after the error line");
    t.app.msg(Msg::Submitted {
        id: "0xprep-mtxPay".into(),
        chain: CHAIN.into(),
        entry: "mtxPay".into(),
        r: Err("FeeAboveCap"),
    });
    // the too-small message, then back: everything to read again
    (t.w, t.h) = (79, 24);
    t.press(KeyCode::Down);
    t.draw();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "below 80 x 24");
    (t.w, t.h) = (80, 24);
    t.draw();
    t.wait(600);
    assert_eq!(
        submits(&t.confirm()),
        0,
        "after the resize, before the lines were drawn again"
    );
    for _ in 0..6 {
        t.wait(10);
        t.press(KeyCode::PageUp);
        t.draw();
    }
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1, "the control after the resize");
}

/// A new quote, a new path, or a new prepared value starts what was seen empty.
#[test]
fn new_quote_voids_seen() {
    let fields: Vec<ReviewField> = (0..30)
        .map(|i| f(&format!("field{i}"), "v", "v", Source::Signed))
        .collect();
    let mut t = T::review(shown("mtxPay", fields.clone(), false));
    t.read_to_end();
    // a new path: a new quote, drawn at the same place (the prompt on the frame)
    let c = t.press(KeyCode::Char('p'));
    let serial = quoted(&c);
    t.answer("0xprep-mtxPay", serial);
    t.draw();
    assert!(t.prompt());
    t.wait(600);
    assert_eq!(
        submits(&t.confirm()),
        0,
        "the old quote's lines counted for the new one"
    );
    for _ in 0..6 {
        t.wait(10);
        t.press(KeyCode::PageUp);
        t.draw();
    }
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1, "the control");
    // a new prepared value (after PreparedStale): nothing of it seen
    t.open(shown("mtxPay", fields, false));
    assert!(t.app.review().unwrap().seen.is_empty());
}

/// Events change models, never the focus: an `OpState`, a balance change, seed events and their reads leave the review, its
/// view and what was seen as they were.
#[test]
fn events_never_move_focus() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    let (screen, top, seen) = {
        let r = t.app.review().unwrap();
        (t.app.screen, r.top, r.seen.clone())
    };
    for e in [
        E::OpState {
            op: "0xother".into(),
            state: OpState::InFlight {
                detail: InFlight::Sent,
            },
        },
        E::SeedUnlocked { seed: "s2".into() },
        E::Lagged { missed: 3 },
    ] {
        t.app.event(&e);
        t.app.msg(Msg::Seeds(Ok(vec![])));
        t.draw();
        assert!(
            matches!(t.app.dialog, Some(Dialog::Review { .. })),
            "{e:?} left the review"
        );
        let r = t.app.review().unwrap();
        assert_eq!((t.app.screen, r.top), (screen, top), "{e:?}");
        assert!(r.seen.is_superset(&seen), "{e:?}");
    }
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
}

/// Each token the operation touches: its address whole and its standing (`unlisted`, or listed with its symbol) as `derived`
/// rows, as the SDK lists them.
#[test]
fn token_standing_on_review() {
    let mut fields = transfer_fields();
    fields.push(f("token", TOKEN, "listed pqUSD", Source::Derived));
    let mut t = T::review(shown("mtxExecuteTransfer", fields, false));
    t.read_to_end();
    let doc: Vec<String> = t.doc.values().cloned().collect();
    for (addr, standing) in [(UNLISTED, "unlisted"), (TOKEN, "listed pqUSD")] {
        let at = doc
            .iter()
            .enumerate()
            .position(|(i, l)| {
                squash(l) == "derivedtoken" && doc.get(i + 1).is_some_and(|n| n.contains(standing))
            })
            .unwrap_or_else(|| panic!("no derived token row {standing}: {doc:?}"));
        assert!(squash(&doc[at + 2..at + 4].join("")).contains(&format!("assigned:{addr}")));
    }
}

/// A signed string with U+202E is drawn as `\u{202E}`, its row marked; a plain row is not.
#[test]
fn hidden_characters_escaped() {
    let evil = "invoice\u{202E}24 eciovni";
    let mut fields = pay_fields();
    fields.push(f("body.note", evil, evil, Source::Signed));
    let mut t = T::review(shown("mtxPay", fields, false));
    t.read_to_end();
    let doc: Vec<String> = t.doc.values().cloned().collect();
    let at = doc
        .iter()
        .position(|l| l.contains("invoice\\u{202E}24 eciovni"))
        .unwrap_or_else(|| panic!("the escape not drawn: {doc:?}"));
    assert!(
        doc[at - 1].contains("contains hidden characters"),
        "{doc:?}"
    );
    assert_eq!(
        doc.iter()
            .filter(|l| l.contains("contains hidden characters"))
            .count(),
        1,
        "a plain row marked"
    );
    assert!(!doc.iter().any(|l| l.contains('\u{202E}')));
}

/// No value is unrenderable: zero-width, combining, control, wide and bidi characters and a long value draw as escapes on
/// lines that fit 80 columns, every line reached by paging.
#[test]
fn unrenderable_never() {
    let odd = "a\u{200B}b\u{0301}c\u{1b}[31md\u{4E2D}e\u{061C}f\u{0}g";
    let long = "x".repeat(5000);
    let fields = vec![
        f("zero-width", odd, odd, Source::Request),
        f("long", &long, &long, Source::Signed),
        f(odd, "1", "1", Source::Derived),
    ];
    let mut t = T::review(shown("mtxPay", fields, false));
    t.read_to_end();
    let len = t.app.review().unwrap().len;
    assert_eq!(t.doc.len(), len, "lines never drawn");
    let flat = t.flat();
    for esc in [
        "\\u{200B}",
        "\\u{0301}",
        "\\u{001B}",
        "\\u{4E2D}",
        "\\u{061C}",
        "\\u{0000}",
    ] {
        assert!(flat.contains(esc), "{esc} not drawn");
    }
    assert!(flat.contains(&long));
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
}

/// A prepared value whose `opaque()` is true (the TUI never makes one: the hook's fixed value) keeps confirm dead and says
/// why; the same value not opaque confirms.
#[test]
fn opaque_blocks_confirm() {
    for opaque in [true, false] {
        let mut t = T::review(shown("mtxPay", pay_fields(), opaque));
        t.draw();
        for _ in 0..10 {
            t.wait(10);
            t.press(KeyCode::PageDown);
            t.draw();
        }
        t.wait(600);
        assert_eq!(
            submits(&t.confirm()),
            usize::from(!opaque),
            "opaque {opaque}"
        );
        if opaque {
            assert!(t.flat().contains(&squash(ui_review::OPAQUE)));
        }
    }
}

/// The quote whole: path, payer, gas limit, max fee per gas, max priority fee, max cost, the caps in force, the fee to the
/// relayer, the gateways by index and label, the fan-out.
#[test]
fn quote_shown_whole() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    let doc: Vec<String> = t.doc.values().map(|l| l.trim_end().to_string()).collect();
    let row = |k: &str| {
        let key = format!("{k:<22}");
        doc.iter()
            .find(|l| l.starts_with(&key))
            .map(|l| l[key.len()..].trim().to_string())
            .unwrap_or_else(|| panic!("no {k}: {doc:?}"))
    };
    let q = quote();
    let l = limits();
    assert_eq!(row("path"), "self-relay");
    assert_eq!(row("payer"), PAYER);
    assert_eq!(row("gas limit"), "123457");
    assert_eq!(row("max fee per gas"), format!("{} wei", q.max_fee_per_gas));
    assert_eq!(
        row("max priority fee"),
        format!("{} wei", q.max_priority_fee_per_gas)
    );
    assert_eq!(row("max cost"), format!("{} wei", q.max_cost));
    assert_eq!(
        row("cap: fee per gas"),
        format!("{} wei", l.max_fee_per_gas)
    );
    assert_eq!(row("cap: gas"), l.max_gas.to_string());
    assert_eq!(row("cap: cost"), format!("{} wei", l.max_cost));
    assert_eq!(row("fee to relayer"), "0");
    assert_eq!(row("gateways"), "#0 gw-alpha, #1 gw-beta");
    assert_eq!(row("fan-out"), "2 of the profile's 2");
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

fn row(id: &str, shape: &str, id_text: &str) -> AccountInfo {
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

/// The accounts screen with the UA row selected; `s` or `p` opens its form.
fn accounts() -> T {
    let mut t = T::new();
    t.app.accounts.chains = vec![Chain {
        key: CHAIN.into(),
        index: false,
    }];
    t.app.accounts.chain = Some(CHAIN.into());
    t.app.msg(Msg::Seeds(Ok(vec![seed("s1")])));
    t.press(KeyCode::Tab);
    t.app.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        r: Ok(vec![row("a1", "ua", UA), row("a2", "native", PAYER)]),
    });
    t.draw();
    t
}

/// A form's fields typed in order (Tab between them), one key per batch.
fn fill(t: &mut T, values: &[&str]) {
    for (i, v) in values.iter().enumerate() {
        for c in v.chars() {
            t.press(KeyCode::Char(c));
        }
        if i + 1 < values.len() {
            t.press(KeyCode::Tab);
        }
    }
}

/// token, to, value, pay number, save, note, valid until, fee mode, fee, relayer, fee recipient, path (empty: auto), payer
const PAY: [&str; 13] = [
    TOKEN,
    TO,
    "2500000000000000000",
    PAYNO_UUID,
    "yes",
    "invoice 42",
    "4102444800",
    "1",
    "0",
    RELAYER,
    "",
    "",
    "",
];

/// A fee of 0 is a fee: sent as typed, drawn as 0; an empty fee is refused, never filled.
#[test]
fn fee_zero_kept() {
    let mut t = accounts();
    t.press(KeyCode::Char('p'));
    t.draw();
    fill(&mut t, &PAY);
    let c = t.press(KeyCode::Enter);
    let Some(Cmd::WalletPreparePay { seed, req }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!(seed, "s1");
    assert_eq!(req.envelope.fee, "0");
    assert_eq!(req.meta.pay_no.as_deref(), Some(PAYNO_UUID));
    assert!(req.meta.save);
    // an empty fee: the form says so, nothing sent
    let mut t = accounts();
    t.press(KeyCode::Char('p'));
    let mut empty = PAY;
    empty[8] = "";
    fill(&mut t, &empty);
    assert_eq!(t.press(KeyCode::Enter), vec![]);
    assert!(t.text().contains("every field is needed"));
    // the transfer on ids: the same
    let mut t = accounts();
    t.press(KeyCode::Char('s'));
    fill(
        &mut t,
        &[
            TOKEN,
            TO,
            "1",
            "7",
            "4102444800",
            "0",
            "0",
            "",
            "",
            "gateway",
            "",
        ],
    );
    let c = t.press(KeyCode::Enter);
    let Some(Cmd::WalletPrepareTransfer { req, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!((req.envelope.fee.as_str(), req.batch.as_str()), ("0", "7"));
    // and drawn as 0 on the review
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    let doc: Vec<&String> = t.doc.values().collect();
    let at = doc.iter().position(|l| squash(l) == "signedfee").unwrap();
    assert_eq!(doc[at + 1].trim(), "0");
}

/// The form's request to its prepared value, then `PreparedStale` (on the quote or on submit): back to the form with every
/// field kept and the note; Enter prepares again.
#[test]
fn stale_returns_to_form() {
    for on_submit in [false, true] {
        let mut t = accounts();
        t.press(KeyCode::Char('p'));
        fill(&mut t, &PAY);
        assert_eq!(t.press(KeyCode::Enter).len(), 1);
        let c = t.app.msg(Msg::Prepared {
            seed: "s1".into(),
            r: Ok(shown("mtxPay", pay_fields(), false)),
        });
        let serial = quoted(&c);
        if on_submit {
            t.answer("0xprep-mtxPay", serial);
            t.read_to_end();
            t.wait(600);
            assert_eq!(submits(&t.confirm()), 1);
            t.app.msg(Msg::Submitted {
                id: "0xprep-mtxPay".into(),
                chain: CHAIN.into(),
                entry: "mtxPay".into(),
                r: Err("PreparedStale"),
            });
        } else {
            t.app.msg(Msg::Quoted {
                id: "0xprep-mtxPay".into(),
                serial,
                r: Err("PreparedStale"),
            });
        }
        let Some(Dialog::Form(f)) = &t.app.dialog else {
            panic!("not back on the form: {:?}", t.app.dialog)
        };
        let kept: Vec<&str> = f.fields.iter().map(|x| x.text_value()).collect();
        assert_eq!(kept, PAY.to_vec(), "on_submit {on_submit}");
        assert_eq!(f.note, Some(STALE));
        assert!(t.text().contains("PreparedStale"));
        assert!(matches!(
            t.press(KeyCode::Enter).first(),
            Some(Cmd::WalletPreparePay { .. })
        ));
    }
}

/// One submission per confirm: a second `Ctrl-Y` (in the same batch or later) while it runs does nothing, and every other
/// key too.
#[test]
fn one_submit_per_confirm() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    t.wait(600);
    let c = t.input(&[ctrl_y(), ctrl_y()]);
    assert_eq!(submits(&c), 1);
    let Some(Cmd::OpSubmit { id, quote: q }) = c.first() else {
        panic!()
    };
    // the objects shown, nothing rebuilt
    assert_eq!((id.as_str(), q.as_ref()), ("0xprep-mtxPay", &quote()));
    for _ in 0..3 {
        t.draw();
        t.wait(1200);
        assert_eq!(submits(&t.confirm()), 0);
        assert_eq!(t.press(KeyCode::Char('p')), vec![]);
        assert_eq!(t.press(KeyCode::Esc), vec![]);
    }
    assert!(matches!(t.app.dialog, Some(Dialog::Review { .. })));
}

/// An error before the row: back to the review, which says "nothing was signed"; no activity row.
#[test]
fn nothing_signed_says_so() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
    for code in ["WalletLocked", "FeeAboveCap", "StoreConflict"] {
        t.app.msg(Msg::Submitted {
            id: "0xprep-mtxPay".into(),
            chain: CHAIN.into(),
            entry: "mtxPay".into(),
            r: Err(code),
        });
        let frame = t.text();
        assert!(
            frame.contains(&format!("nothing was signed: {code}")),
            "{frame}"
        );
        assert!(matches!(t.app.dialog, Some(Dialog::Review { .. })));
        assert!(t.app.activity.rows.is_empty());
        t.press(KeyCode::Up);
        t.draw();
        t.press(KeyCode::Down);
        t.draw();
        t.wait(600);
        assert_eq!(
            submits(&t.confirm()),
            1,
            "{code}: the review takes keys again"
        );
    }
}

/// `submit` returned the id: the result is an activity row in flight, whatever the send did (every gateway down), never an
/// error dialog.
#[test]
fn send_failure_is_a_row() {
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
    t.app.msg(Msg::Submitted {
        id: "0xprep-mtxPay".into(),
        chain: CHAIN.into(),
        entry: "mtxPay".into(),
        r: Ok("0xop1".into()),
    });
    assert!(t.app.dialog.is_none());
    assert_eq!(t.app.screen, Screen::Activity);
    let frame = t.text();
    assert!(frame.contains("in flight: signed  mtxPay"), "{frame}");
    assert!(frame.contains("op 0xop1"), "{frame}");
    // the fake gateway down: every gateway gave it up; still a row in flight, no error
    t.app.event(&E::OpState {
        op: "0xop1".into(),
        state: OpState::InFlight {
            detail: InFlight::GivenUpByEveryNode,
        },
    });
    let frame = t.text();
    assert!(
        frame.contains("in flight: given up by every gateway"),
        "{frame}"
    );
    assert!(t.app.dialog.is_none());
    assert_eq!(t.app.screen, Screen::Activity);
    for bad in [
        "GivenUpByEveryNode",
        "failed",
        "error",
        "nothing was signed",
    ] {
        assert!(!frame.contains(bad), "{bad}: {frame}");
    }
    assert_eq!(t.app.activity.rows.len(), 1);
    // a result for a review already left (the seed locked meanwhile) still gives its row
    t.app.msg(Msg::Submitted {
        id: "0xprep-gone".into(),
        chain: CHAIN.into(),
        entry: "mtxExecuteTransfer".into(),
        r: Ok("0xop2".into()),
    });
    assert_eq!(t.app.activity.rows.len(), 2);
}

/// The goldens: the pay review's first and last views (80 × 24, 120 × 40, monochrome ASCII), the pay form, the activity row.
#[test]
fn review_goldens() {
    let mut errs = vec![];
    let mut check = |name: &str, buf: &Buffer| {
        if let Err(e) = golden::check(name, &golden::frame(buf)) {
            errs.push(e);
        }
    };
    for (look, tag) in [
        (LOOK, ""),
        (
            Look {
                colour: false,
                ascii: true,
            },
            "-mono-ascii",
        ),
    ] {
        let sizes: &[(u16, u16)] = if tag.is_empty() {
            &[(80, 24), (120, 40)]
        } else {
            &[(80, 24)]
        };
        for (w, h) in sizes {
            let mut t = T::review(shown("mtxPay", pay_fields(), false));
            t.app.look = look;
            (t.w, t.h) = (*w, *h);
            let top = t.draw();
            check(&format!("review-pay-top-{w}x{h}{tag}"), &top);
            t.read_to_end();
            let end = t.draw();
            check(&format!("review-pay-end-{w}x{h}{tag}"), &end);
        }
    }
    let mut t = accounts();
    t.press(KeyCode::Char('p'));
    fill(&mut t, &PAY);
    let form = t.draw();
    check("send-pay-form-80x24", &form);
    let mut t = T::review(shown("mtxPay", pay_fields(), false));
    t.read_to_end();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1);
    t.app.msg(Msg::Submitted {
        id: "0xprep-mtxPay".into(),
        chain: CHAIN.into(),
        entry: "mtxPay".into(),
        r: Ok("0xop1".into()),
    });
    let rows = t.draw();
    check("activity-row-80x24", &rows);
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}
