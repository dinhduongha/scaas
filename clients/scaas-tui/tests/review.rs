// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The review, its confirm gate, the quote, the send and pay forms and the two outcomes (plan T5, first half; spec §5.5, §6,
//! §14; CLI-TUI-0002, CLI-TUI-0003, CLI-TUI-0005, CLI-TUI-0008, CLI-TUI-0009, CLI-TUI-0012). The App is driven headless with fixed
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
        max_gas: Some(7_000_003),
        max_regular_gas: Some(6_000_011),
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
        for _ in 0..1000 {
            if self.prompt() {
                return;
            }
            self.wait(10);
            self.press(KeyCode::PageDown);
            self.draw();
        }
        panic!("no prompt in 1000 pages: {}", self.text());
    }

    /// Frames down the document by pages to its last line, prompt or not.
    fn read_doc(&mut self) {
        for _ in 0..20 {
            self.draw();
            self.wait(10);
            self.press(KeyCode::PageDown);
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

/// The rows no form offers, each with the plan that will offer it or why none does. Named one by one: a row the SDK gains is
/// red here until it is assigned.
const NOT_OFFERED: [(&str, &str); 37] = [
    // plan T8's own: decisions §42, controller call of plan T8
    ("WrapShield", T8),
    ("UAZetherTransfer", T8),
    ("UAZetherTransferCompact", T8),
    ("UAZetherUnshieldUnwrap", T8),
    ("UARollOverSigned", T8),
    ("UASetRollOverMode", T8),
    ("UARollOverBatch", T8),
    ("ZetherRollOver", T8),
    ("ZetherSetRollOverMode", T8),
    ("UAPrepareAcc", T8),
    ("UAPqzTransferSingleCompact", T8),
    ("UAPqzTransfer", T8),
    ("UAPqzTransferCompact", T8),
    ("UAPqzUnshieldUnwrap", T8),
    ("PqzRollOver", T8),
    // the taxed payment's client plan (2026-12-28), Parts Z and P
    ("UAZetherPayWithTax", TAXED),
    ("UAPqzPayWithTax", TAXED),
    // the payments with a second auditor (SAU-0030)
    ("UAZetherTransferSecondAuditor", SECOND),
    ("UAZetherPayWithTaxSecondAuditor", SECOND),
    ("UAPqzTransferSecondAuditor", SECOND),
    ("UAPqzPayWithTaxSecondAuditor", SECOND),
    // the pools' L7 plans (2026-12-09)
    ("ZetherPoolDepositPublic", ZETHER_POOL),
    ("ZetherPoolDepositHidden", ZETHER_POOL),
    ("ZetherPoolRagequit", ZETHER_POOL),
    ("UAPqzPoolDepositHidden", PQZ_POOL),
    ("ZetherPoolAspRoot", OPERATOR),
    ("UAPqzPoolExclude", OPERATOR),
    ("UAZetherPoolExclude", OPERATOR),
    // the context the pool's taxed withdraw is proven over, which nobody signs (the SDK's `surface::EXCLUDED`)
    ("ZetherPoolPayWithTaxCtx", ZETHER_POOL),
    // a debit's authorization, signed with the debit it is attached to (the SDK's `surface::EXCLUDED`)
    ("PqzAuth", PART),
    ("PqzTaxAuth", PART),
    ("PqzSecondAuditorAuth", PART),
    ("PqzTaxSecondAuditorAuth", PART),
    // an auditor's own statements (CLI-TUI-0002, plan T10 (d))
    ("AuditorConsent", CONSENT),
    ("AuditorListConsent", CONSENT),
    // the router's rows the SDK prepares by no call of its admin module (its `surface::PLANNED`)
    ("UAEnrolAuditorUA", ROUTER),
    ("UASetRoleHolderLevel", ROUTER),
];
const T8: &str = "T8: wrap-shield, multi and compact transfers, unwrap legs, the owner's statements, the prepare";
const TAXED: &str = "the taxed payment's client plan";
const SECOND: &str = "not offered: no form takes a second auditor yet";
const ZETHER_POOL: &str = "the Zether pool's L7 plan";
const PQZ_POOL: &str = "the PQZ pool's L7 plan";
const OPERATOR: &str =
    "not offered: the issuer's and the ASP's calls are on no screen (the pools' L7 plans)";
const PART: &str = "not offered: no operation of its own, a part of a confidential debit";
const CONSENT: &str = "not offered: signed at once, with no prepared value to review";
const ROUTER: &str = "not offered: the SDK has no entry point for it yet";

/// The SDK's entry list (`scaas-ua` `entry_rows`, what `Op::prepare` builds) against what the TUI offers, both ways. Offered:
/// plan T5's `mtxPay`, the transfer on ids `mtxExecuteTransfer` (the SDK's `prepare_transfer`, `Draft::ids`: no row of its
/// own, signed as the `UAMetaTransfer` struct) and the lane's cancel `UACancelNonce`; plan T7's mandate wallet and
/// `SmartKeyAccount` rows (its `CancelNonce` too) and the eleven token rows the controller gave it (ruling after T5a), each an
/// `ops::Op` whose `row` is listed; plan T8's confidential rows; plan T9's DEX rows (the cancel of one order, the wrap order
/// and its cancel). Every other row is named by the plan task that offers it or why it is not offered: T8 (the confidential
/// rows it does not offer), T9 (the nonce invalidations: the SDK's `cancel_all` signs them with no review), T10 (admin, the
/// router), or `NOT_OFFERED`'s plan and reason. No row is left unassigned, and no row named there is offered or gone from the
/// SDK. The pools' entries no signature carries (`unsigned_rows`) are the pools' plans' and the taxed payment's too.
#[test]
fn review_complete_both_ways() {
    use scaas_tui::vm::ops::Op;
    use scaas_ua::wallet::entries::entry_rows;
    let rows = entry_rows();
    // the TUI's offers are the SDK's: a row, or the transfer on ids over the struct of a row
    for (name, entry) in OFFERED {
        let row = rows.iter().any(|r| r.name == name && r.entry == entry);
        let ids = entry == "mtxExecuteTransfer" && rows.iter().any(|r| r.name == name);
        assert!(row || ids, "{name} {entry} is not an SDK entry");
    }
    // plan T7's forms are the rows listed, and each listed row past T5's is a form's
    let t7: Vec<(&str, &str)> = Op::ALL.iter().filter_map(|o| o.row()).collect();
    for r in &t7 {
        assert!(OFFERED.contains(r), "{r:?} offered by a form, not listed");
    }
    for r in OFFERED.iter().skip(3) {
        assert!(t7.contains(r), "{r:?} listed, no form offers it");
    }
    // plan T8: the confidential families' shield, transfer, unshield and roll over, each an SDK row
    #[cfg(any(feature = "zether", feature = "pqz"))]
    let t8 = scaas_tui::vm::confidential::offered_rows();
    #[cfg(not(any(feature = "zether", feature = "pqz")))]
    let t8: Vec<(&str, &str)> = vec![];
    // plan T9: the DEX's operations, each an SDK row
    #[cfg(feature = "dex")]
    let t9 = scaas_tui::vm::dex::offered_rows();
    #[cfg(not(feature = "dex"))]
    let t9: Vec<(&str, &str)> = vec![];
    for (name, entry) in t8.iter().chain(&t9) {
        assert!(
            rows.iter().any(|r| r.name == *name && r.entry == *entry),
            "{name} {entry} is not an SDK entry"
        );
    }
    let later = |r: &scaas_ua::wallet::entries::EntryRow| -> Option<&'static str> {
        #[cfg(not(any(feature = "zether", feature = "pqz")))]
        let conf = ["zether", "pqz"].iter().any(|k| r.kinds.contains(k));
        if let Some((_, why)) = NOT_OFFERED.iter().find(|(n, _)| *n == r.name) {
            return Some(why);
        }
        Some(match r.name {
            // the SDK's `cancel_all` signs with no review: not offered (decisions §42, controller call of plan T9)
            "UAInvalidateNonces" | "InvalidateNonces" => "T9",
            // a build without `dex` offers no DEX row
            #[cfg(not(feature = "dex"))]
            "UAWrapOrder" | "CancelUAOrder" | "CancelUAWrapOrder" | "CancelDexOrder" => "T9",
            // a build without a family offers none of its rows
            #[cfg(not(any(feature = "zether", feature = "pqz")))]
            _ if conf => "T8",
            #[cfg(all(feature = "pqz", not(feature = "zether")))]
            n if n.starts_with("UAZether") || n == "UARollOver" => "T8",
            #[cfg(all(feature = "zether", not(feature = "pqz")))]
            n if n.starts_with("UAPqz") => "T8",
            #[cfg(not(feature = "admin"))]
            _ if r.kinds.contains(&"gov_router") => "T10",
            _ => return None,
        })
    };
    // plan T10: the router's entries, named by struct (feature `admin`)
    #[cfg(feature = "admin")]
    let t10 = scaas_tui::vm::admin::offered_names();
    #[cfg(not(feature = "admin"))]
    let t10: Vec<&str> = vec![];
    // every SDK row is offered or named by its task
    let mut unnamed = vec![];
    for r in &rows {
        let admin = r.kinds.contains(&"gov_router") && t10.contains(&r.name);
        let offered = admin
            || OFFERED
                .iter()
                .chain(&t8)
                .chain(&t9)
                .any(|(n, e)| *n == r.name && *e == r.entry);
        if !offered && later(r).is_none() {
            unnamed.push((r.name, r.entry, r.kinds));
        }
    }
    assert!(unnamed.is_empty(), "neither offered nor named: {unnamed:?}");
    for (n, why) in NOT_OFFERED {
        assert!(rows.iter().any(|r| r.name == n), "{n} ({why}): no SDK row");
        let offered = OFFERED.iter().chain(&t8).chain(&t9).any(|(x, _)| *x == n);
        assert!(!offered && !t10.contains(&n), "{n} ({why}): offered");
    }
    for r in scaas_ua::wallet::entries::unsigned_rows() {
        let pool = r.name.starts_with("ZetherPool") || r.name.starts_with("PqzPool");
        assert!(pool, "{} {}: neither offered nor named", r.name, r.entry);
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
        // the document the app draws: its gateways' labels (a missing label's text is longer and may wrap)
        let gws = t.app.gateways.get(CHAIN).cloned().unwrap_or_default();
        let (lines, _) = ui_review::doc(&r, &limits(), &gws, LOOK, width);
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
    for _ in 0..1000 {
        if t.prompt() {
            break;
        }
        t.wait(10);
        t.press(KeyCode::PageDown);
        t.draw();
    }
    assert!(t.prompt(), "no prompt in 1000 pages");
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
        assert!(ranges.len() < 1000, "no prompt in 1000 pages");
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
    assert_eq!(row("regular gas"), "100000");
    assert_eq!(row("cap: gas"), "7000003");
    assert_eq!(row("cap: regular gas"), "6000011");
    assert_eq!(row("cap: cost"), format!("{} wei", l.max_cost));
    assert_eq!(row("fee to relayer"), "0");
    assert_eq!(row("gateways"), "#0 gw-alpha, #1 gw-beta");
    assert_eq!(row("fan-out"), "2 of the chain profile's 2");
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
    let Some(Cmd::WalletPreparePay { seed, req, .. }) = c.first() else {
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
    assert!(t.text().contains("a needed field is empty"));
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

// ---- plan T7: the account operations (spec §5.4, §5.5; CLI-TUI-0002, CLI-TUI-0003, CLI-TUI-0008 (8), CLI-TUI-0013) ----

use scaas_sdk::account::{StepGas, UnsignedWrite};
use scaas_tui::vm::ops::{self, Op};
use scaas_tui::vm::registration::{self, Registration};
use scaas_tui::vm::seeds::Form;
use scaas_tui::vm::send::{set, Req};

fn account(id: &str, shape: &str, id_text: &str) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: "s1".into(),
        name: id.into(),
        shape: shape.into(),
        kind: (shape == "ua").then_some(0x0101),
        account: (shape == "ua").then_some(0),
        index: Some(0),
        network: (shape == "native").then(|| "evm".to_string()),
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

/// A UA row, the seed's native EVM row (the payer), a key row.
fn rows() -> Vec<AccountInfo> {
    vec![
        account("ua-row", "ua", UA),
        account("evm-row", "native", PAYER),
        account("key-row", "key", UA),
    ]
}

fn evm_key() -> KeyRef {
    KeyRef::Native {
        seed: "s1".into(),
        network: "evm".into(),
        index: 0,
    }
}

/// `op`'s form on the first row that offers it.
fn op_form(op: Op) -> Form {
    let all = rows();
    let row = all.iter().find(|r| op.offered_for(r)).unwrap();
    ops::form(op, row, CHAIN, &all).unwrap()
}

fn names(f: &Form) -> Vec<&'static str> {
    f.fields.iter().map(|x| x.name).collect()
}

/// The form in the App's dialog, submitted by Enter on its last field: the command it gave.
fn submit_form(t: &mut T, mut f: Form) -> Vec<Cmd> {
    f.focus = f.fields.len() - 1;
    t.app.dialog = Some(Dialog::Form(f));
    t.press(KeyCode::Enter)
}

fn submitted(c: &[Cmd]) -> Vec<String> {
    c.iter()
        .filter_map(|c| match c {
            Cmd::OpSubmit { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect()
}

fn quoted_id(c: &[Cmd]) -> (String, u64) {
    c.iter()
        .find_map(|c| match c {
            Cmd::OpQuote { id, serial, .. } => Some((id.clone(), *serial)),
            _ => None,
        })
        .expect("an op quote")
}

/// The document read from its top again (after something voided what was seen), then to the prompt.
fn reread(t: &mut T) {
    t.doc.clear();
    for _ in 0..20 {
        t.press(KeyCode::PageUp);
        t.draw();
    }
    t.read_to_end();
}

/// A write as the SDK's `review_register` shows it: unsigned, its gas and its cost.
fn unsigned(entry: &str, extra: (&str, &str), signatures: u32) -> UnsignedWrite {
    UnsignedWrite {
        entry: entry.into(),
        review: vec![
            f("ua", UA, UA, Source::Signed),
            f(extra.0, extra.1, extra.1, Source::Signed),
        ],
        gas: StepGas {
            entry: entry.into(),
            gas: Some(9_100_007 + u64::from(signatures)),
            regular_gas: Some(8_000_009),
        },
        max_cost: "273000210153".into(),
        signatures,
    }
}

/// The same write signed, as `prepare_register` gives it back.
fn signed_write(id: &str, entry: &str, extra: (&str, &str)) -> Shown {
    Shown {
        id: id.into(),
        chain: CHAIN.into(),
        entry: entry.into(),
        fields: vec![
            f("ua", UA, UA, Source::Signed),
            f(extra.0, extra.1, extra.1, Source::Signed),
        ],
        signer: evm_key(),
        expires_at: u64::MAX,
        opaque: false,
    }
}

/// The reviewed value's own id.
const WHOLE: &str = "registration-1";

/// The registration form submitted and `writes` (none signed) answered: the App, and the commands the answer gave.
fn registration(writes: Vec<UnsignedWrite>, left_out: Vec<u8>) -> (T, Vec<Cmd>) {
    let mut t = T::new();
    let mut form = op_form(Op::Register);
    assert_eq!(names(&form), ["pqz key", "kem", "payer"]);
    set(&mut form, "pqz key", "yes");
    set(&mut form, "kem", "no");
    set(&mut form, "payer", PAYER);
    let c = submit_form(&mut t, form);
    let Some(Cmd::Prepare { req, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!(req.cli(), "account review-register");
    let Req::Register(r) = &**req else {
        panic!("{req:?}")
    };
    assert!(r.attrs.pqz_key && !r.attrs.kem);
    // each pool's payment KEM key is asked for where this build can sign for the pool, never one it cannot
    assert_eq!(
        (
            r.attrs.payment_kem.zether_pool,
            r.attrs.payment_kem.pqz_pool
        ),
        (cfg!(feature = "zether-anon"), cfg!(feature = "pqz"))
    );
    assert_eq!(r.payer, evm_key());
    let whole = Shown {
        id: WHOLE.into(),
        chain: CHAIN.into(),
        entry: registration::ENTRY.into(),
        fields: vec![f("ua", UA, UA, Source::Derived)],
        signer: r.key.clone(),
        expires_at: u64::MAX,
        opaque: false,
    };
    let c = t.app.msg(Msg::Registration {
        seed: "s1".into(),
        r: Ok(Box::new(Registration::new(whole, writes, left_out))),
    });
    (t, c)
}

fn signs(c: &[Cmd]) -> Vec<String> {
    c.iter()
        .filter_map(|c| match c {
            Cmd::RegisterSign { id } => Some(id.clone()),
            _ => None,
        })
        .collect()
}

/// The split registration: `register` with the PoP and two payment KEM records, then the PQZ key's proof.
fn split() -> Vec<UnsignedWrite> {
    vec![
        unsigned("register", ("pop", "0xab01"), 3),
        unsigned("storePqzPop", ("pqzPop", "0xcd02"), 0),
    ]
}

/// The whole review read to its end and confirmed: the one command it gave.
fn sign_whole(t: &mut T) {
    t.read_to_end();
    t.wait(600);
    let c = t.confirm();
    assert_eq!((signs(&c), c.len()), (vec![WHOLE.to_string()], 1), "{c:?}");
}

/// The split registration signed: its first write's review, that write's quote answered.
fn split_signed() -> T {
    let (mut t, _) = registration(split(), vec![]);
    sign_whole(&mut t);
    let c = t.app.msg(Msg::RegisterSigned {
        id: WHOLE.into(),
        r: Ok(vec![
            signed_write("w-register", "register", ("pop", "0xab01")),
            signed_write("w-store", "storePqzPop", ("pqzPop", "0xcd02")),
        ]),
    });
    let (id, serial) = quoted_id(&c);
    assert_eq!(id, "w-register");
    t.answer(&id, serial);
    t.draw(); // a key before a review's first frame is drained
    t.doc.clear();
    t
}

/// Its first write confirmed and its row written: the second write's review.
fn split_first_sent() -> (T, Vec<Cmd>) {
    let mut t = split_signed();
    t.read_to_end();
    t.wait(600);
    assert_eq!(submitted(&t.confirm()), ["w-register"]);
    let c = t.app.msg(Msg::Submitted {
        id: "w-register".into(),
        chain: CHAIN.into(),
        entry: "register".into(),
        r: Ok("op-1".into()),
    });
    t.draw();
    t.doc.clear();
    (t, c)
}

fn op_state(op: &str, state: OpState) -> E {
    E::OpState {
        op: op.into(),
        state,
    }
}

fn landed() -> OpState {
    OpState::Landed {
        block: 7,
        hash: format!("0x{}", "ab".repeat(32)),
    }
}

/// CLI-TUI-0009's Change of 2026-12-13, first half: every write is on one review with its fields, gas, cost and signatures
/// before anything is signed; a confirm before every line was drawn signs nothing; the confirm signs exactly the reviewed
/// value and sends nothing. Each write then has its own review and confirm, and the second's quote is asked only once the
/// first landed.
#[test]
fn registration_reviewed_then_signed() {
    let (mut t, c) = registration(split(), vec![2]);
    assert!(c.is_empty(), "a quote or a signature asked at once: {c:?}");
    t.draw();
    t.wait(600);
    assert!(t.confirm().is_empty(), "signed unread");
    t.read_to_end();
    let flat = t.flat();
    for s in [
        "Write1of2:register",
        "0xab01",
        "gaslimit9100010",
        "regulargas8000009",
        "maxcost273000210153wei",
        "signatures3",
        "Write2of2:storePqzPop",
        "0xcd02",
        "gaslimit9100007",
        "signatures0",
        "paymentKEMfamily2(thePQZpool):notlisted",
        "signthisregistration",
        "nothingsigned",
    ] {
        assert!(flat.contains(s), "{s}: {flat}");
    }
    t.wait(600);
    let c = t.confirm();
    assert_eq!((signs(&c), c.len()), (vec![WHOLE.to_string()], 1), "{c:?}");
    // a second press while it signs does nothing, and nothing leaves the review
    t.wait(600);
    assert!(t.confirm().is_empty());
    assert!(t.press(KeyCode::Esc).is_empty() && t.app.review().is_some());

    let (mut t, c) = split_first_sent();
    assert!(
        c.is_empty(),
        "quoted before the write before it landed: {c:?}"
    );
    assert!(t.app.activity.get("op-1").is_some());
    t.read_doc();
    let flat = t.flat();
    assert!(
        flat.contains("Write2of2:storePqzPop") && flat.contains("0xcd02"),
        "{flat}"
    );
    assert!(flat.contains(&squash(ui_review::WAITS)), "{flat}");
    assert!(!flat.contains("nothingsigned"), "{flat}");
    t.wait(600);
    assert!(t.confirm().is_empty(), "sent without a quote");
    assert!(t.press(KeyCode::Char('p')).is_empty(), "p asked the quote");
    let c = t.app.event(&op_state(
        "op-1",
        OpState::InFlight {
            detail: InFlight::Sent,
        },
    ));
    assert!(c.is_empty(), "{c:?}");
    let c = t.app.event(&op_state("op-1", landed()));
    let (id, serial) = quoted_id(&c);
    assert_eq!(id, "w-store");
    t.answer(&id, serial);
    t.draw();
    t.wait(600);
    assert!(submitted(&t.confirm()).is_empty(), "write 2 sent unread");
    reread(&mut t);
    t.wait(600);
    assert_eq!(submitted(&t.confirm()), ["w-store"]);
    t.app.msg(Msg::Submitted {
        id: "w-store".into(),
        chain: CHAIN.into(),
        entry: "storePqzPop".into(),
        r: Ok("op-2".into()),
    });
    assert!(t.app.review().is_none());
    assert_eq!(t.app.screen, Screen::Activity);
    assert_eq!(t.app.activity.rows.len(), 2);
}

/// CLI-TUI-0009's Change of 2026-12-13, the third outcome: a stop after the signatures and before a write's row says what was
/// signed, what was sent and what was signed and not sent, never "nothing was signed"; no key confirms there.
#[test]
fn registration_third_outcome() {
    let ended = |t: &mut T, c: Vec<Cmd>, why: &str, first: &str| {
        assert!(c.is_empty(), "{why}: {c:?}");
        t.doc.clear();
        t.read_doc();
        let flat = t.flat();
        for s in [
            "Theregistrationstoppedhere.",
            why,
            "thePoPsigned",
            "paymentKEMrecords2signed",
            first,
        ] {
            assert!(flat.contains(s), "{why}: {s}: {flat}");
        }
        assert!(!flat.contains("nothingwassigned"), "{why}: {flat}");
        assert!(!flat.contains("Ctrl-Y"), "{why}: {flat}");
        t.wait(600);
        assert!(t.confirm().is_empty(), "{why}: confirmed");
        assert!(t.press(KeyCode::Char('p')).is_empty(), "{why}: quoted");
        t.press(KeyCode::Esc);
        assert!(matches!(t.app.dialog, Some(Dialog::Form(_))), "{why}");
    };
    let dropped = "Write1of2:registersignedonthisdevice,notsent";
    let sent = "Write1of2:registersent:operationop-1,intheactivitylist";
    // gone back before the first write; its quote refused; its submit refused
    let mut t = split_signed();
    let c = t.press(KeyCode::Esc);
    ended(&mut t, c, "whyyouwentback", dropped);
    let mut t = split_signed();
    let (_, serial) = quoted_id(&t.press(KeyCode::Char('p')));
    let c = t.app.msg(Msg::Quoted {
        id: "w-register".into(),
        serial,
        r: Err("GasAboveTxCap"),
    });
    ended(&mut t, c, "whyGasAboveTxCap", dropped);
    let mut t = split_signed();
    t.read_to_end();
    t.wait(600);
    assert_eq!(submitted(&t.confirm()), ["w-register"]);
    let c = t.app.msg(Msg::Submitted {
        id: "w-register".into(),
        chain: CHAIN.into(),
        entry: "register".into(),
        r: Err("PreparedStale"),
    });
    ended(&mut t, c, "whyPreparedStale", dropped);
    // between the two writes: gone back; the first reverted
    let (mut t, _) = split_first_sent();
    let c = t.press(KeyCode::Esc);
    let end = t.draw();
    golden::check("registration-stopped-80x24", &golden::frame(&end)).unwrap();
    ended(&mut t, c, "whyyouwentback", sent);
    let (mut t, _) = split_first_sent();
    let c = t.app.event(&op_state(
        "op-1",
        OpState::Reverted {
            block: 7,
            hash: format!("0x{}", "cd".repeat(32)),
        },
    ));
    ended(&mut t, c, "whyawritedidnotland:reverted", sent);
}

/// "nothing was signed" is said of a registration only where it is true: before its signing, and, after a stop, where no
/// write took a signature of the UA (its stored proof alone).
#[test]
fn registration_nothing_signed_only_when_true() {
    // before the signing: the form again; the SDK refused to sign: the first outcome, on the whole review
    let (mut t, _) = registration(split(), vec![]);
    t.draw();
    t.press(KeyCode::Esc);
    assert!(matches!(t.app.dialog, Some(Dialog::Form(_))));
    for (code, nothing) in [
        ("PreparedUnknown", true),
        ("WalletLocked", false),
        ("AuthenticatorRefused", false),
    ] {
        let (mut t, _) = registration(split(), vec![]);
        sign_whole(&mut t);
        t.app.msg(Msg::RegisterSigned {
            id: WHOLE.into(),
            r: Err(code),
        });
        t.doc.clear();
        t.draw(); // where the prompt was: a scroll key clears the line
        let flat = t.flat();
        assert!(flat.contains(code), "{flat}");
        assert_eq!(flat.contains("nothingwassigned"), nothing, "{code}: {flat}");
        assert!(flat.contains("nothingwassent") != nothing, "{code}: {flat}");
    }
    // no write takes a signature: said before, and the words are true after a stop
    let (mut t, _) = registration(
        vec![unsigned("storePqzPop", ("pqzPop", "0xcd02"), 0)],
        vec![],
    );
    t.read_to_end();
    assert!(t.flat().contains(&squash(ui_review::REGISTER_UNSIGNED)));
    sign_whole(&mut t);
    t.app.msg(Msg::RegisterSigned {
        id: WHOLE.into(),
        r: Ok(vec![signed_write(
            "w-store",
            "storePqzPop",
            ("pqzPop", "0xcd02"),
        )]),
    });
    t.draw();
    t.press(KeyCode::Esc);
    t.doc.clear();
    t.read_doc();
    let flat = t.flat();
    assert!(flat.contains("nothingwassigned"), "{flat}");
    assert!(!flat.contains("signedonthisdevice"), "{flat}");
    // records without the PoP, and the PoP without records
    for (entry, n, pop, records) in [
        ("setPaymentKemKey", 1, "not signed", "1 signed"),
        ("register", 1, "signed", ui_review::NO_RECORD),
    ] {
        let (mut t, _) = registration(vec![unsigned(entry, ("sig", "0x"), n)], vec![]);
        sign_whole(&mut t);
        t.app.msg(Msg::RegisterSigned {
            id: WHOLE.into(),
            r: Ok(vec![signed_write("w-1", entry, ("sig", "0x01"))]),
        });
        t.draw();
        t.press(KeyCode::Esc);
        t.doc.clear();
        t.read_doc();
        let flat = t.flat();
        assert!(flat.contains(&squash(&format!("the PoP {pop}"))), "{flat}");
        assert!(
            flat.contains(&squash(&format!("payment KEM records {records}"))),
            "{flat}"
        );
    }
}

/// A write the SDK gives no quote for was stored by someone meanwhile: said, no quote of 0, no confirm, no send; the next
/// write's review follows. Stored last, the outcome says so. An empty registration is the form's own refusal.
#[test]
fn registration_stored_meanwhile() {
    let quoted = scaas_tui::runner::registry_quoted("w-register".into(), 3, Ok(None));
    assert!(
        matches!(&quoted, Msg::RegistryStored { id, serial: 3 } if id == "w-register"),
        "{quoted:?}"
    );
    let mut t = split_signed();
    let (_, serial) = quoted_id(&t.press(KeyCode::Char('p')));
    let c = t.app.msg(Msg::RegistryStored {
        id: "w-register".into(),
        serial,
    });
    // nothing was sent before it: the next write's quote is asked at once
    let (id, serial) = quoted_id(&c);
    assert_eq!((id.as_str(), c.len()), ("w-store", 1));
    t.answer(&id, serial);
    t.doc.clear();
    t.read_to_end();
    let flat = t.flat();
    assert!(
        flat.contains(&squash(&format!(
            "Write 1, register: {}",
            ui_review::STORED
        ))),
        "{flat}"
    );
    let (_, serial) = quoted_id(&t.press(KeyCode::Char('p')));
    // an answer for an older quote moves nothing
    assert!(t
        .app
        .msg(Msg::RegistryStored {
            id: "w-store".into(),
            serial: serial - 1,
        })
        .is_empty());
    assert!(!t.app.review().unwrap().ended());
    let c = t.app.msg(Msg::RegistryStored {
        id: "w-store".into(),
        serial,
    });
    assert!(c.is_empty(), "{c:?}");
    t.doc.clear();
    t.read_doc();
    let flat = t.flat();
    assert!(
        flat.contains("everywriteleftisstoredonchainalready"),
        "{flat}"
    );
    assert!(t.app.activity.rows.is_empty());
    let (t, c) = registration(vec![], vec![]);
    assert!(c.is_empty());
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("not the form")
    };
    assert_eq!(f.note, Some(scaas_tui::app::REGISTERED));
}

/// CLI-TUI-0013: a self-relay's quote shows the payer's address whole, its balance (read when the quote came; the document read
/// again once it arrived) and the line that the payer is linked on chain; `PayerDelegated` is drawn by its code. Control: a
/// gateway quote asks no balance and draws no payer line.
#[test]
fn payer_row() {
    use scaas_sdk::wallet::Balances;
    let mut t = T::new();
    let s = shown("mtxPay", pay_fields(), false);
    let c = t
        .app
        .open_review("s1", s.clone(), SubmitPath::Gateway, None);
    let (id, serial) = quoted_id(&c);
    let c = t.app.msg(Msg::Quoted {
        id: id.clone(),
        serial,
        r: Ok(quote()),
    });
    assert!(
        c.iter().any(
            |c| matches!(c, Cmd::WalletBalances { id, chain } if id == PAYER && chain == CHAIN)
        ),
        "{c:?}"
    );
    t.read_to_end();
    let flat = t.flat();
    for x in [
        format!("payer{PAYER}"),
        "payerbalancereading".into(),
        squash(&format!("linked{}", ui_review::LINKED)),
    ] {
        assert!(flat.contains(&x), "{x}: {flat}");
    }
    t.app.msg(Msg::Balances {
        id: PAYER.into(),
        chain: CHAIN.into(),
        r: Ok(Balances {
            block: 7,
            native: Some("123456789012".into()),
            tokens: vec![],
        }),
    });
    t.draw();
    t.wait(600);
    assert_eq!(
        submits(&t.confirm()),
        0,
        "the balance came: every line to be drawn again"
    );
    reread(&mut t);
    assert!(
        t.flat().contains("payerbalance123456789012wei"),
        "{}",
        t.flat()
    );
    t.wait(600);
    assert_eq!(
        submits(&t.confirm()),
        1,
        "the control: read again, confirmed"
    );

    // PayerDelegated, by code
    let mut t = T::new();
    let c = t
        .app
        .open_review("s1", s.clone(), SubmitPath::Gateway, None);
    let (id, serial) = quoted_id(&c);
    t.app.msg(Msg::Quoted {
        id,
        serial,
        r: Err("PayerDelegated"),
    });
    // no prompt is drawn in its place: the document by pages
    t.draw();
    for _ in 0..10 {
        t.press(KeyCode::PageDown);
        t.draw();
    }
    assert!(!t.prompt());
    let flat = t.flat();
    assert!(flat.contains("noquote:PayerDelegated:"), "{flat}");

    // a gateway quote: no payer, no balance read, no linked line
    let mut t = T::new();
    let c = t.app.open_review("s1", s, SubmitPath::Gateway, None);
    let (id, serial) = quoted_id(&c);
    let q = SubmitQuote {
        path: SubmitPath::Gateway,
        payer: None,
        ..quote()
    };
    let c = t.app.msg(Msg::Quoted {
        id,
        serial,
        r: Ok(q),
    });
    assert!(!c.iter().any(|c| matches!(c, Cmd::WalletBalances { .. })));
    t.read_to_end();
    let flat = t.flat();
    assert!(
        !flat.contains("payerbalance") && !flat.contains("linked"),
        "{flat}"
    );
}
const PAYER2: &str = "0x00000000000000000000000000000000000000b2";

/// The accounts screen of `accounts()` with two native EVM rows of the seed (the payers, in this order), 40 rows tall.
fn payers() -> T {
    let mut t = accounts();
    t.h = 40;
    let second = AccountInfo {
        index: Some(1),
        ..row("a3", "native", PAYER2)
    };
    t.app.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        r: Ok(vec![
            row("a1", "ua", UA),
            row("a2", "native", PAYER),
            second,
        ]),
    });
    t.draw();
    t
}

fn balance(t: &mut T, id: &str, r: Result<&str, &'static str>) {
    use scaas_sdk::wallet::Balances;
    t.app.msg(Msg::Balances {
        id: id.into(),
        chain: CHAIN.into(),
        r: r.map(|n| Balances {
            block: 7,
            native: Some(n.into()),
            tokens: vec![],
        }),
    });
}

/// The frame's text without whitespace or the box's side borders (a long payer line wraps inside the box).
fn form_text(t: &mut T) -> String {
    squash(&t.text()).replace('│', "")
}

fn payer_field(t: &T) -> String {
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("no form: {:?}", t.app.dialog)
    };
    f.fields
        .iter()
        .find(|x| x.name == "payer")
        .map(|x| x.text_value().to_string())
        .unwrap()
}

/// The payer picker (owner 2026-11-28, CLI-TUI-0013): a form with a payer field lists the seed's native EVM accounts, each
/// balance read once through the SDK; the default is the first whose balance is above 0; a balance not read is drawn as
/// such, never as 0; `←` / `→` on the payer field pick another, and a later balance no longer moves the choice.
#[test]
fn payer_picker_default() {
    let mut t = payers();
    let c = t.press(KeyCode::Char('p'));
    let asked: Vec<&str> = c
        .iter()
        .filter_map(|c| match c {
            Cmd::WalletBalances { id, chain } if chain == CHAIN => Some(id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec![PAYER, PAYER2], "{c:?}");
    assert!(form_text(&mut t).contains(&format!("{PAYER}reading")));
    // read once per form
    let c = t.press(KeyCode::Tab);
    assert!(!c.iter().any(|c| matches!(c, Cmd::WalletBalances { .. })));
    // the first payer holds 0: the second, above 0, is the default
    balance(&mut t, PAYER, Ok("0"));
    assert_eq!(payer_field(&t), "", "no payer above 0 yet");
    balance(&mut t, PAYER2, Ok("5000"));
    assert_eq!(payer_field(&t), PAYER2);
    let text = form_text(&mut t);
    assert!(text.contains(&format!("{PAYER}0wei")), "{text}");
    assert!(text.contains(&format!("*{PAYER2}5000wei")), "{text}");

    // a read that failed: drawn as not read, never 0; the default skips it
    let mut t = payers();
    t.press(KeyCode::Char('p'));
    balance(&mut t, PAYER, Err("NodeRefused"));
    balance(&mut t, PAYER2, Ok("1"));
    assert_eq!(payer_field(&t), PAYER2);
    let text = form_text(&mut t);
    assert!(text.contains(&format!("{PAYER}notread:")), "{text}");
    assert!(!text.contains(&format!("{PAYER}0wei")), "{text}");

    // the user's pick on the payer field (its last field): the arrows are offered there only, and the choice holds
    let mut t = payers();
    t.press(KeyCode::Char('p'));
    assert!(!t.app.actions(false).contains(&Action::NextPayer));
    for _ in 0..12 {
        t.press(KeyCode::Tab);
    }
    assert!(t.app.actions(false).contains(&Action::NextPayer));
    t.press(KeyCode::Right);
    assert_eq!(payer_field(&t), PAYER);
    t.press(KeyCode::Right);
    assert_eq!(payer_field(&t), PAYER2);
    t.press(KeyCode::Left);
    assert_eq!(payer_field(&t), PAYER);
    balance(&mut t, PAYER2, Ok("5000"));
    assert_eq!(payer_field(&t), PAYER, "picked: kept");
}

/// The payer picker's imported keys (owner 2026-11-30, CLI-TUI-0013): the form asks for the seed's imports once; an EVM import
/// open in this session joins the payers after the derived ones (its balance read, `→` reaches it); a key-locked one is
/// listed by its index and never chosen; another network's import is no payer. The control: the derived payers as before.
#[test]
fn payer_imported_keys() {
    use scaas_sdk::vault::ImportedRow;
    const IMPORTED: &str = "0x00000000000000000000000000000000000000c3";
    let mut t = payers();
    let c = t.press(KeyCode::Char('p'));
    assert!(
        c.iter()
            .any(|c| matches!(c, Cmd::WalletImported { seed } if seed == "s1")),
        "{c:?}"
    );
    let row = |network: &str, index, locked, address: Option<&str>| ImportedRow {
        network: network.into(),
        index,
        locked,
        address: address.map(String::from),
    };
    let c = t.app.msg(Msg::ImportedKeys {
        seed: "s1".into(),
        r: Ok(vec![
            row("evm", 0, true, None),
            row("evm", 1, false, Some(IMPORTED)),
            row("solana", 2, false, Some("So1ana")),
        ]),
    });
    let asked: Vec<&str> = c
        .iter()
        .filter_map(|c| match c {
            Cmd::WalletBalances { id, chain } if chain == CHAIN => Some(id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec![IMPORTED], "{c:?}");
    balance(&mut t, IMPORTED, Ok("9"));
    let text = form_text(&mut t);
    assert!(text.contains(&format!("{IMPORTED}9wei")), "{text}");
    assert!(text.contains("evmimport0key-locked"), "{text}");
    assert!(!text.contains("So1ana"), "{text}");
    for _ in 0..12 {
        t.press(KeyCode::Tab);
    }
    let mut seen = vec![];
    for _ in 0..4 {
        t.press(KeyCode::Right);
        seen.push(payer_field(&t));
    }
    assert_eq!(
        seen,
        vec![PAYER, PAYER2, IMPORTED, PAYER],
        "the locked one never chosen"
    );
}

/// At 80 x 24 the pay form on its payer field keeps the field and the picker's list in view: the view counts the rows a long
/// value wraps to (the `to` field here), so the last payer's line is drawn, not cut at the box.
#[test]
fn payer_list_in_view() {
    let mut t = payers();
    t.h = 24;
    t.press(KeyCode::Char('p'));
    fill(&mut t, &PAY);
    balance(&mut t, PAYER, Ok("0"));
    balance(&mut t, PAYER2, Ok("5000"));
    let text = form_text(&mut t);
    assert!(text.contains(&format!(">payer{PAYER2}")), "{text}");
    assert!(text.contains(&format!("*{PAYER2}5000wei")), "{text}");
}

/// A payer whose balance is below the last quote's `max_cost` is marked, on the review's payer row and on the form the review
/// returns to; one above it is not.
#[test]
fn payer_below_max_cost() {
    let mut t = payers();
    t.press(KeyCode::Char('p'));
    fill(&mut t, &PAY);
    balance(&mut t, PAYER, Ok("0"));
    balance(&mut t, PAYER2, Ok("5000"));
    assert!(matches!(
        t.press(KeyCode::Enter).first(),
        Some(Cmd::WalletPreparePay { .. })
    ));
    let c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown("mtxPay", pay_fields(), false)),
    });
    t.answer("0xprep-mtxPay", quoted(&c));
    // the quote's payer (PAYER) holds less than its max cost (3703713098725769)
    balance(&mut t, PAYER, Ok("1000"));
    t.read_to_end();
    let flat = t.flat();
    assert!(
        flat.contains(&squash(&format!("1000 wei, {}", ui_review::BELOW))),
        "{flat}"
    );
    // back to the form: both payers below the quote's max cost
    t.press(KeyCode::Esc);
    let below = squash(scaas_tui::ui::backup::BELOW);
    let text = form_text(&mut t);
    assert!(text.contains(&format!("{PAYER2}5000wei,{below}")), "{text}");
    // the control: one above it is not marked
    balance(&mut t, PAYER2, Ok("999999999999999999999"));
    let text = form_text(&mut t);
    assert!(
        text.contains(&format!("{PAYER2}999999999999999999999wei"))
            && !text.contains(&format!("{PAYER2}999999999999999999999wei,{below}")),
        "{text}"
    );
}

/// A payer changed after the review (`p` from the gateway to the form's payer) is a new review: the confirm counts only
/// once the new quote's lines are read again.
#[test]
fn payer_change_rereview() {
    let mut t = payers();
    t.press(KeyCode::Char('p'));
    let mut v = PAY;
    v[12] = PAYER2;
    fill(&mut t, &v);
    t.press(KeyCode::Enter);
    let c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown("mtxPay", pay_fields(), false)),
    });
    t.answer("0xprep-mtxPay", quoted(&c));
    t.draw();
    // `p`: the gateway (no payer), read to its end
    let c = t.press(KeyCode::Char('p'));
    let Some(Cmd::OpQuote { path, serial, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert_eq!(path, &SubmitPath::Gateway);
    let serial = *serial;
    t.answer("0xprep-mtxPay", serial);
    t.read_to_end();
    t.wait(600);
    // `p` again: the form's payer, a new quote
    let c = t.press(KeyCode::Char('p'));
    let Some(Cmd::OpQuote { path, serial, .. }) = c.first() else {
        panic!("{c:?}")
    };
    assert!(matches!(path, SubmitPath::SelfRelay { .. }), "{path:?}");
    let serial = *serial;
    t.answer("0xprep-mtxPay", serial);
    t.draw();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "the new review not read yet");
    reread(&mut t);
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 1, "the control: read again");
}

/// The SDK reports a native send's ends in `OpState` (`native_state`: final and successful `Landed`, final and failed
/// `Reverted`, replaced `Consumed`), so the send is in the build (spec §15 D8): its form takes an address and a value (no
/// calldata), its path is its key's own transaction; its rows end on those facts, drawn as the transaction's ends. Control:
/// in flight until then, and a relayed operation's replaced transaction stays in flight.
#[test]
fn native_send_ends() {
    let f = op_form(Op::NativeSend);
    assert_eq!(names(&f), ["to", "value"]);
    let mut t = T::new();
    let mut f = f;
    set(&mut f, "to", RELAYER);
    set(&mut f, "value", "1000000000000000000");
    let c = submit_form(&mut t, f);
    let Some(Cmd::Prepare { req, .. }) = c.first() else {
        panic!("{c:?}")
    };
    let Req::Native(n) = &**req else {
        panic!("{req:?}")
    };
    assert_eq!((n.data.as_deref(), n.key.clone()), (None, evm_key()));
    let ends = [
        (
            OpState::Landed {
                block: 9,
                hash: "0xaa".into(),
            },
            "landed",
        ),
        (
            OpState::Reverted {
                block: 9,
                hash: "0xbb".into(),
            },
            "reverted: its transaction failed, final",
        ),
        (
            OpState::Consumed {
                basis: scaas_sdk::events::Basis::Majority,
            },
            "replaced: its nonce spent by another transaction, final",
        ),
    ];
    for (state, words) in ends {
        let mut t = T::new();
        t.app.screen = Screen::Activity;
        t.app
            .activity
            .add("n1".into(), CHAIN.into(), "transfer".into(), None, None);
        assert!(
            t.app.activity.get("n1").unwrap().in_flight(),
            "before its end"
        );
        t.app.event(&E::OpState {
            op: "n1".into(),
            state: state.clone(),
        });
        assert!(!t.app.activity.get("n1").unwrap().in_flight(), "{words}");
        let text = t.text();
        assert!(text.contains(words), "{words}: {text}");
    }
    // the control: a relayed operation whose self-relay transaction was replaced is in flight
    let mut t = T::new();
    t.app.screen = Screen::Activity;
    t.app
        .activity
        .add("m1".into(), CHAIN.into(), "mtxPay".into(), None, None);
    t.app.event(&E::OpState {
        op: "m1".into(),
        state: OpState::InFlight {
            detail: InFlight::TxReplaced,
        },
    });
    assert!(t.app.activity.get("m1").unwrap().in_flight());
    assert!(t.text().contains("in flight: its transaction replaced"));
}

/// CLI-TUI-0008 (8): the `Execute` forms (a mandate wallet's, a `SmartKeyAccount`'s) take a named call only, an ERC-20
/// transfer by its token, receiver and amount; no form of any operation has a field for calldata, and calldata typed into a
/// call field is a token's or a receiver's text the SDK refuses as an address, never a call.
#[test]
fn execute_decoded_only() {
    const CALLDATA: &str =
        "0xa9059cbb000000000000000000000000112233445566778899aabbccddeeff0011223344";
    for op in [Op::Execute, Op::SmartExecute] {
        let mut f = op_form(op);
        let n = names(&f);
        for x in ["call token", "call to", "call amount"] {
            assert!(n.contains(&x), "{op:?}: {x}");
        }
        for (i, name) in n.clone().into_iter().enumerate() {
            let v = match name {
                "valid until" | "fee mode" => "1".to_string(),
                "path" | "payer" | "key index" => String::new(),
                _ if name.starts_with("call") => CALLDATA.to_string(),
                _ => format!("v{i}"),
            };
            set(&mut f, name, &v);
        }
        let (req, _) = scaas_tui::vm::send::request(&f).unwrap();
        let call = match &req {
            Req::Execute(e) => serde_json::to_value(&e.call).unwrap(),
            Req::Smart(_, scaas_tui::vm::send::Smart::Execute(c)) => {
                serde_json::to_value(c).unwrap()
            }
            r => panic!("{r:?}"),
        };
        assert!(call.get("Transfer").is_some(), "{op:?}: {call}");
    }
    for op in Op::ALL {
        let n = names(&op_form(op));
        for x in &n {
            assert!(
                !(x.contains("data")
                    || x.contains("calldata")
                    || *x == "call"
                    || x.contains("digest")),
                "{op:?}: a field {x}"
            );
        }
    }
}

/// Every leaf of a request's JSON with the key it sits under (the signer's, a key's or a payer's `KeyRef` and the chain left
/// out: they come from the row and the screen).
fn leaves(v: &serde_json::Value, key: &str, out: &mut Vec<(String, serde_json::Value)>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                // a Zether request names its key by the signer's seed and account (plan T8)
                if !matches!(
                    k.as_str(),
                    "signer" | "key" | "payer" | "chain" | "seed" | "account"
                ) {
                    leaves(x, k, out);
                }
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| leaves(x, key, out)),
        x => out.push((key.into(), x.clone())),
    }
}

/// One operation's form against the SDK's request, both ways (CLI-TUI-0002): every field drawn on the form at 80 × 24 (it
/// scrolls to its focus), every typed value reaches the request, and every leaf of the request is a typed value (or the
/// key's fixed words, an unset optional the SDK derives), so no field of the request is filled by the TUI and none typed is
/// dropped.
fn complete(op: Op) {
    let mut f = op_form(op);
    let n = names(&f);
    // drawn: Tab through every field, each frame's text
    let mut t = T::new();
    t.app.dialog = Some(Dialog::Form(f.clone()));
    let mut seen = String::new();
    for _ in 0..n.len() {
        seen.push_str(&t.text());
        t.press(KeyCode::Tab);
    }
    for x in &n {
        assert!(seen.contains(x), "{op:?}: {x} not drawn at 80x24");
    }
    // typed: a distinct value per field, of its type
    let mut typed = vec![];
    for (i, name) in n.iter().enumerate() {
        let v = match *name {
            "valid until" | "fee mode" | "pay until" | "fee until" | "tax mode" | "until block"
            | "key version" => (100 + i).to_string(),
            "save" | "allowed" | "pqz key" | "kem" | "fee on top" => "yes".into(),
            "key address" => format!("0x{:040x}", 0xabc000 + i),
            "payer" => PAYER.into(),
            "path" => String::new(),
            _ => format!("v{i:02}x"),
        };
        set(&mut f, name, &v);
        if !matches!(
            *name,
            "payer" | "path" | "save" | "allowed" | "pqz key" | "kem" | "fee on top"
        ) {
            typed.push((*name, v));
        }
    }
    let (req, _) = scaas_tui::vm::send::request(&f).unwrap_or_else(|e| panic!("{op:?}: {e}"));
    let json = serde_json::to_value(&req).unwrap();
    let text = json.to_string();
    for (name, v) in &typed {
        assert!(
            text.contains(v.trim_start_matches("0x")),
            "{op:?}: {name} = {v} not in {text}"
        );
    }
    let mut ls = vec![];
    leaves(&json, "", &mut ls);
    let zero = format!("0x{}", "0".repeat(64));
    for (k, l) in ls {
        let ok = match &l {
            serde_json::Value::String(s) => {
                typed
                    .iter()
                    .any(|(_, v)| s.contains(v.trim_start_matches("0x")))
                    || *s == zero
                    || s == "CancelRecovery"
            }
            // `auditor_check` 0: the SDK's stated default, no check flag (no form chooses one)
            serde_json::Value::Number(x) => {
                typed.iter().any(|(_, v)| *v == x.to_string())
                    || k == "kind"
                    || (k == "auditor_check" && x.as_u64() == Some(0))
            }
            // a pool's payment KEM key: the SDK's default (published), where this build can sign for the pool
            serde_json::Value::Bool(b) if k == "zether_pool" => *b == cfg!(feature = "zether-anon"),
            serde_json::Value::Bool(b) if k == "pqz_pool" => *b == cfg!(feature = "pqz"),
            serde_json::Value::Bool(b) => *b,
            // an unshield has no form with a second auditor (SAU-0070); of any other call the field is no default
            serde_json::Value::Null if k == "second_auditor" => {
                format!("{op:?}") == "ZetherUnshield"
            }
            // the BSGS table and bound, the auditor's choice, a payment that builds none again: the facade's defaults
            serde_json::Value::Null => matches!(
                k.as_str(),
                "salt"
                    | "data"
                    | "tx_type"
                    | "table_bits"
                    | "bound_bits"
                    | "auditor"
                    | "auditor_of"
                    | "rebuilds"
                    | "accept_token_key_exposure"
            ),
            _ => false,
        };
        assert!(ok, "{op:?}: {k} = {l} is no typed value: {text}");
    }
}

macro_rules! complete_tests {
    ($( $name:ident: $op:ident ),* $(,)?) => {
        $( #[test] fn $name() { complete(Op::$op); } )*
    };
}

complete_tests! {
    review_complete_register: Register,
    review_complete_native_send: NativeSend,
    review_complete_burn: Burn,
    review_complete_wrap: Wrap,
    review_complete_wrap_leg: WrapLeg,
    review_complete_unwrap: Unwrap,
    review_complete_unwrap_leg: UnwrapLeg,
    review_complete_add_reserve: AddReserve,
    review_complete_wrap_to_ua: WrapToUa,
    review_complete_unwrap_to_ua: UnwrapToUa,
    review_complete_payee_fee: PayeeFee,
    review_complete_pay_with_tax: PayWithTax,
    review_complete_relay_fee: RelayFee,
    review_complete_set_mandate: SetMandate,
    review_complete_set_payee: SetPayee,
    review_complete_revoke_mandate: RevokeMandate,
    review_complete_delegate_revoke: DelegateRevoke,
    review_complete_pay_under_mandate: PayUnderMandate,
    review_complete_execute: Execute,
    review_complete_smart_add_key: SmartAddKey,
    review_complete_smart_remove_key: SmartRemoveKey,
    review_complete_smart_rotate_key: SmartRotateKey,
    review_complete_smart_set_guardian: SmartSetGuardian,
    review_complete_smart_cancel_recovery: SmartCancelRecovery,
    review_complete_smart_cancel_nonce: SmartCancelNonce,
    review_complete_smart_execute: SmartExecute,
    review_complete_initiate_recovery: InitiateRecovery,
}

#[cfg(feature = "zether")]
complete_tests! {
    review_complete_zether_shield: ZetherShield,
    review_complete_zether_transfer: ZetherTransfer,
    review_complete_zether_unshield: ZetherUnshield,
    review_complete_zether_roll_over: ZetherRollOver,
}

#[cfg(feature = "pqz")]
complete_tests! {
    review_complete_pqz_shield: PqzShield,
    review_complete_pqz_transfer: PqzTransfer,
    review_complete_pqz_unshield: PqzUnshield,
    review_complete_pqz_roll_over: PqzRollOver,
}

/// The accounts list's `o`: the operations a row offers, by its kind of key (a registration for a UA row, a native send for
/// an EVM row, the smart account's entries for an EVM or key row), one chosen by Enter opens its form.
#[test]
fn operations_offered_by_row() {
    let all = rows();
    let of = |i: usize| ops::offered(&all[i]);
    assert!(of(0).contains(&Op::Register) && !of(0).contains(&Op::NativeSend));
    assert!(of(1).contains(&Op::NativeSend) && !of(1).contains(&Op::Register));
    assert!(of(1).contains(&Op::SmartAddKey) && of(2).contains(&Op::SmartAddKey));
    assert!(!of(0).contains(&Op::SmartAddKey) && !of(0).contains(&Op::Wrap));
    let watch = account("watch-row", "watch", UA);
    assert!(ops::offered(&watch).is_empty(), "a watch row signs nothing");
}

/// Plan T10: the default build has no admin screen or form: no account row offers the admin list, and the operations list a
/// row opens names no admin entry. Control: `tests/admin.rs` `every_admin_entry_has_a_form` (with `admin`, offered).
#[cfg(not(feature = "admin"))]
#[test]
fn admin_absent_by_default() {
    use scaas_tui::vm::ops::{offered, Op};
    let row = |shape: &str, network: Option<&str>| AccountInfo {
        id: "r".into(),
        seed: "s1".into(),
        name: "r".into(),
        shape: shape.into(),
        kind: Some(0x0101),
        account: Some(0),
        index: Some(0),
        network: network.map(Into::into),
        id_text: "0x00".into(),
        verified: true,
        delegated: false,
    };
    for r in [row("ua", None), row("native", Some("evm"))] {
        let ops = offered(&r);
        assert!(!ops.is_empty(), "the row offers its operations");
        assert!(!ops.contains(&Op::Admin), "{:?}", r.shape);
        assert!(
            ops.iter().all(|o| !o.title().starts_with("Admin")),
            "{ops:?}"
        );
    }
}

/// A-4 of the review of 2026-12-31: a relayed operation's quote as the SDK gives it (no transaction of the user's: every
/// transaction field zero) draws no zero as a figure; the operation's gas is drawn with its source, told apart when it was
/// not measured on this chain.
#[test]
fn a_relayed_quote_draws_no_zero_figures() {
    use scaas_sdk::op::{GasFrom, GasSources};
    let mut t = T::new();
    let s = shown("mtxPay", pay_fields(), false);
    let id = s.id.clone();
    let c = t.app.open_review("s1", s, SubmitPath::Gateway, None);
    t.app.msg(Msg::Quoted {
        id,
        serial: quoted(&c),
        r: Ok(SubmitQuote {
            path: SubmitPath::Gateway,
            payer: None,
            gas_limit: 0,
            regular_gas: 0,
            gas: Some(654_321),
            gas_from: Some(GasSources {
                base: GasFrom::Chain,
                verify: GasFrom::Reference,
            }),
            max_fee_per_gas: "0".into(),
            max_priority_fee_per_gas: "0".into(),
            max_cost: "0".into(),
            tx_nonce: 0,
            tx_type: 0,
            ..quote()
        }),
    });
    t.read_to_end();
    let doc = t.flat();
    for k in [
        "gaslimit",
        "regulargas",
        "maxfeepergas",
        "maxpriorityfee",
        "maxcost",
    ] {
        assert!(
            doc.contains(&format!("{k}none:notransactionfromyou")),
            "{k}: {doc}"
        );
    }
    assert!(!doc.contains("txnonce"), "{doc}");
    assert!(doc.contains("gas,withmargin654321"), "{doc}");
    assert!(
        doc.contains("measuredonthischain;itsproof:thereferencetable,notmeasuredonthischain"),
        "{doc}"
    );
}

/// A refused gateway, a payer picked on the form (path `gateway`): `p` asks the quote of that payer's own transaction and
/// sends nothing; its path, payer and cost stand on the new review before a confirm counts. The controls: without a payer
/// `p` goes to `auto` with none; a payer field that names no account of the seed is said, the path kept, no confirm.
#[test]
fn refused_gateway_keeps_the_payer() {
    let refused = |payer: &str| {
        let mut t = payers();
        t.press(KeyCode::Char('p'));
        let mut v = PAY;
        v[11] = "gateway";
        v[12] = payer;
        fill(&mut t, &v);
        t.press(KeyCode::Enter);
        let c = t.app.msg(Msg::Prepared {
            seed: "s1".into(),
            r: Ok(shown("mtxPay", pay_fields(), false)),
        });
        assert!(
            matches!(
                c.first(),
                Some(Cmd::OpQuote {
                    path: SubmitPath::Gateway,
                    ..
                })
            ),
            "{c:?}"
        );
        t.app.msg(Msg::Quoted {
            id: "0xprep-mtxPay".into(),
            serial: quoted(&c),
            r: Err("NodeRefused"),
        });
        t.read_doc();
        assert!(t.flat().contains("noquote:NodeRefused"), "{}", t.flat());
        t.doc.clear();
        t
    };
    let mut t = refused(PAYER2);
    let c = t.press(KeyCode::Char('p'));
    let [Cmd::OpQuote {
        path: SubmitPath::SelfRelay {
            payer: KeyRef::Native { index: 1, .. },
        },
        serial,
        ..
    }] = c.as_slice()
    else {
        panic!("{c:?}")
    };
    t.app.msg(Msg::Quoted {
        id: "0xprep-mtxPay".into(),
        serial: *serial,
        r: Ok(SubmitQuote {
            payer: Some(PAYER2.into()),
            ..quote()
        }),
    });
    t.draw();
    t.wait(600);
    assert_eq!(submits(&t.confirm()), 0, "the new review not read yet");
    reread(&mut t);
    let flat = t.flat();
    for s in ["path asked self-relay", PAYER2, "3703713098725769 wei"] {
        assert!(flat.contains(&squash(s)), "{s}: {flat}");
    }
    t.wait(1200);
    assert_eq!(submits(&t.confirm()), 1, "the control: read");
    // no payer: as before
    let c = refused("").press(KeyCode::Char('p'));
    assert!(
        matches!(
            c.as_slice(),
            [Cmd::OpQuote {
                path: SubmitPath::Auto { payer: None },
                ..
            }]
        ),
        "{c:?}"
    );
    // a payer that does not resolve
    let mut t = refused(PAYER2);
    let held = t.app.held.get_mut("s1").unwrap();
    let f = held.review.as_mut().unwrap().form.as_mut().unwrap();
    f.op.as_mut().unwrap().payers.clear();
    assert_eq!(t.press(KeyCode::Char('p')), vec![]);
    t.read_doc();
    let flat = t.flat();
    assert!(
        flat.contains(&squash(scaas_tui::vm::send::PAYER_NOTE)),
        "{flat}"
    );
    // S9A-4: the way on is named
    assert!(
        flat.contains(&squash(scaas_tui::ui::review::LEAVE)),
        "{flat}"
    );
    assert_eq!(t.app.review().unwrap().path, SubmitPath::Gateway);
    t.wait(1200);
    assert_eq!(submits(&t.confirm()), 0);
}
