// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The confidential tokens (plan T8; spec §5.6, §8, §13; CLI-TUI-0003, CLI-TUI-0016, ARCH-POS-0013): Zether and PQZ, each its own view
//! of an account row, its own operations and its own balance read. The App is driven headless with fixed results (no chain,
//! no proof: proofs are heavy and run inside the SDK's prepare): the prepared values carry the review rows the SDK's
//! `prepare_zether_*` / `prepare_pqz_*` give (`clients/scaas-sdk/src/confidential/{zether,pqz,pqz_debit}.rs`), as data; a
//! decrypted balance is a synthetic `Msg::Decrypted`. Only in a build with `zether` or `pqz`.
#![cfg(any(feature = "zether", feature = "pqz"))]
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
use scaas_sdk::{Event as E, Limits};
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::log::Log;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::confidential::{Family, PROVING};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::review::Shown;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::send::{set, Req};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
const CHAIN: &str = "local-evm";
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
const UA2: &str = "0x00000000000000000000000000112233445566778899aabbccddeeff00112233";
const TOKEN: &str = "0x1111111111111111111111111111111111111111";
const AMOUNT: &str = "7340000000000000123";
const TO: &str = "0x9999999999999999999999999999999999999999999999999999999999990042";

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

fn ua_row(id: &str, seed: &str, id_text: &str) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: seed.into(),
        name: id.into(),
        shape: "ua".into(),
        kind: Some(0x0101),
        account: Some(0),
        index: Some(0),
        network: None,
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

/// An App on a virtual clock; the review's document lines as drawn, by index.
struct T {
    app: App,
    t0: Instant,
    ms: u64,
    w: u16,
    h: u16,
    doc: BTreeMap<usize, String>,
}

impl T {
    /// The accounts screen of two unlocked seeds, a UA row each, on one chain.
    fn new() -> T {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.limits = Limits {
            max_fee_per_gas: "90000000001".into(),
            max_gas: Some(7_000_003),
            max_cost: "500000000000000007".into(),
            ..Limits::default()
        };
        app.gateways.insert(
            CHAIN.into(),
            vec![scaas_tui::ui::text::inert_name("gw-alpha")],
        );
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        app.msg(Msg::Seeds(Ok(vec![seed("s1"), seed("s2")])));
        let mut t = T {
            app,
            t0: Instant::now(),
            ms: 0,
            w: 80,
            h: 24,
            doc: BTreeMap::new(),
        };
        t.press(KeyCode::Tab);
        for (s, r) in [
            ("s1", ua_row("a1", "s1", UA)),
            ("s2", ua_row("b1", "s2", UA2)),
        ] {
            t.app.msg(Msg::Accounts {
                seed: s.into(),
                chain: None,
                r: Ok(vec![r]),
            });
        }
        t.draw();
        t
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    fn press(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.ms += 10;
        let now = self.now();
        self.app.input(&[key(c)], now)
    }

    fn draw(&mut self) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(self.w, self.h)).unwrap();
        let mut d = None;
        term.draw(|f| d = Some(self.app.render(f))).unwrap();
        let d = d.unwrap();
        let buf = term.backend().buffer().clone();
        if self.app.review().is_some() && !d.too_small && !d.covered {
            for (k, i) in d.lines.clone().enumerate() {
                self.doc.insert(i, row_text(&buf, 2 + k as u16));
            }
        }
        self.app.frame_done(d, self.now());
        buf
    }

    fn text(&mut self) -> String {
        let b = self.draw();
        (0..b.area.height)
            .map(|y| row_text(&b, y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The family's view of row `id` (the operations list's entry, Enter).
    fn view(&mut self, family: Family, id: &str) {
        self.app.dialog = Some(Dialog::Ops {
            seed: "s1".into(),
            account: id.into(),
            chain: CHAIN.into(),
            ops: vec![family.entry()],
            sel: 0,
        });
        assert!(self.press(KeyCode::Enter).is_empty());
        assert!(
            matches!(&self.app.accounts.view, View::Confidential { family: f, id: i } if *f == family && i == id),
            "{:?}",
            self.app.accounts.view
        );
        self.draw();
    }

    /// From the view: `o`, the operation chosen by Down, Enter: its form.
    fn op_form(&mut self, op: Op) {
        self.press(KeyCode::Char('o'));
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list")
        };
        let at = ops.iter().position(|o| *o == op).unwrap();
        for _ in 0..at {
            self.press(KeyCode::Down);
        }
        self.press(KeyCode::Enter);
        assert!(matches!(&self.app.dialog, Some(Dialog::Form(_))));
    }

    /// The open form's fields set, then Enter on its last field: what it emitted.
    fn submit(&mut self, values: &[(&str, &str)]) -> Vec<Cmd> {
        let Some(Dialog::Form(f)) = &mut self.app.dialog else {
            panic!("no form")
        };
        for (n, v) in values {
            assert!(f.fields.iter().any(|x| x.name == *n), "no field {n}");
            set(f, n, v);
        }
        f.focus = f.fields.len() - 1;
        self.press(KeyCode::Enter)
    }

    /// The balance read of the view's row: its form, the token, Enter, then the SDK's answer `amount`.
    fn read_balance(&mut self, family: Family, amount: &str) -> Vec<Cmd> {
        let mut out = self.press(KeyCode::Enter);
        let mut values = vec![("token", TOKEN)];
        match family.name() {
            "Zether" => values.push(("pending", "no")),
            _ => values.push(("key version", "1")),
        }
        out.extend(self.submit(&values));
        out.extend(self.app.msg(Msg::Decrypted {
            seed: "s1".into(),
            r: Ok((amount.into(), 77)),
        }));
        out
    }

    fn read_to_end(&mut self) {
        self.draw();
        for _ in 0..1000 {
            if self.app.last.as_ref().is_some_and(|(d, _)| d.prompt) {
                return;
            }
            self.ms += 10;
            self.press(KeyCode::PageDown);
            self.draw();
        }
        panic!("no prompt in 1000 pages");
    }
}

fn row_text(buf: &Buffer, y: u16) -> String {
    (0..buf.area.width)
        .map(|x| buf[(x, y)].symbol().to_string())
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '│')
        .collect()
}

fn prepared(c: &[Cmd]) -> Vec<&Req> {
    c.iter()
        .filter_map(|c| match c {
            Cmd::Prepare { req, .. } => Some(req.as_ref()),
            _ => None,
        })
        .collect()
}

fn f(name: &str, v: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: v.into(),
        display: v.into(),
        source,
    }
}

/// What the SDK's prepare lists for `op` (the plaintext amount and recipient beside the decoded struct): `Source::Request`
/// where the signed struct holds them encrypted (a transfer's), `Source::Signed` where it holds them in clear (a shield's
/// `toUA` and `amount`, an unshield's `amount` and `recipient`).
fn sdk_fields(op: Op) -> Vec<ReviewField> {
    use Source::{Derived, Request, Signed};
    let mut v = vec![
        f("from", UA, Signed),
        f("batch", "5", Signed),
        f("nonce", "0", Signed),
        f("fee", "0", Signed),
    ];
    let name = format!("{op:?}");
    if name.ends_with("Transfer") {
        v.push(f("request.to", TO, Request));
        v.push(f("request.amount", AMOUNT, Request));
        v.push(f("proof", "0xabcdef", Signed));
    } else if name.ends_with("Shield") && !name.ends_with("Unshield") {
        v.push(f("toUA", TO, Signed));
        v.push(f("amount", AMOUNT, Signed));
    } else {
        v.push(f("amount", AMOUNT, Signed));
        v.push(f("recipient", TO, Signed));
        v.push(f("proof", "0xabcdef", Signed));
    }
    v.push(f("contract", TOKEN, Derived));
    v
}

fn shown(op: Op) -> Shown {
    let (_, entry) = op.row().unwrap();
    Shown {
        id: format!("0xprep-{op:?}"),
        chain: CHAIN.into(),
        entry: entry.into(),
        fields: sdk_fields(op),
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

fn gateway_quote() -> SubmitQuote {
    SubmitQuote {
        path: SubmitPath::Gateway,
        payer: None,
        // as the SDK's quote has it: no transaction of ours, so no limit and no fee, the gas of the call alone
        gas_limit: 0,
        regular_gas: 0,
        gas: Some(100_000),
        gas_from: None,
        max_fee_per_gas: "0".into(),
        max_priority_fee_per_gas: "0".into(),
        max_cost: "0".into(),
        fee_to_relayer: "0".into(),
        gateways: vec![0],
        tx_nonce: 0,
        tx_type: 0,
    }
}

/// The shield's, transfer's and unshield's typed values of the family's form.
fn typed(op: Op) -> Vec<(&'static str, &'static str)> {
    let name = format!("{op:?}");
    let mut v = vec![("token", TOKEN), ("amount", AMOUNT), ("lane", "5")];
    v.push(if name.ends_with("Unshield") {
        ("recipient", TO)
    } else {
        ("to", TO)
    });
    let shield = name.ends_with("Shield") && !name.ends_with("Unshield");
    if !shield {
        v.push(("until block", "900"));
        if name.starts_with("Pqz") {
            v.push(("key version", "1"));
        }
    }
    v.extend([
        ("valid until", "4102444800"),
        ("fee mode", "0"),
        ("fee", "0"),
    ]);
    v
}

/// Shield, transfer and unshield of each family: the plaintext amount and recipient go to the SDK as typed (named fields of
/// its request), and the review draws every row the SDK gives with its source: a transfer's amount and recipient as
/// `request` rows (the signed struct holds them encrypted), a shield's and an unshield's as `signed` rows (in clear there).
#[test]
fn request_fields_shown() {
    for family in Family::ALL.iter().copied() {
        for op in family.ops().into_iter().take(3) {
            let mut t = T::new();
            t.view(family, "a1");
            t.op_form(op);
            let c = t.submit(&typed(op));
            let reqs = prepared(&c);
            assert_eq!(reqs.len(), 1, "{op:?}: {c:?}");
            let json = serde_json::to_string(reqs[0]).unwrap();
            for v in [AMOUNT, TO] {
                assert!(json.contains(v), "{op:?}: {v} not in {json}");
            }
            t.app.msg(Msg::Prepared {
                seed: "s1".into(),
                r: Ok(shown(op)),
            });
            let (id, serial) = match t.app.review() {
                Some(r) => (r.prepared.id.clone(), r.serial),
                None => panic!("{op:?}: no review"),
            };
            t.app.msg(Msg::Quoted {
                id,
                serial,
                r: Ok(gateway_quote()),
            });
            t.read_to_end();
            let doc: Vec<String> = t.doc.values().map(|l| squash(l)).collect();
            let flat = doc.join("");
            for x in sdk_fields(op) {
                let src = match x.source {
                    Source::Request => "request",
                    Source::Signed => "signed",
                    Source::Derived => "derived",
                };
                assert!(
                    doc.iter().any(|l| *l == format!("{src}{}", x.name)),
                    "{op:?}: row {src} {} not drawn: {doc:?}",
                    x.name
                );
                assert!(flat.contains(&x.value), "{op:?}: {} not drawn", x.value);
            }
            if format!("{op:?}").ends_with("Transfer") {
                assert!(doc.iter().any(|l| l == "requestrequest.amount"));
                assert!(doc.iter().any(|l| l == "requestrequest.to"));
            }
        }
    }
}

/// While the SDK makes a transfer's proof the form says so and that it cannot be cancelled, and takes no key (Esc does
/// nothing, the footer offers nothing); the prepared value then opens its review. The SDK reports no proving state of its own:
/// the TUI knows only that the prepare of a proved operation runs. Control: a shield (no proof) says the SDK works, Esc listed.
#[test]
fn proving_not_cancellable() {
    for family in Family::ALL.iter().copied() {
        let [shield, transfer, ..] = family.ops();
        let mut t = T::new();
        t.view(family, "a1");
        t.op_form(transfer);
        assert_eq!(prepared(&t.submit(&typed(transfer))).len(), 1);
        let text = t.text();
        assert!(text.contains(PROVING), "{family:?}:\n{text}");
        assert!(
            t.app.actions(false).is_empty(),
            "{:?}",
            t.app.actions(false)
        );
        assert!(!text.contains("Esc back"), "{text}");
        assert!(t.press(KeyCode::Esc).is_empty());
        assert!(matches!(&t.app.dialog, Some(Dialog::Form(f)) if f.busy));
        let c = t.app.msg(Msg::Prepared {
            seed: "s1".into(),
            r: Ok(shown(transfer)),
        });
        assert!(c.iter().any(|c| matches!(c, Cmd::OpQuote { .. })));
        assert!(t.app.review().is_some());
        // control: no proof, no proving line, Esc offered
        let mut t = T::new();
        t.view(family, "a1");
        t.op_form(shield);
        t.submit(&typed(shield));
        let text = t.text();
        assert!(!text.contains(PROVING) && text.contains("working: waiting for the SDK"));
        assert!(t
            .app
            .actions(false)
            .contains(&scaas_tui::input::Action::Back));
    }
}

/// The PQZ transfer form after `prepare` answered `code`: what the App emitted and the frame.
#[cfg(feature = "pqz")]
fn pqz_refused(code: &'static str) -> (Vec<Cmd>, String, T) {
    let mut t = T::new();
    t.view(Family::Pqz, "a1");
    t.op_form(Op::PqzTransfer);
    t.submit(&typed(Op::PqzTransfer));
    let mut c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Err(code),
    });
    let text = t.text();
    // a confirm key and Enter on the form afterwards send nothing either
    c.extend(t.app.input(
        &[Event::Key(KeyEvent::new(
            KeyCode::Char('y'),
            KeyModifiers::CONTROL,
        ))],
        t.now() + Duration::from_secs(1),
    ));
    (c, text, t)
}

/// A verifier-mode (`OFFCHAIN`) PQZ token whose verdict is refused: the SDK's `VerdictRefused` by code on the form, no review,
/// no quote, no submit. Control: the same form's prepared value opens its review and asks its quote.
#[cfg(feature = "pqz")]
#[test]
fn verdict_refused_sends_nothing() {
    let (c, text, t) = pqz_refused("VerdictRefused");
    assert!(c.is_empty(), "{c:?}");
    assert!(t.app.review().is_none());
    assert!(
        text.contains("VerdictRefused: the chain's verdict refused the operation"),
        "{text}"
    );
    let mut t = T::new();
    t.view(Family::Pqz, "a1");
    t.op_form(Op::PqzTransfer);
    t.submit(&typed(Op::PqzTransfer));
    let c = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown(Op::PqzTransfer)),
    });
    assert!(c.iter().any(|c| matches!(c, Cmd::OpQuote { .. })), "{c:?}");
}

#[cfg(feature = "pqz-set-n2048-kmax1024")]
const SET: &str = "n2048-kmax1024";
#[cfg(feature = "pqz-set-n2304-kmax4096")]
const SET: &str = "n2304-kmax4096";
#[cfg(feature = "pqz-set-n2560-kmax16384")]
const SET: &str = "n2560-kmax16384";
#[cfg(feature = "pqz-set-n2816-kmax65536")]
const SET: &str = "n2816-kmax65536";

/// A token of another PQZ set: the SDK's `PqzSetMismatch` by name, and the set this build carries named beside it, at 80 x 24.
#[cfg(feature = "pqz")]
#[test]
fn set_mismatch_named() {
    let (c, text, _) = pqz_refused("PqzSetMismatch");
    assert!(c.is_empty(), "{c:?}");
    let line = text
        .lines()
        .find(|l| l.contains("PqzSetMismatch"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains(SET), "{line}");
    // control: another code names no set
    let (_, text, _) = pqz_refused("VerdictRefused");
    assert!(!text.contains(SET), "{text}");
}

/// Everything the App emitted over a fixed run of the view (two balance reads answered `amounts`, then keys, events and
/// ticks), by name and request.
fn run(family: Family, amounts: [&str; 2]) -> (Vec<String>, String) {
    let mut t = T::new();
    t.view(family, "a1");
    let mut out = vec![];
    let mut texts = String::new();
    for a in amounts {
        out.extend(t.read_balance(family, a));
        texts.push_str(&t.text());
        out.extend(t.app.event(&E::BalanceChanged {
            account: UA.into(),
            chain: CHAIN.into(),
            token: TOKEN.into(),
        }));
        out.extend(t.app.tick(Duration::from_secs(20 + t.ms)));
    }
    for k in [
        KeyCode::Char('o'),
        KeyCode::Esc,
        KeyCode::Down,
        KeyCode::Esc,
    ] {
        out.extend(t.press(k));
        texts.push_str(&t.text());
    }
    out.extend(t.app.tick(Duration::from_secs(400)));
    let names = out
        .iter()
        .map(|c| match c {
            Cmd::Prepare { req, .. } => serde_json::to_string(req).unwrap(),
            c => format!("{c:?}"),
        })
        .collect();
    (names, texts)
}

/// CLI-TUI-0003, ARCH-POS-0013: nothing the TUI sends, reads or times depends on a decrypted value. Two runs whose decrypted
/// balances differ (and one whose second read changed) emit the same commands; control: the frames differ (the value reached
/// the App and was drawn).
#[test]
fn no_action_from_a_decrypted_value() {
    for family in Family::ALL.iter().copied() {
        let (a, ta) = run(family, ["5", "5"]);
        let (b, tb) = run(family, ["5", "900000000000000000000"]);
        let (c, _) = run(family, ["0", "1"]);
        assert!(!a.is_empty());
        assert_eq!(a, b, "{family:?}");
        assert_eq!(a, c, "{family:?}");
        assert_ne!(ta, tb, "{family:?}: the value was not drawn");
        assert!(tb.contains("900000000000000000000"));
    }
}

/// `--log`: created 0600, appended to, a symlink refused; its lines name commands and results, never the decrypted amount
/// (nor does the App's `Debug`). Control: the read's command and result are in the log.
#[test]
fn decrypted_balance_not_logged() {
    use std::os::unix::fs::PermissionsExt;
    const SECRET_AMOUNT: &str = "48151623420000000042";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tui.log");
    std::fs::write(&path, "").unwrap();
    std::fs::remove_file(&path).unwrap();
    for family in Family::ALL.iter().copied() {
        let mut log = Log::open(&path).unwrap();
        let mut t = T::new();
        t.view(family, "a1");
        let mut cmds = t.press(KeyCode::Enter);
        let mut values = vec![("token", TOKEN)];
        values.push(match family.name() {
            "Zether" => ("pending", "no"),
            _ => ("key version", "1"),
        });
        cmds.extend(t.submit(&values));
        cmds.iter().for_each(|c| log.cmd(c));
        let m = Msg::Decrypted {
            seed: "s1".into(),
            r: Ok((SECRET_AMOUNT.into(), 77)),
        };
        // as the event loop does: the result logged, then given to the App
        log.msg(&m);
        t.app.msg(m).iter().for_each(|c| log.cmd(c));
        assert!(t.text().contains(SECRET_AMOUNT), "control: drawn");
        assert!(!format!("{:?}", t.app).contains(SECRET_AMOUNT), "App Debug");
        drop(log);
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(SECRET_AMOUNT), "{text}");
    assert!(text.contains("msg Decrypted"), "{text}");
    assert!(text.contains("-balance"), "{text}");
    // appended: one block per family
    assert_eq!(
        text.matches("msg Decrypted").count(),
        Family::ALL.len(),
        "{text}"
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let link = dir.path().join("link.log");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Log::open(&link).is_err(), "a symlink was followed");
}

/// Fable U17: at the seed's `SeedLocked` its decrypted balances are dropped before the next frame and the view closes;
/// control: another seed's stay.
#[test]
fn decrypted_forgotten_at_lock() {
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        t.read_balance(family, "31415926535");
        assert!(t.text().contains("31415926535"));
        t.app
            .held
            .entry("s2".into())
            .or_default()
            .decrypted
            .push(scaas_tui::vm::Decrypted {
                account: UA2.into(),
                chain: CHAIN.into(),
                family: family.name(),
                part: scaas_tui::ui::text::inert_value("spendable"),
                token: scaas_tui::ui::text::inert_name(TOKEN),
                amount: scaas_tui::ui::text::inert_value("271828"),
                block: 1,
            });
        t.app.event(&E::SeedLocked { seed: "s1".into() });
        assert!(
            t.app.held.get("s1").is_none_or(|h| h.decrypted.is_empty()),
            "{family:?}: a decrypted balance kept after lock"
        );
        assert!(!t.text().contains("31415926535"));
        // the view of the row opened again shows nothing read
        t.app.accounts.view = View::Confidential {
            family,
            id: "a1".into(),
        };
        let text = t.text();
        assert!(!text.contains("31415926535"), "{text}");
        assert_eq!(t.app.held["s2"].decrypted.len(), 1, "the other seed's");
    }
}

/// The view's text is inert: the token as the read named it is drawn by the ASCII-only builder (a look-alike letter escaped,
/// never drawn as itself), the amount escaped, never stripped. Zether and PQZ named apart.
#[test]
fn confidential_view_inert() {
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        t.press(KeyCode::Enter);
        let token = "0x11\u{0430}1";
        let mut values = vec![("token", token)];
        values.push(match family.name() {
            "Zether" => ("pending", "no"),
            _ => ("key version", "1"),
        });
        t.submit(&values);
        t.app.msg(Msg::Decrypted {
            seed: "s1".into(),
            r: Ok(("12\u{1b}[2J3".into(), 77)),
        });
        t.w = 120;
        let text = t.text();
        assert!(text.contains("0x11\\u{0430}1"), "{text}");
        assert!(!text.contains('\u{0430}'), "{text}");
        assert!(text.contains("12\\u{001B}[2J3"), "{text}");
        assert!(text.contains(&format!("{} (confidential)", family.name())));
        for other in Family::ALL.iter().filter(|f| **f != family) {
            assert!(!text.contains(&format!("{} (confidential)", other.name())));
        }
    }
}

/// The view and its proving form, as drawn (80 x 24).
#[test]
fn confidential_goldens() {
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        t.read_balance(family, "1250000");
        let n = family.name().to_ascii_lowercase();
        golden::check(
            &format!("confidential-{n}-80x24"),
            &golden::frame(&t.draw()),
        )
        .unwrap();
        let [_, transfer, ..] = family.ops();
        t.op_form(transfer);
        t.submit(&typed(transfer));
        golden::check(
            &format!("confidential-{n}-proving-80x24"),
            &golden::frame(&t.draw()),
        )
        .unwrap();
    }
}

/// C-3 of the review of 2026-12-31: a balance is drawn on the chain and for the part of the token it was read of (a PQZ key
/// version, Zether's spendable or received side), as smallest units; one part's read never takes another's place.
#[test]
fn a_balance_names_its_chain_and_part() {
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        let (field, a, b, said_b) = match family.name() {
            "Zether" => ("pending", "no", "yes", "received, not rolled over"),
            _ => ("key version", "1", "2", "key version 2"),
        };
        for (part, amount) in [(a, "1111"), (b, "2222")] {
            t.press(KeyCode::Enter);
            t.submit(&[("token", TOKEN), (field, part)]);
            t.app.msg(Msg::Decrypted {
                seed: "s1".into(),
                r: Ok((amount.into(), 77)),
            });
        }
        let doc = |t: &mut T| {
            let mut all = t.text();
            for _ in 0..6 {
                t.press(KeyCode::PageDown);
                all += &*t.text();
            }
            all
        };
        let s = doc(&mut t);
        assert!(
            s.contains("1111 smallest units") && s.contains("2222 smallest units"),
            "{s}"
        );
        assert!(s.contains(said_b), "{s}");
        t.app.accounts.chain = Some("another-chain".into());
        let s = doc(&mut t);
        assert!(!s.contains("1111") && s.contains("no balance read"), "{s}");
    }
}

/// C-4: the view scrolls: each balance read is reached by the page and line keys, whatever the frame's height.
#[test]
fn every_balance_is_reached() {
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        for i in 0..12u8 {
            t.press(KeyCode::Enter);
            let token = format!("0x{:040x}", i + 1);
            let part = match family.name() {
                "Zether" => ("pending", "no"),
                _ => ("key version", "1"),
            };
            t.submit(&[("token", &token), part]);
            t.app.msg(Msg::Decrypted {
                seed: "s1".into(),
                r: Ok((format!("90{i:02}"), 77)),
            });
        }
        let first = t.text();
        assert!(!first.contains("9011 smallest"), "fits: {first}");
        t.press(KeyCode::Down);
        let moved = t.text();
        assert_ne!(moved, first, "one line");
        let mut all = format!("{first}{moved}");
        for _ in 0..12 {
            t.press(KeyCode::PageDown);
            all += &*t.text();
        }
        for i in 0..12 {
            assert!(
                all.contains(&format!("90{i:02} smallest")),
                "{i} never drawn"
            );
        }
    }
}

/// A Zether balance read under way says that a table may be built first; a PQZ one (no table) says the SDK works.
#[cfg(feature = "zether")]
#[test]
fn a_zether_read_names_its_table() {
    use scaas_tui::vm::confidential::TABLE;
    for family in Family::ALL.iter().copied() {
        let mut t = T::new();
        t.view(family, "a1");
        t.press(KeyCode::Enter);
        let zether = family == Family::Zether;
        let part = if zether {
            ("pending", "no")
        } else {
            ("key version", "1")
        };
        t.submit(&[("token", TOKEN), part]);
        let text = t.text();
        assert_eq!(text.contains(TABLE), zether, "{family:?}:\n{text}");
        assert_eq!(text.contains("working: waiting for the SDK"), !zether);
    }
}
