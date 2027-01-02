// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The review document (spec §6; CLI-TUI-0002, CLI-TUI-0005, CLI-TUI-0008 (8), CLI-TUI-0012): every `ReviewField` in the SDK's order
//! (its source first at a fixed column, its name, the "contains hidden characters" mark, the display and the value as signed,
//! each whole and wrapped, never cut), the chain, entry, signer and expiry, the quote with the caps in force, then the prompt.
//! The view shows a window of it; what it drew goes to the gate (`vm::review`). UNAUDITED.

use super::layout::wrapped;
use super::messages::said;
use super::text::{inert_value, Inert};
use super::Look;
use crate::vm::registration::{End, Registration, Stage, State};
use crate::vm::review::{Note, Review};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scaas_sdk::op::{GasFrom, KeyRef, ReviewField, Source, SubmitPath};
use scaas_sdk::Limits;
use std::ops::Range;

pub const PROMPT: &str = "Ctrl-Y: sign and send this operation.  Esc: back, nothing signed.";
pub const RESEND_PROMPT: &str =
    "Ctrl-Y: send the same signed bytes again.  Esc: back, nothing sent.";
pub const NOTHING_SENT: &str = "nothing was sent:";
pub const HIDDEN: &str = "contains hidden characters";
pub const NOTHING_SIGNED: &str = "nothing was signed:";
pub const OPAQUE: &str = "an undecoded call: this build never signs it";
pub const WAITING: &str = "waiting for the quote";
pub const BUSY: &str = "signing and sending: waiting for the SDK";
/// CLI-TUI-0013: a self-relay's payer is linked on chain to what it carries.
pub const LINKED: &str =
    "on chain: the payer's own transaction carries this operation, so it is linked to the signer";
pub const READING: &str = "reading";
/// The total gas cap where neither the build nor `tui.toml` names one (CLI-TUI-0012; ARCH-POS-0033).
pub const CHAIN_GAS: &str = "the chain's block gas limit";
/// The regular gas cap where neither names one.
pub const CHAIN_REGULAR_GAS: &str = "the chain profile's cap of a transaction, where it names one";
/// A maximum cost the quote does not know yet.
const NO_COST: &str = "known once the operation is made; you are asked again";
/// A self-relay payer whose balance is below the quote's `max_cost` (CLI-TUI-0013).
pub const BELOW: &str = "below the max cost";
/// A router creation's preview (plan T10).
pub const CREATE3: &str = "The creation's addresses (CREATE3 preview)";
/// A trade order's review (plan T9): no quote, the venue places it.
pub const ORDER: &str =
    "No quote: an order is signed for the venue and placed by a gateway of the list; no transaction from you.";
pub const ORDER_PROMPT: &str = "Ctrl-Y: sign this order and place it.  Esc: back, nothing signed.";
/// A vault write's review (CLI-SDK-0036, CLI-PQV-0018): the confirm signs, the send waits for a quote within this one.
pub const APP_PROMPT: &str = "Ctrl-Y: sign, then send or review again.  Esc: back, nothing signed.";
/// A vault write with no gas row: its cost is first shown on the second review.
pub const UNQUOTED: &str =
    "unquoted: no gas row for this call; its cost is shown on a second review, and nothing is sent before that confirm";
/// A relayed topic write (CLI-PQC-0021): the chain's gateways send it, no quote.
pub const RELAYED: &str =
    "relayed: the chain's gateways send this record, fee 0, no transaction from you; p: your payer's own transaction instead";
pub const RELAY_PROMPT: &str = "Ctrl-Y: sign this record and relay it.  Esc: back, nothing signed.";
/// A registration's review (CLI-TUI-0009's Change of 2026-12-13): the confirm signs, no write is sent by it.
pub const REGISTER_PROMPT: &str =
    "Ctrl-Y: sign this registration; each write is then quoted and confirmed on its own.  Esc: back, nothing signed.";
/// The same where no write takes a signature of the UA.
pub const REGISTER_UNSIGNED: &str =
    "No write below takes a signature of yours: each is the payer's own transaction.";
/// One write of a registration signed already.
pub const WRITE_PROMPT: &str = "Ctrl-Y: send this write.  Esc: stop here, this write not sent.";
/// The write before it is not final yet: no quote is asked (its simulation would revert).
pub const WAITS: &str = "waiting for the write before this one to land; then its quote is asked";
pub const SIGNING: &str = "signing: waiting for the SDK";
/// A user profile's create, export or import (plan S9a): on this device, nothing signed or sent.
pub const LOCAL_PROMPT: &str = "Ctrl-Y: do it.  Esc: back to the form.";
const WORKING: &str = "working: waiting for the SDK";
/// A PqChat session's stores (CLI-TUI-0031): kept on this device.
pub const STORES_PROMPT: &str = "Ctrl-Y: use these stores from now on.  Esc: leave them unused.";
pub const NOT_CONFIRMED: &str = "nothing was confirmed:";
pub const KEEPING: &str = "keeping your answer on this device";
/// A registration's signing that did not finish.
pub const NOT_ALL_SIGNED: &str = "not signed whole: no signature is kept and nothing was sent:";
/// The third outcome's lines.
pub const STOPPED: &str = "The registration stopped here.";
pub const NOT_SENT: &str = "signed on this device, not sent";
pub const NO_SIGNATURE_NOT_SENT: &str = "not sent";
pub const STORED: &str = "stored on chain already, no transaction";
pub const NO_RECORD: &str = "no payment KEM record was signed";
pub const END: &str = "Esc: back. Registering again reviews only what the registry misses.";
/// The key column of the quote's rows.
const KEY: usize = 22;
/// A field's source column.
const SRC: usize = 9;
/// A field's value indent.
const IND: usize = 4;

fn source(s: Source) -> &'static str {
    match s {
        Source::Signed => "signed",
        Source::Request => "request",
        Source::Derived => "derived",
    }
}

/// A signer in words (spec §6: the signer reference).
fn signer(k: &KeyRef) -> String {
    match k {
        KeyRef::Ua {
            seed,
            kind,
            account,
            index,
        } => format!("ua key 0x{kind:04x}, account {account}, index {index}, of seed {seed}"),
        KeyRef::Native {
            seed,
            network,
            index,
        } => format!("native {network} key, index {index}, of seed {seed}"),
        KeyRef::Imported {
            seed,
            network,
            index,
        } => format!("imported {network} key, index {index}, of seed {seed}"),
        KeyRef::Key { seed, id } => format!("key row {id} of seed {seed}"),
        KeyRef::Msig { ua, .. } => format!("msig {ua}"),
        KeyRef::BlsMulti { seed, account, .. } => {
            format!("bls multi, account {account}, of seed {seed}")
        }
        KeyRef::Signed { signer } => format!("signed elsewhere by {signer}"),
    }
}

/// Unix seconds as an ISO 8601 UTC time (the civil-from-days algorithm; no time zone, no locale).
pub fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i128;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i128::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// A gas cap in words: its number, or whose it is when neither the build nor `tui.toml` names one.
pub fn gas_cap(cap: Option<u64>, chain: &str) -> String {
    cap.map_or_else(|| chain.into(), |g| g.to_string())
}

/// `key` at the key column, `text` wrapped after it.
fn row(key: &'static str, text: &Inert, look: Look, width: usize) -> Vec<Line<'static>> {
    let lead = vec![Span::raw(format!("{key:<KEY$}"))];
    wrapped(lead, KEY, text.text(look.ascii), width.saturating_sub(KEY))
}

/// Text after an indent, wrapped.
fn indented(text: &str, indent: usize, width: usize) -> Vec<Line<'static>> {
    let lead = vec![Span::raw(" ".repeat(indent))];
    wrapped(lead, indent, text, width.saturating_sub(indent))
}

/// `fields` in the SDK's order: each its source, name, display and value as signed.
fn field_rows(fields: &[ReviewField], look: Look, width: usize, out: &mut Vec<Line<'static>>) {
    let warn = look.style(Style::new().fg(Color::Yellow));
    let v = |s: &str| inert_value(s);
    for f in fields {
        let (name, display, value) = (v(&f.name), v(&f.display), v(&f.value));
        let lead = vec![Span::raw(format!("{:<SRC$}", source(f.source)))];
        out.extend(wrapped(
            lead,
            SRC,
            name.text(look.ascii),
            width.saturating_sub(SRC),
        ));
        if name.hidden() || display.hidden() || value.hidden() {
            out.push(Line::styled(format!("{:SRC$}{HIDDEN}", ""), warn));
        }
        out.extend(indented(display.text(look.ascii), IND, width));
        if f.value != f.display {
            out.extend(indented(
                &format!("as signed: {}", value.text(look.ascii)),
                IND,
                width,
            ));
        }
        if f.name.ends_with("validUntil") {
            if let Ok(s) = f.value.parse::<u64>() {
                out.extend(indented(&format!("UTC {}", utc(s)), IND, width));
            }
        }
    }
}

/// A payment KEM family in words (ZAP-0077).
fn family(f: u8) -> String {
    match f {
        1 => "1 (the Zether pool)".into(),
        2 => "2 (the PQZ pool)".into(),
        f => f.to_string(),
    }
}

/// Every write of a registration unsigned, or, once it stopped after its signatures, what became of each.
fn registration_rows(g: &Registration, look: Look, width: usize, out: &mut Vec<Line<'static>>) {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let v = |s: &str| inert_value(s);
    let n = g.writes.len();
    let head =
        |i: usize, entry: &str| format!("Write {} of {n}: {}", i + 1, v(entry).text(look.ascii));
    if let Stage::Ended(why) = g.stage {
        out.push(Line::from(""));
        out.push(Line::styled(STOPPED, bold));
        let why = match why {
            End::Left => "you went back".into(),
            End::Refused(c) => said(c),
            End::NotLanded(w) => format!("a write did not land: {w}"),
            End::Done => "every write left is stored on chain already".into(),
        };
        out.extend(row("why", &v(&why), look, width));
        let (pop, records) = g.signatures();
        if g.carries() {
            let pop = if pop {
                "signed"
            } else {
                "not signed: no write takes it"
            };
            out.extend(row("the PoP", &v(pop), look, width));
            let records = match records {
                0 => NO_RECORD.to_string(),
                n => format!("{n} signed"),
            };
            out.extend(row("payment KEM records", &v(&records), look, width));
        } else {
            out.extend(row("signatures", &v("nothing was signed"), look, width));
        }
        for (i, (w, s)) in g.writes.iter().enumerate() {
            out.extend(indented(&head(i, &w.entry), 0, width));
            let s = match s {
                State::Kept if w.signatures > 0 => NOT_SENT.to_string(),
                State::Kept => NO_SIGNATURE_NOT_SENT.to_string(),
                State::Stored => STORED.to_string(),
                State::Sent(op) => format!("sent: operation {op}, in the activity list"),
            };
            out.extend(indented(v(&s).text(look.ascii), IND, width));
        }
        return;
    }
    for (i, (w, _)) in g.writes.iter().enumerate() {
        out.push(Line::from(""));
        out.extend(
            indented(&head(i, &w.entry), 0, width)
                .into_iter()
                .map(|l| l.style(bold)),
        );
        field_rows(&w.review, look, width, out);
        let gas = |g: Option<u64>| g.map_or("not known".to_string(), |g| g.to_string());
        out.extend(row("gas limit", &v(&gas(w.gas.gas)), look, width));
        out.extend(row("regular gas", &v(&gas(w.gas.regular_gas)), look, width));
        out.extend(row(
            "max cost",
            &v(&format!("{} wei", w.max_cost)),
            look,
            width,
        ));
        out.extend(row(
            "signatures",
            &v(&w.signatures.to_string()),
            look,
            width,
        ));
    }
    for f in &g.left_out {
        let t = format!(
            "payment KEM family {}: not listed by this registry, left out",
            family(*f)
        );
        out.extend(row("left out", &v(&t), look, width));
    }
}

/// The document at `width` columns, and whether its last line is the prompt.
pub fn doc(
    r: &Review,
    limits: &Limits,
    gateways: &[Inert],
    look: Look,
    width: usize,
) -> (Vec<Line<'static>>, bool) {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let warn = look.style(Style::new().fg(Color::Yellow));
    if let Some(rows) = &r.doc {
        let title = r.form.as_ref().map_or("", |f| f.kind.title());
        let mut out = vec![Line::styled(title, bold)];
        for (name, t) in rows {
            let text = match name.is_empty() {
                true => t.text(look.ascii).to_string(),
                false => format!("{name}  {}", t.text(look.ascii)),
            };
            out.extend(indented(&text, 0, width));
        }
        out.push(Line::from(""));
        out.push(match r.busy {
            true => Line::styled(WORKING, warn),
            false => Line::styled(LOCAL_PROMPT, bold),
        });
        return (out, !r.busy);
    }
    #[cfg(feature = "pqchat")]
    if let Some(x) = &r.stores {
        let mut out = super::chat::stores(x, look, width);
        out.push(Line::from(""));
        let last = match (r.note, r.busy) {
            (Some(Note::NotConfirmed(c)), _) => Err(format!("{NOT_CONFIRMED} {}", said(c))),
            (_, true) => Err(KEEPING.into()),
            _ => Ok(()),
        };
        let prompt = last.is_ok();
        let (text, style) =
            last.map_or_else(|t: String| (t, warn), |()| (STORES_PROMPT.into(), bold));
        out.extend(
            indented(&text, 0, width)
                .into_iter()
                .map(|l| l.style(style)),
        );
        return (out, prompt);
    }
    let p = &r.prepared;
    let v = |s: &str| inert_value(s);
    let mut out = match &r.resend {
        None => vec![Line::styled(
            "Every line below is what you sign; read each one.",
            bold,
        )],
        Some(op) => {
            let mut head = vec![Line::styled(
                "A resend: the same signed bytes; the fields as stored, the new quote below.",
                bold,
            )];
            head.extend(row("operation", &inert_value(op), look, width));
            head
        }
    };
    if let Some(Stage::Write { at, .. }) = r.reg.as_ref().map(|g| &g.stage) {
        let n = r.reg.as_ref().map_or(0, |g| g.writes.len());
        out.extend(indented(
            &format!(
                "Write {} of {n}: {}. Signed on this device; sent only by its own confirm.",
                at + 1,
                v(&p.entry).text(look.ascii)
            ),
            0,
            width,
        ));
        // the writes before it whose transaction nobody needs
        for (i, (w, s)) in r
            .reg
            .iter()
            .flat_map(|g| g.writes.iter().enumerate())
            .take(*at)
        {
            if *s == State::Stored {
                let t = format!(
                    "Write {}, {}: {STORED}.",
                    i + 1,
                    v(&w.entry).text(look.ascii)
                );
                out.extend(indented(&t, 0, width));
            }
        }
    }
    out.push(Line::from(""));
    field_rows(&p.fields, look, width, &mut out);
    if let Some(g) = r
        .reg
        .as_deref()
        .filter(|g| !matches!(g.stage, Stage::Write { .. }))
    {
        registration_rows(g, look, width, &mut out);
    }
    out.push(Line::from(""));
    out.extend(row("chain", &v(&p.chain), look, width));
    out.extend(row("entry", &v(&p.entry), look, width));
    out.extend(row("signer", &v(&signer(&p.signer)), look, width));
    let expires = match p.expires_at {
        u64::MAX => "none".to_string(),
        s => format!("{} ({s})", utc(s)),
    };
    out.extend(row("expires", &v(&expires), look, width));
    // plan T10: a router creation's addresses, as the SDK's CREATE3 preview computes them
    if r.creation {
        out.push(Line::from(""));
        out.push(Line::styled(CREATE3, bold));
        match &r.preview {
            None => out.push(Line::from(READING)),
            Some(Err(c)) => out.extend(indented(&format!("not computed: {}", said(c)), 0, width)),
            Some(Ok([s, proxy, instance])) => {
                out.extend(row("salt word s", &v(s), look, width));
                out.extend(row("proxy", &v(proxy), look, width));
                out.extend(row("instance", &v(instance), look, width));
            }
        }
    }
    out.push(Line::from(""));
    if r.order {
        out.extend(indented(ORDER, 0, width));
    } else if r.whole() {
        if r.reg.as_ref().is_some_and(|g| !g.carries()) {
            out.extend(indented(REGISTER_UNSIGNED, 0, width));
        }
    } else if !r.ended() {
        quote_rows(r, limits, gateways, look, width, &mut out);
    }
    out.push(Line::from(""));
    if r.ended() {
        out.extend(indented(END, 0, width));
        return (out, false);
    }
    let waits = r.reg.as_ref().is_some_and(|g| g.waits());
    let last = match (r.note, p.opaque, r.quoted(), r.busy) {
        (Some(Note::NothingSigned(c)), ..) => Err(format!("{NOTHING_SIGNED} {}", said(c))),
        (Some(Note::Quote(c)), ..) => Err(format!("no quote: {}; p: another path", said(c))),
        (Some(Note::Payer(n)), ..) => Err(format!("{n}. {LEAVE}")),
        (Some(Note::NothingSent(c)), ..) => Err(format!("{NOTHING_SENT} {}", said(c))),
        (None, true, ..) => Err(OPAQUE.into()),
        (Some(Note::NotAllSigned(c)), ..) => Err(format!("{NOT_ALL_SIGNED} {}", said(c))),
        (Some(Note::NotConfirmed(c)), ..) => Err(format!("{NOT_CONFIRMED} {}", said(c))),
        (None, false, false, _) if waits => Err(WAITS.into()),
        (None, false, false, _) => Err(WAITING.into()),
        (None, false, true, true) if r.whole() => Err(SIGNING.into()),
        (None, false, true, true) => Err(BUSY.into()),
        (None, false, true, false) => Ok(()),
    };
    let prompt = last.is_ok();
    match last {
        Ok(()) if r.resend.is_some() => out.push(Line::styled(RESEND_PROMPT, bold)),
        // too long for a line: wrapped, every line of it is to be seen
        Ok(()) if r.whole() => out.extend(
            indented(REGISTER_PROMPT, 0, width)
                .into_iter()
                .map(|l| l.style(bold)),
        ),
        Ok(()) if r.reg.is_some() => out.push(Line::styled(WRITE_PROMPT, bold)),
        Ok(()) if r.order => out.push(Line::styled(ORDER_PROMPT, bold)),
        Ok(()) if r.relayed => out.push(Line::styled(RELAY_PROMPT, bold)),
        Ok(()) if r.app => out.push(Line::styled(APP_PROMPT, bold)),
        Ok(()) => out.push(Line::styled(PROMPT, bold)),
        Err(t) => out.extend(indented(&t, 0, width).into_iter().map(|l| l.style(warn))),
    }
    (out, prompt)
}

/// The way on where no path asked can be taken.
pub const LEAVE: &str = "Esc: leave this review, nothing is signed";

/// The words of a quote's row that has no figure.
const NO_TX: &str = "none: no transaction from you";
const NO_GAS: &str = "no figure for this operation on this chain";

/// Where a gas figure comes from (owner 2026-11-19: one not measured on this chain is told apart).
fn gas_from(f: &GasFrom) -> String {
    match f {
        GasFrom::Chain => "measured on this chain".into(),
        GasFrom::Module(m) => format!("the table {m}, not measured on this chain"),
        GasFrom::Reference => "the reference table, not measured on this chain".into(),
        GasFrom::App => "the application's figure".into(),
        GasFrom::Estimate => "a node's estimate".into(),
    }
}

/// The quote's rows: the path asked and, once quoted, the path, payer, gas, fees, the caps in force, gateways and fan-out.
fn quote_rows(
    r: &Review,
    limits: &Limits,
    gateways: &[Inert],
    look: Look,
    width: usize,
    out: &mut Vec<Line<'static>>,
) {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let v = |s: &str| inert_value(s);
    out.push(Line::styled("The quote", bold));
    let path = match &r.path {
        SubmitPath::Auto { .. } => "auto",
        SubmitPath::Gateway => "gateway",
        SubmitPath::SelfRelay { .. } => "self-relay",
    };
    out.extend(row("path asked", &v(path), look, width));
    match &r.quote {
        None if r.relayed => out.extend(indented(RELAYED, 0, width)),
        None if r.unquoted => out.extend(indented(UNQUOTED, 0, width)),
        None if r.reg.as_ref().is_some_and(|g| g.waits()) => out.push(Line::from(WAITS)),
        None => out.push(Line::from(WAITING)),
        Some(q) => {
            let path = match q.path {
                SubmitPath::Gateway => "gateway",
                _ => "self-relay",
            };
            out.extend(row("path", &v(path), look, width));
            let payer = q.payer.as_deref().unwrap_or(NO_TX);
            out.extend(row("payer", &v(payer), look, width));
            if q.payer.is_some() {
                let bal = match &r.payer_balance {
                    None => READING.to_string(),
                    Some(Ok(b)) if crate::vm::send::below(b, &q.max_cost) => {
                        format!("{b} wei, {BELOW}")
                    }
                    Some(Ok(b)) => format!("{b} wei"),
                    Some(Err(c)) => format!("not read: {}", said(c)),
                };
                out.extend(row("payer balance", &v(&bal), look, width));
                out.extend(row("linked", &v(LINKED), look, width));
            }
            // what the operation costs in gas on either path, to weigh the fee to the relayer against (CLI-SDK-0009)
            let (gas, from) = match (&q.gas, &q.gas_from) {
                (None, _) => (NO_GAS.to_string(), None),
                (Some(g), from) => (g.to_string(), from.as_ref()),
            };
            out.extend(row("gas, with margin", &v(&gas), look, width));
            if let Some(s) = from {
                let from = if s.base == s.verify {
                    gas_from(&s.base)
                } else {
                    format!("{}; its proof: {}", gas_from(&s.base), gas_from(&s.verify))
                };
                out.extend(row("gas from", &v(&from), look, width));
            }
            let wei = |s: &str| v(&format!("{s} wei"));
            // a chain whose fee parameters were not read (the SDK's `max_cost`): no figure, and the review says why
            let cost = match q.max_cost.as_str() {
                "" => v(NO_COST),
                c => wei(c),
            };
            // the transaction's own terms: a relayed operation has none (the SDK's zeros are no figures)
            let tx = |t: Inert| if q.payer.is_some() { t } else { v(NO_TX) };
            for (k, t) in [
                ("gas limit", v(&q.gas_limit.to_string())),
                ("regular gas", v(&q.regular_gas.to_string())),
                ("max fee per gas", wei(&q.max_fee_per_gas)),
                ("max priority fee", wei(&q.max_priority_fee_per_gas)),
                ("max cost", cost),
            ] {
                out.extend(row(k, &tx(t), look, width));
            }
            if q.payer.is_some() {
                out.extend(row("tx nonce", &v(&q.tx_nonce.to_string()), look, width));
                out.extend(row("tx type", &v(&q.tx_type.to_string()), look, width));
            }
            // CLI-TUI-0012: the caps in force beside the quoted values
            out.extend(row(
                "cap: fee per gas",
                &wei(&limits.max_fee_per_gas),
                look,
                width,
            ));
            out.extend(row(
                "cap: gas",
                &v(&gas_cap(limits.max_gas, CHAIN_GAS)),
                look,
                width,
            ));
            out.extend(row(
                "cap: regular gas",
                &v(&gas_cap(limits.max_regular_gas, CHAIN_REGULAR_GAS)),
                look,
                width,
            ));
            out.extend(row("cap: cost", &wei(&limits.max_cost), look, width));
            out.extend(row("fee to relayer", &v(&q.fee_to_relayer), look, width));
            let to: Vec<String> = q
                .gateways
                .iter()
                .map(|i| {
                    let label = gateways
                        .get(*i as usize)
                        .map_or("(not in the chain profile)", |l| l.text(look.ascii));
                    format!("#{i} {label}")
                })
                .collect();
            let to = if to.is_empty() {
                "none".to_string()
            } else {
                to.join(", ")
            };
            out.extend(row("gateways", &v(&to), look, width));
            let fan = format!(
                "{} of the chain profile's {}",
                q.gateways.len(),
                gateways.len()
            );
            out.extend(row("fan-out", &v(&fan), look, width));
        }
    }
}

/// The window of the document from the review's top into `area`: the lines drawn, the document's length, and whether the
/// prompt was on it.
pub fn draw(
    f: &mut Frame,
    area: Rect,
    r: &Review,
    limits: &Limits,
    gateways: &[Inert],
    look: Look,
) -> (Range<usize>, usize, bool) {
    let (lines, prompt) = doc(r, limits, gateways, look, usize::from(area.width));
    let (len, h) = (lines.len(), usize::from(area.height));
    let top = r.top.min(len.saturating_sub(h));
    let end = (top + h).min(len);
    let shown: Vec<Line> = lines.into_iter().skip(top).take(h).collect();
    f.render_widget(Paragraph::new(shown), area);
    (top..end, len, prompt && end == len)
}
