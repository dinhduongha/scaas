// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The review document (spec §6; CLI-TUI-0002, CLI-TUI-0005, CLI-TUI-0008 (8), CLI-TUI-0012): every `ReviewField` in the SDK's order
//! (its source first at a fixed column, its name, the "contains hidden characters" mark, the display and the value as signed,
//! each whole and wrapped, never cut), the chain, entry, signer and expiry, the quote with the caps in force, then the prompt.
//! The view shows a window of it; what it drew goes to the gate (`vm::review`). UNAUDITED.

use super::layout::wrapped;
use super::messages::said;
use super::text::{inert_value, Inert};
use super::Look;
use crate::vm::review::{Note, Review};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scaas_sdk::op::{KeyRef, Source, SubmitPath};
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
    if let Some((k, n)) = r.step {
        out.extend(indented(
            &format!(
                "Step {k} of {n}: {}. Each step is an operation of its own, reviewed and confirmed apart.",
                v(&p.entry).text(look.ascii)
            ),
            0,
            width,
        ));
    }
    out.push(Line::from(""));
    for f in &p.fields {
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
    out.push(Line::from(""));
    out.extend(row("chain", &v(&p.chain), look, width));
    out.extend(row("entry", &v(&p.entry), look, width));
    out.extend(row("signer", &v(&signer(&p.signer)), look, width));
    let expires = match p.expires_at {
        u64::MAX => "none".to_string(),
        s => format!("{} ({s})", utc(s)),
    };
    out.extend(row("expires", &v(&expires), look, width));
    // a registration carrying its PQZ key's proof: one transaction or two, each step's gas and the total (SDK's)
    if let Some(g) = &r.gas {
        let gas = |g: Option<u64>| {
            g.map_or("known after the step before landed".into(), |g| {
                g.to_string()
            })
        };
        out.extend(row(
            "transactions",
            &v(&g.transactions.to_string()),
            look,
            width,
        ));
        for (i, st) in g.steps.iter().enumerate() {
            let t = format!("{}: {}, gas {}", i + 1, st.entry, gas(st.gas));
            out.extend(row("step", &v(&t), look, width));
        }
        out.extend(row("total gas", &v(&gas(g.total_gas)), look, width));
    }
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
    } else {
        quote_rows(r, limits, gateways, look, width, &mut out);
    }
    out.push(Line::from(""));
    let quoted = r.quote.is_some() || r.order || r.unquoted || r.relayed;
    let last = match (r.note, p.opaque, quoted, r.busy) {
        (Some(Note::NothingSigned(c)), ..) => Err(format!("{NOTHING_SIGNED} {}", said(c))),
        (Some(Note::Quote(c)), ..) => Err(format!("no quote: {}; p: another path", said(c))),
        (Some(Note::NothingSent(c)), ..) => Err(format!("{NOTHING_SENT} {}", said(c))),
        (None, true, ..) => Err(OPAQUE.into()),
        (None, false, false, _) => Err(WAITING.into()),
        (None, false, true, true) => Err(BUSY.into()),
        (None, false, true, false) => Ok(()),
    };
    let prompt = last.is_ok();
    match last {
        Ok(()) if r.resend.is_some() => out.push(Line::styled(RESEND_PROMPT, bold)),
        Ok(()) if r.order => out.push(Line::styled(ORDER_PROMPT, bold)),
        Ok(()) if r.relayed => out.push(Line::styled(RELAY_PROMPT, bold)),
        Ok(()) if r.app => out.push(Line::styled(APP_PROMPT, bold)),
        Ok(()) => out.push(Line::styled(PROMPT, bold)),
        Err(t) => out.extend(indented(&t, 0, width).into_iter().map(|l| l.style(warn))),
    }
    (out, prompt)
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
        None => out.push(Line::from(WAITING)),
        Some(q) => {
            let path = match q.path {
                SubmitPath::Gateway => "gateway",
                _ => "self-relay",
            };
            out.extend(row("path", &v(path), look, width));
            let payer = q
                .payer
                .as_deref()
                .unwrap_or("none: no transaction from you");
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
            out.extend(row("gas limit", &v(&q.gas_limit.to_string()), look, width));
            let wei = |s: &str| v(&format!("{s} wei"));
            out.extend(row(
                "max fee per gas",
                &wei(&q.max_fee_per_gas),
                look,
                width,
            ));
            out.extend(row(
                "max priority fee",
                &wei(&q.max_priority_fee_per_gas),
                look,
                width,
            ));
            out.extend(row("max cost", &wei(&q.max_cost), look, width));
            // CLI-TUI-0012: the caps in force beside the quoted values
            out.extend(row(
                "cap: fee per gas",
                &wei(&limits.max_fee_per_gas),
                look,
                width,
            ));
            out.extend(row(
                "cap: gas",
                &v(&limits.max_gas.to_string()),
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
