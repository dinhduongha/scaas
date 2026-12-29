// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The activity list (spec §5.5, CLI-TUI-0003, CLI-TUI-0007): each operation's state in words first (in flight with the SDK's
//! detail, never an end before one), its entry and chain, `sent at open` for the rows `op resume` sent, then its id whole and
//! an end's fact; the view scrolls to keep the selected row on screen. The busy-lane refusal (CLI-TUI-0009), the resend's wait
//! for its new quote, and the quit's wait for the signed rows (said on screen). UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::text::inert_value;
use super::Look;
use crate::vm::activity::{word_of, Activity, Row};
use crate::vm::seeds::Dialog;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scaas_sdk::events::Basis;
use scaas_sdk::OpState;
use std::ops::Range;

pub const EMPTY: &str = "No operations yet: send or pay from the accounts screen.";
pub const SENT_AT_OPEN: &str = "sent at open";

/// A row's state in words: the SDK's, or the stored one until it is read.
fn state(r: &Row, ascii: bool) -> String {
    match (&r.state, &r.stored) {
        (Some(s), _) => word_of(r, s).into(),
        (None, Some(s)) => format!("reading its state (stored: {})", inert_value(s).text(ascii)),
        (None, None) => "reading its state".into(),
    }
}

/// An end's fact: the block and transaction of a landing or a native send's revert, what a consumed or expired rests on.
fn fact(s: &OpState) -> Option<String> {
    let basis = |b: &Basis| match b {
        Basis::Majority => "decided by a majority of the endpoints",
        Basis::OneEndpoint => "decided by one endpoint",
    };
    match s {
        OpState::Landed { block, hash } | OpState::Reverted { block, hash } => {
            Some(format!("block {block}  tx {hash}"))
        }
        OpState::Consumed { basis: b } | OpState::Expired { basis: b } => Some(basis(b).into()),
        OpState::InFlight { .. } => None,
    }
}

/// One row's lines.
fn row_lines(r: &Row, sel: bool, look: Look, width: usize) -> Vec<Line<'static>> {
    let style = look.style(if sel {
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    });
    let v = |s: &str| inert_value(s).text(look.ascii).to_string();
    let entry = if r.entry.is_empty() {
        "(entry not read yet)".to_string()
    } else {
        v(&r.entry)
    };
    let mut head = format!("{}  {entry}  {}", state(r, look.ascii), v(&r.chain));
    if r.resumed {
        head.push_str("  ");
        head.push_str(SENT_AT_OPEN);
    }
    let lead = vec![Span::raw(if sel { "> " } else { "  " })];
    let mut lines: Vec<Line> = wrapped(lead, 2, head.trim_end(), width.saturating_sub(2))
        .into_iter()
        .map(|l| l.style(style))
        .collect();
    let mut more = vec![format!("op {}", v(&r.op))];
    more.extend(r.state.as_ref().and_then(fact).map(|f| v(&f)));
    for m in more {
        lines.extend(wrapped(
            vec![Span::raw("    ")],
            4,
            &m,
            width.saturating_sub(4),
        ));
    }
    lines
}

pub fn draw(f: &mut Frame, area: Rect, a: &Activity, look: Look) -> Range<usize> {
    let width = usize::from(area.width);
    let warn = look.style(Style::new().fg(Color::Yellow));
    let mut lines = vec![];
    if let Some(code) = a.failed {
        lines.push(Line::styled(
            format!("the operations were not read: {}", said(code)),
            warn,
        ));
    }
    if let Some(n) = a.note {
        lines.extend(
            wrapped(vec![], 0, n, width)
                .into_iter()
                .map(|l| l.style(warn)),
        );
    }
    if a.rows.is_empty() {
        lines.push(Line::from(EMPTY));
    }
    let mut keep = 0..0;
    for r in &a.rows {
        let sel = a.selected.as_deref() == Some(r.op.as_str());
        let rl = row_lines(r, sel, look, width);
        if sel {
            keep = lines.len()..lines.len() + rl.len();
        }
        lines.extend(rl);
    }
    let shown = scroll(lines.len(), usize::from(area.height), a.top, keep);
    let view: Vec<Line> = lines
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(view), area);
    shown
}

/// The busy-lane refusal and the resend's wait (drawn on any screen).
pub fn dialog(f: &mut Frame, area: Rect, d: &Dialog, a: &Activity, look: Look) -> Range<usize> {
    let width = usize::from(area.width);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let warn = look.style(Style::new().fg(Color::Yellow));
    let text = |s: &str| wrapped(vec![], 0, s, width);
    let mut lines: Vec<Line> = vec![];
    match d {
        Dialog::Blocked { ops, .. } => {
            lines.push(Line::styled("Refused: nothing was signed.", bold));
            lines.extend(text(
                "This lane or pay number has an operation in flight; a second one could pay twice.",
            ));
            lines.push(Line::from(""));
            for op in ops {
                if let Some(r) = a.get(op) {
                    lines.extend(row_lines(r, false, look, width));
                }
            }
            lines.push(Line::from(""));
            lines.extend(text(
                "w: wait (back to the form)  R: resend it  C: cancel its lane's nonce",
            ));
        }
        Dialog::Resending { op, note, .. } => {
            lines.push(Line::styled("Resend", bold));
            lines.extend(wrapped(
                vec![Span::raw("op ")],
                3,
                inert_value(op).text(look.ascii),
                width.saturating_sub(3),
            ));
            match note {
                None => lines.extend(text(
                    "preparing the same request again for a new quote: waiting for the SDK",
                )),
                Some(code) => lines.push(Line::styled(
                    format!("the new quote could not be prepared: {}", said(code)),
                    warn,
                )),
            }
        }
        _ => {}
    }
    let n = lines.len().min(usize::from(area.height));
    f.render_widget(Paragraph::new(lines), area);
    0..n
}

/// Quit or hang-up waiting for the signed rows to be sent (CLI-TUI-0009: bounded, said on screen).
pub fn quitting(f: &mut Frame, area: Rect, waiting: usize, secs: u64) {
    let width = usize::from(area.width);
    let mut lines = wrapped(
        vec![],
        0,
        &format!(
            "Quitting: waiting at most {secs} s for {waiting} signed operation(s) to be sent; then every seed is locked and the TUI exits."
        ),
        width,
    );
    lines.push(Line::from(""));
    lines.extend(wrapped(
        vec![],
        0,
        "A row not sent by then is sent at the next start (op resume).",
        width,
    ));
    f.render_widget(Paragraph::new(lines), area);
}
