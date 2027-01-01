// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The accounts list: the chosen chain, the search, then per seed its rows, each with its marks as words in fixed slots
//! (`unverified`, `delegated`) before the name at one column, then its kind and its id, whole and wrapped (CLI-TUI-0008 (8));
//! `>` marks the selected row and the view scrolls to keep it on screen. The balances and receive views are drawn by their
//! modules. UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::Look;
use crate::ui::text::{inert_label, inert_name};
use crate::vm::accounts::{Accounts, Mark, Row, View, DELEGATED};
use crate::vm::seeds::{Flow, Seeds};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The selection marker's width, then the mark slots' (`unverified`, a space, `delegated`, two spaces): the name's column.
pub const SEL: usize = 2;
pub const MARKS: usize = 22;

pub fn colour(m: Mark) -> Color {
    match m {
        Mark::Unverified | Mark::Unlisted => Color::Yellow,
        Mark::Delegated => Color::Red,
    }
}

/// A row's marks in their slots, `MARKS` columns wide.
pub fn mark_spans(marks: &[Mark], look: Look) -> Vec<Span<'static>> {
    let mut spans = vec![];
    for (m, w) in [(Mark::Unverified, 10), (Mark::Delegated, 9)] {
        spans.push(if marks.contains(&m) {
            Span::styled(m.word(), look.style(Style::new().fg(colour(m))))
        } else {
            Span::raw(" ".repeat(w))
        });
        spans.push(Span::raw(" "));
    }
    spans.push(Span::raw(" "));
    spans
}

/// The screen into `area`; the range of document lines drawn.
pub fn draw(f: &mut Frame, area: Rect, vm: &Accounts, seeds: &Seeds, look: Look) -> Range<usize> {
    match &vm.view {
        View::List => list(f, area, vm, seeds, look),
        View::Balances(b) => {
            super::balances::draw(f, area, vm, b, vm.row(seeds, &b.account).as_ref(), look)
        }
        View::Receive { id } => {
            super::receive::draw(f, area, vm.row(seeds, id).as_ref(), seeds, look)
        }
        // drawn by `super::confidential` (the App holds its decrypted balances)
        #[cfg(any(feature = "zether", feature = "pqz"))]
        View::Confidential { .. } => 0..0,
        // drawn by `super::dex`
        #[cfg(feature = "dex")]
        View::Dex(_) => 0..0,
        #[cfg(feature = "pqvault")]
        View::Vault(_) => 0..0,
        #[cfg(feature = "pqchat")]
        View::Topics(_) => 0..0,
        #[cfg(feature = "pqchat")]
        View::Chat(_) => 0..0,
    }
}

/// The chosen chain's line (with none, the screens say so).
pub fn chain_line(vm: &Accounts, look: Look) -> Line<'static> {
    match &vm.chain {
        Some(k) => Line::from(vec![
            Span::raw("chain: "),
            Span::raw(inert_name(k).text(look.ascii).to_string()),
        ]),
        None => Line::from("chain: none (no chain profile in this build: balances need one)"),
    }
}

/// A row's lines: marks and name, kind, id, the delegation warning.
fn row_lines(r: &Row, chosen: bool, room: usize, look: Look) -> Vec<Line<'static>> {
    let ind = SEL + MARKS;
    let mut lead = vec![Span::raw(if chosen { "> " } else { "  " })];
    lead.extend(mark_spans(&r.marks, look));
    let bold = look.style(if chosen {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    });
    let mut out = wrapped(lead, ind, r.name.text(look.ascii), room);
    for l in &mut out {
        if let Some(s) = l.spans.last_mut() {
            s.style = bold;
        }
    }
    let pad = || vec![Span::raw(" ".repeat(ind))];
    out.extend(wrapped(pad(), ind, r.kind.text(look.ascii), room));
    out.extend(wrapped(pad(), ind, r.id_text.text(look.ascii), room));
    if r.marks.contains(&Mark::Delegated) {
        for w in DELEGATED {
            out.extend(wrapped(pad(), ind, w, room));
        }
    }
    out
}

fn list(f: &mut Frame, area: Rect, vm: &Accounts, seeds: &Seeds, look: Look) -> Range<usize> {
    let mut doc = vec![chain_line(vm, look)];
    if vm.search.active || !vm.search.query.is_empty() {
        let q = inert_label(&vm.search.query);
        doc.push(Line::from(vec![
            Span::raw(if vm.search.active {
                "search: "
            } else {
                "filter (Esc clears): "
            }),
            Span::raw(q.text(look.ascii).to_string()),
        ]));
    }
    let width = usize::from(area.width);
    // an error's code with its line, wrapped under its lead
    let coded = |lead: &'static str, code: &str| {
        wrapped(
            vec![Span::raw(lead)],
            4,
            &said(code),
            width.saturating_sub(lead.len()),
        )
    };
    if let Some(code) = vm.marks_failed.values().next() {
        doc.extend(coded("delegation marks not read on this chain: ", code));
    }
    doc.push(Line::from(""));
    match seeds.flow {
        Flow::Reading => doc.push(Line::from("reading the seeds")),
        Flow::Failed(code) => doc.extend(coded("the seeds could not be read: ", code)),
        Flow::Ready if seeds.rows.is_empty() => {
            doc.push(Line::from("No seed in this data directory."))
        }
        Flow::Ready => {}
    }
    let room = usize::from(area.width).saturating_sub(SEL + MARKS + 2);
    let shown = vm.visible(seeds);
    let mut sel = 0..0;
    for s in &seeds.rows {
        doc.push(Line::from(vec![
            Span::raw("seed "),
            Span::raw(s.label.text(look.ascii).to_string()),
        ]));
        match vm.by_seed.get(&s.id) {
            None => doc.push(Line::from("  reading the accounts")),
            Some(Err(code)) => doc.extend(coded("  the accounts could not be read: ", code)),
            Some(Ok(l)) if l.is_empty() => doc.push(Line::from("  no account")),
            Some(Ok(_)) => {
                for r in shown.iter().filter(|r| r.info.seed == s.id) {
                    let chosen = vm.selected.as_ref() == Some(&r.info.id);
                    let first = doc.len();
                    doc.extend(row_lines(r, chosen, room, look));
                    if chosen {
                        sel = first..doc.len();
                    }
                }
            }
        }
    }
    let shown_lines = scroll(doc.len(), usize::from(area.height), vm.top, sel);
    let lines: Vec<Line> = doc.get(shown_lines.clone()).unwrap_or_default().to_vec();
    f.render_widget(Paragraph::new(lines), area);
    shown_lines
}
