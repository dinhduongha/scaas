// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seed list: each row's marks first, as words at a fixed column, then the label wrapped whole (never cut); `>` marks
//! the selected row. The view scrolls to keep the selection on screen. UNAUDITED.

use super::layout::{wrap, wrapped};
use super::messages::said;
use super::text::inert_label;
use super::Look;
use crate::vm::seeds::{Flow, Mark, Note, Seeds};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;
use std::ops::Range;

fn colour(m: Mark) -> Color {
    match m {
        Mark::Unlocked => Color::Green,
        Mark::Locked => Color::Blue,
        Mark::BackupPending | Mark::ShortSeed | Mark::ImportedKey => Color::Yellow,
    }
}

/// The column a mark kind sits in: the lock state, the backup, the warnings (several in one slot are all drawn).
fn slot(m: Mark) -> usize {
    match m {
        Mark::Unlocked | Mark::Locked => 0,
        Mark::BackupPending => 1,
        Mark::ShortSeed | Mark::ImportedKey => 2,
    }
}

/// A row's marks in `k`, and their width joined by one space.
fn in_slot(marks: &[Mark], k: usize) -> (Vec<Mark>, usize) {
    let v: Vec<Mark> = marks.iter().copied().filter(|m| slot(*m) == k).collect();
    let w = v
        .iter()
        .map(|m| m.word().len() + 1)
        .sum::<usize>()
        .saturating_sub(1);
    (v, w)
}

/// The list into `area`; the range of document lines drawn.
pub fn list(f: &mut Frame, area: Rect, vm: &Seeds, look: Look) -> Range<usize> {
    let note = match vm.flow {
        Flow::Reading => Some(Line::from("reading the seeds")),
        Flow::Failed(code) => Some(Line::from(vec![
            Span::raw("the seeds could not be read: "),
            Span::raw(said(code)),
        ])),
        Flow::Ready if vm.rows.is_empty() => Some(Line::from("No seed in this data directory.")),
        Flow::Ready => None,
    };
    if let Some(l) = note {
        f.render_widget(Paragraph::new(l).wrap(Wrap { trim: false }), area);
        return 0..1;
    }
    // each slot as wide as its widest word in the list (0 when no row has one), two spaces after it
    let mut slots = [0usize; 3];
    for (k, w) in slots.iter_mut().enumerate() {
        *w = vm
            .rows
            .iter()
            .map(|r| in_slot(&r.marks, k).1)
            .max()
            .unwrap_or(0);
    }
    let col: usize = slots.iter().filter(|w| **w > 0).map(|w| w + 2).sum();
    let room = usize::from(area.width).saturating_sub(2 + col);
    let sel = vm.index();
    let mut doc: Vec<Line> = vec![];
    if vm.search.active || !vm.search.query.is_empty() {
        doc.push(Line::from(vec![
            Span::raw(if vm.search.active {
                "search: "
            } else {
                "filter (Esc clears): "
            }),
            Span::raw(inert_label(&vm.search.query).text(look.ascii).to_string()),
        ]));
        doc.push(Line::from(""));
    }
    let shown = vm.visible();
    if shown.is_empty() {
        doc.push(Line::from("No seed label holds the search."));
    }
    let mut sel_lines = 0..0;
    for (i, r) in shown.into_iter().enumerate() {
        let first = doc.len();
        let chosen = sel == Some(i);
        let mut spans = vec![Span::raw(if chosen { "> " } else { "  " })];
        for (k, w) in slots.iter().enumerate().filter(|(_, w)| **w > 0) {
            let (marks, used) = in_slot(&r.marks, k);
            for (n, m) in marks.iter().enumerate() {
                if n > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    m.word(),
                    look.style(Style::new().fg(colour(*m))),
                ));
            }
            spans.push(Span::raw(" ".repeat(w - used + 2)));
        }
        let label = look.style(if chosen {
            Style::new().add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        });
        for (n, piece) in wrap(r.label.text(look.ascii), room).into_iter().enumerate() {
            if n > 0 {
                spans = vec![Span::raw(" ".repeat(2 + col))];
            }
            spans.push(Span::styled(piece, label));
            doc.push(Line::from(std::mem::take(&mut spans)));
        }
        // a hidden set of this seed (spec §5.3, Fable I3): session only, not followed after lock
        for _ in vm.hidden.iter().filter(|h| h.seed == r.id) {
            doc.push(Line::from(vec![
                Span::raw(" ".repeat(2 + col)),
                Span::raw("hidden set, this session only: not followed after lock"),
            ]));
        }
        if chosen {
            sel_lines = first..doc.len();
        }
    }
    match vm.note {
        Some(Note::Abandoned(n)) => {
            doc.push(Line::from(""));
            doc.push(Line::from(format!(
                "A hidden set was locked: its operations are not followed after lock ({n})."
            )));
        }
        Some(Note::Code(code)) => {
            doc.push(Line::from(""));
            doc.extend(wrapped(
                vec![Span::raw("The SDK refused: ")],
                2,
                &said(code),
                usize::from(area.width).saturating_sub(17),
            ));
        }
        Some(Note::Said(text)) => {
            doc.push(Line::from(""));
            doc.extend(wrapped(vec![], 0, text, usize::from(area.width)));
        }
        None => {}
    }
    let h = usize::from(area.height);
    let mut top = vm.top.min(doc.len().saturating_sub(h));
    if sel_lines.start < top {
        top = sel_lines.start;
    } else if sel_lines.end > top + h {
        top = sel_lines.end - h;
    }
    let end = (top + h).min(doc.len());
    let shown: Vec<Line> = doc.get(top..end).unwrap_or_default().to_vec();
    f.render_widget(Paragraph::new(shown), area);
    top..end
}
