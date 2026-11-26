// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The receive view: the row's name, seed and kind, then its id whole in groups of four; for an unverified row the SDK's code
//! `AccountUnverified` and no id. UNAUDITED.

use super::accounts::{mark_spans, MARKS, SEL};
use super::layout::wrapped;
use super::Look;
use crate::vm::accounts::Row;
use crate::vm::receive::{grouped, refused};
use crate::vm::seeds::Seeds;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

pub const UNVERIFIED: [&str; 2] = [
    "This seed is locked, so its rows are unverified:",
    "unlock it to see the id to receive on.",
];

pub fn draw(
    f: &mut Frame,
    area: Rect,
    row: Option<&Row>,
    seeds: &Seeds,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = vec![Line::from("Receive"), Line::from("")];
    match row {
        None => doc.push(Line::from("This account is not listed any more.")),
        Some(r) => {
            let mut lead = vec![Span::raw("  ")];
            lead.extend(mark_spans(&r.marks, look));
            doc.extend(wrapped(
                lead,
                SEL + MARKS,
                r.name.text(look.ascii),
                w.saturating_sub(SEL + MARKS),
            ));
            if let Some(s) = seeds.rows.iter().find(|s| s.id == r.info.seed) {
                doc.extend(wrapped(
                    vec![Span::raw("  seed ")],
                    7,
                    s.label.text(look.ascii),
                    w.saturating_sub(7),
                ));
            }
            doc.extend(wrapped(
                vec![Span::raw("  kind ")],
                7,
                r.kind.text(look.ascii),
                w.saturating_sub(7),
            ));
            doc.push(Line::from(""));
            if !r.info.verified {
                doc.push(Line::from(vec![Span::raw("  "), Span::raw(refused())]));
                for u in UNVERIFIED {
                    doc.extend(wrapped(vec![Span::raw("  ")], 2, u, w.saturating_sub(2)));
                }
            } else {
                doc.push(Line::from("  the id, whole, in groups of four:"));
                for g in grouped(&r.info.id_text) {
                    doc.extend(wrapped(
                        vec![Span::raw("  ")],
                        2,
                        g.text(look.ascii),
                        w.saturating_sub(2),
                    ));
                }
            }
        }
    }
    let n = doc.len().min(usize::from(area.height));
    f.render_widget(Paragraph::new(doc), area);
    0..n
}
