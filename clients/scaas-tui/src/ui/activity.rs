// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The activity list (spec §5.5, CLI-TUI-03, CLI-TUI-07): each operation's state in words first, its entry and chain, then
//! its id whole. Plan T5's first half; the second half adds the actions and details. UNAUDITED.

use super::layout::wrapped;
use super::text::inert_value;
use super::Look;
use crate::vm::activity::{word, Activity};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

pub const EMPTY: &str = "No operations yet: send or pay from the accounts screen.";

pub fn draw(f: &mut Frame, area: Rect, a: &Activity, look: Look) -> Range<usize> {
    let width = usize::from(area.width);
    let mut lines = vec![];
    if a.rows.is_empty() {
        lines.push(Line::from(EMPTY));
    }
    for r in &a.rows {
        let sel = a.selected.as_deref() == Some(r.op.as_str());
        let style = look.style(if sel {
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        });
        let head = format!(
            "{}  {}  {}",
            word(&r.state),
            inert_value(&r.entry).text(look.ascii),
            inert_value(&r.chain).text(look.ascii)
        );
        let lead = vec![Span::raw(if sel { "> " } else { "  " })];
        lines.extend(
            wrapped(lead, 2, &head, width.saturating_sub(2))
                .into_iter()
                .map(|l| l.style(style)),
        );
        let id = format!("op {}", inert_value(&r.op).text(look.ascii));
        lines.extend(wrapped(
            vec![Span::raw("    ")],
            4,
            &id,
            width.saturating_sub(4),
        ));
    }
    let n = lines.len().min(usize::from(area.height));
    f.render_widget(Paragraph::new(lines), area);
    0..n
}
