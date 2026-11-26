// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Render functions: pure functions of the view models onto ratatui widgets, taking [`text::Inert`] and the TUI's own
//! `&'static str` only (CLI-TUI-05). Plan T2 adds the screens. UNAUDITED.
pub mod text;

use ratatui::text::Line;
use text::Inert;

/// One line of outside text.
pub fn line(t: &Inert, ascii: bool) -> Line<'_> {
    Line::from(t.text(ascii))
}
