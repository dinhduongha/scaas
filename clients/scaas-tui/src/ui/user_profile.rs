// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The user profiles' picker (CLI-UPR-0016): the visible names, each with whether a passphrase protects it. UNAUDITED.

use super::layout::wrap;
use super::messages::said;
use super::Look;
use crate::vm::user_profile::Picker;
use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The picker into `area`; the document lines drawn.
pub fn picker(f: &mut Frame, area: Rect, vm: &Picker, look: Look) -> Range<usize> {
    let mut doc: Vec<Line> = vec![Line::from("The user profile to open:"), Line::default()];
    let mut at = 0;
    match &vm.rows {
        None => doc.push(Line::from("reading the user profiles")),
        Some(rows) => {
            for (i, r) in rows.iter().enumerate() {
                if i == vm.sel {
                    at = doc.len();
                }
                let mark = if i == vm.sel { "> " } else { "  " };
                let state = match r.protected {
                    true => "passphrase",
                    false => "no passphrase",
                };
                doc.push(Line::from(format!(
                    "{mark}{state:<15}{}",
                    r.shown.text(look.ascii)
                )));
            }
        }
    }
    if vm.busy {
        doc.extend([Line::default(), Line::from("working: waiting for the SDK")]);
    }
    if let Some(n) = vm.note {
        doc.push(Line::default());
        doc.extend(
            wrap(&said(n), usize::from(area.width))
                .into_iter()
                .map(|l| Line::from(l.to_owned())),
        );
    }
    let h = usize::from(area.height);
    let top = (at + 1).saturating_sub(h);
    let end = doc.len().min(top + h);
    let shown: Vec<Line> = doc.drain(top..end).collect();
    f.render_widget(Paragraph::new(shown), area);
    top..end
}
