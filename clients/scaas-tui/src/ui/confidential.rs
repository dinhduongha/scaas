// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A confidential family's view of an account row (plan T8, spec §5.6): the family by name (Zether and PQZ apart), the row,
//! the note that amounts are the holder's only, then each decrypted balance held for the row (token, amount, block) as read.
//! Every string is `Inert`. UNAUDITED.

use super::layout::wrapped;
use super::Look;
use crate::vm::accounts::Row;
use crate::vm::confidential::{Family, NOTE};
use crate::vm::Decrypted;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

pub fn draw(
    f: &mut Frame,
    area: Rect,
    family: Family,
    row: Option<&Row>,
    held: &[Decrypted],
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut doc = vec![
        Line::styled(format!("{} (confidential)", family.name()), bold),
        Line::from(""),
    ];
    match row {
        None => doc.push(Line::from("This account is not listed any more.")),
        Some(r) => {
            doc.extend(wrapped(
                vec![Span::raw("  ")],
                2,
                r.name.text(look.ascii),
                w.saturating_sub(2),
            ));
            doc.extend(wrapped(
                vec![Span::raw("  id ")],
                5,
                r.id_text.text(look.ascii),
                w.saturating_sub(5),
            ));
            doc.push(Line::from(""));
            doc.extend(NOTE.iter().map(|s| Line::from(*s)));
            doc.push(Line::from(""));
            let mine: Vec<&Decrypted> = held
                .iter()
                .filter(|d| d.family == family.name() && d.account == r.info.id_text)
                .collect();
            if mine.is_empty() {
                doc.push(Line::from("  no balance read: Enter reads one"));
            }
            for d in mine {
                doc.extend(wrapped(
                    vec![Span::raw("  token  ")],
                    9,
                    d.token.text(look.ascii),
                    w.saturating_sub(9),
                ));
                doc.extend(wrapped(
                    vec![Span::raw("  amount ")],
                    9,
                    d.amount.text(look.ascii),
                    w.saturating_sub(9),
                ));
                doc.push(Line::from(format!("  at final block {}", d.block)));
            }
        }
    }
    let n = doc.len().min(usize::from(area.height));
    f.render_widget(Paragraph::new(doc), area);
    0..n
}
