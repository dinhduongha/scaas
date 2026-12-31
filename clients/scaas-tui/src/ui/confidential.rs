// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A confidential family's view of an account row (plan T8, spec §5.6): the family by name (Zether and PQZ apart), the row,
//! the note that amounts are the holder's only, then each decrypted balance held for the row on the chosen chain (token,
//! which of its balances, amount, block) as read.
//! Every string is `Inert`. UNAUDITED.

use super::layout::{scroll, wrapped};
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
    (row, chain): (Option<&Row>, &str),
    held: &[Decrypted],
    top: usize,
    look: Look,
) -> (Range<usize>, usize) {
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
                .filter(|d| {
                    d.family == family.name() && d.account == r.info.id_text && d.chain == chain
                })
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
                doc.push(Line::from(format!("  of     {}", d.part.text(look.ascii))));
                doc.extend(wrapped(
                    vec![Span::raw("  amount ")],
                    9,
                    &format!("{} smallest units", d.amount.text(look.ascii)),
                    w.saturating_sub(9),
                ));
                doc.push(Line::from(format!("  at final block {}", d.block)));
            }
        }
    }
    let len = doc.len();
    let shown = scroll(len, usize::from(area.height), top, 0..0);
    let view: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(view), area);
    (shown, len)
}
