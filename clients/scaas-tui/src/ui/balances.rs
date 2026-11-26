// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The balances view: the account (its marks, name, id whole), the chain and block, the native balance, then each token with
//! the `unlisted` mark in its slot before the symbol and name, its amount with its decimals and its smallest units, and its
//! address whole. Scrolled by line or page. UNAUDITED.

use super::accounts::{chain_line, colour, mark_spans, MARKS, SEL};
use super::layout::{scroll, wrapped};
use super::messages::said;
use super::Look;
use crate::vm::accounts::{Accounts, Mark, Row};
use crate::vm::balances::{Bal, State};
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The token mark's slot (`unlisted` and two spaces): the symbol's column after [`SEL`].
pub const SLOT: usize = 10;

pub fn draw(
    f: &mut Frame,
    area: Rect,
    vm: &Accounts,
    b: &Bal,
    row: Option<&Row>,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = vec![];
    if let Some(r) = row {
        let mut lead = vec![Span::raw("  ")];
        lead.extend(mark_spans(&r.marks, look));
        doc.extend(wrapped(
            lead,
            SEL + MARKS,
            r.name.text(look.ascii),
            w.saturating_sub(SEL + MARKS),
        ));
        doc.extend(wrapped(
            vec![Span::raw("  id ")],
            5,
            r.id_text.text(look.ascii),
            w.saturating_sub(5),
        ));
    }
    doc.push(chain_line(vm, look));
    doc.push(Line::from(""));
    if vm.chain.is_none() {
        doc.push(Line::from(
            "No chain profile in this build: balances need one.",
        ));
    }
    let ind = SEL + SLOT;
    let room = w.saturating_sub(ind);
    let pad = || vec![Span::raw(" ".repeat(ind))];
    match &b.state {
        _ if vm.chain.is_none() => {}
        State::Reading => doc.push(Line::from("reading the balances")),
        State::Failed(code) => doc.extend(wrapped(
            vec![Span::raw("the balances could not be read: ")],
            2,
            &said(code),
            w.saturating_sub(32),
        )),
        State::Ready {
            block,
            native,
            rows,
        } => {
            doc.push(Line::from(format!("at block {block}")));
            match native {
                Some(n) => doc.extend(wrapped(
                    vec![Span::raw("native, smallest units: ")],
                    ind,
                    n.text(look.ascii),
                    room,
                )),
                None => doc.push(Line::from("native: none (a UA holds no native coin)")),
            }
            if rows.is_empty() {
                doc.push(Line::from("no token on this chain's profile"));
            }
            for t in rows {
                doc.push(Line::from(""));
                let mark = if t.unlisted {
                    Span::styled(
                        format!("{:<SLOT$}", Mark::Unlisted.word()),
                        look.style(Style::new().fg(colour(Mark::Unlisted))),
                    )
                } else {
                    Span::raw(" ".repeat(SLOT))
                };
                let label = format!("{}  {}", t.symbol.text(look.ascii), t.name.text(look.ascii));
                doc.extend(wrapped(vec![Span::raw("  "), mark], ind, &label, room));
                match (&t.amount, &t.unknown) {
                    (Some(a), _) => doc.extend(wrapped(pad(), ind, a.text(look.ascii), room)),
                    (None, Some(why)) => doc.extend(wrapped(
                        pad(),
                        ind,
                        &format!("amount unknown: {}", why.text(look.ascii)),
                        room,
                    )),
                    (None, None) => doc.push(Line::from(vec![
                        pad().remove(0),
                        Span::raw("balance not read"),
                    ])),
                }
                doc.extend(wrapped(pad(), ind, t.address_text.text(look.ascii), room));
            }
        }
    }
    // scrolled by the user only: nothing to keep in view
    let top = b
        .top
        .min(doc.len().saturating_sub(usize::from(area.height)));
    let shown = scroll(doc.len(), usize::from(area.height), top, top..top);
    let lines: Vec<Line> = doc.get(shown.clone()).unwrap_or_default().to_vec();
    f.render_widget(Paragraph::new(lines), area);
    shown
}
