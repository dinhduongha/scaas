// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The DEX's view of an account row (plan T9, spec §5.7): the chain and the row's id whole, the markets with each pair token's
//! address whole and its mark (`listed` / `unlisted`), the selected market's ticker, depth and recent trades, the row's open
//! orders, each answer as `path: value` lines already filtered (`vm::dex::lines`); a failed read by its code. UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::text::{inert_value, Inert};
use super::Look;
use crate::vm::dex::{Dex, Lines, Read, LINES_MAX, NOTE};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The selection's column.
const SEL: usize = 2;

/// One `key value` line (wrapped whole) after `indent` spaces.
fn pair(
    out: &mut Vec<Line<'static>>,
    indent: usize,
    key: &Inert,
    value: &Inert,
    look: Look,
    w: usize,
) {
    let lead = format!("{:indent$}{}: ", "", key.text(look.ascii));
    let n = lead.len();
    out.extend(wrapped(
        vec![Span::raw(lead)],
        n.min(w / 2),
        value.text(look.ascii),
        w.saturating_sub(n),
    ));
}

/// An answer's lines, at most [`LINES_MAX`].
fn answer(out: &mut Vec<Line<'static>>, title: &'static str, l: &Lines, look: Look, w: usize) {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    out.push(Line::styled(title, bold));
    match l {
        None => out.push(Line::from("  reading")),
        Some(Err(c)) => out.extend(wrapped(
            vec![Span::raw("  not read: ")],
            12,
            &said(c),
            w.saturating_sub(12),
        )),
        Some(Ok(v)) if v.is_empty() => out.push(Line::from("  none")),
        Some(Ok(v)) => {
            for (k, x) in v.iter().take(LINES_MAX) {
                pair(out, 2, k, x, look, w);
            }
            if v.len() > LINES_MAX {
                out.push(Line::from(format!(
                    "  ... {} more lines",
                    v.len() - LINES_MAX
                )));
            }
        }
    }
    out.push(Line::from(""));
}

/// The rows an answer held past the cap, said.
fn more(doc: &mut Vec<Line<'static>>, n: usize, what: &str) {
    if n > 0 {
        doc.push(Line::from(format!("  ... {n} more {what}, not listed")));
    }
}

/// The view into `area`: the document lines drawn and its length.
pub fn draw(f: &mut Frame, area: Rect, d: &Dex, look: Look) -> (Range<usize>, usize) {
    let w = usize::from(area.width);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let v = |s: &str| inert_value(s);
    let mut doc = vec![Line::styled("DEX", bold)];
    pair(&mut doc, 0, &v("chain"), &v(&d.chain), look, w);
    pair(&mut doc, 0, &v("account"), &v(&d.maker), look, w);
    doc.extend(wrapped(vec![], 0, NOTE, w));
    if let Some(n) = &d.note {
        doc.extend(wrapped(vec![], 0, n.text(look.ascii), w));
    }
    doc.push(Line::from(""));
    let mut keep = 0..0;
    doc.push(Line::styled("Markets", bold));
    if let Some(x) = &d.dex {
        pair(&mut doc, 2, &v("dex"), &v(x), look, w);
    }
    for (i, p) in d.pairs.iter().enumerate() {
        let at = doc.len();
        let mark = if i == d.sel { ">" } else { " " };
        doc.push(Line::from(format!("{mark:<SEL$}market {}", p.id)));
        for (side, t) in [("base", &p.base), ("quote", &p.quote)] {
            pair(
                &mut doc,
                4,
                &v(side),
                &v(&format!("{} {}", t, d.mark(t))),
                look,
                w,
            );
        }
        if i == d.sel {
            keep = at..doc.len();
        }
    }
    more(&mut doc, d.more.0, "markets");
    doc.push(Line::from(""));
    answer(&mut doc, "Markets: the answer", &d.markets, look, w);
    if let Some(m) = d.market {
        doc.push(Line::from(format!("Market {m}")));
        answer(&mut doc, Read::Ticker.title(), &d.ticker, look, w);
        answer(&mut doc, Read::Depth.title(), &d.depth, look, w);
        answer(&mut doc, Read::Trades.title(), &d.trades, look, w);
    }
    doc.push(Line::styled(Read::Orders.title(), bold));
    for (i, o) in d.open.iter().enumerate() {
        let at = doc.len();
        let mark = if d.pairs.len() + i == d.sel { ">" } else { " " };
        doc.push(Line::from(format!("{mark:<SEL$}order {}", i + 1)));
        for (k, x) in crate::vm::dex::lines(o).iter().take(LINES_MAX) {
            pair(&mut doc, 4, k, x, look, w);
        }
        if d.pairs.len() + i == d.sel {
            keep = at..doc.len();
        }
    }
    more(&mut doc, d.more.1, "orders");
    if d.open.is_empty() {
        answer(&mut doc, "Orders: the answer", &d.orders, look, w);
    }
    let len = doc.len();
    let keep = if d.follow { keep } else { 0..0 };
    let shown = scroll(len, usize::from(area.height), d.top, keep);
    let lines: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(lines), area);
    (shown, len)
}
