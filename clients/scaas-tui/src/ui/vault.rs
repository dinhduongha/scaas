// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault screens (plan T14 part A, spec §5.10; feature `pqvault`): the list (each vault's id, chain, creator, admins and
//! members; a pending one marked, offering accept and decline), and an item (type, title, each field; a secret field drawn as
//! the fixed placeholder unless it is the one revealed). The UNAUDITED label first on both (CLI-PQV-08). Every string is
//! `Inert`. UNAUDITED.

use super::layout::wrapped;
use super::Look;
use crate::vm::vault::{offers, Item, Offer, Row, UNAUDITED};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

fn head(look: Look, title: &'static str) -> Vec<Line<'static>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    vec![
        Line::styled(UNAUDITED, bold),
        Line::styled(title, bold),
        Line::from(""),
    ]
}

fn offer_word(o: Offer) -> &'static str {
    match o {
        Offer::Accept => "accept",
        Offer::Decline => "decline",
        Offer::Unlock => "unlock",
    }
}

/// The vault list; `sel` the selected vault's index.
pub fn list(
    f: &mut Frame,
    area: Rect,
    rows: &[Row],
    sel: Option<usize>,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = head(look, "Vaults");
    if rows.is_empty() {
        doc.push(Line::from("  no vault found for this account"));
    }
    for (i, r) in rows.iter().enumerate() {
        let mark = if sel == Some(i) { "> " } else { "  " };
        let state = match (r.pending, r.verified) {
            (true, _) => "pending ",
            (false, false) => "unverified ",
            _ => "",
        };
        let lead = vec![Span::raw(mark), Span::raw(state), Span::raw("vault ")];
        doc.extend(wrapped(
            lead,
            4,
            r.id_text.text(look.ascii),
            w.saturating_sub(16),
        ));
        let ind = |l: &'static str, t: &str, doc: &mut Vec<Line<'static>>| {
            doc.extend(wrapped(vec![Span::raw(l)], 14, t, w.saturating_sub(14)));
        };
        ind("    chain     ", r.chain.text(look.ascii), &mut doc);
        ind("    creator   ", r.creator.text(look.ascii), &mut doc);
        for a in &r.admins {
            ind("    admin     ", a.text(look.ascii), &mut doc);
        }
        for (m, key) in &r.members {
            ind("    member    ", m.text(look.ascii), &mut doc);
            doc.push(Line::from(format!("              key id {key}")));
        }
        let o: Vec<&str> = offers(r).iter().map(|o| offer_word(*o)).collect();
        doc.push(Line::from(format!("    offers    {}", o.join(", "))));
        doc.push(Line::from(""));
    }
    let len = doc.len();
    f.render_widget(Paragraph::new(doc), area);
    0..len.min(usize::from(area.height))
}

/// One item: its type (unsupported when unknown), title and fields.
pub fn item(f: &mut Frame, area: Rect, it: &Item, sel: Option<usize>, look: Look) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = head(look, "Item");
    if it.unreadable {
        doc.push(Line::from("  this version cannot be read on this device"));
    } else {
        doc.extend(wrapped(
            vec![Span::raw("  type   ")],
            9,
            it.kind_text.text(look.ascii),
            w.saturating_sub(9),
        ));
        doc.extend(wrapped(
            vec![Span::raw("  title  ")],
            9,
            it.title.text(look.ascii),
            w.saturating_sub(9),
        ));
        if it.kind.is_none() {
            doc.push(Line::from("  unsupported item type: shown, never acted on"));
        }
        doc.push(Line::from(""));
        for (i, fl) in it.fields.iter().enumerate() {
            let mark = if sel == Some(i) { "> " } else { "  " };
            doc.extend(wrapped(
                vec![Span::raw(mark)],
                2,
                fl.name.text(look.ascii),
                w.saturating_sub(2),
            ));
            if let Some(v) = it.shown(i) {
                doc.extend(wrapped(
                    vec![Span::raw("      ")],
                    6,
                    v.text(look.ascii),
                    w.saturating_sub(6),
                ));
            }
        }
    }
    let len = doc.len();
    f.render_widget(Paragraph::new(doc), area);
    0..len.min(usize::from(area.height))
}
