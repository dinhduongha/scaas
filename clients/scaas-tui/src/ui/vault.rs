// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault screens (plan T14 part A, spec §5.10; feature `pqvault`): the list (each vault's id, chain, creator, admins and
//! members; a pending one marked, offering accept and decline), an unlocked vault's items by type and title, and an item
//! (type, title, each field; a secret field drawn as the fixed placeholder unless it is the one revealed). The UNAUDITED label
//! first on each (CLI-PQV-08), then the instance and where it came from (owner 2026-11-27). Every string is `Inert`.
//! UNAUDITED.

use super::layout::wrapped;
use super::messages::said;
use super::Look;
use crate::ui::text::inert_value;
use crate::vm::vault::{offers, At, Item, Offer, Open, Row, Vault, UNAUDITED};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

fn head(look: Look, title: &'static str, at: Option<&At>, w: usize) -> Vec<Line<'static>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut doc = vec![Line::styled(UNAUDITED, bold)];
    if let Some(a) = at {
        doc.push(Line::from(format!("instance {}", a.source())));
        let text = format!("{} on {}", a.contract, a.chain);
        doc.extend(wrapped(
            vec![Span::raw("  ")],
            2,
            inert_value(&text).text(look.ascii),
            w.saturating_sub(2),
        ));
    }
    doc.push(Line::styled(title, bold));
    doc.push(Line::from(""));
    doc
}

fn offer_word(o: Offer) -> &'static str {
    match o {
        Offer::Accept => "accept",
        Offer::Decline => "decline",
        Offer::Unlock => "unlock",
    }
}

fn show(f: &mut Frame, area: Rect, doc: Vec<Line<'static>>) -> Range<usize> {
    let len = doc.len();
    f.render_widget(Paragraph::new(doc), area);
    0..len.min(usize::from(area.height))
}

/// The view as it stands: reading, a refusal by its code, the list, the items, an item.
pub fn draw(f: &mut Frame, area: Rect, v: &Vault, look: Look) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let at = v.at.as_ref().and_then(|a| a.as_ref().ok());
    let lead = |title| {
        let mut d = head(look, title, at, w);
        if let Some(n) = v.note {
            d.extend(wrapped(
                vec![Span::raw("  ")],
                2,
                &said(n),
                w.saturating_sub(2),
            ));
        }
        d
    };
    let failed = match (&v.at, &v.rows) {
        (Some(Err(c)), _) | (_, Some(Err(c))) => Some(*c),
        _ => None,
    };
    if let Some(c) = failed {
        let mut d = lead("Vaults");
        d.extend(wrapped(
            vec![Span::raw("  the vaults could not be read: ")],
            2,
            &said(c),
            w.saturating_sub(34),
        ));
        d.push(Line::from("  Enter reads them again"));
        return show(f, area, d);
    }
    match (&v.open, v.item()) {
        (Some(o), Some(it)) => item(f, area, it, Some(o.field), at, look),
        (Some(o), None) => items(f, area, o, v.open_row(), at, look),
        (None, _) if v.rows.is_none() => {
            let mut d = lead("Vaults");
            d.push(Line::from("  reading the vaults..."));
            show(f, area, d)
        }
        (None, _) => {
            let mut d = lead("Vaults");
            list_lines(&mut d, v.rows(), Some(v.sel), look, w);
            show(f, area, d)
        }
    }
}

fn list_lines(
    doc: &mut Vec<Line<'static>>,
    rows: &[Row],
    sel: Option<usize>,
    look: Look,
    w: usize,
) {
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
        let room = w.saturating_sub(mark.len() + state.len() + 6);
        let lead = vec![Span::raw(mark), Span::raw(state), Span::raw("vault ")];
        doc.extend(wrapped(lead, 4, r.id_text.text(look.ascii), room));
        let ind = |l: &'static str, t: &str, doc: &mut Vec<Line<'static>>| {
            doc.extend(wrapped(vec![Span::raw(l)], 14, t, w.saturating_sub(14)));
        };
        ind("    chain     ", r.chain.text(look.ascii), doc);
        ind("    creator   ", r.creator.text(look.ascii), doc);
        for a in &r.admins {
            ind("    admin     ", a.text(look.ascii), doc);
        }
        for (m, key) in &r.members {
            ind("    member    ", m.text(look.ascii), doc);
            doc.push(Line::from(format!("              key id {key}")));
        }
        let o: Vec<&str> = offers(r).iter().map(|o| offer_word(*o)).collect();
        doc.push(Line::from(format!("    offers    {}", o.join(", "))));
        doc.push(Line::from(""));
    }
}

/// The vault list; `sel` the selected vault's index.
pub fn list(
    f: &mut Frame,
    area: Rect,
    rows: &[Row],
    sel: Option<usize>,
    at: Option<&At>,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = head(look, "Vaults", at, w);
    list_lines(&mut doc, rows, sel, look, w);
    show(f, area, doc)
}

/// An unlocked vault's items by type and title.
pub fn items(
    f: &mut Frame,
    area: Rect,
    o: &Open,
    row: Option<&Row>,
    at: Option<&At>,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = head(look, "Items", at, w);
    if let Some(r) = row {
        doc.extend(wrapped(
            vec![Span::raw("  vault ")],
            8,
            r.id_text.text(look.ascii),
            w.saturating_sub(8),
        ));
        doc.push(Line::from(""));
    }
    if o.items.is_empty() {
        doc.push(Line::from("  no item in this vault"));
    }
    for (i, it) in o.items.iter().enumerate() {
        let mark = if o.sel == i { "> " } else { "  " };
        let kind = match (it.unreadable, it.kind) {
            (true, _) => "unreadable",
            (false, None) => "unsupported",
            (false, Some(_)) => it.kind_text.text(look.ascii),
        };
        let lead = vec![Span::raw(mark), Span::raw(format!("{kind:<12} "))];
        doc.extend(wrapped(
            lead,
            15,
            it.title.text(look.ascii),
            w.saturating_sub(15),
        ));
    }
    show(f, area, doc)
}

/// One item: its type (unsupported when unknown), title and fields; `sel` the selected field.
pub fn item(
    f: &mut Frame,
    area: Rect,
    it: &Item,
    sel: Option<usize>,
    at: Option<&At>,
    look: Look,
) -> Range<usize> {
    let w = usize::from(area.width).saturating_sub(2);
    let mut doc = head(look, "Item", at, w);
    if it.unreadable {
        doc.push(Line::from("  this version cannot be read on this device"));
        return show(f, area, doc);
    }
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
    if it.deleted() {
        doc.push(Line::from(
            "  deleted: a tombstone version; the earlier versions' bytes stay",
        ));
    }
    doc.push(Line::from(format!("  version {}", it.version)));
    doc.push(Line::from(""));
    for (i, fl) in it.drawn() {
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
    show(f, area, doc)
}
