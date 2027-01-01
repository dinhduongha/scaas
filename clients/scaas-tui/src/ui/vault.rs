// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault screens (plan T14 part A, spec §5.10; feature `pqvault`): the list (each vault's id, chain, creator, admins and
//! members; a pending one marked, offering accept and decline), an unlocked vault's items by type and title, and an item
//! (type, title, each field; a secret field drawn as the fixed placeholder unless it is the one revealed). The UNAUDITED label
//! first on each (CLI-PQV-0008), then the instance and where it came from (owner 2026-11-27). Every string is `Inert`.
//! UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::Look;
use crate::ui::text::inert_value;
use crate::vm::vault::{offers, At, Item, Offer, Open, Row, Vault, NOT_HOME, UNAUDITED};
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

/// The document from `top` (moved so the lines `keep`, the selection, are on it): the lines drawn and the document's length.
fn show(
    f: &mut Frame,
    area: Rect,
    doc: Vec<Line<'static>>,
    top: usize,
    keep: Range<usize>,
) -> (Range<usize>, usize) {
    let len = doc.len();
    let shown = scroll(len, usize::from(area.height), top, keep);
    let lines: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(lines), area);
    (shown, len)
}

/// The view's note, a refusal at a copy with the vault's home.
fn note(v: &Vault, look: Look, w: usize) -> Vec<Line<'static>> {
    let Some(n) = v.note else { return vec![] };
    let lead = || vec![Span::raw("  ")];
    let mut d = wrapped(lead(), 2, &said(n), w.saturating_sub(2));
    let row = v.row_shown().filter(|_| n == NOT_HOME);
    if let Some(h) = row.and_then(|r| r.home.as_ref()) {
        d.extend(home_line(h, look, w));
    }
    d
}

/// A copy's home.
fn home_line(h: &crate::ui::text::Inert, look: Look, w: usize) -> Vec<Line<'static>> {
    let lead = vec![Span::raw("    home      ")];
    wrapped(lead, 14, h.text(look.ascii), w.saturating_sub(14))
}

/// The view as it stands: reading, a refusal by its code, the list, the items, an item; scrolled from the view's top,
/// following the selection unless a page key moved the view.
pub fn draw(f: &mut Frame, area: Rect, v: &Vault, look: Look) -> (Range<usize>, usize) {
    let w = usize::from(area.width).saturating_sub(2);
    let at = v.at.as_ref().and_then(|a| a.as_ref().ok());
    let lead = |title| {
        let mut d = head(look, title, at, w);
        d.extend(note(v, look, w));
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
        return show(f, area, d, 0, 0..0);
    }
    let follow = |k: Range<usize>| if v.follow { k } else { 0..0 };
    let (mut doc, mut keep) = match (&v.open, v.item()) {
        (Some(o), Some(it)) => item_doc(it, Some(o.field), at, look, w),
        (Some(o), None) => items_doc(o, v.open_row(), at, look, w),
        (None, _) if v.rows.is_none() => {
            let mut d = lead("Vaults");
            d.push(Line::from("  reading the vaults..."));
            (d, 0..0)
        }
        (None, _) => {
            let mut d = lead("Vaults");
            let keep = list_lines(&mut d, v.rows(), Some(v.sel), &v.kinds, look, w);
            (d, keep)
        }
    };
    // an open vault's note under the head, as on the list
    if v.open.is_some() {
        let n = note(v, look, w);
        let top = head(look, "", at, w).len();
        keep = keep.start + n.len()..keep.end + n.len();
        doc.splice(top..top, n);
    }
    show(f, area, doc, v.top, follow(keep))
}

type Kinds = std::collections::BTreeMap<String, Result<u16, &'static str>>;

/// A UA's kind under its line: read, refused by its code, or not read yet.
fn kind_line(kinds: &Kinds, ua: &crate::ui::text::Inert) -> Line<'static> {
    Line::from(match kinds.get(ua.text(false)) {
        Some(Ok(k)) => format!("              kind 0x{k:04x}"),
        Some(Err(c)) => format!(
            "              kind not read: {}",
            crate::ui::text::node_code(c).text(false)
        ),
        None => "              kind: reading".to_string(),
    })
}

/// The rows' lines (each UA with its kind); the selected row's lines returned.
fn list_lines(
    doc: &mut Vec<Line<'static>>,
    rows: &[Row],
    sel: Option<usize>,
    kinds: &Kinds,
    look: Look,
    w: usize,
) -> Range<usize> {
    if rows.is_empty() {
        doc.push(Line::from("  no vault found for this account"));
    }
    let mut keep = 0..0;
    for (i, r) in rows.iter().enumerate() {
        let start = doc.len();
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
        if let Some(h) = &r.home {
            doc.push(Line::from("    a copy: changes are made at its home"));
            doc.extend(home_line(h, look, w));
        }
        ind("    creator   ", r.creator.text(look.ascii), doc);
        doc.push(kind_line(kinds, &r.creator));
        for a in &r.admins {
            ind("    admin     ", a.text(look.ascii), doc);
            doc.push(kind_line(kinds, a));
        }
        for (m, key) in &r.members {
            ind("    member    ", m.text(look.ascii), doc);
            doc.push(kind_line(kinds, m));
            doc.push(Line::from(format!("              key id {key}")));
        }
        let o: Vec<&str> = offers(r).iter().map(|o| offer_word(*o)).collect();
        doc.push(Line::from(format!("    offers    {}", o.join(", "))));
        if sel == Some(i) {
            keep = start..doc.len();
        }
        doc.push(Line::from(""));
    }
    keep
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
    let keep = list_lines(&mut doc, rows, sel, &Kinds::new(), look, w);
    show(f, area, doc, 0, keep).0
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
    let (doc, keep) = items_doc(o, row, at, look, w);
    show(f, area, doc, 0, keep).0
}

fn items_doc(
    o: &Open,
    row: Option<&Row>,
    at: Option<&At>,
    look: Look,
    w: usize,
) -> (Vec<Line<'static>>, Range<usize>) {
    let mut doc = head(look, "Items", at, w);
    let mut keep = 0..0;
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
        let start = doc.len();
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
        if o.sel == i {
            keep = start..doc.len();
        }
    }
    (doc, keep)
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
    let (doc, keep) = item_doc(it, sel, at, look, w);
    show(f, area, doc, 0, keep).0
}

fn item_doc(
    it: &Item,
    sel: Option<usize>,
    at: Option<&At>,
    look: Look,
    w: usize,
) -> (Vec<Line<'static>>, Range<usize>) {
    let mut doc = head(look, "Item", at, w);
    let mut keep = 0..0;
    if it.unreadable {
        doc.push(Line::from("  this version cannot be read on this device"));
        return (doc, keep);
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
        let start = doc.len();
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
        if sel == Some(i) {
            keep = start..doc.len();
        }
    }
    (doc, keep)
}
