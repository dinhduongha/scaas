// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chat screens (plan T14 part B1, spec §5.10, CLI-TUI-0031; feature `pqchat`): the Matrix client's state, the list (pending
//! PqChat sessions first, apart; then the Matrix invites and rooms), a Matrix room's timeline (time, author, text), and the
//! device verification (SAS: the emoji or the step, compare, then match / mismatch / cancel). Every name, id and body is
//! untrusted text drawn inert (CLI-TUI-0005): Markdown and HTML are shown as their text, never rendered; escapes, bidi
//! controls and links are drawn escaped. No secret is ever drawn here: the password and the recovery key live in secret
//! fields only. UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::topics::utc;
use super::Look;
use crate::ui::text::inert_value;
use crate::vm::chat::{
    Chat, Client, Pane, Preview, Room, Row, Sas, Tree, Warn, ASKS_SPEND, HEAD, NOT_SIGNED_IN,
};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scaas_matrix::{ItemKind, Step, TimelineItem, Trust};
use std::ops::Range;

type Doc = Vec<Line<'static>>;

/// The lines of one message drawn at most.
pub const LINES_MAX: usize = 40;

fn put(doc: &mut Doc, lead: String, text: &str, look: Look, w: usize) {
    let n = lead.chars().count();
    doc.extend(wrapped(
        vec![Span::raw(lead)],
        n,
        inert_value(text).text(look.ascii),
        w.saturating_sub(n),
    ));
}

fn step_word(s: Step) -> &'static str {
    match s {
        Step::Requested => "requested: accept it to go on",
        Step::Ready => "ready: start the emoji comparison",
        Step::SasStarted => "started: waiting for both sides",
        Step::SasEmoji => "compare the emoji below with the other device",
        Step::Confirmed => "you confirmed: waiting for the other device",
        Step::Verified => "verified",
        Step::Mismatch => "cancelled: the emoji did not match",
        Step::Cancelled => "cancelled",
        Step::TimedOut => "timed out",
    }
}

fn trust_word(t: Trust) -> &'static str {
    match t {
        Trust::Verified => "",
        Trust::Unverified => " (unverified device)",
        Trust::Changed => " (WARNING: the sender's identity changed)",
        Trust::Unencrypted => " (WARNING: sent in the clear in an encrypted room)",
        Trust::Unknown => "",
    }
}

fn sas(doc: &mut Doc, s: &Sas, look: Look, w: usize, bold: Style) {
    doc.push(Line::styled("Device verification (SAS)", bold));
    put(doc, "  from ".into(), &s.flow.user, look, w);
    put(doc, "  device ".into(), &s.device, look, w);
    doc.push(Line::from(format!("  {}", step_word(s.step))));
    if let Some(e) = &s.emoji {
        for (i, (sym, name)) in e.iter().enumerate() {
            // the crate's emoji table: a symbol and its name; the ASCII look draws the name only
            // the crate's SAS table: a symbol (drawn as a label: a symbol of width 1 or 2 is kept) and its name; the ASCII
            // look draws the name only
            let sym = crate::ui::text::inert_label(sym);
            let line = if look.ascii {
                format!("  {}. {}", i + 1, inert_value(name).text(true))
            } else {
                format!(
                    "  {}. {}  {}",
                    i + 1,
                    sym.text(false),
                    inert_value(name).text(false)
                )
            };
            doc.push(Line::from(line));
        }
        doc.push(Line::from("  o: they match / they do not match / cancel"));
    } else {
        doc.push(Line::from("  o: the verification's actions"));
    }
}

fn item(doc: &mut Doc, i: &TimelineItem, look: Look, w: usize) {
    let head = format!(
        "{} {}{}",
        utc(i.ts / 1000),
        if i.encrypted { "encrypted" } else { "plain" },
        trust_word(i.verification)
    );
    doc.push(Line::from(head));
    put(doc, "  from ".into(), &i.sender, look, w);
    match &i.kind {
        ItemKind::Text(b) | ItemKind::Notice(b) => {
            let lines: Vec<&str> = b.split('\n').collect();
            for l in lines.iter().take(LINES_MAX) {
                put(doc, "    ".into(), l, look, w);
            }
            if lines.len() > LINES_MAX {
                doc.push(Line::from(format!(
                    "    ({} more lines)",
                    lines.len() - LINES_MAX
                )));
            }
        }
        ItemKind::Undecryptable => doc.push(Line::from("    (cannot be decrypted on this device)")),
        ItemKind::PqChatNeedsScaasBuild => doc.push(Line::from(
            "    (a PqChat event in a Matrix room: not shown)",
        )),
        ItemKind::Other => doc.push(Line::from("    (an event of another kind)")),
    }
}

fn room(doc: &mut Doc, r: &Room, look: Look, w: usize, bold: Style) {
    doc.push(Line::styled("Matrix room", bold));
    put(doc, "  ".into(), &r.name, look, w);
    if let Some(n) = r.note {
        put(doc, "  ".into(), &said(n), look, w);
    }
    doc.push(Line::from(if r.before.is_some() {
        "  Enter: older messages   o: write a message"
    } else {
        "  o: write a message"
    }));
    if r.items.is_empty() {
        doc.push(Line::from("  no messages read yet"));
    }
    for i in &r.items {
        item(doc, i, look, w);
    }
}

/// A tree session's state as this device replays it (plan B2c): its head and whether it is followed, then the compromise
/// warnings (pqchat-core.md "A compromise warning (owner)", F-1): what each warned commit changed and the leaves it added
/// still in the tree, with what a refresh does not end; the leaves under review.
fn tree(doc: &mut Doc, t: &Tree, w: usize) {
    let mut head = format!("  TreeKEM (groupMode 1): head epoch {}", t.head);
    match (t.ended, t.followed) {
        (Some(n), _) => head.push_str(&format!(
            ", ENDED for this device at epoch {n}: its earlier messages stay readable, nothing is written"
        )),
        (None, true) => head.push_str(", followed"),
        (None, false) => head.push_str(", not followed: nothing is sent"),
    }
    if t.unconfirmed {
        head.push_str(", not confirmed by a strict majority");
    }
    if t.closed {
        head.push_str(", closed: no member left");
    }
    say(doc, &head, w);
    if t.pin_replaced {
        say(
            doc,
            "  the stored pin was replaced: a strict majority served another record at its number",
            w,
        );
    }
    let leaves = |l: &[u32]| {
        if l.is_empty() {
            "none".to_string()
        } else {
            l.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        }
    };
    let what = |x: &Warn| {
        format!(
            "{} leaves added, {} removed, admins {}; its leaves still in the tree: {}",
            x.adds,
            x.removes,
            if x.admins_changed {
                "changed"
            } else {
                "unchanged"
            },
            leaves(&x.leaves_left)
        )
    };
    for x in &t.warnings {
        let l = format!(
            "  COMPROMISE WARNING, epoch {}: a commit under this device's own key that its seed does not reproduce: {}",
            x.epoch,
            what(x)
        );
        say(doc, &l, w);
    }
    for x in &t.suspects {
        let l = format!(
            "  WARNING, epoch {}: its author did not hold the epoch: {}",
            x.epoch,
            what(x)
        );
        say(doc, &l, w);
    }
    if !t.warnings.is_empty() || !t.suspects.is_empty() {
        say(doc, &format!("  {STOLEN_KEY}"), w);
    }
    if !t.review.is_empty() {
        let l = format!(
            "  leaves under review: {} (a commit over them asks \"{}\": yes)",
            leaves(&t.review),
            crate::vm::chat::ACK
        );
        say(doc, &l, w);
    }
}

/// `text` wrapped at `w` columns, the rest of a line indented.
fn say(doc: &mut Doc, text: &str, w: usize) {
    doc.extend(wrapped(vec![], 4, text, w));
}

/// The compromise warning's second case, always drawn with it (owner).
pub const STOLEN_KEY: &str =
    "A refresh keeps every leaf such a commit added. A stolen UA signing key is not ended by a \
refresh: an admin removes the UA and the user returns as a new UA.";

/// A PqChat session open (plan B2): a pending one's preview (creator, members, admins, name and topic as untrusted text, the
/// chain stores a message writes), or an accepted one's timeline (time, sender, text; an edit marked; another kind named).
fn pane(doc: &mut Doc, p: &Pane, look: Look, w: usize, bold: Style) {
    doc.push(Line::styled(
        "PqChat session (post-quantum end-to-end, UNAUDITED)",
        bold,
    ));
    put(doc, "  session ".into(), &p.s.session, look, w);
    if let Some(n) = p.note {
        put(doc, "  ".into(), &said(n), look, w);
    }
    if !p.s.accepted {
        match &p.preview {
            None => doc.push(Line::from("  reading its preview...")),
            Some(Err(code)) => put(doc, "  preview not read: ".into(), &said(code), look, w),
            Some(Ok(v)) => {
                doc.push(Line::from(
                    "  pending: nothing is read or written for it before you accept",
                ));
                put(doc, "  from ".into(), &v.creator, look, w);
                put(doc, "  name ".into(), &v.name, look, w);
                put(doc, "  topic ".into(), &v.topic, look, w);
                for m in &v.members {
                    put(doc, "  member ".into(), m, look, w);
                }
                for a in &v.admins {
                    put(doc, "  admin ".into(), a, look, w);
                }
                doc.push(Line::from(format!(
                    "  chain stores: {} (each message costs gas on each){}",
                    v.chain_stores,
                    if v.matrix { "; a Matrix room" } else { "" }
                )));
                if let Some(t) = &v.tree {
                    tree(doc, t, w);
                }
                doc.push(Line::from("  o: accept or decline"));
            }
        }
        return;
    }
    // plan B2c: an open tree session's state above its timeline (its compromise warning on open)
    if let Some(Ok(Preview { tree: Some(t), .. })) = &p.preview {
        tree(doc, t, w);
    }
    match &p.messages {
        None => doc.push(Line::from("  reading its messages...")),
        Some(Err(code)) => put(doc, "  not read: ".into(), &said(code), look, w),
        Some(Ok(ms)) => {
            if p.ended().is_none() {
                doc.push(Line::from("  o: write a message"));
                if p.asks_spend {
                    say(doc, &format!("  {ASKS_SPEND}"), w);
                }
            }
            if ms.is_empty() {
                doc.push(Line::from("  no messages yet"));
            }
            for m in ms {
                let head = match m.ts {
                    Some(t) => format!(
                        "{}{}",
                        utc(t / 1000),
                        if m.edited { ", edited" } else { "" }
                    ),
                    None => format!("(no time){}", if m.edited { ", edited" } else { "" }),
                };
                doc.push(Line::from(head));
                put(doc, "  from ".into(), &m.sender, look, w);
                match &m.text {
                    Some(t) => {
                        let lines: Vec<&str> = t.split('\n').collect();
                        let lead = "    ";
                        for l in lines.iter().take(LINES_MAX) {
                            put(doc, lead.into(), l, look, w);
                        }
                        if lines.len() > LINES_MAX {
                            doc.push(Line::from(format!(
                                "    ({} more lines)",
                                lines.len() - LINES_MAX
                            )));
                        }
                    }
                    None => doc.push(Line::from("    (a content kind not shown here)")),
                }
            }
        }
    }
}

/// The view; the lines drawn and the document's length.
pub fn draw(f: &mut Frame, area: Rect, c: &Chat, look: Look) -> (Range<usize>, usize) {
    let w = usize::from(area.width).saturating_sub(2);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut doc: Doc = vec![Line::styled(HEAD, bold)];
    let mut keep = 0..0;
    if let Some(n) = c.note {
        put(&mut doc, "  ".into(), &said(n), look, w);
    }
    match &c.client {
        Client::Opening => doc.push(Line::from("  Matrix: opening the stored session...")),
        Client::SignedOut(code) => {
            doc.push(Line::from(format!("  {NOT_SIGNED_IN}")));
            if let Some(code) = code {
                put(&mut doc, "  ".into(), &said(code), look, w);
            }
        }
        Client::Open { user, bound } => {
            put(&mut doc, "  Matrix: signed in as ".into(), user, look, w);
            doc.push(Line::from(format!(
                "  PqChat rooms bound to sessions: {bound} (never listed as Matrix rooms)"
            )));
        }
    }
    doc.push(Line::from(""));
    if let Some(s) = &c.sas {
        sas(&mut doc, s, look, w, bold);
        doc.push(Line::from(""));
    }
    if let Some(r) = &c.room {
        room(&mut doc, r, look, w, bold);
    } else if let Some(p) = &c.pane {
        pane(&mut doc, p, look, w, bold);
    } else if matches!(c.client, Client::Open { .. }) {
        match &c.rows {
            None => doc.push(Line::from("  reading the rooms...")),
            Some(Err(code)) => put(&mut doc, "  rooms not read: ".into(), &said(code), look, w),
            Some(Ok(rows)) => {
                let (mut pq, mut inv, mut joined, mut open) = (false, false, false, false);
                // pending PqChat sessions are previewed before any Matrix invite
                if !rows.iter().any(|r| matches!(r, Row::PqChat(_))) {
                    doc.push(Line::from("  no pending PqChat session"));
                }
                for (i, r) in rows.iter().enumerate() {
                    let mark = if i == c.sel { "> " } else { "  " };
                    let start = doc.len();
                    match r {
                        Row::PqChat(p) if p.accepted => {
                            if !std::mem::replace(&mut open, true) {
                                doc.push(Line::styled(
                                    "PqChat sessions (post-quantum end-to-end, UNAUDITED)",
                                    bold,
                                ));
                            }
                            put(&mut doc, format!("{mark}session "), &p.session, look, w);
                            doc.push(Line::from("    accepted: Enter opens it"));
                        }
                        Row::PqChat(p) => {
                            if !std::mem::replace(&mut pq, true) {
                                doc.push(Line::styled(
                                    "PqChat sessions pending (accept or decline)",
                                    bold,
                                ));
                            }
                            put(&mut doc, format!("{mark}session "), &p.session, look, w);
                            if !p.from.is_empty() {
                                put(&mut doc, "    from ".into(), &p.from, look, w);
                            }
                        }
                        Row::Matrix(m) if m.invited => {
                            if !std::mem::replace(&mut inv, true) {
                                doc.push(Line::styled("Matrix invites", bold));
                            }
                            put(&mut doc, mark.to_string(), &m.name, look, w);
                            doc.push(Line::from("    invited"));
                        }
                        Row::Matrix(m) => {
                            if !std::mem::replace(&mut joined, true) {
                                doc.push(Line::styled("Matrix rooms", bold));
                            }
                            put(&mut doc, mark.to_string(), &m.name, look, w);
                            doc.push(Line::from(format!(
                                "    {}{}, {} unread",
                                if m.encrypted {
                                    "encrypted"
                                } else {
                                    "not encrypted"
                                },
                                if m.direct { ", direct" } else { "" },
                                m.unread
                            )));
                        }
                    }
                    if i == c.sel {
                        keep = start..doc.len();
                    }
                }
                if !inv && !joined {
                    doc.push(Line::from("  no Matrix room"));
                }
            }
        }
    }
    let len = doc.len();
    let shown = scroll(len, usize::from(area.height), c.top, keep);
    let lines: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(lines), area);
    (shown, len)
}
