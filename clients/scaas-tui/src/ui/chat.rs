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
    Chat, Client, Held, Pane, Preview, Room, Row, Sas, StoreAdded, StoresReview, Tree, Waiting,
    Warn, ASKS_SPEND, HEAD, NOT_SIGNED_IN,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scaas_matrix::{ItemKind, Step, TimelineItem, Trust};
use std::ops::Range;

type Doc = Vec<Line<'static>>;

/// The drawn lines of one message at most, wrapped ones counted (the longest message the TUI itself writes, 4096 bytes, takes
/// 56 of 74 columns).
pub const LINES_MAX: usize = 120;

/// A message's text, [`LINES_MAX`] lines of it: what is past them is never wrapped (another user's text sets its length).
fn body(doc: &mut Doc, text: &str, look: Look, w: usize) {
    let end = doc.len() + LINES_MAX;
    // a drawn line takes at most `w` characters: no more of the text than fills the lines is looked at
    let most = LINES_MAX * w.max(1);
    let cut = text.char_indices().nth(most).map_or(text.len(), |(i, _)| i);
    let mut whole = cut == text.len();
    for l in text[..cut].split('\n') {
        if doc.len() >= end {
            whole = false;
            break;
        }
        put(doc, "    ".into(), l, look, w);
    }
    whole &= doc.len() <= end;
    doc.truncate(end);
    if !whole {
        doc.push(Line::from("    (longer: the rest is not drawn)"));
    }
}

/// Whether `h`'s last read failed, or it was never read: a failed read is never shown as an empty list.
fn unread<T>(doc: &mut Doc, h: &Held<T>, what: &str, look: Look, w: usize) {
    let text = match (&h.list, h.failed) {
        (Some(_), None) => return,
        (None, None) => format!("reading the {what}..."),
        (None, Some(code)) => format!("the {what} were not read: {}", said(code)),
        (Some(_), Some(code)) => format!(
            "the {what} were not read again: {}; listed as read at {}",
            said(code),
            utc(h.at)
        ),
    };
    put(doc, "  ".into(), &text, look, w);
}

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

/// `me`: the Matrix user signed in here.
fn sas(doc: &mut Doc, s: &Sas, me: &str, look: Look, w: usize, bold: Style) {
    doc.push(Line::styled("Device verification (SAS)", bold));
    put(doc, "  from ".into(), &s.flow.user, look, w);
    if s.flow.user != me {
        let who = "  ANOTHER USER, not a device of yours: they learn nothing from a cancel";
        say(doc, who, w);
    }
    put(doc, "  device ".into(), &s.device, look, w);
    doc.push(Line::from(format!("  {}", step_word(s.step))));
    if !s.live() {
        doc.push(Line::from("  Esc: put this away"));
    } else if let Some(e) = &s.emoji {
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
        ItemKind::Text(b) | ItemKind::Notice(b) => body(doc, b, look, w),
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

/// The waiting stores named on the pane at most (its review lists every one).
const WAITS_MAX: usize = 3;

/// The characters shown of a host or a chain id that a member wrote.
const PLACE_MAX: usize = 64;

/// A host or a chain id as a member wrote it into the list: in quotes (a quote in it drawn as `'`) and cut, so it cannot pass
/// for this client's words nor push them off the screen.
fn theirs(t: &str) -> String {
    let cut: String = t.chars().take(PLACE_MAX).collect();
    let more = if cut.len() < t.len() { " (cut)" } else { "" };
    format!("\"{}\"{more}", cut.replace('"', "'"))
}

/// A store in words: its kind, its chain or host, and whether a chain profile here serves it.
fn store_words(s: &Waiting) -> String {
    let at = |what: &str| match &s.chain {
        Some(c) => format!("{what} on chain {} ({c})", s.place),
        None => format!(
            "{what} on chain {}, which no chain profile here serves",
            theirs(&s.place)
        ),
    };
    match s.kind {
        "matrix" if s.place.is_empty() => "a Matrix room that names no host".into(),
        "matrix" => format!("a Matrix room at {}", theirs(&s.place)),
        "chain" => at("a chain store"),
        "chainstore" => at("a chain store (PqChatStore)"),
        k => format!("a store of the kind {k}"),
    }
}

/// An open session's stores that wait for the user (CLI-TUI-0031): one sentence each, an adder not an admin flagged first,
/// before any word a member wrote, an adder this device cannot tell said so.
fn waits(doc: &mut Doc, list: &[Waiting], look: Look, w: usize) {
    for s in list.iter().take(WAITS_MAX) {
        let what = store_words(s);
        let text = match &s.added {
            StoreAdded::By {
                epoch, by_admin, ..
            } => format!(
                "{}epoch {epoch} added a store that is not used until you confirm it: {what}",
                if *by_admin {
                    ""
                } else {
                    "ADDED BY A MEMBER WHO WAS NO ADMIN: "
                }
            ),
            StoreAdded::Unknown => {
                format!(
                    "a store was added that is not used until you confirm it; {WHO_ADDED}: {what}"
                )
            }
        };
        put(doc, "  ".into(), &text, look, w);
    }
    if let Some(n) = list.len().checked_sub(WAITS_MAX + 1) {
        doc.push(Line::from(format!("  {} more stores wait", n + 1)));
    }
    if !list.is_empty() {
        doc.push(Line::from("  o: review this session's stores"));
    }
}

/// A store whose adding epoch this device cannot read (CLI-PQC-0006 #store-confirmed, point 2).
pub const WHO_ADDED: &str = "this device cannot tell who added it";
/// What each kind of store sees (the same rule, point 5).
pub const MATRIX_SEES: &str =
    "Its homeserver sees the room, the Matrix ids in it, each message's time and size, and the network address this device reaches it from.";
pub const CHAIN_SEES: &str =
    "Each message's sealed envelope is kept in that chain's public state for good, under the session's id. Each of your messages is a transaction of the payer's, public with its time and size, paid in gas. The nodes this device reads it from see which session it follows.";
pub const UNUSED_KIND: &str =
    "This build uses no store of this kind: confirmed, it stays unused here.";
pub const NO_SEND: &str = "This build cannot send in this session while the store is on its list.";
pub const NO_TEXT: &str = "No store reads a message's text.";
pub const NOT_ADMIN: &str = "NOT an admin at that time";

/// The review of the stores that wait: each with who added it and what it sees.
pub fn stores(x: &StoresReview, look: Look, w: usize) -> Vec<Line<'static>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut doc: Doc = vec![Line::styled(
        "Stores of this session that wait for you",
        bold,
    )];
    if x.changed {
        say(
            &mut doc,
            "The list has changed: this is the new one, nothing is confirmed.",
            w,
        );
    }
    say(
        &mut doc,
        "Not used until you confirm them. Confirming is local: nothing is signed or sent.",
        w,
    );
    put(&mut doc, "session ".into(), &x.session.session, look, w);
    for s in &x.waits.list {
        doc.push(Line::from(""));
        put(
            &mut doc,
            format!("store {}: ", u64::from(s.index) + 1),
            &store_words(s),
            look,
            w,
        );
        match &s.added {
            StoreAdded::By {
                epoch,
                author,
                by_admin,
            } => {
                put(
                    &mut doc,
                    format!("  added in epoch {epoch} by "),
                    author,
                    look,
                    w,
                );
                if !by_admin {
                    put(&mut doc, "    ".into(), NOT_ADMIN, look, w);
                }
            }
            StoreAdded::Unknown => put(&mut doc, "  ".into(), WHO_ADDED, look, w),
        }
        let sees = match s.kind {
            "matrix" => MATRIX_SEES,
            "chain" | "chainstore" => CHAIN_SEES,
            _ => UNUSED_KIND,
        };
        put(&mut doc, "  ".into(), sees, look, w);
        if sees == UNUSED_KIND {
            put(&mut doc, "  ".into(), NO_SEND, look, w);
        }
    }
    doc.push(Line::from(""));
    say(&mut doc, NO_TEXT, w);
    doc
}

/// A PqChat session open (plan B2): a pending one's preview (creator, members, admins, name and topic as untrusted text, the
/// chain stores a message writes), or an accepted one's timeline (time, sender, text; an edit marked; another kind named).
fn pane(doc: &mut Doc, p: &Pane, look: Look, w: usize, bold: Style) {
    doc.push(Line::styled(
        "PqChat session (post-quantum end-to-end, UNAUDITED)",
        bold,
    ));
    put(doc, "  session ".into(), &p.s.session, look, w);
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
                doc.push(Line::from("  Enter: read again   o: write a message"));
                if p.asks_spend {
                    say(doc, &format!("  {ASKS_SPEND}"), w);
                }
            }
            waits(doc, &p.waits.list, look, w);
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
                    Some(t) => body(doc, t, look, w),
                    None => doc.push(Line::from("    (a content kind not shown here)")),
                }
            }
        }
    }
}

/// The stores not read in full named at most.
const UNREAD_MAX: usize = 3;

/// The view; the lines drawn and the document's length.
pub fn draw(f: &mut Frame, area: Rect, c: &Chat, look: Look) -> (Range<usize>, usize) {
    let w = usize::from(area.width).saturating_sub(2);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    // the head stays above the text that scrolls: what the last key did, and that a timeline is not whole
    let mut head: Doc = vec![Line::styled(HEAD, bold)];
    let mut doc: Doc = vec![];
    let mut keep = 0..0;
    let (room_note, pane_note) = (
        c.room.as_ref().and_then(|r| r.note),
        c.pane.as_ref().and_then(|p| p.note),
    );
    for n in [c.note, room_note, pane_note].into_iter().flatten() {
        put(&mut head, "  ".into(), &said(n), look, w);
    }
    if let Some(p) = &c.pane {
        for u in p.unread.iter().take(UNREAD_MAX) {
            say(&mut head, &format!("  NOT ALL MESSAGES: {u}"), w);
        }
        if let Some(n) = p.unread.len().checked_sub(UNREAD_MAX + 1) {
            head.push(Line::from(format!(
                "  NOT ALL MESSAGES: {} more stores",
                n + 1
            )));
        }
    }
    head.truncate(usize::from(area.height) / 2);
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
        let me = match &c.client {
            Client::Open { user, .. } => user.as_str(),
            _ => "",
        };
        sas(&mut doc, s, me, look, w, bold);
        doc.push(Line::from(""));
    }
    if let Some(r) = &c.room {
        room(&mut doc, r, look, w, bold);
    } else if let Some(p) = &c.pane {
        pane(&mut doc, p, look, w, bold);
    } else if matches!(c.client, Client::Open { .. }) {
        unread(&mut doc, &c.sessions, "PqChat sessions", look, w);
        unread(&mut doc, &c.rooms, "Matrix rooms", look, w);
        match &c.rows {
            None | Some(Err(_)) => {}
            Some(Ok(rows)) => {
                let (mut pq, mut inv, mut joined, mut open) = (false, false, false, false);
                // pending PqChat sessions are previewed before any Matrix invite
                if c.sessions.list.is_some() && !rows.iter().any(|r| matches!(r, Row::PqChat(_))) {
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
                if c.rooms.list.is_some() && !inv && !joined {
                    doc.push(Line::from("  no Matrix room"));
                }
            }
        }
    }
    let [above, area] =
        Layout::vertical([Constraint::Length(head.len() as u16), Constraint::Fill(1)]).areas(area);
    f.render_widget(Paragraph::new(head), above);
    let len = doc.len();
    let (top, keep) = match (c.scrolls(), c.at_end()) {
        (true, true) => (usize::MAX, 0..0),
        (true, false) => (c.top, 0..0),
        (false, _) => (c.top, keep),
    };
    let shown = scroll(len, usize::from(area.height), top, keep);
    let lines: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(lines), area);
    (shown, len)
}
