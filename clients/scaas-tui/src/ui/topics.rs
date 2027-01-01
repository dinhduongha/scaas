// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public topics screens (plan T14 part C, spec §5.10, CLI-TUI-0031; feature `pqchat`): a list (topics, an author's entries,
//! a topic's writers) with its page by the crate's cursor; a topic (its name, owner, about, who may reply) with its posts and
//! the replies opened under them, each with its author, depth and version count; an entry with its place, its `ref` and its
//! standing, its score (up and down, never combined), the user's vote and its versions. Every title, body and id is untrusted
//! text drawn inert (CLI-TUI-0005): a Markdown body is shown as its text, line by line, never rendered. Scrolled from the
//! level's top, following the selection unless a page key moved the view. UNAUDITED.

use super::layout::{scroll, wrapped};
use super::messages::said;
use super::Look;
use crate::ui::text::inert_value;
use crate::vm::topics::{ref_word, Level, Node, Paged, Rows, Topics, FROM_CATALOGUE, PAGE, PUBLIC};
use pqchat_core::topics::{Entry, List};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The body lines a thread row draws (its entry view draws them all, up to [`LINES_MAX`]).
pub const ROW_LINES: usize = 3;
/// The lines of one body drawn at most.
pub const LINES_MAX: usize = 400;
/// The columns a reply's tree level indents at most.
const INDENT_MAX: usize = 16;

type Doc = Vec<Line<'static>>;

/// `text` wrapped after `lead` (its width the indent of the next lines), inert.
fn put(doc: &mut Doc, lead: String, text: &str, look: Look, w: usize) {
    let n = lead.chars().count();
    doc.extend(wrapped(
        vec![Span::raw(lead)],
        n,
        inert_value(text).text(look.ascii),
        w.saturating_sub(n),
    ));
}

/// A body as text, each of its lines inert (a Markdown body is never rendered), at most `max` lines and a count of the rest.
fn body(doc: &mut Doc, ind: usize, b: &[u8], max: usize, look: Look, w: usize) {
    let t = String::from_utf8_lossy(b);
    let lines: Vec<&str> = t.split('\n').collect();
    for l in lines.iter().take(max) {
        put(doc, " ".repeat(ind), l, look, w);
    }
    if lines.len() > max {
        doc.push(Line::from(format!(
            "{}({} more lines: Enter opens the entry)",
            " ".repeat(ind),
            lines.len() - max
        )));
    }
}

fn page_line(p: &Paged, what: &str) -> Line<'static> {
    match (&p.page, p.total()) {
        (Some(Ok(pg)), Some(t)) if !pg.ids.is_empty() => Line::from(format!(
            "  {what} {}-{} of {t}{}{}",
            p.start + 1,
            p.start + pg.ids.len() as u64,
            if p.has_prev() { "  [ previous" } else { "" },
            if p.has_next() { "  ] next" } else { "" },
        )),
        (Some(Ok(_)), Some(t)) => Line::from(format!("  no {what} here ({t} in all)")),
        (Some(Err(c)), _) => Line::from(format!("  the {what} could not be read: {}", said(c))),
        _ => Line::from(format!("  reading the {what}...")),
    }
}

/// A block time (seconds since 1970) in UTC as ISO 8601, never localised: `2026-11-28T09:30:00Z`.
pub fn utc(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // days since 1970-01-01 to the civil date (H. Hinnant's `civil_from_days`)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// An entry's times (CTR-CHAT-0029): when it was posted, and the `edited` mark with the latest edit's time once edited.
fn times(e: &Entry) -> String {
    let posted = format!("posted {}", utc(e.posted_at));
    if e.edited_at == 0 {
        posted
    } else {
        format!("{posted}, edited {}", utc(e.edited_at))
    }
}

/// An entry row: the mark, its tree level, its depth and versions (and the `edited` mark), its author, its times, its body's
/// first lines.
#[allow(clippy::too_many_arguments)]
fn entry_row(
    doc: &mut Doc,
    t: &Topics,
    id: &str,
    level: usize,
    sel: bool,
    lines: usize,
    look: Look,
    w: usize,
) {
    let mark = if sel { "> " } else { "  " };
    let ind = 2 + (2 * level).min(INDENT_MAX);
    let pad = " ".repeat(ind - 2);
    match t.entries.get(id) {
        Some(Ok(e)) => {
            let refw = t.ref_state(id).map_or_else(String::new, ref_word);
            let kind = if is_post(e) { "post" } else { "reply" };
            let head = format!(
                "{mark}{pad}{kind}, depth {}, {} version{}{}{}{}",
                e.depth,
                e.version_count,
                if e.version_count == 1 { "" } else { "s" },
                if e.edited_at == 0 { "" } else { ", edited" },
                if refw.is_empty() { "" } else { ", ref " },
                refw
            );
            doc.push(Line::from(head));
            put(doc, format!("{}by ", " ".repeat(ind)), &e.author, look, w);
            doc.push(Line::from(format!("{}{}", " ".repeat(ind), times(e))));
            body(doc, ind, &e.body, lines, look, w);
        }
        Some(Err(c)) => {
            put(doc, format!("{mark}{pad}"), id, look, w);
            doc.push(Line::from(format!(
                "{}could not be read: {}",
                " ".repeat(ind),
                said(c)
            )));
        }
        None => {
            put(doc, format!("{mark}{pad}"), id, look, w);
            doc.push(Line::from(format!("{}reading...", " ".repeat(ind))));
        }
    }
}

fn is_post(e: &Entry) -> bool {
    e.parent_id
        .trim_start_matches("0x")
        .bytes()
        .all(|b| b == b'0')
}

fn topic_row(doc: &mut Doc, t: &Topics, id: &str, sel: bool, look: Look, w: usize) {
    let mark = if sel { "> " } else { "  " };
    match t.topics.get(id) {
        Some(Ok(x)) => {
            put(doc, format!("{mark}topic "), &x.name, look, w);
            put(doc, "    owner ".into(), &x.admin, look, w);
            put(doc, "    id    ".into(), id, look, w);
            doc.push(Line::from(format!(
                "    replies {}, update {}",
                if x.open_replies {
                    "open to any registered UA"
                } else {
                    "by the owner and writers"
                },
                x.seq
            )));
        }
        Some(Err(c)) => {
            put(doc, format!("{mark}topic "), id, look, w);
            doc.push(Line::from(format!("    could not be read: {}", said(c))));
        }
        None => {
            put(doc, format!("{mark}topic "), id, look, w);
            doc.push(Line::from("    reading..."));
        }
    }
}

fn list_title(p: &Paged) -> (&'static str, Option<&str>) {
    match &p.list {
        List::Topics => ("Topics: every topic of the instance", None),
        List::TopicsByAdmin(a) => ("Topics owned by", Some(a)),
        List::ByAuthor(a) => ("Entries by", Some(a)),
        List::Writers(x) => ("Writers of the topic", Some(x)),
        List::Posts(x) => ("Posts of", Some(x)),
        List::Replies(x) => ("Replies to", Some(x)),
    }
}

/// The view: the label, the instance, a note, then the level shown; the lines drawn and the document's length.
pub fn draw(f: &mut Frame, area: Rect, t: &Topics, look: Look) -> (Range<usize>, usize) {
    let w = usize::from(area.width).saturating_sub(2);
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut doc: Doc = vec![Line::styled(PUBLIC, bold)];
    let mut keep = 0..0;
    if let Some(n) = t.note {
        put(&mut doc, "  ".into(), &said(n), look, w);
    }
    match &t.at {
        None => doc.push(Line::from("  reading the chain's PqChat instance...")),
        Some(Err(c)) => {
            put(&mut doc, "  no PqChat instance: ".into(), &said(c), look, w);
            doc.push(Line::from("  Enter reads it again"));
        }
        Some(Ok(at)) => {
            doc.push(Line::from(format!("instance: {FROM_CATALOGUE}")));
            put(
                &mut doc,
                "  ".into(),
                &format!("{} on {}", at.instance, at.chain),
                look,
                w,
            );
            doc.push(Line::from(""));
            let sel = t.selected();
            let nodes = t.nodes();
            match &t.step().level {
                Level::List(p) => {
                    let (title, who) = list_title(p);
                    doc.push(Line::styled(title, bold));
                    if let Some(x) = who {
                        put(&mut doc, "  ".into(), x, look, w);
                    }
                    let what = match p.rows() {
                        Rows::Topics => "topics",
                        Rows::Entries => "entries",
                        Rows::Writers => "writers",
                    };
                    doc.push(page_line(p, what));
                    for n in &nodes {
                        let start = doc.len();
                        let s = sel.as_ref() == Some(&n.id);
                        match p.rows() {
                            Rows::Topics => topic_row(&mut doc, t, &n.id, s, look, w),
                            Rows::Entries => {
                                entry_row(&mut doc, t, &n.id, 0, s, ROW_LINES, look, w)
                            }
                            Rows::Writers => put(
                                &mut doc,
                                if s {
                                    "> writer ".into()
                                } else {
                                    "  writer ".into()
                                },
                                &n.id,
                                look,
                                w,
                            ),
                        }
                        if s {
                            keep = start..doc.len();
                        }
                    }
                }
                Level::Topic { id, posts, .. } => {
                    topic_head(&mut doc, t, id, look, w, bold);
                    doc.push(page_line(posts, "posts"));
                    for n in &nodes {
                        let start = doc.len();
                        let s = sel.as_ref() == Some(&n.id);
                        entry_row(&mut doc, t, &n.id, n.level, s, ROW_LINES, look, w);
                        if s {
                            keep = start..doc.len();
                        }
                        replies_line(&mut doc, n);
                    }
                }
                Level::Entry { id, start } => {
                    keep = entry_view(&mut doc, t, id, *start, sel.as_deref(), look, w, bold);
                }
            }
        }
    }
    let len = doc.len();
    let st = t.step();
    let keep = if st.follow { keep } else { 0..0 };
    let shown = scroll(len, usize::from(area.height), st.top, keep);
    let lines: Vec<Line> = doc
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(lines), area);
    (shown, len)
}

fn replies_line(doc: &mut Doc, n: &Node) {
    let ind = " ".repeat(4 + (2 * n.level).min(INDENT_MAX));
    match n.open {
        Some((start, shown, Some(total))) if shown > 0 => doc.push(Line::from(format!(
            "{ind}replies {}-{} of {total}",
            start + 1,
            start + shown as u64
        ))),
        Some((_, _, Some(_))) => doc.push(Line::from(format!("{ind}no replies here"))),
        Some((_, _, None)) => doc.push(Line::from(format!("{ind}reading the replies..."))),
        None => {}
    }
}

fn topic_head(doc: &mut Doc, t: &Topics, id: &str, look: Look, w: usize, bold: Style) {
    match t.topics.get(id) {
        Some(Ok(x)) => {
            doc.push(Line::styled("Topic", bold));
            put(doc, "  name   ".into(), &x.name, look, w);
            put(doc, "  owner  ".into(), &x.admin, look, w);
            put(doc, "  id     ".into(), id, look, w);
            let about = String::from_utf8_lossy(&x.about);
            for l in about.split('\n').take(LINES_MAX) {
                put(doc, "  about  ".into(), l, look, w);
            }
            doc.push(Line::from(format!(
                "  replies {}; update {}",
                if x.open_replies {
                    "open to any registered UA"
                } else {
                    "by the owner and writers"
                },
                x.seq
            )));
        }
        Some(Err(c)) => {
            put(doc, "Topic ".into(), id, look, w);
            doc.push(Line::from(format!("  could not be read: {}", said(c))));
        }
        None => {
            put(doc, "Topic ".into(), id, look, w);
            doc.push(Line::from("  reading..."));
        }
    }
    doc.push(Line::from(""));
}

/// An entry and its versions from `start`; the selected version's lines returned.
#[allow(clippy::too_many_arguments)]
fn entry_view(
    doc: &mut Doc,
    t: &Topics,
    id: &str,
    start: u64,
    sel: Option<&str>,
    look: Look,
    w: usize,
    bold: Style,
) -> Range<usize> {
    doc.push(Line::styled("Entry", bold));
    put(doc, "  id      ".into(), id, look, w);
    let e = match t.entries.get(id) {
        Some(Ok(e)) => e,
        Some(Err(c)) => {
            doc.push(Line::from(format!("  could not be read: {}", said(c))));
            return 0..0;
        }
        None => {
            doc.push(Line::from("  reading..."));
            return 0..0;
        }
    };
    put(doc, "  topic   ".into(), &e.topic_id, look, w);
    put(doc, "  author  ".into(), &e.author, look, w);
    if is_post(e) {
        doc.push(Line::from("  a post (no parent)"));
    } else {
        put(doc, "  parent  ".into(), &e.parent_id, look, w);
    }
    doc.push(Line::from(format!("  depth   {}", e.depth)));
    doc.push(Line::from(format!("  posted  {}", utc(e.posted_at))));
    doc.push(Line::from(if e.edited_at == 0 {
        "  edited  never".to_string()
    } else {
        format!("  edited  {} (the latest edit)", utc(e.edited_at))
    }));
    put(doc, "  media   ".into(), &e.media_type, look, w);
    match (&e.entry_ref, t.ref_state(id)) {
        (Some(r), Some(s)) => {
            doc.push(Line::from(format!("  ref     {}", ref_word(s))));
            put(doc, "    chain uid     ".into(), &r.chain_uid, look, w);
            put(doc, "    instance      ".into(), &r.pqchat, look, w);
            put(doc, "    entry         ".into(), &r.entry_id, look, w);
            put(doc, "    content hash  ".into(), &r.content_hash, look, w);
        }
        _ => doc.push(Line::from("  ref     none")),
    }
    match t.scores.get(id) {
        Some(Ok(s)) => {
            doc.push(Line::from(format!(
                "  score   up {}, down {}",
                s.up, s.down
            )));
            let v = match s.vote {
                1 => "up",
                -1 => "down",
                0 => "none",
                _ => "unknown",
            };
            doc.push(Line::from(format!("  your vote  {v} (record {})", s.seq)));
        }
        Some(Err(c)) => doc.push(Line::from(format!(
            "  score   could not be read: {}",
            said(c)
        ))),
        None => doc.push(Line::from("  score   reading...")),
    }
    doc.push(Line::from(""));
    let count = e.version_count;
    let last = (start + PAGE).min(count);
    doc.push(Line::styled(
        format!(
            "Versions {}-{last} of {count} (an edit is a new version; none is removed){}{}",
            (start + 1).min(last),
            if start > 0 { "  [ previous" } else { "" },
            if start + PAGE < count { "  ] next" } else { "" },
        ),
        bold,
    ));
    let mut keep = 0..0;
    let first = (start + 1).to_string();
    for n in (start + 1)..=last {
        let at = doc.len();
        let k = n.to_string();
        let s = sel.unwrap_or(&first) == k;
        // version 1 is the original (posted); a later one an edit, marked with its time once read
        let when = match t.versions.get(&(id.to_string(), n)) {
            Some(Ok(v)) if n == 1 || v.edited_at == 0 => format!(", posted {}", utc(v.posted_at)),
            Some(Ok(v)) => format!(", edited {}", utc(v.edited_at)),
            _ => String::new(),
        };
        doc.push(Line::from(format!(
            "{}version {n}{}{when}",
            if s { "> " } else { "  " },
            if n == 1 {
                " (the original)"
            } else {
                " (edited)"
            }
        )));
        match t.versions.get(&(id.to_string(), n)) {
            Some(Ok(v)) => {
                put(doc, "      media ".into(), &v.media_type, look, w);
                body(doc, 6, &v.body, LINES_MAX, look, w);
            }
            Some(Err(c)) => doc.push(Line::from(format!("      could not be read: {}", said(c)))),
            None => doc.push(Line::from("      reading...")),
        }
        if s {
            keep = at..doc.len();
        }
    }
    keep
}
