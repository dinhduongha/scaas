// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The shell (spec §12, CLI-TUI-0007, CLI-TUI-0018): the tab line, the footer built from the screen's own actions and the
//! key tables (one source), the help overlay, the too-small message, and wrapping. UNAUDITED.

use super::Look;
use crate::config::Keymap;
use crate::input::{ascii_label, table, Action, Mode};
use crate::vm::Screen;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};
use ratatui::Frame;
use unicode_width::UnicodeWidthChar;

/// The smallest layout (spec §12).
pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;
pub const TOO_SMALL: &str =
    "The terminal is too small: make it at least 80 x 24, or press q to quit.";

pub fn too_small(area: Rect) -> bool {
    area.width < MIN_W || area.height < MIN_H
}

/// Only the message (CLI-TUI-0007).
pub fn draw_too_small(f: &mut Frame) {
    let p = Paragraph::new(TOO_SMALL).wrap(ratatui::widgets::Wrap { trim: true });
    f.render_widget(p, f.area());
}

/// `s` cut into pieces of at most `width` columns, on character boundaries; never empty.
pub fn wrap(s: &str, width: usize) -> Vec<&str> {
    let width = width.max(1);
    let mut out = Vec::new();
    let (mut start, mut cols) = (0, 0);
    for (i, c) in s.char_indices() {
        let w = c.width().unwrap_or(0);
        if cols + w > width && i > start {
            out.push(s.get(start..i).unwrap_or_default());
            (start, cols) = (i, 0);
        }
        cols += w;
    }
    out.push(s.get(start..).unwrap_or_default());
    out
}

/// The first line without the screens (no user profile is open).
pub fn name(look: Look) -> Line<'static> {
    Line::from(Span::styled(
        "scaas-tui ",
        look.style(Style::new().add_modifier(Modifier::BOLD)),
    ))
}

/// The tab line: the current screen in brackets (a mark, not only a colour).
pub fn tabs(current: Screen, look: Look) -> Line<'static> {
    let mut spans = name(look).spans;
    for s in Screen::ALL {
        spans.push(if s == current {
            Span::styled(
                format!("[{}]", s.title()),
                look.style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            )
        } else {
            Span::raw(format!(" {} ", s.title()))
        });
    }
    Line::from(spans)
}

/// The keys of `action` under the map, as the footer and the help write them (`↓/j`).
pub fn keys_of(action: Action, map: Keymap, mode: Mode, look: Look) -> String {
    let labels: Vec<&str> = table(map, mode)
        .filter(|b| b.action == action)
        .map(|b| {
            if look.ascii {
                ascii_label(b.label)
            } else {
                b.label
            }
        })
        .collect();
    labels.join("/")
}

/// The footer: the mode, then one entry per action the screen takes, `keys word`, two spaces apart, wrapped by entry.
pub fn footer(
    mode: Mode,
    actions: &[Action],
    map: Keymap,
    look: Look,
    width: u16,
) -> Vec<Line<'static>> {
    let key = look.style(Style::new().fg(Color::Cyan));
    let mut entries = vec![(String::new(), mode.label())];
    for a in actions {
        entries.push((keys_of(*a, map, mode, look), a.label()));
    }
    let mut lines = vec![];
    let mut cur: Vec<Span<'static>> = vec![];
    let mut cols = 0usize;
    for (k, word) in entries {
        let w = k.chars().count() + usize::from(!k.is_empty()) + word.chars().count();
        if cols > 0 && cols + 2 + w > usize::from(width) {
            lines.push(Line::from(std::mem::take(&mut cur)));
            cols = 0;
        }
        if cols > 0 {
            cur.push(Span::raw("  "));
            cols += 2;
        }
        if !k.is_empty() {
            cur.push(Span::styled(k, key));
            cur.push(Span::raw(" "));
        }
        cur.push(Span::raw(word));
        cols += w;
    }
    lines.push(Line::from(cur));
    lines
}

/// The help overlay over `area`: the keys of the screen beneath with their words, and the rules that hold everywhere.
pub fn help(f: &mut Frame, area: Rect, actions: &[Action], map: Keymap, look: Look) {
    let entry = |a: &Action| format!("{:<14}{}", keys_of(*a, map, Mode::Keys, look), a.label());
    // ponytail: two columns once the list is long, so the rules below still fit at 80 x 24
    let half = if actions.len() > 10 {
        actions.len().div_ceil(2)
    } else {
        actions.len()
    };
    let (left, right) = actions.split_at(half.min(actions.len()));
    let mut lines: Vec<Line<'static>> = left
        .iter()
        .enumerate()
        .map(|(i, a)| match right.get(i) {
            Some(b) => Line::from(format!("{:<37}{}", entry(a), entry(b))),
            None => Line::from(entry(a)),
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from("Ctrl-Y confirms, on the confirm screen only."));
    lines.push(Line::from("In a field every printable key is input;"));
    lines.push(Line::from("Esc, Tab and Enter leave it."));
    let w = if right.is_empty() { 52 } else { 76 }.min(area.width);
    let h = (lines.len() as u16 + 2).min(area.height);
    let r = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    let block = Block::bordered()
        .border_set(look.border())
        .border_style(look.style(Style::new().fg(Color::Cyan)))
        .title(" help ");
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).block(block), r);
}

/// The command palette over `area` (CLI-TUI-0018): the query, then the screen's actions it keeps by name, the chosen one
/// marked `>`, each with its keys.
pub fn palette(
    f: &mut Frame,
    area: Rect,
    p: &crate::vm::Palette,
    entries: &[Action],
    map: Keymap,
    look: Look,
) {
    let q = super::text::inert_label(&p.query);
    let mut lines = vec![
        Line::from(format!("> {}", q.text(look.ascii))),
        Line::from(""),
    ];
    if entries.is_empty() {
        lines.push(Line::from("  no action of this screen holds that name"));
    }
    // the window of entries that keeps the chosen one in view
    let room = usize::from(area.height.saturating_sub(4)).max(1);
    let start = (p.sel + 1).saturating_sub(room);
    for (i, a) in entries.iter().enumerate().skip(start).take(room) {
        let mark = if i == p.sel { ">" } else { " " };
        lines.push(Line::from(format!(
            "{mark} {:<30}{}",
            a.name(),
            keys_of(*a, map, Mode::Keys, look)
        )));
    }
    let w = 52.min(area.width);
    let h = (lines.len() as u16 + 2).min(area.height);
    let r = Rect::new(area.x + (area.width - w) / 2, area.y + 1, w, h);
    let block = Block::bordered()
        .border_set(look.border())
        .border_style(look.style(Style::new().fg(Color::Cyan)))
        .title(" palette: Enter runs, Esc closes ");
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).block(block), r);
}

/// The document lines `top..end` a view of `h` lines shows of a document of `len` lines, starting near `top` and moved so the
/// lines `keep` (the selection) are on it, from its start when it is longer than the view; an empty `keep` (no selection, or a
/// page key moved the view) moves nothing.
pub fn scroll(
    len: usize,
    h: usize,
    top: usize,
    keep: std::ops::Range<usize>,
) -> std::ops::Range<usize> {
    let mut top = top.min(len.saturating_sub(h));
    if keep.is_empty() {
    } else if keep.start < top {
        top = keep.start;
    } else if keep.end > top + h {
        top = (keep.end - h).min(keep.start);
    }
    top..(top + h).min(len)
}

/// Said under a note cut to its half of the view.
pub const CUT: &str = "... in full above the text: page up";

/// A view: its label (`head`) and what its last action came to (`note`) stay above the text `doc`, which scrolls under them as
/// [`scroll`] says. They take half the view at most: a longer note is cut, and opens the text in full. The text's lines drawn
/// and its length.
pub fn pinned<'a>(
    f: &mut Frame,
    area: Rect,
    mut head: Vec<Line<'a>>,
    note: Vec<Line<'a>>,
    mut doc: Vec<Line<'a>>,
    top: usize,
    mut keep: std::ops::Range<usize>,
) -> (std::ops::Range<usize>, usize) {
    let half = usize::from(area.height) / 2;
    if head.len() + note.len() > half {
        head.extend(note.iter().cloned());
        head.truncate(half.saturating_sub(1));
        head.push(Line::from(CUT));
        if !keep.is_empty() {
            // the first row's frame opens with the note: a view that only follows its selection pages up to that row
            // ponytail: a note of more lines than the text's half shows its end over the next row
            let start = if keep.start == 0 {
                0
            } else {
                keep.start + note.len()
            };
            keep = start..keep.end + note.len();
        }
        doc.splice(0..0, note);
    } else {
        head.extend(note);
    }
    let [above, area] =
        Layout::vertical([Constraint::Length(head.len() as u16), Constraint::Fill(1)]).areas(area);
    f.render_widget(Paragraph::new(head), above);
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

/// `text` wrapped at `room` columns, each piece after `lead` (first line) or `indent` spaces (the rest), as owned lines.
pub fn wrapped(
    lead: Vec<Span<'static>>,
    indent: usize,
    text: &str,
    room: usize,
) -> Vec<Line<'static>> {
    let mut out = vec![];
    let mut first = Some(lead);
    for piece in wrap(text, room) {
        let mut spans = first
            .take()
            .unwrap_or_else(|| vec![Span::raw(" ".repeat(indent))]);
        spans.push(Span::raw(piece.to_string()));
        out.push(Line::from(spans));
    }
    out
}
