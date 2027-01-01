// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The dialogs over the seed list (spec §5.3, §8): the forms (a secret field is its state in one word, never its length), the
//! backup's gate with its warning (CLI-TUI-0015), the words once, the purge offer (CLI-TUI-0016). UNAUDITED.

use super::messages::said;
use super::Look;
use crate::input::secret::{Check, Field};
use crate::vm::backup::WARNING;
use crate::vm::ops::Op;
use crate::vm::seeds::{Dialog, Form, Kind, Seeds, IMPORT_WORDS};
use crate::vm::send;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The dialog into `area`; the range of its lines drawn.
pub fn dialog(
    f: &mut Frame,
    area: Rect,
    d: &Dialog,
    seeds: &Seeds,
    warn: bool,
    look: Look,
) -> Range<usize> {
    let lines = match d {
        Dialog::Form(form) => form_lines(form, seeds, warn, look, area.width),
        // drawn by `ui::review` and `ui::activity` (the App never passes them here)
        Dialog::Review { .. }
        | Dialog::Local(_)
        | Dialog::Blocked { .. }
        | Dialog::Resending { .. } => vec![],
        Dialog::Ops { ops, sel, .. } => return ops_list(f, area, ops, *sel, look),
        Dialog::Purge { .. } => vec![
            Line::from("The terminal did not confirm its alternate screen: the words may"),
            Line::from("remain in its scrollback."),
            Line::from(""),
            Line::from("Enter: purge the scrollback now (it also removes your earlier"),
            Line::from("scrollback). Esc: keep it."),
        ],
        Dialog::Reveal { words, .. } => {
            // the words read inside the draw only: the spans borrow the secret's bytes
            return words.0.with(|b| {
                let text = std::str::from_utf8(b).unwrap_or_default();
                let lines = reveal(text, look);
                let n = lines.len();
                f.render_widget(Paragraph::new(lines), area);
                0..n
            });
        }
    };
    let mut lines = lines;
    // a form taller than the view (plan T7's longest) scrolls to keep its focused field on screen (on the payer field, the
    // payer picker's list under the fields too); its fields come before the picker's lines, at the end. A send or pay form's
    // title and state lines stay at the top; its long values wrap (`Wrap` below), so its lines are counted in rows at the
    // view's width
    if let Dialog::Form(x) = d {
        let picker = payer_lines(x, look).len();
        let at = lines.len().saturating_sub(x.fields.len() + picker) + x.focus;
        if tall(x) {
            let w = usize::from(area.width).max(1);
            // ponytail: a line's rows as its width over the view's, which a word wrap may exceed by a row; ratatui's own
            // count (`Paragraph::line_count`) is behind an unstable feature
            let rows = |l: &Line| l.width().max(1).div_ceil(w);
            let end = if send::on_payer(x) {
                lines.len()
            } else {
                at + 1
            };
            let pinned = 1 + usize::from(x.busy) + usize::from(x.note.is_some());
            let over = |cut: usize| {
                let top = lines
                    .get(..pinned)
                    .map_or(0, |v| v.iter().map(rows).sum::<usize>());
                let rest = lines
                    .get(pinned + cut..end)
                    .map_or(0, |v| v.iter().map(rows).sum::<usize>());
                top + rest > usize::from(area.height)
            };
            let mut cut = 0;
            while pinned + cut < at && over(cut) {
                cut += 1;
            }
            lines.drain(pinned..pinned + cut);
        }
    }
    let n = lines.len().min(usize::from(area.height));
    let p = Paragraph::new(lines);
    // a send or pay form's values are drawn whole: a long one wraps
    let op = matches!(d, Dialog::Form(x) if tall(x));
    f.render_widget(
        if op {
            p.wrap(ratatui::widgets::Wrap { trim: false })
        } else {
            p
        },
        area,
    );
    0..n
}

/// A form that may be taller than the view: a send or pay form, an import's answers (one a setting of the file).
fn tall(x: &Form) -> bool {
    x.op.is_some() || x.import.is_some()
}

/// The payer picker's mark of a balance below the last quote's `max_cost` (CLI-TUI-0013).
pub const BELOW: &str = "below the last quote's max cost";

/// The payer picker under a form's fields (CLI-TUI-0013): each native EVM account of the seed, the chosen one marked `*`, with
/// its native balance as read (`reading` until then, `not read` with the code of a failed read: never 0 for it) and the mark
/// of a balance below the last quote's `max_cost`.
fn payer_lines(form: &Form, look: Look) -> Vec<Line<'static>> {
    let Some(c) = form.op.as_deref().filter(|_| send::picks(form)) else {
        return vec![];
    };
    let chosen = send::text(form, send::PAYER);
    c.payers
        .iter()
        .map(|(a, _)| {
            let mark = if a.eq_ignore_ascii_case(chosen) {
                "*"
            } else {
                " "
            };
            let b = c.balances.get(a);
            let mut s = match b {
                None => super::review::READING.to_string(),
                Some(Ok(n)) => format!("{n} wei"),
                Some(Err(code)) => format!("not read: {}", said(code)),
            };
            if let (Some(Ok(n)), Some(m)) = (b, &c.max_cost) {
                if send::below(n, m) {
                    s.push_str(", ");
                    s.push_str(BELOW);
                }
            }
            let a = crate::ui::text::inert_value(a);
            Line::from(format!("    {mark} {}  {s}", a.text(look.ascii)))
        })
        .chain(
            c.locked
                .iter()
                .map(|n| Line::from(format!("      evm import {n}  {LOCKED}"))),
        )
        .collect()
}

/// A key-locked import's line under the payer field (owner 2026-11-30): listed, not choosable.
pub const LOCKED: &str = "key-locked: unlock it to pay";

/// The operations an account row offers (plan T7), the chosen one marked; the list scrolls to keep it on screen.
fn ops_list(f: &mut Frame, area: Rect, ops: &[Op], sel: usize, look: Look) -> Range<usize> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut lines = vec![
        Line::styled("Operations of this account", bold),
        Line::from("Enter opens the form; nothing is signed before its review and Ctrl-Y."),
        Line::from(""),
    ];
    let head = lines.len();
    for (i, op) in ops.iter().enumerate() {
        let mark = if i == sel { "> " } else { "  " };
        let style = look.style(if i == sel {
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        });
        lines.push(Line::styled(format!("{mark}{}", op.title()), style));
    }
    let keep = head + sel..head + sel + 1;
    let shown = super::layout::scroll(lines.len(), usize::from(area.height), 0, keep);
    let view: Vec<Line> = lines
        .into_iter()
        .skip(shown.start)
        .take(shown.len())
        .collect();
    f.render_widget(Paragraph::new(view), area);
    shown
}

/// The reveal frame: the words numbered, four to a line in order.
fn reveal(text: &str, look: Look) -> Vec<Line<'_>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut lines = vec![
        Line::styled(
            "The new seed's words, shown once. Write them down where only you",
            bold,
        ),
        Line::styled("can read them.", bold),
        Line::from(""),
    ];
    for (row, four) in words.chunks(4).enumerate() {
        let mut spans = vec![];
        for (k, w) in four.iter().enumerate() {
            spans.push(Span::raw(format!("  {:>2} ", row * 4 + k + 1)));
            spans.push(Span::raw(*w));
            spans.push(Span::raw(" ".repeat(10usize.saturating_sub(w.len()))));
        }
        lines.push(Line::from(spans));
    }
    lines.extend([
        Line::from(""),
        Line::from("Press Enter when they are written down: the screen is cleared and"),
        Line::from("three of them are asked."),
    ]);
    lines
}

fn status(c: Check) -> &'static str {
    match c {
        Check::None => "",
        Check::Asked => "  checking",
        Check::InList => "  in the list",
        Check::NotInList => "  not in the list",
    }
}

/// One field's line: the focus mark, the name, the value (a secret: its state only), the word-list verdict.
fn field_line(x: &Field, focused: bool, op: bool, look: Look) -> Line<'static> {
    let mut name = x.name.to_string();
    if let Some(n) = x.number {
        name.push_str(&format!(" {n:>2}"));
    }
    let value = if let Some(n) = x.kept {
        match n {
            0 => "(kept as stored: not editable here)".to_string(),
            n if n > x.capacity() => {
                format!(
                    "(kept as stored: {n} bytes, over the {} edited here)",
                    x.capacity()
                )
            }
            n => format!("(kept as stored: {n} bytes, not text)"),
        }
    } else if x.secret {
        x.state().to_string()
    } else if op {
        crate::ui::text::inert_value(x.text_value())
            .text(look.ascii)
            .to_string()
    } else {
        crate::ui::text::inert_label(x.text_value())
            .text(look.ascii)
            .to_string()
    };
    // a word's name is short: its column narrower, so two columns of words fit 80 columns with their verdicts
    let pad = match (x.number.is_some(), op) {
        (true, _) => 9,
        (false, true) => 15,
        (false, false) => 19,
    };
    let style = look.style(if focused {
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    });
    Line::from(vec![
        Span::raw(if focused { "> " } else { "  " }),
        Span::styled(format!("{name:<pad$}"), style),
        Span::raw(value),
        Span::raw(status(x.check)),
    ])
}

/// A confidential balance read's form (plan T8).
#[cfg(any(feature = "zether", feature = "pqz"))]
const BALANCE: &str = "Decrypted for you only, drawn here, forgotten at lock. Nothing is signed.";

/// A busy form's line: a proof's (it cannot be cancelled, plan T8) or the SDK's work.
fn busy(kind: Kind) -> &'static str {
    #[cfg(any(feature = "zether", feature = "pqz"))]
    if let Kind::Op(op) = kind {
        if crate::vm::confidential::proved(op) {
            return crate::vm::confidential::PROVING;
        }
        #[cfg(feature = "zether")]
        if op == crate::vm::confidential::Family::Zether.balance() {
            return crate::vm::confidential::TABLE;
        }
    }
    let _ = kind;
    "working: waiting for the SDK"
}

fn intro(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Generate => &[
            "A label, then the vault passphrase twice. The words are shown once, right",
            "after: leaving before you wrote them down means making a new seed.",
        ],
        Kind::Import => &["One field per word, 12 to 24 words; a paste into word 1 fills them."],
        Kind::Unlock => &["The seed's vault passphrase."],
        Kind::Hidden => &[
            "The vault passphrase, then the BIP-39 passphrase twice. Nothing of",
            "the set is written; its operations are not followed after lock.",
        ],
        Kind::ProfileOpen => &["The passphrase of the user profile."],
        Kind::ProfileHidden => &["The name is not drawn, here or later."],
        Kind::ProfileProtect => &[
            "This user profile has no passphrase yet, so it keeps no secret. Choose one: it",
            "opens the user profile from now on, and nothing recovers it.",
        ],
        Kind::ProfileCreate => &["Its name, drawn in the list."],
        Kind::ProfileCreateHidden => {
            &["Its name and its passphrase, each typed twice: neither is drawn."]
        }
        Kind::ProfileExport => &[
            "The name of this user profile typed again, its passphrase, then a passphrase of",
            "the file's own, twice: the file is made to leave this device.",
        ],
        Kind::ProfileImport => {
            &["The file is opened in memory and shown first: nothing is written yet."]
        }
        Kind::ProfileChoices => &[
            "yes keeps a setting; no or nothing leaves it out. Another name: empty for the",
            "file's own. The new passphrase opens the user profile on this device.",
        ],
        #[cfg(feature = "pqchat")]
        Kind::OldMatrix => &[
            "An earlier version left its Matrix data in tui-matrix in the data directory,",
            "your account ids in the paths. Nothing uses it now. The device it signed in",
            "stays signed in until you sign it out from another Matrix client.",
        ],
        Kind::Remove => &["Type the seed's label to remove it from this data directory."],
        Kind::Gate => &[
            "Type reveal and press Enter to see the new seed's words, once. Leaving now",
            "loses them: nothing shows them later.",
        ],
        Kind::Check => &["The words at these positions, from what you wrote down."],
        Kind::Transfer | Kind::Pay => {
            &["Path: empty (auto), gateway or self-relay. Nothing is signed before Ctrl-Y."]
        }
        Kind::Cancel => &[
            "A new operation: it spends the nonce of the lane to cancel. Its own lane is",
            "another one. Path: empty (auto), gateway or self-relay. Ctrl-Y signs it.",
        ],
        Kind::Op(Op::Register) => &[
            "pqz key, kem: yes or no. Every write is reviewed first; nothing is signed before",
            "Ctrl-Y. Each write is then the payer's own transaction, confirmed on its own.",
        ],
        Kind::Op(Op::NativeSend) => {
            &["The value in wei, to an address; no calldata. Nothing is signed before Ctrl-Y."]
        }
        #[cfg(feature = "pqvault")]
        Kind::Op(Op::Vault(crate::vm::vault::VaultOp::Edit)) => &[
            "What is typed in a secret field replaces the stored secret; Bksp there, with",
            "nothing typed, erases it, and Esc takes that back. Nothing is signed before Ctrl-Y.",
        ],
        #[cfg(feature = "zether")]
        Kind::Op(Op::ZetherBalance) => &[
            BALANCE,
            "pending: yes reads the received part not rolled over yet.",
        ],
        #[cfg(feature = "pqz")]
        Kind::Op(Op::PqzBalance) => &[BALANCE],
        // plan T14 part B1: the chat's forms sign nothing (the Matrix login, the recovery key, a message)
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(crate::vm::chat::ChatOp::Login)) => {
            &["The homeserver (https), the Matrix user and its password. Nothing is signed."]
        }
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(crate::vm::chat::ChatOp::Recover)) => &[
            "The Matrix recovery key: it opens this device's secret storage. It is never shown.",
        ],
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(crate::vm::chat::ChatOp::Compose)) => {
            &["A text to the Matrix room (classical encryption). Nothing is signed."]
        }
        // a PqChat session's forms: the two that ask for the gas of a message say what is known of its cost
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(
            crate::vm::chat::ChatOp::SessionAccept | crate::vm::chat::ChatOp::SessionSpend,
        )) => &[
            "Kept on this device, nothing signed. A message goes to the chain; its cost:",
            crate::vm::chat::NO_GAS_FIGURE,
        ],
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(
            crate::vm::chat::ChatOp::SessionCreate | crate::vm::chat::ChatOp::TreeCreate,
        )) => &[
            "Nothing is signed before Ctrl-Y. A message goes to the chain; its cost:",
            crate::vm::chat::NO_GAS_FIGURE,
        ],
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(crate::vm::chat::ChatOp::SessionCompose)) => {
            &["A message to this PqChat session. Enter signs and sends it, with no review."]
        }
        #[cfg(feature = "pqchat")]
        Kind::Op(Op::Chat(_)) => &["Reviewed first; nothing is signed or sent before Ctrl-Y."],
        Kind::Op(Op::Wrap | Op::WrapLeg | Op::AddReserve | Op::WrapToUa) => &[
            "Path: empty (auto), gateway or self-relay. Nothing is signed before Ctrl-Y.",
            "fee on top: yes if the underlying charges you a fee on top of the amount.",
        ],
        #[cfg(feature = "dex")]
        Kind::Op(Op::DexWrapOrder) => &[
            "Path: empty (auto), gateway or self-relay. Nothing is signed before Ctrl-Y.",
            "fee on top: yes if the underlying charges you a fee on top of the amount.",
        ],
        Kind::Op(_) => {
            &["Path: empty (auto), gateway or self-relay. Nothing is signed before Ctrl-Y."]
        }
    }
}

fn form_lines(
    form: &Form,
    seeds: &Seeds,
    warn: bool,
    look: Look,
    width: u16,
) -> Vec<Line<'static>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    let mut title = vec![Span::styled(form.kind.title(), bold)];
    if let Some(r) = seeds
        .rows
        .iter()
        .find(|r| Some(&r.id) == form.seed.as_ref())
    {
        title.push(Span::raw(": "));
        title.push(Span::raw(r.label.text(look.ascii).to_string()));
    }
    let mut lines = vec![Line::from(title)];
    let note = look.style(Style::new().fg(Color::Yellow));
    // a send or pay form is tall: its state goes under the title, where 80 x 24 shows it
    if tall(form) {
        if form.busy {
            lines.push(Line::from(busy(form.kind)));
        }
        if let Some(n) = form.note {
            lines.push(Line::styled(said(n), note));
        }
    }
    lines.extend(intro(form.kind).iter().map(|s| Line::from(*s)));
    if let Some(op) = &form.op {
        for (k, v) in [("account", &op.account), ("chain", &op.chain)] {
            let v = crate::ui::text::inert_value(v);
            lines.push(Line::from(format!("{k:<9}{}", v.text(look.ascii))));
        }
    }
    if form.kind == Kind::Gate && warn {
        let w = look.style(Style::new().fg(Color::Yellow));
        lines.extend(WARNING.iter().map(|s| Line::styled(*s, w)));
    }
    for s in &form.shown {
        let s = s.text(look.ascii);
        lines.extend(
            crate::ui::layout::wrap(s, usize::from(width))
                .into_iter()
                .map(|l| Line::from(l.to_owned())),
        );
    }
    if form.op.is_none() {
        lines.push(Line::from(""));
    }
    // an import's answer stands beside the setting it is about
    let about = form.import.as_ref().map_or(vec![], |p| p.asked());
    let at = |i: usize| {
        let mut l = field_line(
            form.fields.get(i)?,
            form.focus == i,
            form.op.is_some(),
            look,
        );
        if let Some((_, t)) = about.get(i) {
            l.push_span(Span::raw(format!("  {}", t.text(look.ascii))));
        }
        Some(l)
    };
    if form.kind == Kind::Import {
        // the label, the words in two columns (1-12 left, 13-24 right), the passphrases
        lines.extend(at(0));
        let half = usize::from(width) / 2;
        let first = *IMPORT_WORDS.start();
        for row in 0..12 {
            let mut spans: Vec<Span> = vec![];
            if let Some(l) = at(first + row) {
                let w = l.width();
                spans.extend(l.spans);
                spans.push(Span::raw(" ".repeat(half.saturating_sub(w))));
            }
            if let Some(r) = at(first + 12 + row) {
                spans.extend(r.spans);
            }
            lines.push(Line::from(spans));
        }
        lines.extend((IMPORT_WORDS.end() + 1..form.fields.len()).filter_map(at));
    } else {
        lines.extend((0..form.fields.len()).filter_map(at));
    }
    if tall(form) {
        lines.extend(payer_lines(form, look));
        return lines;
    }
    lines.push(Line::from(""));
    if form.busy {
        lines.push(Line::from("working: waiting for the SDK"));
    }
    if let Some(n) = form.note {
        lines.push(Line::styled(said(n), note));
    }
    lines
}
