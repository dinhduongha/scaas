// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Keys (spec §12; CLI-TUI-0007, CLI-TUI-0016, CLI-TUI-0018): a key goes to an [`Action`] through the tables below, the one source
//! of both what a screen does and what its footer lists. `basic` (the default) is modeless (`/` search, `Ctrl-P` the
//! palette); `vim` adds `h j k l`, `gg` / `G`, `Ctrl-D` / `Ctrl-U` and `:` (the palette). Inside a text or secret field ([`Mode::Field`]) every printable key is input and the same few keys
//! leave or edit it under either map; the confirm screen ([`Mode::Confirm`]) has one table for both maps, by line or page
//! only, never a jump to the end (CLI-TUI-0008 (2)), and is the only place `Ctrl-Y` is bound. Never bound: `Ctrl-B`, `Ctrl-A`,
//! `Ctrl-S`, `Ctrl-Q`, `Ctrl-\`; no action needs `Alt` or a function key (tests/keymap.rs). UNAUDITED.

pub mod secret;

use crate::config::Keymap;
use crossterm::event::{KeyCode as K, KeyEvent, KeyEventKind, KeyModifiers as M};

/// What a key asks for; a screen takes only the actions it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Up,
    Down,
    PageUp,
    PageDown,
    First,
    Last,
    NextScreen,
    PrevScreen,
    Open,
    Back,
    Help,
    LockAll,
    Quit,
    /// the confirm screen only (CLI-TUI-0008 (5))
    Confirm,
    /// a field: to the next or previous one, the character before the cursor
    NextField,
    PrevField,
    Delete,
    /// the seed list (plan T3): a new seed, an import, lock the selected seed, open a hidden set of it, remove it
    Generate,
    Import,
    Lock,
    Hidden,
    Remove,
    /// the accounts screen (plan T4): the selected row's receive view, the next chain profile, a search over the list
    Receive,
    Chain,
    Search,
    /// the accounts screen (plan T5): a send (the transfer on ids) or a pay from the selected row
    Send,
    Pay,
    /// the confirm screen (plan T5): the next submission path, a new quote
    Path,
    /// an operation in flight (plan T5, CLI-TUI-0003, CLI-TUI-0009): the same signed bytes again, a cancel of its lane's nonce,
    /// or wait (back to the form a busy lane refused)
    Resend,
    Cancel,
    Wait,
    /// the command palette (plan T6, CLI-TUI-0018): the current screen's actions by name, one run by Enter
    Palette,
    /// a node's refusal (plan T6, CLI-TUI-0005): its `detail`, shown on request only, framed as raw text from the node
    Detail,
    /// one public value by OSC 52, when the clipboard is turned on (CLI-TUI-0014)
    Copy,
    /// the accounts screen (plan T7): the operations the selected row offers, one chosen opens its form
    Operations,
    /// a vault item's secret field shown (plan T14 part A, CLI-PQV-0004): that field only, hidden again after 30 s
    Reveal,
    /// the public topics (plan T14 part C): the next or previous page by the crate's cursor, the selected entry's replies
    /// opened or closed, a vote (each reviewed under §6)
    NextPage,
    PrevPage,
    Expand,
    VoteUp,
    VoteDown,
    VoteWithdraw,
    /// the payer picker (CLI-TUI-0013): on a form's payer field, the previous or next native EVM account of the seed
    PrevPayer,
    NextPayer,
    /// the user profile (CLI-UPR-0016): lock it and choose another, on every screen; in the picker, a hidden one's prompt
    UserProfile,
    OtherProfile,
    /// plan S9a: in the picker, a new one (visible, hidden) and an export's import; on the seeds screen, the open one's export
    NewProfile,
    NewHiddenProfile,
    ImportProfile,
    ExportProfile,
}

impl Action {
    /// The footer's and the help's word for it.
    pub fn label(self) -> &'static str {
        match self {
            Action::Up => "up",
            Action::Down => "down",
            Action::PageUp => "page up",
            Action::PageDown => "page down",
            Action::First => "first",
            Action::Last => "last",
            Action::NextScreen => "next screen",
            Action::PrevScreen => "previous screen",
            Action::Open => "open",
            Action::Back => "back",
            Action::Help => "help",
            Action::LockAll => "lock all",
            Action::Quit => "quit",
            Action::Confirm => "confirm",
            Action::NextField => "next field",
            Action::PrevField => "previous field",
            Action::Delete => "delete",
            Action::Generate => "new seed",
            Action::Import => "import",
            Action::Lock => "lock",
            Action::Hidden => "hidden set",
            Action::UserProfile => "lock user profile",
            Action::OtherProfile => "another profile",
            Action::NewProfile => "new user profile",
            Action::NewHiddenProfile => "new hidden user profile",
            Action::ImportProfile => "import user profile",
            Action::ExportProfile => "export user profile",
            Action::Remove => "remove",
            Action::Receive => "receive",
            Action::Chain => "chain",
            Action::Search => "search",
            Action::Send => "send",
            Action::Pay => "pay",
            Action::Path => "path",
            Action::Resend => "resend",
            Action::Cancel => "cancel",
            Action::Wait => "wait",
            Action::Palette => "palette",
            Action::Detail => "node detail",
            Action::Copy => "copy",
            Action::Operations => "operations",
            Action::Reveal => "reveal",
            Action::NextPage => "next page",
            Action::PrevPage => "previous page",
            Action::Expand => "replies",
            Action::VoteUp => "vote up",
            Action::VoteDown => "vote down",
            Action::VoteWithdraw => "withdraw vote",
            Action::PrevPayer => "previous payer",
            Action::NextPayer => "next payer",
        }
    }

    /// The palette's name for it (CLI-TUI-0018): the CLI's subcommand where the action runs one, else its word.
    pub fn name(self) -> &'static str {
        match self {
            Action::Generate => "vault generate",
            Action::Import => "vault import-words",
            Action::Lock => "vault lock",
            Action::LockAll => "vault lock-all",
            Action::Hidden => "vault open-hidden",
            Action::UserProfile => "profile",
            Action::OtherProfile => "profile open-hidden",
            Action::NewProfile => "profile create",
            Action::NewHiddenProfile => "profile create-hidden",
            Action::ImportProfile => "profile import",
            Action::ExportProfile => "profile export",
            Action::Remove => "vault remove",
            Action::Send => "wallet prepare-transfer",
            Action::Pay => "wallet prepare-pay",
            Action::Resend => "op resend",
            Action::Cancel => "wallet prepare-cancel-nonce",
            Action::Up => "up",
            Action::Down => "down",
            Action::PageUp => "page-up",
            Action::PageDown => "page-down",
            Action::First => "first",
            Action::Last => "last",
            Action::NextScreen => "next-screen",
            Action::PrevScreen => "previous-screen",
            Action::Open => "open",
            Action::Back => "back",
            Action::Help => "help",
            Action::Quit => "quit",
            Action::Confirm => "confirm",
            Action::NextField => "next-field",
            Action::PrevField => "previous-field",
            Action::Delete => "delete",
            Action::Receive => "receive",
            Action::Chain => "chain",
            Action::Search => "search",
            Action::Path => "path",
            Action::Wait => "wait",
            Action::Palette => "palette",
            Action::Detail => "node-detail",
            Action::Copy => "copy",
            Action::Operations => "operations",
            Action::Reveal => "reveal",
            Action::NextPage => "next-page",
            Action::PrevPage => "previous-page",
            Action::Expand => "replies",
            Action::VoteUp => "pqchat prepare-vote up",
            Action::VoteDown => "pqchat prepare-vote down",
            Action::VoteWithdraw => "pqchat prepare-vote withdraw",
            Action::PrevPayer => "previous-payer",
            Action::NextPayer => "next-payer",
        }
    }
}

/// Where keys go: commands, a field's input, the confirm screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Keys,
    Field,
    Confirm,
}

impl Mode {
    /// The footer's first entry.
    pub fn label(self) -> &'static str {
        match self {
            Mode::Keys => "[keys]",
            Mode::Field => "[field]",
            Mode::Confirm => "[confirm]",
        }
    }
}

/// A key with its modifiers, as [`chord`] normalises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chord(pub K, pub M);

/// A key sequence (one key, or `gg`), its label, its action.
#[derive(Debug)]
pub struct Binding {
    pub keys: &'static [Chord],
    pub label: &'static str,
    pub action: Action,
}

const fn b(keys: &'static [Chord], label: &'static str, action: Action) -> Binding {
    Binding {
        keys,
        label,
        action,
    }
}

const NONE: M = M::NONE;
const CTRL: M = M::CONTROL;

/// `basic`, and the part of `vim` it shares (CLI-TUI-0018).
pub const BASIC: &[Binding] = &[
    b(&[Chord(K::Up, NONE)], "↑", Action::Up),
    b(&[Chord(K::Down, NONE)], "↓", Action::Down),
    b(&[Chord(K::PageUp, NONE)], "PgUp", Action::PageUp),
    b(&[Chord(K::PageDown, NONE)], "PgDn", Action::PageDown),
    b(&[Chord(K::Home, NONE)], "Home", Action::First),
    b(&[Chord(K::End, NONE)], "End", Action::Last),
    b(&[Chord(K::Tab, NONE)], "Tab", Action::NextScreen),
    b(&[Chord(K::Right, NONE)], "→", Action::NextScreen),
    b(&[Chord(K::BackTab, NONE)], "S-Tab", Action::PrevScreen),
    b(&[Chord(K::Left, NONE)], "←", Action::PrevScreen),
    b(&[Chord(K::Enter, NONE)], "Enter", Action::Open),
    b(&[Chord(K::Esc, NONE)], "Esc", Action::Back),
    b(&[Chord(K::Char('?'), NONE)], "?", Action::Help),
    b(&[Chord(K::Char('n'), NONE)], "n", Action::Generate),
    b(&[Chord(K::Char('i'), NONE)], "i", Action::Import),
    b(&[Chord(K::Char('x'), NONE)], "x", Action::Lock),
    b(&[Chord(K::Char('H'), NONE)], "H", Action::Hidden),
    b(&[Chord(K::Char('d'), NONE)], "d", Action::Remove),
    b(&[Chord(K::Char('r'), NONE)], "r", Action::Receive),
    b(&[Chord(K::Char('c'), NONE)], "c", Action::Chain),
    b(&[Chord(K::Char('/'), NONE)], "/", Action::Search),
    b(&[Chord(K::Char('s'), NONE)], "s", Action::Send),
    b(&[Chord(K::Char('p'), NONE)], "p", Action::Pay),
    b(&[Chord(K::Char('o'), NONE)], "o", Action::Operations),
    b(&[Chord(K::Char('R'), NONE)], "R", Action::Resend),
    b(&[Chord(K::Char('C'), NONE)], "C", Action::Cancel),
    b(&[Chord(K::Char('w'), NONE)], "w", Action::Wait),
    b(&[Chord(K::Char('p'), CTRL)], "^P", Action::Palette),
    b(&[Chord(K::Char('e'), NONE)], "e", Action::Detail),
    b(&[Chord(K::Char('y'), NONE)], "y", Action::Copy),
    b(&[Chord(K::Char('v'), NONE)], "v", Action::Reveal),
    b(&[Chord(K::Char(']'), NONE)], "]", Action::NextPage),
    b(&[Chord(K::Char('['), NONE)], "[", Action::PrevPage),
    b(&[Chord(K::Char('t'), NONE)], "t", Action::Expand),
    b(&[Chord(K::Char('+'), NONE)], "+", Action::VoteUp),
    b(&[Chord(K::Char('-'), NONE)], "-", Action::VoteDown),
    b(&[Chord(K::Char('0'), NONE)], "0", Action::VoteWithdraw),
    b(&[Chord(K::Char('L'), NONE)], "L", Action::LockAll),
    b(&[Chord(K::Char('U'), NONE)], "U", Action::UserProfile),
    b(&[Chord(K::Char('a'), NONE)], "a", Action::OtherProfile),
    b(&[Chord(K::Char('N'), NONE)], "N", Action::NewProfile),
    b(&[Chord(K::Char('A'), NONE)], "A", Action::NewHiddenProfile),
    b(&[Chord(K::Char('I'), NONE)], "I", Action::ImportProfile),
    b(&[Chord(K::Char('E'), NONE)], "E", Action::ExportProfile),
    b(&[Chord(K::Char('q'), NONE)], "q", Action::Quit),
];

/// What `vim` adds.
pub const VIM: &[Binding] = &[
    b(&[Chord(K::Char('k'), NONE)], "k", Action::Up),
    b(&[Chord(K::Char('j'), NONE)], "j", Action::Down),
    b(&[Chord(K::Char('u'), CTRL)], "^U", Action::PageUp),
    b(&[Chord(K::Char('d'), CTRL)], "^D", Action::PageDown),
    b(
        &[Chord(K::Char('g'), NONE), Chord(K::Char('g'), NONE)],
        "gg",
        Action::First,
    ),
    b(&[Chord(K::Char('G'), NONE)], "G", Action::Last),
    b(&[Chord(K::Char('l'), NONE)], "l", Action::NextScreen),
    b(&[Chord(K::Char('h'), NONE)], "h", Action::PrevScreen),
    b(&[Chord(K::Char(':'), NONE)], ":", Action::Palette),
];

/// A text or secret field under either map (CLI-TUI-0016): every printable key is input; these leave it or edit it.
pub const FIELD: &[Binding] = &[
    b(&[Chord(K::Esc, NONE)], "Esc", Action::Back),
    b(&[Chord(K::Tab, NONE)], "Tab", Action::NextField),
    b(&[Chord(K::BackTab, NONE)], "S-Tab", Action::PrevField),
    b(&[Chord(K::Enter, NONE)], "Enter", Action::Open),
    b(&[Chord(K::Backspace, NONE)], "Bksp", Action::Delete),
    b(&[Chord(K::Left, NONE)], "←", Action::PrevPayer),
    b(&[Chord(K::Right, NONE)], "→", Action::NextPayer),
];

/// The confirm screen under either map (CLI-TUI-0008): by line or page, no jump to the end; `Ctrl-Y` confirms.
pub const CONFIRM: &[Binding] = &[
    b(&[Chord(K::Up, NONE)], "↑", Action::Up),
    b(&[Chord(K::Char('k'), NONE)], "k", Action::Up),
    b(&[Chord(K::Down, NONE)], "↓", Action::Down),
    b(&[Chord(K::Char('j'), NONE)], "j", Action::Down),
    b(&[Chord(K::PageUp, NONE)], "PgUp", Action::PageUp),
    b(&[Chord(K::PageDown, NONE)], "PgDn", Action::PageDown),
    b(&[Chord(K::Char(' '), NONE)], "Space", Action::PageDown),
    b(&[Chord(K::Char('p'), NONE)], "p", Action::Path),
    b(&[Chord(K::Char('y'), CTRL)], "^Y", Action::Confirm),
    b(&[Chord(K::Esc, NONE)], "Esc", Action::Back),
    b(&[Chord(K::Char('?'), NONE)], "?", Action::Help),
];

/// The bindings in force for a map and a mode.
pub fn table(map: Keymap, mode: Mode) -> impl Iterator<Item = &'static Binding> {
    let (a, extra): (&'static [Binding], &'static [Binding]) = match (mode, map) {
        (Mode::Keys, Keymap::Basic) => (BASIC, &[]),
        (Mode::Keys, Keymap::Vim) => (BASIC, VIM),
        (Mode::Field, _) => (FIELD, &[]),
        (Mode::Confirm, _) => (CONFIRM, &[]),
    };
    a.iter().chain(extra)
}

/// A label in its ASCII form (spec §12: `ascii = true` or a non-UTF-8 locale).
pub fn ascii_label(l: &'static str) -> &'static str {
    match l {
        "↑" => "Up",
        "↓" => "Down",
        "←" => "Left",
        "→" => "Right",
        o => o,
    }
}

/// The event as a chord: `Shift` dropped from a character (the character carries it) and from `BackTab`.
pub fn chord(e: &KeyEvent) -> Chord {
    match e.code {
        K::Char(_) | K::BackTab => Chord(e.code, e.modifiers.difference(M::SHIFT)),
        c => Chord(c, e.modifiers),
    }
}

/// What one key gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Act(Action),
    /// a printable character typed into a field
    Input(char),
    /// the first key of a sequence (`g` of `gg`)
    Wait,
    Nothing,
}

/// The key resolver: the map, and the first key of a sequence when one is pending.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keys {
    pub map: Keymap,
    pending: Option<Chord>,
}

impl Keys {
    pub fn new(map: Keymap) -> Keys {
        Keys { map, pending: None }
    }

    pub fn key(&mut self, mode: Mode, e: &KeyEvent) -> Key {
        if e.kind == KeyEventKind::Release {
            return Key::Nothing;
        }
        let c = chord(e);
        if mode == Mode::Field {
            self.pending = None;
            if let Chord(K::Char(ch), m) = c {
                if m == NONE {
                    return Key::Input(ch);
                }
            }
        }
        let find = |seq: &[Chord]| table(self.map, mode).find(|b| b.keys == seq);
        if let Some(p) = self.pending.take() {
            if let Some(b) = find(&[p, c]) {
                return Key::Act(b.action);
            }
        }
        if let Some(b) = find(&[c]) {
            return Key::Act(b.action);
        }
        if table(self.map, mode).any(|b| b.keys.len() > 1 && b.keys.first() == Some(&c)) {
            self.pending = Some(c);
            return Key::Wait;
        }
        Key::Nothing
    }
}

/// Whether `e` is `Ctrl-Z`: the suspend key, which raw mode takes from the terminal. No screen binds it.
pub fn suspends(e: &crossterm::event::Event) -> bool {
    matches!(e, crossterm::event::Event::Key(k)
        if k.kind == KeyEventKind::Press && k.code == K::Char('z') && k.modifiers == M::CONTROL)
}
