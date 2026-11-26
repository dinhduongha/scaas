// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App (Elm style): input batches, SDK results and events, ticks and completed frames go in; commands come out; it
//! never calls the SDK. The state's actions ([`App::actions`]) are the one source of what keys do and of what the footer and
//! the help list. Secrets typed into its fields leave it only as `SecretBytes` in a command; its `Debug` and `Clone` carry no
//! typed value (`input::secret`). UNAUDITED.

use crate::config::Keymap;
use crate::idle::Idle;
use crate::input::secret::{join, Check, Sec, PHRASE, WORD};
use crate::input::{Action, Key, Keys, Mode};
use crate::ui::{self, layout, text::Inert, Drawn, Look};
use crate::vm::accounts::{Accounts, View};
use crate::vm::activity::Activity;
use crate::vm::backup::GATE_WORD;
use crate::vm::review::{Note as Said, Review, Shown};
use crate::vm::seeds::{Dialog, Form, HiddenSet, Kind, Mark, Note, Seeds, IMPORT_WORDS};
use crate::vm::send::{self, Req};
use crate::vm::{Held, Screen};
use crossterm::event::{Event as Term, KeyEventKind};
use ratatui::layout::{Constraint, Layout};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, SubmitPath, SubmitQuote};
use scaas_sdk::vault::SeedInfo;
use scaas_sdk::wallet::{Balances, Pay, TokenInfo, Transfer};
use scaas_sdk::Limits;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// the user quit: lock all, restore, exit 0
    Quit,
    /// `Internal` from the SDK (CLI-TUI-10): lock all, restore, exit non-zero
    Internal,
}

/// What the App asks of the event loop and the [`crate::runner::Runner`]; named after the CLI's subcommands. `Debug` prints
/// the name only (no form value, no secret).
#[derive(Clone, PartialEq, Eq)]
pub enum Cmd {
    Exit(Exit),
    /// the event loop: the cells overwritten with spaces in two full frames, the cursor homed, the next frame drawn in full
    /// (CLI-TUI-16: leaving a secret screen, a lock)
    Overwrite,
    /// the event loop: the scrollback purged (CSI 3 J), only after a reveal where the alternate screen was not confirmed, on
    /// the user's consent (CLI-TUI-16)
    Purge,
    VaultSeeds,
    VaultLockAll,
    VaultLock {
        seed: String,
    },
    VaultUnlock {
        seed: String,
        passphrase: Sec,
    },
    VaultOpenHidden {
        seed: String,
        passphrase: Sec,
        bip39: Sec,
    },
    VaultGenerate {
        label: String,
        passphrase: Sec,
    },
    VaultImportWords {
        label: String,
        words: Sec,
        passphrase: Sec,
    },
    /// the import form's word field `field`: on the list or not
    VaultWordInList {
        field: usize,
        word: Sec,
    },
    VaultConfirmBackup {
        seed: String,
    },
    VaultRemove {
        seed: String,
        unbacked: bool,
    },
    BackupReveal {
        seed: String,
    },
    BackupChallenge {
        seed: String,
    },
    BackupVerify {
        seed: String,
        answers: Sec,
    },
    AccountAccounts {
        seed: String,
    },
    AccountMarks {
        seed: String,
        chain: String,
    },
    WalletTokens {
        chain: String,
        with_index: bool,
    },
    WalletBalances {
        id: String,
        chain: String,
    },
    /// plan T5: the request as the form read it, for `seed`'s form
    WalletPrepareTransfer {
        seed: String,
        req: Box<Transfer>,
    },
    WalletPreparePay {
        seed: String,
        req: Box<Pay>,
    },
    /// the quote of the prepared value `id` on `path`; `serial`: the review's, so a late answer for another path is dropped
    OpQuote {
        id: String,
        path: SubmitPath,
        serial: u64,
    },
    /// the prepared value `id` with the quote shown, as shown (nothing rebuilt)
    OpSubmit {
        id: String,
        quote: Box<SubmitQuote>,
    },
}

impl Cmd {
    pub fn name(&self) -> &'static str {
        match self {
            Cmd::Exit(_) => "exit",
            Cmd::Overwrite => "overwrite",
            Cmd::Purge => "purge",
            Cmd::VaultSeeds => "vault seeds",
            Cmd::VaultLockAll => "vault lock-all",
            Cmd::VaultLock { .. } => "vault lock",
            Cmd::VaultUnlock { .. } => "vault unlock",
            Cmd::VaultOpenHidden { .. } => "vault open-hidden",
            Cmd::VaultGenerate { .. } => "vault generate",
            Cmd::VaultImportWords { .. } => "vault import-words",
            Cmd::VaultWordInList { .. } => "vault word-in-list",
            Cmd::VaultConfirmBackup { .. } => "vault confirm-backup",
            Cmd::VaultRemove { .. } => "vault remove",
            Cmd::BackupReveal { .. } => "backup reveal",
            Cmd::BackupChallenge { .. } => "backup challenge",
            Cmd::BackupVerify { .. } => "backup verify",
            Cmd::AccountAccounts { .. } => "account accounts",
            Cmd::AccountMarks { .. } => "account marks",
            Cmd::WalletTokens { .. } => "wallet tokens",
            Cmd::WalletBalances { .. } => "wallet balances",
            Cmd::WalletPrepareTransfer { .. } => "wallet prepare-transfer",
            Cmd::WalletPreparePay { .. } => "wallet prepare-pay",
            Cmd::OpQuote { .. } => "op quote",
            Cmd::OpSubmit { .. } => "op submit",
        }
    }

    /// Handled by the event loop, not the Runner: no `Msg` comes back.
    pub fn local(&self) -> bool {
        matches!(self, Cmd::Exit(_) | Cmd::Overwrite | Cmd::Purge)
    }
}

impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

type R<T> = Result<T, &'static str>;

/// A result coming back to the App: an SDK error crosses as its `code()`. `Debug` prints the variant and a code only.
#[derive(Clone, PartialEq, Eq)]
pub enum Msg {
    Failed(&'static str),
    Seeds(R<Vec<SeedInfo>>),
    Generated(R<SeedInfo>),
    Imported(R<SeedInfo>),
    Unlocked(String, R<()>),
    /// a hidden set's session id
    Hidden(String, R<String>),
    Locked,
    Removed(R<()>),
    Confirmed(R<()>),
    WordInList(usize, bool),
    Revealed(String, R<Sec>),
    Challenge(String, R<Vec<u32>>),
    Verified(String, R<bool>),
    /// `account accounts` (`chain` none) or `account marks` (`chain` the profile) of `seed`
    Accounts {
        seed: String,
        chain: Option<String>,
        r: R<Vec<AccountInfo>>,
    },
    Tokens {
        chain: String,
        r: R<Vec<TokenInfo>>,
    },
    Balances {
        id: String,
        chain: String,
        r: R<Balances>,
    },
    /// a send or pay form's prepared value (what `Prepared` shows; the Runner keeps the object by its id)
    Prepared {
        seed: String,
        r: R<Shown>,
    },
    Quoted {
        id: String,
        serial: u64,
        r: R<SubmitQuote>,
    },
    /// `submit` of the prepared value `id` (its chain and entry for the activity row): the operation's id once its row is
    /// written; an `Err` means nothing was signed or sent (CLI-TUI-09)
    Submitted {
        id: String,
        chain: String,
        entry: String,
        r: R<String>,
    },
}

impl Msg {
    /// The SDK's code when the call failed.
    pub fn code(&self) -> Option<&'static str> {
        fn e<T>(r: &R<T>) -> Option<&'static str> {
            r.as_ref().err().copied()
        }
        match self {
            Msg::Failed(c) => Some(c),
            Msg::Seeds(r) => e(r),
            Msg::Generated(r) | Msg::Imported(r) => e(r),
            Msg::Unlocked(_, r) | Msg::Removed(r) | Msg::Confirmed(r) => e(r),
            Msg::Hidden(_, r) => e(r),
            Msg::Revealed(_, r) => e(r),
            Msg::Challenge(_, r) => e(r),
            Msg::Verified(_, r) => e(r),
            Msg::Accounts { r, .. } => e(r),
            Msg::Tokens { r, .. } => e(r),
            Msg::Balances { r, .. } => e(r),
            Msg::Prepared { r, .. } => e(r),
            Msg::Quoted { r, .. } => e(r),
            Msg::Submitted { r, .. } => e(r),
            Msg::Locked | Msg::WordInList(..) => None,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Msg::Failed(_) => "Failed",
            Msg::Seeds(_) => "Seeds",
            Msg::Generated(_) => "Generated",
            Msg::Imported(_) => "Imported",
            Msg::Unlocked(..) => "Unlocked",
            Msg::Hidden(..) => "Hidden",
            Msg::Locked => "Locked",
            Msg::Removed(_) => "Removed",
            Msg::Confirmed(_) => "Confirmed",
            Msg::WordInList(..) => "WordInList",
            Msg::Revealed(..) => "Revealed",
            Msg::Challenge(..) => "Challenge",
            Msg::Verified(..) => "Verified",
            Msg::Accounts { .. } => "Accounts",
            Msg::Tokens { .. } => "Tokens",
            Msg::Balances { .. } => "Balances",
            Msg::Prepared { .. } => "Prepared",
            Msg::Quoted { .. } => "Quoted",
            Msg::Submitted { .. } => "Submitted",
        }
    }
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.code() {
            Some(c) => write!(f, "{}(Err({c}))", self.name()),
            None => f.write_str(self.name()),
        }
    }
}

/// The TUI's own notes on a form.
pub const DIFFER: &str = "the two passphrases differ: type them again";
pub const TYPE_REVEAL: &str = "type the word reveal to see the words";
pub const WRONG_WORD: &str = "a word is wrong: three words are asked again";
pub const FULL: &str = "the field is full";
pub const PASTE_WORDS: &str = "a paste into word 1 fills the fields: 12 to 24 words";
pub const EMPTY: &str = "every field is needed";
pub const LABEL_AGAIN: &str = "backup pending, its words never checked: type the label again";
pub const LABEL_WRONG: &str = "the label differs: type the seed's label to remove it";
pub const STALE: &str =
    "PreparedStale: nothing was signed; Enter prepares it again with these fields";

/// More key events than this in one batch are a paste (CLI-TUI-08 (4)): no Enter submits and no `Ctrl-Y` confirms in it.
pub const BURST: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct App {
    /// the `dev-profiles` banner's lines, drawn on every screen (CLI-TUI-11)
    pub banner: Vec<Inert>,
    pub look: Look,
    pub keys: Keys,
    pub screen: Screen,
    pub help: bool,
    pub seeds: Seeds,
    pub accounts: Accounts,
    /// the dialog over the seed list
    pub dialog: Option<Dialog>,
    pub idle: Idle,
    /// the session looks remote or multiplexed (`vm::backup::remote`)
    pub remote: bool,
    /// the terminal confirmed the alternate screen (DECRQM 1049)
    pub alt_confirmed: bool,
    /// per seed, what goes at its lock
    pub held: BTreeMap<String, Held>,
    /// the last completed frame and when it completed
    pub last: Option<(Drawn, Instant)>,
    /// the operations `submit` wrote (plan T5)
    pub activity: Activity,
    /// the caps in force, shown on every quote (CLI-TUI-12)
    pub limits: Limits,
    /// per chain profile, its gateways' labels in the profile's order (the quote names them by index)
    pub gateways: BTreeMap<String, Vec<Inert>>,
}

impl App {
    pub fn new(banner: Vec<Inert>, look: Look, keymap: Keymap) -> App {
        App {
            banner,
            look,
            keys: Keys::new(keymap),
            ..App::default()
        }
    }

    /// The commands at the start of a session.
    pub fn start(&self) -> Vec<Cmd> {
        vec![Cmd::VaultSeeds]
    }

    fn too_small(&self) -> bool {
        self.last.as_ref().is_some_and(|(d, _)| d.too_small)
    }

    /// Where keys go now: a form's field takes them (never while the too-small message is up).
    pub fn mode(&self) -> Mode {
        match &self.dialog {
            Some(Dialog::Form(_)) if !self.too_small() => Mode::Field,
            Some(Dialog::Review { .. }) if !self.too_small() => Mode::Confirm,
            None if self.searching() && !self.too_small() => Mode::Field,
            _ => Mode::Keys,
        }
    }

    /// The accounts screen's search takes keys (help aside).
    fn searching(&self) -> bool {
        self.screen == Screen::Accounts && self.accounts.search.active && !self.help
    }

    /// The current screen's actions, without an overlay.
    fn screen_actions(&self) -> Vec<Action> {
        if self.searching() {
            return self.accounts.actions(&self.seeds);
        }
        let mut v = match self.screen {
            Screen::Seeds => self.seeds.actions(),
            Screen::Accounts => self.accounts.actions(&self.seeds),
            _ => vec![],
        };
        v.extend([
            Action::NextScreen,
            Action::PrevScreen,
            Action::Help,
            Action::LockAll,
            Action::Quit,
        ]);
        v
    }

    /// The actions the current state takes (`too_small`: the last frame showed only the message).
    pub fn actions(&self, too_small: bool) -> Vec<Action> {
        if too_small {
            return vec![Action::Quit];
        }
        if self.help {
            if self.review().is_some() {
                return vec![Action::Back, Action::Help];
            }
            return vec![Action::Back, Action::Help, Action::Quit];
        }
        match &self.dialog {
            Some(Dialog::Form(f)) => {
                let mut v = vec![Action::Back];
                if f.fields.len() > 1 {
                    v.extend([Action::NextField, Action::PrevField]);
                }
                v.extend([Action::Open, Action::Delete]);
                v
            }
            Some(Dialog::Reveal { .. }) => vec![Action::Open, Action::LockAll, Action::Quit],
            Some(Dialog::Purge { .. }) => vec![Action::Open, Action::Back],
            // by line or page only, no jump to the end (CLI-TUI-08 (2))
            Some(Dialog::Review { .. }) => vec![
                Action::Up,
                Action::Down,
                Action::PageUp,
                Action::PageDown,
                Action::Path,
                Action::Confirm,
                Action::Back,
                Action::Help,
            ],
            None => self.screen_actions(),
        }
    }

    /// A batch of terminal events read together, at `at`. A key moves the idle deadline (at the next [`App::tick`]). More
    /// than [`BURST`] keys in the batch are a paste: no Enter acts in a field and no `Ctrl-Y` confirms (CLI-TUI-08 (4)); keys
    /// read before the review's first frame are drained (CLI-TUI-08 (3)).
    pub fn input(&mut self, batch: &[Term], at: Instant) -> Vec<Cmd> {
        let mut out = vec![];
        let keys = batch
            .iter()
            .filter(|e| matches!(e, Term::Key(k) if k.kind != KeyEventKind::Release))
            .count();
        let burst = keys > BURST;
        for e in batch {
            match e {
                Term::Key(k) => {
                    self.idle.touched = true;
                    if self.review().is_some_and(|r| r.drained(at)) {
                        continue;
                    }
                    let mode = self.mode();
                    match self.keys.key(mode, k) {
                        Key::Act(Action::Open) if burst && mode == Mode::Field => {}
                        Key::Act(Action::Confirm)
                            if self.actions(self.too_small()).contains(&Action::Confirm) =>
                        {
                            out.extend(self.confirm(at, k.kind == KeyEventKind::Repeat, burst))
                        }
                        Key::Act(a) if self.actions(self.too_small()).contains(&a) => {
                            out.extend(self.act(a))
                        }
                        Key::Input(c) => self.typed(c),
                        _ => {}
                    }
                }
                Term::Paste(s) if self.mode() == Mode::Field => {
                    self.idle.touched = true;
                    out.extend(self.pasted(s));
                }
                _ => {}
            }
        }
        out
    }

    fn form(&mut self) -> Option<&mut Form> {
        match &mut self.dialog {
            Some(Dialog::Form(f)) if !f.busy => Some(f),
            _ => None,
        }
    }

    fn typed(&mut self, c: char) {
        if self.searching() {
            return self.accounts.typed(&self.seeds, c);
        }
        if let Some(f) = self.form() {
            let full = f.field().is_some_and(|x| !x.push(c));
            f.note = full.then_some(FULL);
        }
    }

    /// A paste into a field: copied whole or refused (the `String` is zeroed by `input::secret::wipe` after the batch). In the
    /// import form's first word field, 12 to 24 words fill the word fields in order.
    fn pasted(&mut self, s: &str) -> Vec<Cmd> {
        let Some(f) = self.form() else { return vec![] };
        let first = *IMPORT_WORDS.start();
        let n = s.split_whitespace().count();
        if f.kind == Kind::Import && f.focus == first && n > 1 {
            if !(12..=24).contains(&n) {
                f.note = Some(PASTE_WORDS);
                return vec![];
            }
            let mut out = vec![];
            for (i, w) in IMPORT_WORDS.zip(s.split_whitespace()) {
                if let Some(x) = f.fields.get_mut(i) {
                    x.clear();
                    if !x.paste(w) {
                        f.note = Some(FULL);
                    }
                }
                out.extend(ask_word(f, i));
            }
            f.focus = (first + n).min(*IMPORT_WORDS.end());
            return out;
        }
        let full = f.field().is_some_and(|x| !x.paste(s));
        f.note = full.then_some(FULL);
        vec![]
    }

    fn act(&mut self, a: Action) -> Vec<Cmd> {
        if self.dialog.is_some() && !self.help {
            return self.act_dialog(a);
        }
        if self.screen == Screen::Accounts && !self.help {
            if let Some(out) = self.act_accounts(a) {
                return out;
            }
        }
        // ponytail: a page is the lines the last frame showed, counted as rows; rows of several lines page a little further
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let sel = self.seeds.selected.clone();
        self.seeds.note = None;
        let open = |d: fn(&str) -> Form| sel.as_deref().map(|s| Dialog::Form(d(s)));
        match a {
            Action::Up => self.seeds.step(-1),
            Action::Down => self.seeds.step(1),
            Action::PageUp => self.seeds.step(-page),
            Action::PageDown => self.seeds.step(page),
            Action::First => self.seeds.step(isize::MIN / 2),
            Action::Last => self.seeds.step(isize::MAX / 2),
            Action::NextScreen => return self.enter_screen(self.screen.step(1)),
            Action::PrevScreen => return self.enter_screen(self.screen.step(-1)),
            Action::Help => self.help = !self.help,
            Action::Back => self.help = false,
            Action::LockAll => return self.lock_all(),
            Action::Quit => return vec![Cmd::Exit(Exit::Quit)],
            Action::Generate => self.dialog = Some(Dialog::Form(Form::generate())),
            Action::Import => self.dialog = Some(Dialog::Form(Form::import())),
            Action::Open => self.dialog = open(Form::unlock),
            Action::Hidden => self.dialog = open(Form::hidden),
            Action::Remove => self.dialog = open(Form::remove),
            Action::Lock => {
                if let Some(seed) = sel {
                    return vec![Cmd::Overwrite, Cmd::VaultLock { seed }];
                }
            }
            Action::Confirm
            | Action::NextField
            | Action::PrevField
            | Action::Delete
            | Action::Receive
            | Action::Chain
            | Action::Search
            | Action::Send
            | Action::Pay
            | Action::Path => {}
        }
        vec![]
    }

    /// A screen gains focus: the accounts screen reads the seed list (its result reads every seed's rows).
    fn enter_screen(&mut self, s: Screen) -> Vec<Cmd> {
        self.screen = s;
        match s {
            Screen::Accounts => vec![Cmd::VaultSeeds],
            _ => vec![],
        }
    }

    /// The accounts screen's own actions (`None`: a shell action).
    fn act_accounts(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let (acc, seeds) = (&mut self.accounts, &self.seeds);
        let by = match a {
            Action::Up => -1,
            Action::Down => 1,
            Action::PageUp => -page,
            Action::PageDown => page,
            Action::First => isize::MIN / 2,
            Action::Last => isize::MAX / 2,
            _ => 0,
        };
        if by != 0 {
            match &mut acc.view {
                View::Balances(b) => b.top = b.top.saturating_add_signed(by),
                _ => acc.step(seeds, by),
            }
            return Some(vec![]);
        }
        Some(match a {
            Action::Search => {
                acc.search.active = true;
                vec![]
            }
            Action::Back if acc.search.active || acc.view == View::List => {
                acc.search = Default::default();
                vec![]
            }
            Action::Back => {
                acc.view = View::List;
                vec![]
            }
            Action::Open if acc.search.active => {
                acc.search.active = false;
                vec![]
            }
            Action::Open => acc.open_balances(seeds),
            Action::Delete => {
                acc.search.query.pop();
                acc.keep(seeds);
                vec![]
            }
            Action::Receive => {
                let id = match &acc.view {
                    View::Balances(b) => Some(b.account.clone()),
                    _ => acc.selected.clone(),
                };
                if let Some(id) = id {
                    acc.view = View::Receive { id };
                }
                vec![]
            }
            Action::Chain => acc.next_chain(seeds),
            Action::Send | Action::Pay => {
                let kind = if a == Action::Send {
                    Kind::Transfer
                } else {
                    Kind::Pay
                };
                let all: Vec<AccountInfo> = acc.all(seeds).into_iter().map(|r| r.info).collect();
                let form = acc
                    .selected_row(seeds)
                    .zip(acc.chain.clone())
                    .and_then(|(r, chain)| send::form(kind, &r.info, &chain, &all));
                if let Some(f) = form {
                    self.dialog = Some(Dialog::Form(f));
                }
                vec![]
            }
            _ => return None,
        })
    }

    fn act_dialog(&mut self, a: Action) -> Vec<Cmd> {
        match (&self.dialog, a) {
            (Some(Dialog::Reveal { seed, .. }), Action::Open) => {
                let seed = seed.clone();
                self.leave_reveal(seed)
            }
            (Some(Dialog::Reveal { .. }), Action::LockAll) => self.lock_all(),
            (Some(Dialog::Reveal { .. }), Action::Quit) => vec![Cmd::Exit(Exit::Quit)],
            (Some(Dialog::Purge { seed }), Action::Open) => {
                let seed = seed.clone();
                let mut out = vec![Cmd::Purge];
                out.extend(self.challenge(seed));
                out
            }
            (Some(Dialog::Purge { seed }), Action::Back) => {
                let seed = seed.clone();
                self.challenge(seed)
            }
            (Some(Dialog::Form(_)), a) => self.act_form(a),
            (Some(Dialog::Review { .. }), a) => self.act_review(a),
            _ => vec![],
        }
    }

    /// The review under the dialog.
    pub fn review(&self) -> Option<&Review> {
        match &self.dialog {
            Some(Dialog::Review { seed }) => self.held.get(seed)?.review.as_deref(),
            _ => None,
        }
    }

    fn review_mut(&mut self) -> Option<&mut Review> {
        match &self.dialog {
            Some(Dialog::Review { seed }) => self.held.get_mut(seed)?.review.as_deref_mut(),
            _ => None,
        }
    }

    /// The review of `shown`, prepared from `form` (none: a test hook's), on `path`; its quote asked.
    pub fn open_review(
        &mut self,
        seed: &str,
        shown: Shown,
        path: SubmitPath,
        form: Option<Form>,
    ) -> Vec<Cmd> {
        let mut r = Review::new(seed, shown, path, form);
        let c = quote(&mut r);
        self.held.entry(seed.into()).or_default().review = Some(Box::new(r));
        self.dialog = Some(Dialog::Review { seed: seed.into() });
        vec![c]
    }

    fn act_review(&mut self, a: Action) -> Vec<Cmd> {
        let view = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1));
        // a second key while the submission runs does nothing (spec §6)
        if self.review().is_none_or(|r| r.busy) {
            return vec![];
        }
        match a {
            Action::Help => {
                self.help = true;
                return vec![];
            }
            Action::Back => return self.back_to_form(None),
            _ => {}
        }
        let Some(r) = self.review_mut() else {
            return vec![];
        };
        let page = view as isize;
        match a {
            Action::Up => r.scroll(-1, view),
            Action::Down => r.scroll(1, view),
            Action::PageUp => r.scroll(-page, view),
            Action::PageDown => r.scroll(page, view),
            Action::Path => {
                r.path = match &r.path {
                    SubmitPath::Auto { .. } => SubmitPath::Gateway,
                    SubmitPath::Gateway => match payer(r) {
                        Some(payer) => SubmitPath::SelfRelay { payer },
                        None => SubmitPath::Auto { payer: None },
                    },
                    SubmitPath::SelfRelay { payer } => SubmitPath::Auto {
                        payer: Some(payer.clone()),
                    },
                };
                return vec![quote(r)];
            }
            _ => {}
        }
        vec![]
    }

    /// `Ctrl-Y` read at `at`: one submission of the prepared value with the quote shown, when the gate is open.
    fn confirm(&mut self, at: Instant, repeat: bool, burst: bool) -> Vec<Cmd> {
        let Some(r) = self.review_mut() else {
            return vec![];
        };
        if !r.confirm(at, repeat, burst) {
            return vec![];
        }
        let Some(q) = r.quote.clone() else {
            return vec![];
        };
        r.busy = true;
        vec![Cmd::OpSubmit {
            id: r.prepared.id.clone(),
            quote: Box::new(q),
        }]
    }

    /// The review left: back to its form with the fields kept (`note` on it), or closed; nothing signed.
    fn back_to_form(&mut self, note: Option<&'static str>) -> Vec<Cmd> {
        let Some(Dialog::Review { seed }) = self.dialog.take() else {
            return vec![];
        };
        let form = self
            .held
            .get_mut(&seed)
            .and_then(|h| h.review.take())
            .and_then(|r| r.form);
        if let Some(mut f) = form {
            f.busy = false;
            f.note = note;
            self.dialog = Some(Dialog::Form(f));
        }
        vec![]
    }

    fn act_form(&mut self, a: Action) -> Vec<Cmd> {
        if a == Action::Back {
            return match self.form() {
                Some(_) => self.close(),
                None => vec![],
            };
        }
        let Some(f) = self.form() else {
            return vec![];
        };
        let n = f.fields.len().max(1);
        match a {
            Action::Delete => {
                if let Some(x) = f.field() {
                    x.pop();
                }
                vec![]
            }
            Action::NextField => {
                let out = ask_word(f, f.focus);
                f.focus = (f.focus + 1) % n;
                out
            }
            Action::PrevField => {
                let out = ask_word(f, f.focus);
                f.focus = (f.focus + n - 1) % n;
                out
            }
            Action::Open if f.focus + 1 < n => {
                let out = ask_word(f, f.focus);
                f.focus += 1;
                out
            }
            Action::Open => self.submit(),
            _ => vec![],
        }
    }

    /// The form's last Enter.
    fn submit(&mut self) -> Vec<Cmd> {
        let pending = self.pending_seed();
        let label = self
            .dialog
            .as_ref()
            .and_then(Dialog::seed)
            .and_then(|s| self.seeds.labels.get(s))
            .cloned();
        let Some(f) = self.form() else {
            return vec![];
        };
        f.note = None;
        let seed = f.seed.clone().unwrap_or_default();
        let cmd = match f.kind {
            Kind::Transfer | Kind::Pay => match send::request(f) {
                Ok((req, path)) => {
                    if let Some(op) = &mut f.op {
                        op.path = path;
                    }
                    match req {
                        Req::Transfer(t) => Cmd::WalletPrepareTransfer {
                            seed,
                            req: Box::new(t),
                        },
                        Req::Pay(p) => Cmd::WalletPreparePay {
                            seed,
                            req: Box::new(p),
                        },
                    }
                }
                Err(note) => {
                    f.note = Some(note);
                    return vec![];
                }
            },
            Kind::Generate | Kind::Import => match new_seed(f) {
                Ok(c) => c,
                Err(note) => {
                    f.note = note;
                    return vec![];
                }
            },
            Kind::Unlock => match f.fields.first_mut().map(|x| x.take()) {
                Some(Ok(passphrase)) => Cmd::VaultUnlock { seed, passphrase },
                _ => return vec![],
            },
            Kind::Hidden => match hidden(f, seed) {
                Ok(c) => c,
                Err(note) => {
                    f.note = note;
                    return vec![];
                }
            },
            Kind::Remove => {
                let ok = f.fields.first().zip(label).is_some_and(|(x, l)| x.is(&l));
                f.fields.iter_mut().for_each(|x| x.clear());
                if !ok {
                    f.note = Some(LABEL_WRONG);
                    return vec![];
                }
                if pending && !f.second {
                    f.second = true;
                    f.note = Some(LABEL_AGAIN);
                    return vec![];
                }
                Cmd::VaultRemove {
                    seed,
                    unbacked: pending,
                }
            }
            Kind::Gate => {
                let ok = f.fields.first().is_some_and(|x| x.is(GATE_WORD));
                f.fields.iter_mut().for_each(|x| x.clear());
                if !ok {
                    f.note = Some(TYPE_REVEAL);
                    return vec![];
                }
                Cmd::BackupReveal { seed }
            }
            Kind::Check => {
                if f.fields.iter().any(|x| x.is_empty()) {
                    f.note = Some(EMPTY);
                    return vec![];
                }
                match join(f.fields.iter(), 3 * WORD) {
                    Ok(answers) => Cmd::BackupVerify { seed, answers },
                    Err(c) => {
                        f.note = Some(c);
                        return vec![];
                    }
                }
            }
        };
        f.busy = true;
        vec![cmd]
    }

    /// Whether the dialog's seed has its backup pending.
    fn pending_seed(&self) -> bool {
        let Some(id) = self.dialog.as_ref().and_then(Dialog::seed) else {
            return false;
        };
        self.seeds
            .rows
            .iter()
            .any(|r| r.id == id && r.marks.contains(&Mark::BackupPending))
    }

    /// The dialog closed; the cells overwritten when it held a secret.
    fn close(&mut self) -> Vec<Cmd> {
        match self.dialog.take() {
            Some(d) if d.secret() => vec![Cmd::Overwrite],
            _ => vec![],
        }
    }

    /// Leaving the reveal: overwritten, then the purge offer where the alternate screen was not confirmed, else the check.
    fn leave_reveal(&mut self, seed: String) -> Vec<Cmd> {
        let mut out = self.close();
        if self.alt_confirmed {
            out.extend(self.challenge(seed));
        } else {
            self.dialog = Some(Dialog::Purge { seed });
        }
        out
    }

    fn challenge(&mut self, seed: String) -> Vec<Cmd> {
        self.dialog = Some(Dialog::Form(Form::check(&seed)));
        vec![Cmd::BackupChallenge { seed }]
    }

    /// Every seed locked: the dialogs closed, the cells overwritten, the seed list shown.
    fn lock_all(&mut self) -> Vec<Cmd> {
        self.suspend();
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    }

    /// A result of a command.
    pub fn msg(&mut self, m: Msg) -> Vec<Cmd> {
        if m.code() == Some("Internal") {
            return vec![Cmd::Exit(Exit::Internal)];
        }
        let on = self
            .dialog
            .as_ref()
            .and_then(Dialog::seed)
            .map(str::to_owned);
        let waiting =
            |k: Kind| matches!(&self.dialog, Some(Dialog::Form(f)) if f.kind == k && f.busy);
        let on_seed = |k: Kind, s: &String| waiting(k) && on.as_ref() == Some(s);
        match m {
            Msg::Seeds(r) => {
                let ok = r.is_ok();
                self.seeds.read(r);
                if ok && self.screen == Screen::Accounts {
                    self.accounts.keep(&self.seeds);
                    return self.accounts.reads(&self.seeds);
                }
                vec![]
            }
            Msg::Accounts { seed, chain, r } => {
                self.accounts.read(seed, chain, r);
                self.accounts.keep(&self.seeds);
                vec![]
            }
            Msg::Tokens { chain, r } => {
                if let View::Balances(b) = &mut self.accounts.view {
                    if b.chain == chain {
                        b.set_tokens(r);
                    }
                }
                vec![]
            }
            Msg::Balances { id, chain, r } => {
                if let View::Balances(b) = &mut self.accounts.view {
                    if b.id_text == id && b.chain == chain {
                        b.set_balances(r);
                    }
                }
                vec![]
            }
            Msg::Generated(r) if waiting(Kind::Generate) => match r {
                Ok(info) => {
                    let mut out = self.close();
                    self.dialog = Some(Dialog::Form(Form::gate(&info.id)));
                    out.push(Cmd::VaultSeeds);
                    out
                }
                Err(code) => self.refused(code),
            },
            Msg::Imported(r) if waiting(Kind::Import) => self.done(r.map(|_| ())),
            Msg::Unlocked(s, r) if on_seed(Kind::Unlock, &s) => self.done(r),
            Msg::Removed(r) if waiting(Kind::Remove) => self.done(r),
            Msg::Hidden(s, r) if on_seed(Kind::Hidden, &s) => match r {
                Ok(id) => {
                    self.seeds.hidden.push(HiddenSet { seed: s, id });
                    self.close()
                }
                Err(code) => self.refused(code),
            },
            Msg::Revealed(s, r) if on_seed(Kind::Gate, &s) => match r {
                Ok(words) => {
                    self.dialog = Some(Dialog::Reveal { seed: s, words });
                    vec![]
                }
                Err(code) => self.refused(code),
            },
            Msg::Challenge(s, r) if on_seed(Kind::Check, &s) => match r {
                Ok(p) => {
                    if let Some(Dialog::Form(f)) = &mut self.dialog {
                        f.ask(&p);
                    }
                    vec![]
                }
                Err(code) => self.refused(code),
            },
            Msg::Verified(s, r) if on_seed(Kind::Check, &s) => match r {
                Ok(true) => {
                    let mut out = self.close();
                    out.push(Cmd::VaultConfirmBackup { seed: s });
                    out
                }
                Ok(false) => {
                    if let Some(Dialog::Form(f)) = &mut self.dialog {
                        f.fields.iter_mut().for_each(|x| x.clear());
                        f.note = Some(WRONG_WORD);
                    }
                    vec![Cmd::BackupChallenge { seed: s }]
                }
                Err(code) => self.refused(code),
            },
            Msg::Prepared { seed, r } if waiting(Kind::Transfer) || waiting(Kind::Pay) => {
                if on.as_ref() != Some(&seed) {
                    return vec![];
                }
                match r {
                    Ok(shown) => match self.dialog.take() {
                        Some(Dialog::Form(mut f)) => {
                            f.busy = false;
                            f.note = None;
                            let path =
                                f.op.as_ref()
                                    .map_or(SubmitPath::Auto { payer: None }, |o| o.path.clone());
                            self.open_review(&seed, shown, path, Some(f))
                        }
                        d => {
                            self.dialog = d;
                            vec![]
                        }
                    },
                    Err(code) => self.refused(code),
                }
            }
            Msg::Quoted { id, serial, r } => {
                let Some(rv) = self.review_mut() else {
                    return vec![];
                };
                if rv.prepared.id != id || rv.serial != serial {
                    return vec![];
                }
                match r {
                    Ok(q) => {
                        rv.quote = Some(q);
                        rv.void();
                    }
                    Err("PreparedStale") => return self.back_to_form(Some(STALE)),
                    Err(code) => rv.note = Some(Said::Quote(code)),
                }
                vec![]
            }
            Msg::Submitted {
                id,
                chain,
                entry,
                r,
            } => {
                let mine = self
                    .review()
                    .is_some_and(|rv| rv.busy && rv.prepared.id == id);
                match r {
                    // CLI-TUI-09: the row exists, whatever the send does: an activity row, never an error
                    Ok(op) => {
                        self.activity.add(op, chain, entry);
                        if mine {
                            if let Some(Dialog::Review { seed }) = self.dialog.take() {
                                if let Some(h) = self.held.get_mut(&seed) {
                                    h.review = None;
                                }
                            }
                            self.screen = Screen::Activity;
                        }
                        vec![]
                    }
                    Err("PreparedStale") if mine => self.back_to_form(Some(STALE)),
                    Err(code) => {
                        if let Some(rv) = self.review_mut().filter(|_| mine) {
                            rv.busy = false;
                            rv.note = Some(Said::NothingSigned(code));
                        }
                        vec![]
                    }
                }
            }
            Msg::Confirmed(r) => {
                if let Err(code) = r {
                    self.seeds.note = Some(Note::Code(code));
                }
                vec![Cmd::VaultSeeds]
            }
            Msg::WordInList(i, yes) => {
                if let Some(Dialog::Form(f)) = &mut self.dialog {
                    if let Some(x) = f.fields.get_mut(i).filter(|x| x.check == Check::Asked) {
                        x.check = if yes { Check::InList } else { Check::NotInList };
                    }
                }
                vec![]
            }
            // `Failed`, `Locked`, and a result for a dialog no longer open (locked, left): nothing to show
            _ => vec![],
        }
    }

    /// A form's call succeeded: closed, the list read again.
    fn done(&mut self, r: R<()>) -> Vec<Cmd> {
        match r {
            Ok(()) => {
                let mut out = self.close();
                out.push(Cmd::VaultSeeds);
                out
            }
            Err(code) => self.refused(code),
        }
    }

    /// A form's call failed: its code on the form, which takes keys again.
    fn refused(&mut self, code: &'static str) -> Vec<Cmd> {
        if let Some(Dialog::Form(f)) = &mut self.dialog {
            f.busy = false;
            f.note = Some(code);
        }
        vec![]
    }

    /// What the view models hold of `seed` dropped (CLI-TUI-16, Fable U17): its per-seed models, its hidden sets, a dialog
    /// on it (overwritten when it held a secret).
    fn forget(&mut self, seed: &str) -> Vec<Cmd> {
        self.held.remove(seed);
        self.accounts.forget(seed);
        self.seeds.hidden.retain(|h| h.seed != seed);
        if self.dialog.as_ref().and_then(Dialog::seed) == Some(seed) {
            return self.close();
        }
        vec![]
    }

    /// An SDK event: the models it touches are read again; it never moves focus (CLI-TUI-08 (7)) and never moves the idle
    /// deadline.
    pub fn event(&mut self, e: &scaas_sdk::Event) -> Vec<Cmd> {
        use scaas_sdk::Event as E;
        match e {
            E::SeedLocked { seed } => {
                let mut out = self.forget(seed);
                out.push(Cmd::VaultSeeds);
                out
            }
            E::HiddenOpsAbandoned { count } => {
                self.seeds.note = Some(Note::Abandoned(*count));
                vec![]
            }
            // missed events: everything shown read again (spec §11), never an error
            E::Lagged { .. } => {
                let mut out = vec![Cmd::VaultSeeds];
                out.extend(self.accounts.balance_reads());
                out
            }
            E::BalanceChanged { account, chain, .. } => match &self.accounts.view {
                View::Balances(b) if b.about(account, chain) => vec![Cmd::WalletBalances {
                    id: b.id_text.clone(),
                    chain: b.chain.clone(),
                }],
                _ => vec![],
            },
            // a model changes, never the focus (CLI-TUI-08 (7))
            E::OpState { op, state } => {
                self.activity.state(op, state);
                vec![]
            }
            E::SeedUnlocked { .. }
            | E::KeystoreChanged { .. }
            | E::KeystoreMismatch { .. }
            | E::KeystoreRollback => vec![Cmd::VaultSeeds],
            _ => vec![],
        }
    }

    /// The tick, `now` on the idle clock (`idle::now`): past the deadline, every seed locked and the seed list shown.
    pub fn tick(&mut self, now: Duration) -> Vec<Cmd> {
        if self.idle.due(now) {
            return self.lock_all();
        }
        vec![]
    }

    /// Before the process stops (`SIGTSTP`) and at a lock: the dialogs closed, the seed list.
    pub fn suspend(&mut self) {
        self.dialog = None;
        self.help = false;
        self.screen = Screen::Seeds;
        self.accounts.view = View::List;
        self.accounts.search.active = false;
    }

    /// After `SIGCONT`: the seed list, and the idle deadline checked at `now` (the clock may have run past it while stopped).
    pub fn cont(&mut self, now: Duration) -> Vec<Cmd> {
        self.suspend();
        let mut out = vec![Cmd::VaultSeeds];
        out.extend(self.tick(now));
        out
    }

    /// The frame `d` completed at `at`: what it drew is what was seen.
    pub fn frame_done(&mut self, d: Drawn, at: Instant) {
        if !d.too_small && d.screen == Screen::Seeds && self.dialog.is_none() {
            self.seeds.top = d.lines.start;
        }
        if !d.too_small && d.screen == Screen::Accounts {
            match &mut self.accounts.view {
                View::Balances(b) => b.top = d.lines.start,
                View::List => self.accounts.top = d.lines.start,
                View::Receive { .. } => {}
            }
        }
        if let Some(r) = self.review_mut() {
            r.frame(&d, at);
        }
        self.last = Some((d, at));
    }

    /// The frame, a pure function of the App and the area; what it drew.
    pub fn render(&self, f: &mut Frame) -> Drawn {
        let area = f.area();
        let small = layout::too_small(area);
        let mut d = Drawn {
            width: area.width,
            height: area.height,
            too_small: small,
            covered: small || self.help,
            screen: self.screen,
            lines: 0..0,
            len: 0,
            prompt: false,
        };
        if small {
            layout::draw_too_small(f);
            return d;
        }
        let map = self.keys.map;
        let foot = layout::footer(
            self.mode(),
            &self.actions(false),
            map,
            self.look,
            area.width,
        );
        let [banner, tabs, main, footer] = Layout::vertical([
            Constraint::Length(self.banner.len() as u16),
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(foot.len() as u16),
        ])
        .areas(area);
        let lines: Vec<Line> = self
            .banner
            .iter()
            .map(|b| ui::line(b, self.look.ascii))
            .collect();
        f.render_widget(Paragraph::new(lines), banner);
        f.render_widget(Paragraph::new(layout::tabs(self.screen, self.look)), tabs);
        let review = self.review();
        let title = match review {
            Some(_) => "Review",
            None => self.screen.title(),
        };
        let block = Block::bordered()
            .border_set(self.look.border())
            .title(format!(" {title} "));
        let inner = block.inner(main);
        f.render_widget(block, main);
        d.lines = match (self.screen, &self.dialog) {
            (_, Some(Dialog::Review { .. })) => match review {
                Some(r) => {
                    let gw = self
                        .gateways
                        .get(&r.prepared.chain)
                        .map_or(&[][..], |g| g.as_slice());
                    let (lines, len, prompt) =
                        ui::review::draw(f, inner, r, &self.limits, gw, self.look);
                    d.len = len;
                    d.prompt = prompt && !self.help;
                    lines
                }
                None => 0..0,
            },
            (_, Some(dialog @ Dialog::Form(x))) if x.op.is_some() => {
                ui::backup::dialog(f, inner, dialog, &self.seeds, false, self.look)
            }
            (Screen::Seeds, Some(dialog)) => {
                let warn = self.remote || !self.alt_confirmed;
                ui::backup::dialog(f, inner, dialog, &self.seeds, warn, self.look)
            }
            (Screen::Seeds, None) => ui::seeds::list(f, inner, &self.seeds, self.look),
            (Screen::Accounts, _) => {
                ui::accounts::draw(f, inner, &self.accounts, &self.seeds, self.look)
            }
            (Screen::Activity, _) => ui::activity::draw(f, inner, &self.activity, self.look),
            _ => {
                f.render_widget(Paragraph::new("Not built yet."), inner);
                0..1
            }
        };
        f.render_widget(Paragraph::new(foot), footer);
        if self.help {
            layout::help(f, main, &self.screen_actions(), map, self.look);
        }
        d
    }
}

/// An import word field left: its word asked of the SDK's list once (none for an empty field or another form).
fn ask_word(f: &mut Form, i: usize) -> Vec<Cmd> {
    if f.kind != Kind::Import || !IMPORT_WORDS.contains(&i) {
        return vec![];
    }
    let Some(x) = f
        .fields
        .get_mut(i)
        .filter(|x| !x.is_empty() && x.check == Check::None)
    else {
        return vec![];
    };
    match x.copy() {
        Ok(word) => {
            x.check = Check::Asked;
            vec![Cmd::VaultWordInList { field: i, word }]
        }
        Err(_) => vec![],
    }
}

/// Two fields typed again: both cleared, the focus on the first; the note.
fn retype(f: &mut Form, first: usize) -> Option<&'static str> {
    for x in f.fields.iter_mut().skip(first).take(2) {
        x.clear();
    }
    f.focus = first;
    Some(DIFFER)
}

/// Generate or import: the label, the words (import), the vault passphrase typed twice (the last two fields).
fn new_seed(f: &mut Form) -> Result<Cmd, Option<&'static str>> {
    let last = f.fields.len().saturating_sub(1);
    let pass = last.saturating_sub(1);
    let same = f
        .fields
        .get(pass)
        .zip(f.fields.get(last))
        .is_some_and(|(a, b)| a.same(b));
    if !same {
        return Err(retype(f, pass));
    }
    let label = f
        .fields
        .first()
        .map(|x| x.text_value().to_owned())
        .unwrap_or_default();
    let words = match f.kind {
        Kind::Import => Some(
            join(
                f.fields.get(IMPORT_WORDS).unwrap_or_default().iter(),
                PHRASE,
            )
            .map_err(Some)?,
        ),
        _ => None,
    };
    if let Some(x) = f.fields.get_mut(last) {
        x.clear();
    }
    let passphrase = f.fields.get_mut(pass).ok_or(None)?.take().map_err(Some)?;
    Ok(match words {
        Some(words) => Cmd::VaultImportWords {
            label,
            words,
            passphrase,
        },
        None => Cmd::VaultGenerate { label, passphrase },
    })
}

/// A hidden set: the vault passphrase, the BIP-39 passphrase typed twice (never empty: that is the main set).
fn hidden(f: &mut Form, seed: String) -> Result<Cmd, Option<&'static str>> {
    let (Some(p), Some(b), Some(b2)) = (f.fields.first(), f.fields.get(1), f.fields.get(2)) else {
        return Err(None);
    };
    if p.is_empty() || b.is_empty() {
        return Err(Some(EMPTY));
    }
    if !b.same(b2) {
        return Err(retype(f, 1));
    }
    let bip39 = f.fields.get_mut(1).ok_or(None)?.take().map_err(Some)?;
    let passphrase = f.fields.first_mut().ok_or(None)?.take().map_err(Some)?;
    f.fields.iter_mut().for_each(|x| x.clear());
    Ok(Cmd::VaultOpenHidden {
        seed,
        passphrase,
        bip39,
    })
}

/// A new quote asked on the review's path: what was seen of the old one goes.
fn quote(r: &mut Review) -> Cmd {
    r.quote = None;
    r.note = None;
    r.void();
    Cmd::OpQuote {
        id: r.prepared.id.clone(),
        path: r.path.clone(),
        serial: r.serial,
    }
}

/// The payer the form named (a self-relay's), if any.
fn payer(r: &Review) -> Option<KeyRef> {
    match r.form.as_ref()?.op.as_ref()?.path.clone() {
        SubmitPath::Auto { payer } => payer,
        SubmitPath::SelfRelay { payer } => Some(payer),
        SubmitPath::Gateway => None,
    }
}
