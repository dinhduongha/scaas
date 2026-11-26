// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App (Elm style): input batches, SDK results and events, ticks and completed frames go in; commands come out; it
//! never calls the SDK. The state's actions ([`App::actions`]) are the one source of what keys do and of what the footer and
//! the help list. UNAUDITED.

use crate::config::Keymap;
use crate::input::{Action, Key, Keys, Mode};
use crate::ui::{self, layout, text::Inert, Drawn, Look};
use crate::vm::{seeds::Seeds, Screen};
use crossterm::event::Event as Term;
use ratatui::layout::{Constraint, Layout};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use scaas_sdk::vault::SeedInfo;
use std::time::Instant;

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// the user quit: lock all, restore, exit 0
    Quit,
    /// `Internal` from the SDK (CLI-TUI-10): lock all, restore, exit non-zero
    Internal,
}

/// What the App asks of the event loop and the [`crate::runner::Runner`]; named after the CLI's subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Exit(Exit),
    /// `vault seeds`
    VaultSeeds,
    /// `vault lock-all`
    VaultLockAll,
}

/// A result coming back to the App: an SDK error crosses as its `code()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    Failed(&'static str),
    Seeds(Result<Vec<SeedInfo>, &'static str>),
}

#[derive(Debug, Clone, Default)]
pub struct App {
    /// the `dev-profiles` banner's lines, drawn on every screen (CLI-TUI-11)
    pub banner: Vec<Inert>,
    pub look: Look,
    pub keys: Keys,
    pub screen: Screen,
    pub help: bool,
    pub seeds: Seeds,
    /// the last completed frame and when it completed
    pub last: Option<(Drawn, Instant)>,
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

    /// The current screen's actions, without an overlay.
    fn screen_actions(&self) -> Vec<Action> {
        let mut v = match self.screen {
            Screen::Seeds => self.seeds.actions().to_vec(),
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
            vec![Action::Quit]
        } else if self.help {
            vec![Action::Back, Action::Help, Action::Quit]
        } else {
            self.screen_actions()
        }
    }

    /// A batch of terminal events read together, at `_at`.
    pub fn input(&mut self, batch: &[Term], _at: Instant) -> Vec<Cmd> {
        let mut out = vec![];
        for e in batch {
            let Term::Key(k) = e else { continue };
            if let Key::Act(a) = self.keys.key(Mode::Keys, k) {
                if self.actions(self.too_small()).contains(&a) {
                    out.extend(self.act(a));
                }
            }
        }
        out
    }

    fn act(&mut self, a: Action) -> Vec<Cmd> {
        // ponytail: a page is the lines the last frame showed, counted as rows; rows of several lines page a little further
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        match a {
            Action::Up => self.seeds.step(-1),
            Action::Down => self.seeds.step(1),
            Action::PageUp => self.seeds.step(-page),
            Action::PageDown => self.seeds.step(page),
            Action::First => self.seeds.step(isize::MIN / 2),
            Action::Last => self.seeds.step(isize::MAX / 2),
            Action::NextScreen => self.screen = self.screen.step(1),
            Action::PrevScreen => self.screen = self.screen.step(-1),
            Action::Help => self.help = !self.help,
            Action::Back => self.help = false,
            Action::LockAll => return vec![Cmd::VaultLockAll],
            Action::Quit => return vec![Cmd::Exit(Exit::Quit)],
            Action::Open
            | Action::Confirm
            | Action::NextField
            | Action::PrevField
            | Action::Delete => {}
        }
        vec![]
    }

    /// A result of a command.
    pub fn msg(&mut self, m: Msg) -> Vec<Cmd> {
        match m {
            Msg::Failed("Internal") | Msg::Seeds(Err("Internal")) => {
                vec![Cmd::Exit(Exit::Internal)]
            }
            Msg::Failed(_) => vec![],
            Msg::Seeds(r) => {
                self.seeds.read(r);
                vec![]
            }
        }
    }

    /// An SDK event: the models it touches are read again; it never moves focus (CLI-TUI-08 (7)).
    pub fn event(&mut self, e: &scaas_sdk::Event) -> Vec<Cmd> {
        use scaas_sdk::Event as E;
        match e {
            E::SeedUnlocked { .. }
            | E::SeedLocked { .. }
            | E::KeystoreChanged { .. }
            | E::KeystoreMismatch { .. }
            | E::KeystoreRollback
            | E::Lagged { .. } => vec![Cmd::VaultSeeds],
            _ => vec![],
        }
    }

    /// The one-second tick (plan T3: the idle deadline).
    pub fn tick(&mut self, _now: Instant) -> Vec<Cmd> {
        vec![]
    }

    /// The frame `d` completed at `at`: what it drew is what was seen.
    pub fn frame_done(&mut self, d: Drawn, at: Instant) {
        if !d.too_small && d.screen == Screen::Seeds {
            self.seeds.top = d.lines.start;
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
        };
        if small {
            layout::draw_too_small(f);
            return d;
        }
        let map = self.keys.map;
        let foot = layout::footer(Mode::Keys, &self.actions(false), map, self.look, area.width);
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
        let block = Block::bordered()
            .border_set(self.look.border())
            .title(format!(" {} ", self.screen.title()));
        let inner = block.inner(main);
        f.render_widget(block, main);
        d.lines = match self.screen {
            Screen::Seeds => ui::seeds::list(f, inner, &self.seeds, self.look),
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
