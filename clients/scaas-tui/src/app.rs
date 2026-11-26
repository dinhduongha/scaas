// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App (Elm style): input batches, SDK results and events go in, commands come out; it never calls the SDK. T1 holds the
//! placeholder screen and the two exits; plan T2 builds the screens, the keymap and the view models. UNAUDITED.

use crate::ui::{self, text::Inert};
use crossterm::event::{Event as Term, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{text::Line, widgets::Paragraph, Frame};
use std::time::Instant;

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// the user quit: lock all, restore, exit 0
    Quit,
    /// `Internal` from the SDK (CLI-TUI-10): lock all, restore, exit non-zero
    Internal,
}

/// What the App asks of the event loop and the [`crate::runner::Runner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Exit(Exit),
}

/// A result coming back to the App: an SDK error crosses as its `code()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    Failed(&'static str),
}

#[derive(Debug, Default)]
pub struct App {
    /// the `dev-profiles` banner's lines, drawn on every screen (CLI-TUI-11)
    pub banner: Vec<Inert>,
    pub ascii: bool,
}

impl App {
    /// A batch of terminal events read together, at `_at`.
    pub fn input(&mut self, batch: &[Term], _at: Instant) -> Vec<Cmd> {
        let quit = batch.iter().any(|e| {
            matches!(e, Term::Key(k) if k.kind == KeyEventKind::Press
                && k.code == KeyCode::Char('q') && k.modifiers == KeyModifiers::NONE)
        });
        if quit {
            vec![Cmd::Exit(Exit::Quit)]
        } else {
            vec![]
        }
    }

    /// A result of a command.
    pub fn msg(&mut self, m: Msg) -> Vec<Cmd> {
        match m {
            Msg::Failed("Internal") => vec![Cmd::Exit(Exit::Internal)],
            Msg::Failed(_) => vec![],
        }
    }

    /// An SDK event (plan T2 onwards: the models it changes).
    pub fn event(&mut self, _e: &scaas_sdk::Event) {}

    pub fn render(&self, f: &mut Frame) {
        let mut lines: Vec<Line> = self
            .banner
            .iter()
            .map(|b| ui::line(b, self.ascii))
            .collect();
        lines.push(Line::from("scaas-tui"));
        lines.push(Line::from("q quit"));
        f.render_widget(Paragraph::new(lines), f.area());
    }
}
