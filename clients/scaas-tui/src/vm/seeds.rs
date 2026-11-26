// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seed list (spec §5.3): `vault seeds` as rows keyed by the seed's id, each with its marks as words (CLI-TUI-07); the
//! selection follows the id, never the index (CLI-TUI-08 (7)). Plan T3 adds unlock, generate, import and backup. UNAUDITED.

use crate::input::Action;
use crate::ui::text::{inert_label, Inert};
use scaas_sdk::vault::SeedInfo;

/// A state a row shows, always as its word; colour is only an extra (spec §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Unlocked,
    Locked,
    BackupPending,
    ShortSeed,
    ImportedKey,
}

impl Mark {
    pub const ALL: [Mark; 5] = [
        Mark::Unlocked,
        Mark::Locked,
        Mark::BackupPending,
        Mark::ShortSeed,
        Mark::ImportedKey,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Mark::Unlocked => "unlocked",
            Mark::Locked => "locked",
            Mark::BackupPending => "backup pending",
            Mark::ShortSeed => "short_seed",
            Mark::ImportedKey => "imported_key",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRow {
    pub id: String,
    pub label: Inert,
    pub marks: Vec<Mark>,
}

impl SeedRow {
    pub fn of(s: &SeedInfo) -> SeedRow {
        let mut marks = vec![if s.unlocked {
            Mark::Unlocked
        } else {
            Mark::Locked
        }];
        if s.backup == "pending" {
            marks.push(Mark::BackupPending);
        }
        for (w, m) in [
            ("short_seed", Mark::ShortSeed),
            ("imported_key", Mark::ImportedKey),
        ] {
            if s.warnings.iter().any(|x| x == w) {
                marks.push(m);
            }
        }
        SeedRow {
            id: s.id.clone(),
            label: inert_label(&s.label),
            marks,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Flow {
    #[default]
    Reading,
    Ready,
    /// the read failed: the SDK's code
    Failed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seeds {
    pub rows: Vec<SeedRow>,
    /// the selected row's id
    pub selected: Option<String>,
    pub flow: Flow,
    /// the first document line the last completed frame drew (set by `App::frame_done`)
    pub top: usize,
}

impl Seeds {
    /// `vault seeds`' result: the rows replaced, the selection kept by id (else the first row).
    pub fn read(&mut self, r: Result<Vec<SeedInfo>, &'static str>) {
        match r {
            Ok(list) => {
                self.rows = list.iter().map(SeedRow::of).collect();
                self.flow = Flow::Ready;
                let kept = self
                    .selected
                    .as_ref()
                    .filter(|id| self.rows.iter().any(|r| &r.id == *id));
                if kept.is_none() {
                    self.selected = self.rows.first().map(|r| r.id.clone());
                }
            }
            Err(code) => self.flow = Flow::Failed(code),
        }
    }

    pub fn index(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.rows.iter().position(|r| &r.id == id)
    }

    /// The selection moved by `by` rows, held to the list.
    pub fn step(&mut self, by: isize) {
        let Some(last) = self.rows.len().checked_sub(1) else {
            return;
        };
        let i = self.index().unwrap_or(0) as isize;
        let j = (i + by).clamp(0, last as isize) as usize;
        self.selected = self.rows.get(j).map(|r| r.id.clone());
    }

    /// The actions this list takes: moving needs two rows.
    pub fn actions(&self) -> &'static [Action] {
        if self.rows.len() >= 2 {
            &[
                Action::Up,
                Action::Down,
                Action::PageUp,
                Action::PageDown,
                Action::First,
                Action::Last,
            ]
        } else {
            &[]
        }
    }
}
