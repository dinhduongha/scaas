// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! View models (spec §5.1): one module per screen, plain structs of rows that carry their ids, an enum of flow states, no
//! toolkit type and no SDK call. Names are provisional until scaas-app's view-model contract (B10) lands. UNAUDITED.
pub mod accounts;
pub mod activity;
pub mod backup;
pub mod balances;
pub mod receive;
pub mod review;
pub mod seeds;
pub mod send;

use crate::ui::text::Inert;

/// What the view models hold for one seed beyond its row (CLI-TUI-16, Fable U17): dropped whole at its `SeedLocked`. Plan T4,
/// T5 and T8 add their per-seed models here (forms, prepared values, quotes, balances), so the lock forgets them by
/// construction.
#[derive(Debug, Clone, Default)]
pub struct Held {
    /// decrypted amounts by account (plan T8 fills it)
    pub decrypted: Vec<(String, Inert)>,
    /// the prepared value under review, its quote and the form it came from (plan T5)
    pub review: Option<Box<review::Review>>,
}

/// The screens (spec §5.2), in tab order. Activity, endpoints and settings come with plan T5 and T6; until then they show an
/// empty state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    #[default]
    Seeds,
    Accounts,
    Activity,
    Endpoints,
    Settings,
}

impl Screen {
    pub const ALL: [Screen; 5] = [
        Screen::Seeds,
        Screen::Accounts,
        Screen::Activity,
        Screen::Endpoints,
        Screen::Settings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Screen::Seeds => "Seeds",
            Screen::Accounts => "Accounts",
            Screen::Activity => "Activity",
            Screen::Endpoints => "Endpoints",
            Screen::Settings => "Settings",
        }
    }

    /// The next (`by` 1) or previous (`by` -1) screen, wrapping.
    pub fn step(self, by: isize) -> Screen {
        let n = Screen::ALL.len() as isize;
        let i = Screen::ALL.iter().position(|s| *s == self).unwrap_or(0) as isize;
        Screen::ALL
            .get((i + by).rem_euclid(n) as usize)
            .copied()
            .unwrap_or_default()
    }
}
