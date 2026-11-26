// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! View models (spec §5.1): one module per screen, plain structs of rows that carry their ids, an enum of flow states, no
//! toolkit type and no SDK call. Names are provisional until scaas-app's view-model contract (B10) lands. UNAUDITED.
pub mod seeds;

/// The screens (spec §5.2), in tab order. Accounts, activity, endpoints and settings come with plan T4 to T6; until then
/// they show an empty state.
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
