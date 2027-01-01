// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! View models (spec §5.1): one module per screen, plain structs of rows that carry their ids, an enum of flow states, no
//! toolkit type and no SDK call. Names are provisional until scaas-app's view-model contract (B10) lands. UNAUDITED.
pub mod accounts;
pub mod activity;
#[cfg(feature = "admin")]
pub mod admin;
pub mod backup;
pub mod balances;
#[cfg(feature = "pqchat")]
pub mod chat;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub mod confidential;
#[cfg(feature = "dex")]
pub mod dex;
pub mod endpoints;
pub mod ops;
pub mod receive;
pub mod registration;
pub mod review;
pub mod seeds;
pub mod send;
pub mod settings;
pub mod target;
#[cfg(feature = "pqchat")]
pub mod topics;
pub mod user_profile;
#[cfg(feature = "pqvault")]
pub mod vault;

use crate::ui::text::Inert;
use scaas_sdk::account::AccountInfo;

/// What the view models hold for one seed beyond its row (CLI-TUI-0016, Fable U17): dropped whole at its `SeedLocked`. Plan T4,
/// T5 and T8 add their per-seed models here (forms, prepared values, quotes, balances), so the lock forgets them by
/// construction.
#[derive(Debug, Clone, Default)]
pub struct Held {
    /// decrypted amounts (plan T8): drawn for the holder only, never read by anything the TUI does (CLI-TUI-0003)
    pub decrypted: Vec<Decrypted>,
    /// the prepared value under review, its quote and the form it came from (plan T5)
    pub review: Option<Box<review::Review>>,
}

/// A decrypted balance (spec §5.6): the account row's id text, its chain, the family's name, the token as the read named it,
/// which of the token's balances (a PQZ key version's, Zether's spendable or received part), the amount in the token's smallest
/// units, the final block it was read at. Its `Debug` names the block only: the amount reaches no log line, error or `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct Decrypted {
    pub account: String,
    pub chain: String,
    pub family: &'static str,
    pub token: Inert,
    pub part: Inert,
    pub amount: Inert,
    pub block: u64,
}

impl std::fmt::Debug for Decrypted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Decrypted(block {})", self.block)
    }
}

/// The screens (spec §5.2), in tab order.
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

/// A value the clipboard may take (CLI-TUI-0014): built only from an account row's id (a UA id or an address) or an operation's
/// id, so no field, passphrase or word can reach it.
///
/// ```compile_fail
/// let _ = scaas_tui::vm::Public(String::from("a secret"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public(String);

impl Public {
    pub fn account(i: &AccountInfo) -> Public {
        Public(i.id_text.clone())
    }

    pub fn op(r: &activity::Row) -> Public {
        Public(r.op.clone())
    }

    /// A vault's id (public chain data; plan T14 part A): never an item's field.
    #[cfg(feature = "pqvault")]
    pub fn vault(r: &vault::Row) -> Public {
        Public(pqvault_core::records::hex(&r.vault.0))
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A node's own refusal (spec §11, CLI-TUI-0005): its `code` under the pattern rule, its `detail` drawn only after the key,
/// framed as raw text from the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRefusal {
    pub code: Inert,
    pub detail: Option<Inert>,
    /// the detail is shown
    pub open: bool,
}

/// The command palette (CLI-TUI-0018): a text field over the current screen's actions, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Palette {
    pub query: String,
    /// the chosen entry among those the query keeps
    pub sel: usize,
}
