// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The settings screen (spec §10, §12; CLI-TUI-0012, CLI-TUI-0014, CLI-TUI-0018): the TUI's own configuration as this session runs
//! it, read from `tui.toml` at start (the screen changes nothing): the idle lock, colour, ASCII, the key map, the clipboard
//! opt-in, the default chain profile, and the caps in force beside the build's (lower only). UNAUDITED.

use crate::config::{Keymap, TuiConfig};
use crate::ui::text::{inert_name, Inert};
use crate::ui::Look;
use scaas_sdk::Limits;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// in force
    pub idle_secs: u64,
    /// `tui.toml` names it: only then does it shorten a protected user profile's own
    pub idle_named: bool,
    /// as drawn (`NO_COLOR` and the locale applied)
    pub look: Look,
    pub keymap: Keymap,
    pub clipboard: bool,
    pub default_chain_profile: Option<Inert>,
    /// the Matrix data of the time before the user profile is there: whether the user was asked and kept it
    pub old_matrix: Option<bool>,
    /// the caps in force, and the build's
    pub caps: Limits,
    pub build: Limits,
}

impl Settings {
    pub fn of(c: &TuiConfig, look: Look, caps: &Limits) -> Settings {
        Settings {
            idle_secs: c.idle_secs.unwrap_or(crate::idle::Idle::default().secs),
            idle_named: c.idle_secs.is_some(),
            look,
            keymap: c.keymap,
            clipboard: c.clipboard,
            default_chain_profile: c.default_chain_profile.as_deref().map(inert_name),
            old_matrix: None,
            caps: caps.clone(),
            build: Limits::default(),
        }
    }
}
