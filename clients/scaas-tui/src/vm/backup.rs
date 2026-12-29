// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The new seed's backup (spec §5.3, CLI-TUI-0015): the typed gate, its warning, the words once, the purge offer, the three-word
//! check. The words come from the SDK's `SeedBackup::reveal` as a `SecretBytes`, read only inside the draw of the reveal frame
//! (`ui::backup::reveal`).
//! UNAUDITED.

/// The word the gate asks for.
pub const GATE_WORD: &str = "reveal";

/// The environment variables that make a session look remote or multiplexed (CLI-TUI-0015): hints, not a guarantee.
pub const REMOTE_VARS: [&str; 4] = ["SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"];

/// Whether one of [`REMOTE_VARS`] is set (`set` answers for a name).
pub fn remote(set: impl Fn(&str) -> bool) -> bool {
    REMOTE_VARS.iter().any(|v| set(v))
}

/// The warning lines of the gate, when the session looks remote or multiplexed or the alternate screen is not confirmed.
pub const WARNING: [&str; 3] = [
    "Warning: this session looks remote or multiplexed (SSH, tmux, screen), or",
    "the terminal did not confirm its alternate screen: the words may be recorded",
    "or kept in a scrollback. These are hints, not a guarantee.",
];
