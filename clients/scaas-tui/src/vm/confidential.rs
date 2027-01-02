// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The confidential tokens (plan T8; spec §5.6; CLI-TUI-0003, ARCH-POS-0013): Zether (feature `zether`) and PQZ (feature `pqz`),
//! kept apart: each its own view of an account row (opened from its operations list), its own operations (shield, transfer,
//! unshield, roll over: the SDK's `prepare_*`, each a form, a review, a confirm, an activity row) and its own balance read.
//! A family whose SDK feature is off does not exist in the build. A decrypted balance is drawn for the holder only, kept in
//! `vm::Held` (forgotten at the seed's lock) and read by nothing the TUI does: no automatic rollover, no read again, no
//! command, no timing (CLI-TUI-0003). The proof runs inside the SDK's prepare; while it runs the form says so and takes no key
//! (the SDK reports no state of its own for it). UNAUDITED.

use super::ops::Op;

/// A confidential family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    #[cfg(feature = "zether")]
    Zether,
    #[cfg(feature = "pqz")]
    Pqz,
}

/// The form's state while a proof runs (the SDK's prepare returns once it is made).
pub const PROVING: &str = "proving: the SDK makes the proof; it cannot be cancelled, wait for it";

/// The view's note under its title.
pub const NOTE: [&str; 2] = [
    "Amounts are decrypted for you only and forgotten when the seed locks.",
    "Nothing is done from them: no rollover, no read again by itself.",
];

impl Family {
    pub const ALL: &'static [Family] = &[
        #[cfg(feature = "zether")]
        Family::Zether,
        #[cfg(feature = "pqz")]
        Family::Pqz,
    ];

    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "zether")]
            Family::Zether => "Zether",
            #[cfg(feature = "pqz")]
            Family::Pqz => "PQZ",
        }
    }

    /// The entry of its view in an account row's operations list.
    pub fn entry(self) -> Op {
        match self {
            #[cfg(feature = "zether")]
            Family::Zether => Op::Zether,
            #[cfg(feature = "pqz")]
            Family::Pqz => Op::Pqz,
        }
    }

    /// Its operations, in the order the view lists them.
    pub fn ops(self) -> [Op; 4] {
        match self {
            #[cfg(feature = "zether")]
            Family::Zether => [
                Op::ZetherShield,
                Op::ZetherTransfer,
                Op::ZetherUnshield,
                Op::ZetherRollOver,
            ],
            #[cfg(feature = "pqz")]
            Family::Pqz => [
                Op::PqzShield,
                Op::PqzTransfer,
                Op::PqzUnshield,
                Op::PqzRollOver,
            ],
        }
    }

    /// Its balance read (a form, then the SDK's decryption for the holder).
    pub fn balance(self) -> Op {
        match self {
            #[cfg(feature = "zether")]
            Family::Zether => Op::ZetherBalance,
            #[cfg(feature = "pqz")]
            Family::Pqz => Op::PqzBalance,
        }
    }

    /// The family of an operation, its view's entry or its balance read.
    pub fn of(op: Op) -> Option<Family> {
        Family::ALL
            .iter()
            .copied()
            .find(|f| f.entry() == op || f.balance() == op || f.ops().contains(&op))
    }
}

/// The entry rows the families' operations prepare (review_complete_both_ways holds them to the SDK's entry list).
pub fn offered_rows() -> Vec<(&'static str, &'static str)> {
    Family::ALL
        .iter()
        .flat_map(|f| f.ops())
        .filter_map(Op::row)
        .collect()
}

/// A Zether balance read under way: no time is promised.
#[cfg(feature = "zether")]
pub const TABLE: &str =
    "working: the SDK may build a table for this read first, which takes longer";

/// Whether the SDK's prepare of `op` runs a proof (a transfer, an unshield).
pub fn proved(op: Op) -> bool {
    match op {
        #[cfg(feature = "zether")]
        Op::ZetherTransfer | Op::ZetherUnshield => true,
        #[cfg(feature = "pqz")]
        Op::PqzTransfer | Op::PqzUnshield => true,
        _ => false,
    }
}
