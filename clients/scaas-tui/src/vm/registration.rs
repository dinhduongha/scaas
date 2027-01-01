// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A UA registration, reviewed whole and then sent write by write (CLI-TUI-0009's Change of 2026-12-13, CLI-SDK-0030). The
//! SDK's `review_register` gives every write unsigned, with its rows and its quote; the confirm of that review signs exactly
//! that value (`prepare_register`); each write is then quoted and confirmed on its own, a later one once the write before it
//! landed. A stop after the signatures is the third outcome: the review again, with the signatures made, the writes sent
//! and the writes dropped. A write the SDK gives no quote for is stored already: no transaction, no confirm. UNAUDITED.

use super::review::Shown;
use scaas_sdk::account::UnsignedWrite;

/// The entry the whole review shows (no contract function: the writes name theirs).
pub const ENTRY: &str = "registration";

/// Where a write of the registration is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    /// not sent
    #[default]
    Kept,
    /// on chain already when its quote was asked: no transaction
    Stored,
    /// sent: its operation's id, a row of the activity list
    Sent(String),
}

/// Why the registration stopped after its signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// the user went back
    Left,
    /// the SDK refused a write's quote or its submit: its code
    Refused(&'static str),
    /// the write sent before ended without landing: its state in words
    NotLanded(&'static str),
    /// nothing is left to send, the last write stored already
    Done,
}

/// How far the registration is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage {
    /// every write unsigned: the review of them all
    Whole,
    /// signed; write `at` on review, its quote asked once operation `after` (the write sent before it) landed
    Write { at: usize, after: Option<String> },
    /// signed and stopped: the third outcome
    Ended(End),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// the reviewed value: its id names it to the Runner until it is signed
    pub whole: Shown,
    /// its writes as reviewed, in the order they land, and where each is
    pub writes: Vec<(UnsignedWrite, State)>,
    /// the payment KEM families asked for that the registry does not list
    pub left_out: Vec<u8>,
    pub stage: Stage,
    /// the writes signed, as the SDK shows each, in the same order; empty before
    pub signed: Vec<Shown>,
}

impl Registration {
    pub fn new(whole: Shown, writes: Vec<UnsignedWrite>, left_out: Vec<u8>) -> Registration {
        Registration {
            whole,
            writes: writes.into_iter().map(|w| (w, State::default())).collect(),
            left_out,
            stage: Stage::Whole,
            signed: vec![],
        }
    }

    /// Whether a write is on review with its own quote asked or shown.
    pub fn quotes(&self) -> bool {
        matches!(self.stage, Stage::Write { after: None, .. })
    }

    /// The write on review, while its transaction waits for the one before it.
    pub fn waits(&self) -> bool {
        matches!(self.stage, Stage::Write { after: Some(_), .. })
    }

    /// The signatures of the UA these writes carry: whether the registration's own (its PoP), and how many payment KEM
    /// records'. A registry's `register*` write takes the PoP and a record for each payment KEM key in it, a
    /// `setPaymentKemKey` its own record's; no other write of a registration takes one.
    pub fn signatures(&self) -> (bool, u32) {
        let mut pop = false;
        let mut records = 0;
        for (w, _) in &self.writes {
            let own = u32::from(w.entry.starts_with("register") && w.signatures > 0);
            pop |= own == 1;
            records += w.signatures - own;
        }
        (pop, records)
    }

    /// Whether any write carries a signature of the UA ("nothing was signed" is said only where none does).
    pub fn carries(&self) -> bool {
        self.signatures() != (false, 0)
    }
}
