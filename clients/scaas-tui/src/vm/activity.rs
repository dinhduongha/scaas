// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The activity list (spec §5.5 "Follow", CLI-TUI-03, CLI-TUI-09): one row per operation `submit` wrote, its state the SDK's
//! (`Event::OpState`), in words; in flight is never drawn as an end. Plan T5's first half: the row `submit` gives and its state
//! updates; the screen's actions (resend, cancel, the details) are the second half's. UNAUDITED.

use scaas_sdk::{InFlight, OpState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// the SDK's operation id
    pub op: String,
    pub chain: String,
    pub entry: String,
    pub state: OpState,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Activity {
    pub rows: Vec<Row>,
    /// the selected row's operation id (selection by id, CLI-TUI-08 (7))
    pub selected: Option<String>,
}

impl Activity {
    /// The row `submit` returned the id of: in flight, signed and written (whatever the send does next).
    pub fn add(&mut self, op: String, chain: String, entry: String) {
        if self.rows.iter().any(|r| r.op == op) {
            return;
        }
        self.selected.get_or_insert_with(|| op.clone());
        self.rows.push(Row {
            op,
            chain,
            entry,
            state: OpState::InFlight {
                detail: InFlight::Signed,
            },
        });
    }

    /// The SDK's new state of `op` (a row the list does not hold is the second half's: rows read from the SDK).
    pub fn state(&mut self, op: &str, state: &OpState) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.op == op) {
            r.state = state.clone();
        }
    }
}

/// A state in words (CLI-TUI-07): an end, or `in flight:` and the SDK's detail.
pub fn word(s: &OpState) -> &'static str {
    match s {
        OpState::Landed { .. } => "landed",
        OpState::Consumed { .. } => "consumed",
        OpState::Reverted { .. } => "reverted",
        OpState::Expired { .. } => "expired",
        OpState::InFlight { detail } => match detail {
            InFlight::Signed => "in flight: signed",
            InFlight::Queued => "in flight: queued",
            InFlight::GivenUpByEveryNode => "in flight: given up by every gateway",
            InFlight::Sent => "in flight: sent",
            InFlight::BroadcastRejected => "in flight: broadcast rejected",
            InFlight::TxIncluded => "in flight: transaction included",
            InFlight::TxFinalFailed => "in flight: transaction final and failed",
            InFlight::TxReplaced => "in flight: transaction replaced",
            InFlight::SimRefused => "in flight: simulation refused",
        },
    }
}
