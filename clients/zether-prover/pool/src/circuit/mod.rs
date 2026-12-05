// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's circuits per `circuitId` (ZAP-9): deposit (ZAP-29), withdraw (ZAP-30, ZAP-33, ZAP-64), ragequit
//! (ZAP-31). Each builder takes its public inputs and an optional witness (`None`: the witness-free circuit of the key
//! generator, the same gates and wiring) and returns the finalized circuit with its committed values. UNAUDITED.

pub mod deposit;
pub mod gadgets;
pub mod ragequit;
pub mod withdraw;

/// ZAP-9's circuit ids: withdraw `8·hidden + 4·ragequitMode + 2·association + auditorLink` (`ragequitMode` 1 =
/// `CREATOR`), ragequit `16 + ragequitMode`, deposit `18`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitId {
    Withdraw {
        hidden: bool,
        creator: bool,
        association: bool,
        link: bool,
    },
    Ragequit {
        creator: bool,
    },
    Deposit,
}

impl CircuitId {
    pub fn id(self) -> u8 {
        match self {
            CircuitId::Withdraw {
                hidden,
                creator,
                association,
                link,
            } => 8 * hidden as u8 + 4 * creator as u8 + 2 * association as u8 + link as u8,
            CircuitId::Ragequit { creator } => 16 + creator as u8,
            CircuitId::Deposit => 18,
        }
    }
}
