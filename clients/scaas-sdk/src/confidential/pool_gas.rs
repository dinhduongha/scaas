// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The gas rows of the Zether pool's entries (Zether anonymity L4 Task 17; ZAP-0078 "Quotes" and "The row's key", ZAP-0080's
//! gas table): which measured variant of an entry an operation runs, told from the pool's configuration, the scan's two
//! counters and the operation's own fields (`op::gas::quoted_over` finds the figure, `Typed::gas_variants` carries them). A state of the recipient's account is never read for a quote: it takes the
//! dearest row over that column. No figure in code, no estimate request (OPL-0007). UNAUDITED.
// the operations take these (Tasks 20 to 24, 26)
#![cfg_attr(not(test), allow(dead_code))]

use crate::SdkError;

/// `poolConfig()`'s modes, the token's disclosure mode and the counters of the scan, as the operation read them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PoolFacts {
    /// `associationMode`: 0 `ALL`, 1 `CHAIN_DERIVED`, 2 `NAMED_ASP`
    pub association: u8,
    /// `ragequitMode` `CREATOR`
    pub creator: bool,
    /// `depositProofSystem`: 0 PLONK, 1 LegoGroth16
    pub proof_system: u8,
    /// the token's `DisclosureMode` `COMPACT`
    pub compact: bool,
    pub next_index: u64,
    pub deposit_count: u64,
}

/// A pool entry by the fields its cost depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolEntry {
    DepositHidden {
        delivery: bool,
    },
    DepositPublic {
        delivery: bool,
    },
    /// `zether`: the `ZETHER` leg (its credit taken as the recipient's first)
    Withdraw {
        zether: bool,
        delivery: bool,
        link: bool,
    },
    WithdrawHidden {
        delivery: bool,
        link: bool,
        /// with a second auditor: another entry, of the same columns
        second: bool,
    },
    /// `hidden`: the label's source is a hidden deposit
    Ragequit {
        hidden: bool,
    },
    SetAspRoot,
}

impl PoolEntry {
    pub(crate) fn name(self) -> &'static str {
        match self {
            PoolEntry::DepositHidden { .. } => "mtxPoolDepositHidden",
            PoolEntry::DepositPublic { .. } => "mtxPoolDepositPublic",
            PoolEntry::Withdraw { .. } => "mtxPoolWithdraw",
            PoolEntry::WithdrawHidden { second: false, .. } => "mtxPoolWithdrawHidden",
            PoolEntry::WithdrawHidden { second: true, .. } => "mtxPoolWithdrawHiddenSecondAuditor",
            PoolEntry::Ragequit { .. } => "mtxPoolRagequit",
            PoolEntry::SetAspRoot => "mtxPoolSetAspRoot",
        }
    }

    /// The variants this entry may run: ZAP-0080's columns in the table's order, each by its value, joined by `.` (the signer
    /// key class is the row key's own part). More than one where a column is a state this quote does not read, the one that
    /// writes the most first; none: an entry without a variant. `Argument`: a mode outside the configuration's.
    pub(crate) fn variants(self, p: &PoolFacts) -> Result<Vec<String>, SdkError> {
        let association = *["all", "derived", "asp"]
            .get(usize::from(p.association))
            .ok_or(SdkError::Argument)?;
        // a delivery under `CREATOR` carries the creator's memo
        let delivery = |on: bool| match (on, p.creator) {
            (false, _) => "no-delivery",
            (true, false) => "delivery",
            (true, true) => "delivery-memo",
        };
        let note = if p.next_index == 0 {
            "note-first"
        } else {
            "note-next"
        };
        let label = match (association, p.deposit_count) {
            ("derived", 0) => "label-first",
            ("derived", _) => "label-next",
            _ => "no-label",
        };
        let link = |on: bool| if on { "link" } else { "no-link" };
        let disclosure = if p.compact { "compact" } else { "bundle" };
        let one = |c: &[&str]| vec![c.join(".")];
        Ok(match self {
            PoolEntry::DepositHidden { delivery: d } => {
                let system = *["plonk", "lego"]
                    .get(usize::from(p.proof_system))
                    .ok_or(SdkError::Argument)?;
                one(&[system, association, delivery(d), disclosure, note, label])
            }
            PoolEntry::DepositPublic { delivery: d } => {
                one(&[association, delivery(d), note, label])
            }
            PoolEntry::Withdraw {
                zether,
                delivery: d,
                link: l,
            } => {
                let leg = if zether { "zether-first" } else { "public" };
                one(&[leg, association, delivery(d), link(l)])
            }
            PoolEntry::WithdrawHidden {
                delivery: d,
                link: l,
                ..
            } => {
                let creator = if p.creator { "creator" } else { "lineage" };
                ["first", "pendc", "full"]
                    .map(|pending| {
                        [
                            association,
                            creator,
                            link(l),
                            delivery(d),
                            disclosure,
                            pending,
                        ]
                        .join(".")
                    })
                    .to_vec()
            }
            PoolEntry::Ragequit { hidden } => one(&[if hidden { "hidden" } else { "public" }]),
            PoolEntry::SetAspRoot => vec![],
        })
    }
}

#[cfg(test)]
#[path = "pool_gas_tests.rs"]
mod tests;
