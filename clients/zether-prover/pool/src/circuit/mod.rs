// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's circuits per `circuitId` (ZAP-0009): deposit (ZAP-0029), withdraw (ZAP-0030, ZAP-0033, ZAP-0064), ragequit
//! (ZAP-0031). Each builder takes its public inputs and an optional witness (`None`: the witness-free circuit of the key
//! generator, the same gates and wiring) and returns the finalized circuit with its committed values. UNAUDITED.

pub mod deposit;
pub mod gadgets;
pub mod ragequit;
pub mod withdraw;

/// ZAP-0009's circuit ids: withdraw `8·hidden + 4·ragequitMode + 2·association + auditorLink` (`ragequitMode` 1 =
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

/// Review Z-4 (Codex A-4, C-3, E-11; Fable A-4): a witness's Debug shows none of its secrets (`ask`, `nk`, `ρ`, `p`).
#[cfg(test)]
mod redacted {
    use super::{deposit::DepositWit, ragequit::RagequitWit, withdraw::WithdrawWit};
    use ark_bls12_381::Fr;

    #[test]
    fn witness_debug_shows_no_secret() {
        let k = Fr::from(123_456_789_123u64);
        let shown = [
            format!(
                "{:?}",
                WithdrawWit {
                    ask: k,
                    nk: k,
                    rho: k,
                    ..WithdrawWit::default()
                }
            ),
            format!(
                "{:?}",
                RagequitWit {
                    ask: k,
                    nk: k,
                    rho: k,
                    ..RagequitWit::default()
                }
            ),
            format!("{:?}", DepositWit { v: 5, p: k }),
        ];
        for s in shown {
            assert!(
                !s.contains("123456789123"),
                "a witness printed its secret: {s}"
            );
        }
    }
}
