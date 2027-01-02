// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The gas rows of the pool's entries (PQP-0118, PQP-0120): which measured variant an operation runs, told from the pool's
//! configuration and the operation's own fields. No figure in code; an entry without its row takes the app's figure, by name.
//! UNAUDITED.
use crate::op::gas::{self, Figure, GasFrom, GasSources};
use crate::{GasRows, GasTable};

/// The domain kind of the rows.
const KIND: &str = "pqz";

/// The configuration a pool entry's cost depends on, from `poolConfig()` and the token's own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Modes {
    /// `associationMode` is not `ALL`
    pub association: bool,
    /// `ragequitMode` `CREATOR`
    pub creator: bool,
    /// `auditorLink`
    pub link: bool,
    /// a payout carries the auditor's copy
    pub audited: bool,
    /// `hashMatrix` 1
    pub poseidon2: bool,
    /// the token's verdicts are its verifier's
    pub offchain: bool,
    /// the token carries openings
    pub opening: bool,
    /// the token's value proofs are PQZH (a class of its own in step 1, `n2048-kmax1024` alone)
    pub pqzh_value: bool,
    /// `poolAssocStep()`
    pub assoc_step: u8,
    /// the payout names a second auditor: its function is the twin's own, with rows of its own under the same columns
    pub second: bool,
}

/// A pool entry with the operation's fields its cost depends on; `delivery`: one is carried (`None`: not known to the caller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// `Exclude`: its own route prices it
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Entry {
    DepositHidden {
        delivery: Option<bool>,
    },
    DepositComplete,
    DepositPublic {
        delivery: Option<bool>,
    },
    Withdraw {
        delivery: Option<bool>,
    },
    WithdrawHidden {
        delivery: Option<bool>,
    },
    StepA {
        delivery: Option<bool>,
    },
    StepB,
    /// the taxed step B, whose rows are its form's ([`crate::tax::fit::execution`])
    PayWithTax,
    Link,
    Ragequit {
        hidden: bool,
    },
    PostAspRoot,
    Exclude,
}

impl Entry {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Entry::DepositHidden { .. } => "mtxPoolDepositHidden",
            Entry::DepositComplete => "mtxPoolDepositComplete",
            Entry::DepositPublic { .. } => "mtxPoolDepositPublic",
            Entry::Withdraw { .. } => "mtxPoolWithdraw",
            Entry::WithdrawHidden { .. } => "mtxPoolWithdrawHidden",
            Entry::StepA { .. } => "mtxPoolWithdrawStepA",
            Entry::StepB => "mtxPoolWithdrawStepB",
            Entry::PayWithTax => super::tax::ENTRY,
            Entry::Link => "mtxPoolLink",
            Entry::Ragequit { .. } => "mtxPoolRagequit",
            Entry::PostAspRoot => "mtxPoolPostAspRoot",
            Entry::Exclude => "poolExclude",
        }
    }

    /// The contract function of this entry under `m`: a payout's that names a second auditor is its twin's own (SAU-0030, SAU-0033).
    pub(crate) fn called(self, m: &Modes) -> &'static str {
        match self {
            Entry::WithdrawHidden { .. } if m.second => "mtxPoolWithdrawHiddenSecondAuditor",
            Entry::StepA { .. } if m.second => "mtxPoolWithdrawStepASecondAuditor",
            Entry::StepB if m.second => "mtxPoolWithdrawStepBSecondAuditor",
            Entry::PayWithTax if m.second => super::tax::ENTRY_SECOND,
            _ => self.name(),
        }
    }

    /// This entry with its delivery known; `None`: it is, or the entry has none.
    fn with_delivery(self, on: bool) -> Option<Entry> {
        let delivery = Some(on);
        Some(match self {
            Entry::DepositHidden { delivery: None } => Entry::DepositHidden { delivery },
            Entry::DepositPublic { delivery: None } => Entry::DepositPublic { delivery },
            Entry::Withdraw { delivery: None } => Entry::Withdraw { delivery },
            Entry::WithdrawHidden { delivery: None } => Entry::WithdrawHidden { delivery },
            Entry::StepA { delivery: None } => Entry::StepA { delivery },
            _ => return None,
        })
    }

    /// The row's `variant`: PQP-0120's columns of the entry in the table's order (`gas/inputs.json`, `pqz_pool.columns`), a column
    /// not known here `*`, which no row is. An opening token's step B, hidden ragequit and value proof are rows of their own; a PQZH
    /// value proof has no measured row; none of them takes another's.
    pub(crate) fn variant(self, m: &Modes) -> String {
        let bit = |n: &str, on: bool| format!("{n}={}", u8::from(on));
        let (a, c) = (bit("A", m.association), bit("C", m.creator));
        let (l, u) = (bit("L", m.link), bit("U", m.audited));
        let matrix = format!("hashMatrix={}", if m.poseidon2 { "p2" } else { "mds" });
        let path = format!(
            "path={}",
            if m.offchain { "offchain" } else { "precompile" }
        );
        let step = format!("step={}", m.assoc_step);
        let sent = |d: Option<bool>| match d {
            None => "delivery=*",
            Some(false) => "delivery=empty",
            Some(true) => "delivery=populated",
        };
        let columns = match self {
            Entry::DepositHidden { delivery } => {
                let op1 = match (m.pqzh_value, m.opening) {
                    (true, _) => "op1=pqzh",
                    (false, true) => "op1=pqzl-split",
                    (false, false) => "op1=pqzl",
                };
                vec![op1.into(), u, sent(delivery).into(), step, path]
            }
            Entry::DepositComplete => vec![matrix, step, path],
            Entry::DepositPublic { delivery } => vec![step, sent(delivery).into(), path],
            Entry::Withdraw { delivery } => vec![a, c, l, matrix, sent(delivery).into(), path],
            Entry::WithdrawHidden { delivery } => vec![c, u, matrix, sent(delivery).into(), path],
            Entry::StepA { delivery } => vec![a, c, l, u, matrix, path, sent(delivery).into()],
            Entry::StepB | Entry::Link => vec![a, c, l, u, matrix, path],
            // no row of one variant is its own
            Entry::PayWithTax => vec![],
            Entry::Ragequit { hidden } => {
                let payout = if hidden {
                    "payout=hidden"
                } else {
                    "payout=public"
                };
                vec![payout.into(), c, u, matrix, path]
            }
            Entry::PostAspRoot | Entry::Exclude => vec![step],
        };
        let pays = matches!(self, Entry::StepB | Entry::Ragequit { hidden: true });
        let opening = (pays && m.opening).then(|| "opening=1".to_owned());
        columns
            .into_iter()
            .chain(opening)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// The gas tables of a chain.
#[derive(Clone, Copy)]
pub(crate) struct Tables<'a> {
    pub rows: &'a GasRows,
    pub opt_in: &'a [String],
    pub tables: &'a [GasTable],
    pub registry: Option<&'a str>,
    pub precompiled: &'a [u16],
}

impl Tables<'_> {
    /// The entry's execution gas `(regular, regular + state)`; `None`: not measured. A delivery not known: the dearer of its two
    /// values, each side by its own largest, and not measured where one of them is not (PQP-0118).
    pub(crate) fn row(&self, e: Entry, m: &Modes) -> Option<((u64, u64), GasFrom)> {
        if let (Some(kept), Some(passed)) = (e.with_delivery(false), e.with_delivery(true)) {
            let ((a, from), (b, other)) = (self.row(kept, m)?, self.row(passed, m)?);
            let dearest = (a.0.max(b.0), a.1.max(b.1));
            return Some((dearest, gas::coarser(from, &other)));
        }
        let key = (e.called(m), KIND);
        gas::variant_gas(self.rows, self.opt_in, self.tables, key, &e.variant(m))
    }

    /// What a signature of a `kind` key adds, by the chain's verify rows: its check's gas and its calldata's bytes; and their source.
    pub(crate) fn signature(&self, kind: u16) -> Option<((u64, u64), GasFrom)> {
        let (r, o, t) = (self.rows, self.opt_in, self.tables);
        gas::signature_gas(r, o, t, kind, self.registry, self.precompiled)
    }

    /// What the signature of an `msig` whose `slots` sign adds, as [`Self::signature`]; `None`: no slot is named yet, or one has no row.
    pub(crate) fn msig(&self, slots: &[u16]) -> Option<((u64, u64), GasFrom)> {
        let (r, o, t) = (self.rows, self.opt_in, self.tables);
        gas::msig_gas(r, o, t, slots, self.registry, self.precompiled)
    }

    /// What the signatures of `e` by a `kind` key add to its row and to its unsigned calldata ([`gas::own_checks`]).
    pub(crate) fn signatures(&self, e: Entry, kind: u16) -> Option<((u64, u64), GasFrom)> {
        let (one, from) = self.signature(kind)?;
        let of = gas::statement(e.name(), KIND);
        Some((gas::own_checks(kind, one, of), from))
    }

    /// The quote of a pool entry of `len` calldata bytes a `signer` key signs: its row with its signatures', else the
    /// app's figure `app` under its name (CLI-SDK-0009's estimate rule); `None`: neither.
    // no caller now: its tests alone read it
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn quote(
        &self,
        e: Entry,
        m: &Modes,
        signer: u16,
        len: usize,
        app: Option<u64>,
    ) -> Option<Figure> {
        let tx = gas::tx_gas(self.rows, self.opt_in, self.tables)?;
        let measured = self.row(e, m).zip(self.signatures(e, signer));
        let ((regular, total), sig, from) = match (measured, app) {
            (Some((((r, t), base), ((v, sig), verify))), _) => {
                let sources = GasSources { base, verify };
                ((r.saturating_add(v), t.saturating_add(v)), sig, sources)
            }
            (None, Some(g)) => ((g, g), 0, GasSources::both(GasFrom::App)),
            (None, None) => return None,
        };
        let n = (len as u64).saturating_add(sig);
        Some(gas::with_calldata(total, regular, n, &tx, from))
    }
}

#[cfg(test)]
#[path = "gas_tests.rs"]
mod tests;
