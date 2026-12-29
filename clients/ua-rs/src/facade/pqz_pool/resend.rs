// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolResend` (the L6 plan's Task 21; PQP-0039, PQP-0115's resend form): the payer seals the opening of a payment it made once
//! more, for any off-chain channel, when the payee's wallet cannot open the delivery on chain.
//!
//! ```text
//! deposit   for another owner: ρ of its salt from this seed, the owner the request's a_k, β = CREATOR, v the kept value;
//!           the deposit record's commitment rebuilt, and in the tree the leaf too
//! change    passed on (CREATOR): the line's head as poolRecover sealed it in this handle's box, its owner the request's a_k;
//!           the leaf at its index rebuilt
//! sealed    to the request's kemPk, its KEM version named, at the delivery's own anchor (PQP-0081): what the delivery on
//!           chain would have opened to
//! ```
//!
//! **Nothing is sealed that this seed did not make**: a rebuild that is not the word there is `Argument`. A deposit still in the
//! sink is held to its commitment, which does not hold `v`: that one is the caller's kept word, as it is for the payee until the
//! leaf is in the tree. **The caller owes the request it paid**, as it kept it: the leaf holds its `a_k` alone, never its `kemPk`,
//! so a key read again would go unseen here. No creator memo is sealed: a resend has none.
//!
//! On a token with openings a hidden deposit's line whose `seedLeg` this seed does not hold is `Argument`: its payee could not
//! check it. PQZ ≠ Zether. UNAUDITED.
use super::delivery::{Note, POOL_NO_DEPOSIT};
use super::kept::{entry_form, Entry, POOL_ENTRY_HEAD};
use super::read::{checked, Match, PqzPoolIdentity, PqzPoolPages, PENDING};
use super::request::PqzPoolPayout;
use super::wire::{PqzPoolRequest, PqzPoolResend};
use super::withdraw::Hash;
use super::PqzPoolSpend;
use crate::wallet::{Error, Result};
use zeroize::Zeroizing;

/// The own payment a resend is of (module doc).
#[derive(Clone, Copy)]
pub enum PqzPoolPaid<'a> {
    /// a deposit for another owner: its number, its record's salt and the value paid
    Deposit {
        deposit_no: u64,
        salt: [u8; 16],
        value: u64,
    },
    /// a change passed on: the kept entry of its line's head, another owner's note
    Change { entry: &'a str },
}

/// Prints the variant alone: a log line must not tell the value paid.
impl core::fmt::Debug for PqzPoolPaid<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PqzPoolPaid::Deposit { .. } => "Deposit { .. }",
            PqzPoolPaid::Change { .. } => "Change { .. }",
        })
    }
}

impl PqzPoolSpend {
    /// The resend of `paid` to the request `request` it paid, over the words of `p` (module doc): the payment's deposit record,
    /// its label's for a change, and its leaf. `p.deliveries` and `p.kept` are empty.
    ///
    /// Before any key: `AnonRequestForeign`, `KemHashMismatch`, `KemCheck` for a request of another pool or a key that is not its
    /// own, `Argument` for words that do not parse. Then `Argument`, nothing sealed: a payment this seed did not make to that
    /// request, a record or a leaf not given or another one, a change that is a deposit's own leaf. `Rng`, `KeyRevoked`.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::pool_resend;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::pool_resend;
    /// ```
    pub fn pool_resend(
        &self,
        request: &PqzPoolRequest,
        paid: &PqzPoolPaid<'_>,
        p: &PqzPoolPages<'_>,
    ) -> Result<PqzPoolResend> {
        let (w, t) = (checked(p)?, p.token);
        if !p.deliveries.is_empty() || !p.kept.is_empty() {
            return Err(Error::Argument);
        }
        request.payer_check(t, &PqzPoolPayout::Note)?;
        if let PqzPoolPaid::Change { entry } = paid {
            entry_form(entry)?;
        }
        self.0.leased(|l| {
            let h = Hash::of(t)?;
            let e = match *paid {
                PqzPoolPaid::Deposit {
                    deposit_no,
                    salt,
                    value,
                } => Entry {
                    mark: POOL_ENTRY_HEAD,
                    by_deposit: true,
                    deposit_no,
                    leaf_index: PENDING,
                    version: 0,
                    k: 0,
                    v: value,
                    beta: p.creator,
                    rho: l.deposit_rho(h.set, t, salt)?,
                    seed_leg: Zeroizing::new([0; 32]),
                    other: true,
                    word: Zeroizing::new(request.a_k),
                },
                PqzPoolPaid::Change { entry } => {
                    let e = l.entry_open(t, entry)?;
                    if e.by_deposit || e.mark != POOL_ENTRY_HEAD || e.owner() != Some(&request.a_k)
                    {
                        return Err(Error::Argument);
                    }
                    e
                }
            };
            let d = w.deposits.get(&e.deposit_no).ok_or(Error::Argument)?;
            // a deposit's own leaf is resent as the deposit it is: the payee keys it by its number
            if !e.by_deposit && d.leaf() == Some(e.leaf_index) {
                return Err(Error::Argument);
            }
            if p.opening && d.source == 1 && *e.seed_leg == [0; 32] {
                return Err(Error::Argument);
            }
            let id = match e.by_deposit {
                true => PqzPoolIdentity::Deposit(e.deposit_no),
                false => PqzPoolIdentity::Leaf(e.leaf_index),
            };
            let Match::At(at) = w.placed(l, &h, &e, id)? else {
                return Err(Error::Argument);
            };
            let leaf_index = at.unwrap_or(PENDING);
            let (deposit_no, anchor) = match e.by_deposit {
                true => (e.deposit_no, d.commitment),
                false => (
                    POOL_NO_DEPOSIT,
                    *w.leaves.get(&leaf_index).ok_or(Error::Argument)?,
                ),
            };
            let note = Note {
                v: e.v,
                beta: e.beta,
                rho: e.rho,
                // what the delivery sealed: a deposit's number is not known when it is made
                deposit_no: if e.by_deposit {
                    POOL_NO_DEPOSIT
                } else {
                    e.deposit_no
                },
                k: request.k,
                seed_leg: e.seed_leg,
            };
            let (kem_ct, sealed_note) = l.seal_again(request, t, note, &anchor)?;
            Ok(PqzPoolResend {
                chain_uid: t.chain_uid,
                token: t.token,
                deposit_no,
                leaf_index,
                kem_version: request.kem_version,
                kem_ct,
                sealed_note,
            })
        })
    }
}
