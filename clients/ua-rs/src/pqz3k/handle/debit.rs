// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The debits of the scoped handle (CTR-PQZ-0037, CTR-PQZ-0038, CTR-PQZ-0040): on a token with the opening, op 1 (a migration
//! to the holder's own new key version included), burn, unwrap and refresh. One call takes the gated debit
//! [`PqzKeyHandle::open_debit`] takes and the debit's public terms by name; no caller gives a ciphertext, a balance, `T`, a
//! salt or a seed. The gates, `T`, the balance, the encryption, the seals, the witness and the proof run in one lease of the
//! wallet's store, so `lock()` waits for the whole of it; nothing secret leaves it and no caller's code runs inside. The
//! transaction may be refused by the token when the key version, the account or the verifier fee moved since the reads: build
//! it again, never sign it again. UNAUDITED.
use super::super::ReaderKeys;
use super::{may_credit, Debit, GroupRecord, GroupWrite, PqzKeyHandle, Refused, NOT_CHECKED};
use crate::facade::pqz::opening::{self, Proven, Sender};
use crate::facade::pqz::{Draw, Header, Mode, NamedAuditor};
use crate::wallet::Error;
use pqz_ffi::stmt::Word;

/// A debit's public terms, as the token's statement names them, read of one block with the debit's parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebitTerms {
    pub chain_id: u64,
    pub registry: [u8; 20],
    /// The token's `sendCounter` of the UA (one for all its key versions).
    pub send_counter: u64,
    /// The account's cut of its last debit: the first index of the debit's window.
    pub p_last: u64,
    /// The UA paid the token's `confidentialFee`, or 0: none is paid.
    pub beneficiary_ua: [u8; 32],
    pub confidential_fee: u64,
    /// The token's verifier fee in force (CTR-PQZ-0036).
    pub verifier_fee: u64,
    pub valid_until_block: u64,
    /// The relayed envelope's binding ([`crate::facade::pqz::envelope_binding`]), 0 for a direct debit.
    pub envelope_binding: [u8; 32],
}

/// What a burn of a wrapped token unwraps to: the underlying and the least amount of it taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unwrap {
    pub underlying: [u8; 20],
    pub min_out: u64,
}

/// What a debit does, in the terms a wallet shows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Op 1 (to the holder's own UA: a migration).
    Transfer {
        to_ua: [u8; 32],
        amount: u64,
        mode: Mode,
        /// The auditor a copy is sealed to, `None` with the token's auditor off.
        auditor_ua: Option<[u8; 32]>,
    },
    Burn {
        amount: u64,
        recipient: [u8; 32],
        unwrap: Option<Unwrap>,
    },
    Refresh,
}
/// Its name alone: a log line must not hold the hidden amount.
impl core::fmt::Debug for Action {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Action")
    }
}

/// The terms of a debit a wallet shows its user before [`PqzKeyHandle::sign_debit`], all of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DebitShown {
    pub token: [u8; 20],
    pub terms: DebitTerms,
    pub p: u64,
    pub shield_in: u64,
    pub action: Action,
}
/// Its name alone, as [`Action`]'s.
impl core::fmt::Debug for DebitShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DebitShown")
    }
}

/// A proven debit of this handle: its transaction's public bytes. Made by the handle's `prove_*` calls only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProvenDebit {
    pub(super) handle: [u8; 32],
    op: u8,
    pub(super) shown: DebitShown,
    auditor: NamedAuditor,
    proven: Proven,
}
impl ProvenDebit {
    /// The auditor the debit names (ABS-0001): the reader of the auditor's copy at its record's version, all 0 without one.
    pub fn auditor(&self) -> &NamedAuditor {
        &self.auditor
    }
    pub fn op(&self) -> u8 {
        self.op
    }
    /// The debit's cut `p`: the end of its window.
    pub fn p(&self) -> u64 {
        self.shown.p
    }
    pub fn stmt(&self) -> &[u8] {
        &self.proven.stmt
    }
    pub fn proof(&self) -> &[u8] {
        &self.proven.proof
    }
    pub fn own_tag(&self) -> [u8; 32] {
        self.proven.own_tag
    }
    /// `salt ‖ sealedMemo` of an op 1 on a `HASH` token, else empty.
    pub fn memo(&self) -> &[u8] {
        &self.proven.memo
    }
    /// The openings of an op 1, each `mlkemCt ‖ x25519Eph ‖ sealedSeed`: the recipient's, then the auditor's with it on.
    pub fn openings(&self) -> &[Vec<u8>] {
        &self.proven.openings
    }
}
impl core::fmt::Debug for ProvenDebit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenDebit")
            .field("op", &self.op)
            .field("p", &self.shown.p)
            .finish_non_exhaustive()
    }
}

/// What a debit with `auditor`'s copy names: its UA at its record's version, the check flag 0.
pub(super) fn named(auditor: Option<&ReaderKeys>) -> NamedAuditor {
    auditor.map_or_else(NamedAuditor::default, |a| NamedAuditor {
        ua: a.ua(),
        key_version: a.version(),
        check: 0,
    })
}

impl PqzKeyHandle {
    /// The sender's side of a debit, one step that names no relation: [`Self::gate`]'s checks, `T`, then under the lease the
    /// `ownTag`, the key's pair and the balance `T` decrypts to; `f` over them inside that lease. `f` is this crate's code.
    pub(super) fn sender<R>(
        &self,
        d: &Debit,
        f: impl FnOnce(&Sender) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        self.debit(d, |seed, t| {
            f(&Sender::open(seed, t).map_err(|e| {
                Refused::Input(match e {
                    Error::InternalFault => NOT_CHECKED,
                    _ => "T does not decrypt to an amount",
                })
            })?)
        })
    }

    /// The cut of a proven debit: the end of its window, which starts at `p_last` and has no gap (`Window`: the token sums every
    /// entry below the cut, so a proof over fewer is of another `T`).
    pub(crate) fn cut(d: &Debit, p_last: u64) -> Result<u64, Refused> {
        d.window
            .iter()
            .try_fold(p_last, |at, e| {
                (e.index == at).then(|| at.checked_add(1)).flatten()
            })
            .ok_or(Refused::Window)
    }

    /// Op 1 on this handle's token: `amount` to `to`, a copy for `auditor` when the token's auditor is on, the rest to the
    /// holder; `mode` the token's `disclosureMode`. To the holder's own UA from a handle of a stale key version it is the
    /// migration to the current one.
    ///
    /// Refused before the seed is used: a group's own UA as the recipient ([`Self::prove_migration`]), a reader's record of another
    /// chain or scope than the handle's (`NotThisHandle`), two equal keys, a window that has a gap or does not start at
    /// `p_last`, and all that [`Self::gate`] refuses. Refused before a salt is drawn or anything is sealed: `Balance`, the amount
    /// with its fees above the balance. `Wallet`: a failed generator (`Rng`), the process's sealer (`PqzSeedReused`,
    /// `PqzSealerUnusable`), a fault of this process.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_transfer(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        to: &ReaderKeys,
        auditor: Option<&ReaderKeys>,
        amount: u64,
        mode: Mode,
    ) -> Result<ProvenDebit, Refused> {
        self.live()?;
        if self.group && to.ua() == self.ua {
            return Err(Refused::Input(
                "a group's migration names its new version's record",
            ));
        }
        let draw = Draw::os().map_err(Refused::Wallet)?;
        self.transfer(d, terms, to, auditor, amount, mode, &draw, None)
    }

    /// The migration of a group (MOK-0013): op 1 from this handle's key version to the group's own version `new`, whose keys are
    /// `to`'s, of the whole balance: `Input` for an `amount` that with the fees leaves a rest under the old version, which its
    /// cosigners are told it empties. Refused as [`Self::prove_transfer`], and before the seed is used: `NotThisHandle` unless `new` is the record of
    /// `to`, and what [`crate::wallet::Wallet::may_credit_group`] refuses a migration to `new` (MOK-0003): a version whose key this
    /// wallet does not hold, not the current one, or whose proof is not stored.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_migration(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        to: &ReaderKeys,
        auditor: Option<&ReaderKeys>,
        amount: u64,
        mode: Mode,
        new: &GroupRecord,
    ) -> Result<ProvenDebit, Refused> {
        self.live()?;
        let hash = crate::key_hash_of(crate::PQZ_SCHEME, &to.pk[..])
            .map_err(|e| Refused::Wallet(e.into()))?;
        let own = self.group
            && (to.ua(), new.ua) == (self.ua, self.ua)
            && new.version == to.version()
            && Some(new.pqz_key_hash) == hash
            && new.open_kem_hash == to.open_kem_hash();
        if !own {
            return Err(Refused::NotThisHandle);
        }
        may_credit(self.secret.store(), new, GroupWrite::Migration)?;
        let draw = Draw::os().map_err(Refused::Wallet)?;
        self.transfer(d, terms, to, auditor, amount, mode, &draw, None)
    }

    /// Op 2, a burn of `amount` to `recipient` (a padded address or a UA) on this handle's token; `unwrap`: a wrapped token's
    /// unwrap. Refused as [`Self::prove_transfer`], without the readers. The token takes no burn from a stale key version.
    pub fn prove_burn(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        amount: u64,
        recipient: [u8; 32],
        unwrap: Option<Unwrap>,
    ) -> Result<ProvenDebit, Refused> {
        self.op2(d, terms, Some((amount, recipient)), unwrap)
    }

    /// Op 2, a refresh: the whole of `T` less the fee in one fresh ciphertext of the holder's own. A stale key version may.
    pub fn prove_refresh(&self, d: &Debit, terms: &DebitTerms) -> Result<ProvenDebit, Refused> {
        self.op2(d, terms, None, None)
    }

    fn op2(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        burn: Option<(u64, [u8; 32])>,
        unwrap: Option<Unwrap>,
    ) -> Result<ProvenDebit, Refused> {
        self.live()?;
        let draw = Draw::os().map_err(Refused::Wallet)?;
        let (p, mut h) = self.header(d, terms)?;
        if let Some(u) = unwrap {
            h = h.unwrapping(&u.underlying, u.min_out);
        }
        let proven = self.sender(d, |s| {
            let rest = s
                .rest(burn.map_or(0, |b| b.0).checked_add(h.fee()))
                .ok_or(Refused::Balance)?;
            opening::op2(s, &draw, &h, burn, rest).map_err(Refused::Wallet)
        })?;
        let action = match burn {
            Some((amount, recipient)) => Action::Burn {
                amount,
                recipient,
                unwrap,
            },
            None => Action::Refresh,
        };
        Ok(self.proven(2, d, terms, p, action, NamedAuditor::default(), proven))
    }

    #[allow(clippy::too_many_arguments)]
    fn proven(
        &self,
        op: u8,
        d: &Debit,
        terms: &DebitTerms,
        p: u64,
        action: Action,
        auditor: NamedAuditor,
        proven: Proven,
    ) -> ProvenDebit {
        ProvenDebit {
            handle: self.id,
            op,
            shown: DebitShown {
                token: d.token,
                terms: *terms,
                p,
                shield_in: d.shield_in,
                action,
            },
            auditor,
            proven,
        }
    }

    /// The cut and the header words of `d` under `terms`.
    pub(super) fn header(&self, d: &Debit, terms: &DebitTerms) -> Result<(u64, Header), Refused> {
        let p = Self::cut(d, terms.p_last)?;
        opening::header(terms, &self.ua, &self.chain_uid, &d.token, p, d.shield_in)
            .map(|h| (p, h))
            .ok_or(Refused::Input("the fee word"))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn transfer(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        to: &ReaderKeys,
        auditor: Option<&ReaderKeys>,
        amount: u64,
        mode: Mode,
        draw: &Draw,
        row: Option<&[Word; 20]>,
    ) -> Result<ProvenDebit, Refused> {
        let (p, proven) = self.op1(d, terms, to, auditor, amount, mode, draw, row)?;
        let action = Action::Transfer {
            to_ua: to.ua(),
            amount,
            mode,
            auditor_ua: auditor.map(ReaderKeys::ua),
        };
        let named = named(auditor);
        Ok(self.proven(1, d, terms, p, action, named, proven))
    }

    /// Op 1 to any recipient, the pool's sink among them: its cut and its public bytes, which nothing here signs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn op1(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        to: &ReaderKeys,
        auditor: Option<&ReaderKeys>,
        amount: u64,
        mode: Mode,
        draw: &Draw,
        row: Option<&[Word; 20]>,
    ) -> Result<(u64, Proven), Refused> {
        self.live()?;
        let readers = || core::iter::once(to).chain(auditor);
        if !readers().all(|r| r.is_in(&self.chain_uid, &self.scope)) {
            return Err(Refused::NotThisHandle);
        }
        // KV-8: a debit to the holder's own UA is a migration, up to the current version
        if to.ua() == self.ua && to.version() <= self.version {
            return Err(Refused::Input(
                "a debit to the own UA goes to a newer version",
            ));
        }
        if readers().any(|r| r.pk == self.pk) || auditor.is_some_and(|a| a.pk == to.pk) {
            return Err(Refused::Input("two parties hold the same PQZ key"));
        }
        let (p, h) = self.header(d, terms)?;
        let proven = self.sender(d, |s| {
            let rest = s
                .rest(amount.checked_add(h.fee()))
                .ok_or(Refused::Balance)?;
            if self.group && to.ua() == self.ua && rest != 0 {
                return Err(Refused::Input(
                    "a group's migration takes the whole balance",
                ));
            }
            opening::transfer(
                s,
                draw,
                &h,
                mode,
                terms.verifier_fee,
                to,
                auditor,
                amount,
                rest,
                row,
            )
            .map_err(Refused::Wallet)
        })?;
        Ok((p, proven))
    }
}

/// Test-only (feature `vectors`): the debits at a vector row's fixed randomness, its header given whole.
#[cfg(feature = "vectors")]
impl PqzKeyHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_prove_transfer(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        to: &ReaderKeys,
        auditor: Option<&ReaderKeys>,
        amount: u64,
        mode: Mode,
        draw: &Draw,
        row: Option<&[Word; 20]>,
    ) -> Result<ProvenDebit, Refused> {
        self.transfer(d, terms, to, auditor, amount, mode, draw, row)
    }
}
