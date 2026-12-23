// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The amount of a debit's leg, checked by the holder of the debited key (CLI-SGN-0089; CTR-PQZ-0019). For a wallet that is shown a
//! debit it did not build: an `msig`'s cosigner. A leg is op 1's one leg or leg `j` of op 7's `M`. Its
//! caller is [`super::cosign`]: an `msig`'s op 1 and op 7.
//!
//! The leg's randomness is derived again from `seed_enc` (the key's seed, the debit's location and salt), the digits are read
//! from `v` less that encryption of zero, and the leg encrypted again must be `u` and `v` byte for byte. **The secret key is applied
//! to no ciphertext** (ARCH-POS-0013). UNAUDITED.
use super::*;

/// A leg and what its encryption is made of: public words of one debit statement.
#[cfg_attr(feature = "vectors", derive(Clone, Copy))]
pub struct OwnLeg<'a> {
    /// The debit's `proofSystemId`.
    pub id: &'a Word,
    pub chain_uid: &'a Word,
    pub token: &'a [u8; 20],
    pub from_ua: &'a Word,
    /// The statement's `sendCounter` word whole (CTR-PQZ-0019: no width conversion).
    pub send_counter: &'a Word,
    pub salt: &'a [u8; 16],
    /// The key debited.
    pub pk_f: &'a [u8],
    /// The leg's recipient's.
    pub pk_t: &'a [u8],
    /// Whether the debit carries auditor copies.
    pub aud: bool,
    /// Op 7: `(M, j)`; op 1: `None`.
    pub multi: Option<(usize, usize)>,
    /// `u` of the leg's group (op 1: the debit's), and the leg's `v`.
    pub u: &'a [u8],
    pub v: &'a [u8],
}

/// An amount this module recovered from a leg: made nowhere else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CheckedAmount(u64);

/// Prints no amount: a log line of a cosigner's review must not tell the group's hidden amount.
impl core::fmt::Debug for CheckedAmount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CheckedAmount(..)")
    }
}

impl CheckedAmount {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// The two verdicts on a leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegCheck {
    Checked(CheckedAmount),
    /// The leg is not this key's encryption under the debit's own location and salt: nothing to be approved. Checked: `u` and `v`
    /// are what the seed makes there for the amount read. Not checked: that the statement is fresh (its `sendCounter` the
    /// account's current one): an earlier debit's location, salt and `u` with `v` moved by a multiple of `Δ` is `Checked` as
    /// another amount (review F1, OA-2). So the verdict and its kind are for the key holder's review alone, never told to the
    /// proposal's source; a caller that knows the account's `sendCounter` compares it first.
    Refused,
}

impl PqzKey {
    /// The amount of `l`, under this key's own lease. An `Err` is no verdict on the leg, never to be shown as one: `KeyRevoked` or
    /// another fault of the store or the library, or `Argument` / `PqzSetMismatch` for a question this key cannot answer (another
    /// key or version debited, a recipient's key that is none, no such leg, another parameter set).
    pub(crate) fn leg_amount(&self, l: &OwnLeg<'_>) -> Result<LegCheck> {
        if l.pk_f != self.pk {
            return Err(Error::Argument);
        }
        let _lease = self.lease();
        Ok(match self.leg_opened(l)? {
            Some((amount, _)) => LegCheck::Checked(CheckedAmount(amount)),
            None => LegCheck::Refused,
        })
    }

    /// The amount and the randomness of `l`, `None` when it does not compare; under a lease its caller holds.
    pub(super) fn leg_opened(&self, l: &OwnLeg<'_>) -> Result<Option<(u64, Wiped)>> {
        self.with_sk(|seed32, _| {
            let (uid, from) = (l.chain_uid, l.from_ua);
            let seed = seed_enc(seed32, uid, l.token, from, l.send_counter, l.salt)?;
            self.leg_opened_with(&Zeroizing::new(seed), l)
        })
    }

    /// [`PqzKey::leg_opened`] from the encryption's seed.
    pub(super) fn leg_opened_with(
        &self,
        seed: &[u8; 32],
        l: &OwnLeg<'_>,
    ) -> Result<Option<(u64, Wiped)>> {
        let mut words = [[0u8; 32]; DISC_WORDS];
        *words.get_mut(1).ok_or(Error::Argument)? = *l.id;
        let (enc, i) = self.sender_enc(seed, l.pk_t, l.aud, l.multi, &words, [0; 16])?;
        let (amount, v_eq) = sender_amount(l.v, enc.0.vs.get(i).ok_or(Error::Argument)?);
        let same = enc.0.u[..].ct_eq(l.u) & v_eq;
        Ok(bool::from(same).then_some((amount, enc)))
    }
}

#[cfg(feature = "vectors")]
impl PqzKey {
    /// [`PqzKey::leg_amount`], for the tests.
    pub fn vectors_leg_amount(&self, l: &OwnLeg<'_>) -> Result<LegCheck> {
        self.leg_amount(l)
    }
}
