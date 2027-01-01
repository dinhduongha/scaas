// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payer's own part of its payment with a second auditor, out of state (SAU-0038): what the next debit starts from, and the past debit
//! opened again, as [`super::tax_blob::SentAt`] opens a taxed one without C. The payer and its counter are the entry's own, which its
//! `ownTag` binds to the key. UNAUDITED.
use super::second_read::{SecondAt, SecondEntry};
use super::tax_blob::{own_envelope, SentOwn};
use super::*;
use crate::pqz3k::Own;
use pqz_ffi::tax::RefContext;

/// A past payment with C of the wallet's own, all of it from state.
#[derive(Clone, Copy)]
pub struct SecondSentAt<'a> {
    pub at: SecondAt<'a>,
    /// The stored sender memo, on a token that keeps one.
    pub sealed_memo: Option<&'a [u8]>,
    /// Of a taxed payment.
    pub reference: ReferenceKeys<'a>,
}

impl<'a> SecondAt<'a> {
    /// The payer's part the entry left on its account, for the debit after it (CTR-PQZ-0033); its tag admits it there. `Argument`: a
    /// payout of the pool, which has no payer, and what every reader of the entry refuses.
    pub fn own_part(&self) -> Result<Own<'a>> {
        let e = self.entry()?;
        let (pu, pvf) = own_of(&e)?;
        Ok(Own {
            pu,
            pvf,
            own_tag: e.own_tag,
            by_proof: None,
        })
    }
}

/// `(P(u), P(v_f))`: the payer's own `u_f` on a token with the opening, else the first group's.
fn own_of<'a>(e: &SecondEntry<'a>) -> Result<(&'a [u8], &'a [u8])> {
    let u = e.pu_f.or_else(|| e.legs.first().map(|l| l.pu));
    u.zip(e.pv_f).ok_or(Error::Argument)
}

impl SecondSentAt<'_> {
    /// The debit under `seed32`, the key of the version it was made with: `Argument` for bytes that are no such entry's and for an `ownTag` that is
    /// not this key's; then nothing was decrypted.
    pub(crate) fn open(&self, seed32: &[u8; 32], own_key: impl FnOnce()) -> Result<SentTax> {
        Ok(self.opened(seed32, own_key)?.0)
    }

    /// [`Self::open`], with the seed the debit's randomness came from.
    pub(super) fn opened(
        &self,
        seed32: &[u8; 32],
        own_key: impl FnOnce(),
    ) -> Result<(SentTax, Zeroizing<[u8; 32]>)> {
        let at = &self.at;
        let e = at.entry()?;
        let Origin::Balance {
            from_ua,
            send_counter,
        } = e.origin
        else {
            return Err(Error::Argument);
        };
        let (pu, pv_f) = own_of(&e)?;
        let own = SentOwn {
            chain_uid: at.chain_uid,
            token: at.token,
            from_ua,
            send_counter,
            pu,
            pv_f,
            own_tag: e.own_tag,
            salt: e.salt,
            parties: e.legs.iter().map(|l| l.ua).collect(),
            auditor_on: e.words.state_copy,
        };
        let (sent, seed) = own.open(seed32, own_key, self.sealed_memo)?;
        let sent = SentTax {
            reference: self.reopen(&e, &seed),
            ..sent
        };
        Ok((sent, seed))
    }

    fn reopen(&self, e: &SecondEntry, seed: &[u8; 32]) -> Option<Reference> {
        let (at, [payee, tax, ..]) = (&self.at, &e.legs[..]) else {
            return None;
        };
        let record = at.tax?.record;
        match self.reference {
            ReferenceKeys::None => None,
            ReferenceKeys::Group { pk_payee, pk_tax } => {
                let r = RefContext {
                    chain_uid: &at.chain_uid,
                    token: &at.token,
                    payee: &payee.ua,
                    tax_account: &tax.ua,
                    auditor: &record.auditor_ua,
                    second_auditor: Some(&e.words.ua),
                    pay_id: &e.pay_id,
                };
                let (payee, tax) = (pk_ref(pk_payee).ok()?, pk_ref(pk_tax).ok()?);
                r.open_own(seed, payee, tax, e.sealed_ref?)
            }
            ReferenceKeys::Envelope { role, kem_pk } => own_envelope(
                &e.envelopes,
                role,
                (&at.chain_uid, &at.token),
                [&payee.ua, &tax.ua],
                &e.pay_id,
                (seed, kem_pk),
            ),
        }
    }
}

impl PqzKey {
    /// A past payment with C of this key's own on a token without the opening: the balance it left, the amounts in leg order, the reference. The key
    /// decrypts its own `v_f` alone, once the entry's `ownTag` verifies under it.
    pub fn read_sent_second_auditor(&self, sent: &SecondSentAt) -> Result<SentTax> {
        if TokenModes::of(&sent.at.slot0)?.opening {
            return Err(Error::Argument);
        }
        self.secret.with(|seed32| {
            let seed32 = seed32.try_into().map_err(|_| Error::Argument)?;
            sent.open(seed32, || {
                #[cfg(feature = "vectors")]
                KEY_USES.with(|n| n.set(n.get() + 1));
            })
        })?
    }
}

impl token_key::PqzTokenKey {
    /// [`PqzKey::read_sent_second_auditor`] on this handle's token; `TokenKeyExposureNotAccepted` without `accept`.
    pub fn read_sent_second_auditor(
        &self,
        sent: &SecondSentAt,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<SentTax> {
        self.own(&sent.at.chain_uid, &sent.at.token)?;
        self.accepted(accept)?.read_sent_second_auditor(sent)
    }
}
