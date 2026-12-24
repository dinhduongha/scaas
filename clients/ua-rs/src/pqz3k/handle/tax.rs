// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment of the scoped handle, on a token with the opening (PTX-0016, PTX-0020 `S = 1`): the gates and the lease are
//! the other debits' ([`super::debit`]), the payment's checks and its build `facade::pqz::tax_build`'s. UNAUDITED.
use super::debit::DebitTerms;
use super::{Debit, KeyClass, PqzKeyHandle, Refused};
use crate::facade::pqz::tax_build::Plan;
use crate::facade::pqz::{
    BuildRead, Draw, KeyCache, Mode, ProvenTax, TaxError, TaxPayment, TokenKeyClass,
};

impl PqzKeyHandle {
    /// A taxed payment from the debit `d` under `terms`, to the parties `r` gives; `mode` the token's `disclosureMode`. Refused
    /// before the seed is used: every name of the builder but the balance's, a read of another token or class
    /// (`NotThisHandle`), an `msig` as a credited party (`MsigRecipient`), and all that a debit's gates refuse.
    pub fn prove_tax_payment(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Result<ProvenTax, TaxError> {
        let draw = Draw::os()?;
        self.tax_payment(d, terms, r, pay, mode, cache, &draw)
    }

    #[allow(clippy::too_many_arguments)]
    fn tax_payment(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
        draw: &Draw,
    ) -> Result<ProvenTax, TaxError> {
        self.live()?;
        let class = match self.class {
            KeyClass::OffchainShared => TokenKeyClass::OffchainShared,
            KeyClass::OffchainToken => TokenKeyClass::OffchainToken { opening: true },
        };
        if (r.class, r.token, r.chain_uid, r.registry)
            != (class, d.token, self.chain_uid, terms.registry)
        {
            return Err(Refused::NotThisHandle.into());
        }
        let (_, h) = self.header(d, terms)?;
        let h = h.bound(mode, terms.verifier_fee);
        let plan = Plan::new(r, pay, cache, &self.pk[..], h.fee())?;
        self.sender(d, |s| {
            Ok(plan.prove(s, draw, &h, mode, self.version, self.secret.store_id()))
        })?
    }
}
