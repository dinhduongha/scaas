// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment's checked signing call (PTX-0032, PTX-0042): the struct is approved against the terms shown, the
//! statement body and the proof are hashed here, and only then a slot of an `msig` buyer signs, under the tax purpose that every
//! generic route refuses. UNAUDITED.
use super::*;
use crate::ua_portable::{Inner, MemberSig, MsigAt};
use crate::wallet::{confirmed, msig_slot_sig_checked, Expect, Slot, TypedData};
use pqz_ffi::stmt::tax::{PQZL_TAX_ID, PQZL_TAX_SPLIT_ID};

/// The payment's hidden amounts `N`, `T` and `F` as a signer may be shown them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaxAmounts {
    /// This signer holds no seed of the payment: the amounts cannot be opened, and no signed word states them.
    NotOpened,
}

/// A taxed payment whose struct equals the terms shown; made by [`Self::member`] only, so what is signed is what was shown.
#[derive(Clone, Debug)]
pub struct TaxTerms {
    from: Word,
    auth: Value,
    digest: Word,
}

impl TaxTerms {
    /// An `msig` member's review of the `PqzTaxAuth` `td` against `shown` ([`Expect::PqzTaxPayment`]). `bodyHash` and `proofHash` are
    /// computed from `body` (the statement after its header and block) and `proof`, never taken as words. `PolicyRefused`: the struct
    /// is not the one shown, or not of these bytes. `Argument`: another expectation, or no body or proof. `PqzOpeningUnsupported`: a
    /// token with the opening (until the member call checks the openings, MOK-0011). `PqzSetMismatch`: another set's id.
    pub fn member(td: &TypedData, shown: &Expect, body: &[u8], proof: &[u8]) -> Result<Self> {
        if !matches!(shown, Expect::PqzTaxPayment { .. }) || body.is_empty() || proof.is_empty() {
            return Err(Error::Argument);
        }
        // PQP-0005: only a hidden deposit's own call signs a struct that names the pool's sink
        if td.names_word(&crate::pqz_pool_sink()) {
            return Err(Error::Argument);
        }
        let digest = confirmed(td, shown)?;
        for (name, bytes) in [("bodyHash", body), ("proofHash", proof)] {
            if tax_word(td, name)? != crate::keccak256(bytes) {
                return Err(Error::PolicyRefused);
            }
        }
        match tax_word(td, "psid")? {
            PQZL_TAX_ID => {}
            PQZL_TAX_SPLIT_ID => return Err(Error::PqzOpeningUnsupported),
            _ => return Err(Error::PqzSetMismatch),
        }
        Ok(Self {
            from: tax_word(td, "from")?,
            auth: td.message().clone(),
            digest,
        })
    }

    /// The `PqzTaxAuth` message: every public term of the payment by name.
    pub fn auth(&self) -> &Value {
        &self.auth
    }

    /// What this signer can say of the hidden amounts.
    pub fn amounts(&self) -> TaxAmounts {
        TaxAmounts::NotOpened
    }

    /// One slot's `MemberSig`, under the tax purpose, of the buyer `msig` whose first structure is `first` (the structures, `domain`
    /// and `slot` as [`crate::wallet::sign_scaas_member`] takes them). `Argument`: the payment is another UA's.
    pub fn sign_member(
        &self,
        first: &[u8],
        current: &MsigAt,
        inner: &Inner,
        domain: Option<&crate::Domain>,
        slot: &Slot,
    ) -> Result<MemberSig> {
        if self.from != crate::derive_ua(0x0120, first, false)? {
            return Err(Error::Argument);
        }
        let purpose = crate::pqz_tax_auth_purpose_tag();
        msig_slot_sig_checked(&purpose, first, current, inner, &self.digest, domain, slot)
    }
}

/// The `bytes32` field `name` of `td`'s message.
fn tax_word(td: &TypedData, name: &str) -> Result<Word> {
    crate::wallet::encode_atom("bytes32", td.message().get(name))
}
