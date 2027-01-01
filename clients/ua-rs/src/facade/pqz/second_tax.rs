// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment with a second auditor C (op 19; SAU-0024, SAU-0030, SAU-0031): the taxed payment's own plan and build
//! ([`super::tax_build`]) with C's copy of the payee's leg, and on a token with the opening C's opening of the payment group, so that
//! C reads the tax and the sealed reference there too. The payer signs `PqzTaxSecondAuditorAuth` of what was built and shown. UNAUDITED.
use super::opening::Sender;
use super::tax_build::{words_plan, Plan};
use super::tax_read::Checked;
use super::*;
use crate::facade::tax_read::TaxPayment;
use crate::pqz3k::{single_key_of, Refused};
use crate::ua_portable::UASig;
use crate::wallet::{one_store, scaas_typed_data, ua_sig_checked, Signer, StoreId, TypedData};
use pqz_ffi::stmt::aud2::{parse_aud2, Aud2, OP_TRANSFER_TAX_AUD2};
use pqz_ffi::stmt::tax::Tax;

/// What a wallet shows its user of a built payment before [`ProvenSecondTax::sign`], all of it.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondTaxShown {
    /// The payment as without C. On a token with the opening C is the last of `pay_no_readers`.
    pub tax: TaxShown,
    pub second_auditor: Word,
    pub second_auditor_key_version: u64,
    /// On a token with the opening C reads the tax beside the payee's amount, whether a `payNo` is sealed or not; else the payee's amount
    /// alone (SAU-0040).
    pub second_auditor_reads_tax: bool,
    /// As [`SecondShown::proof_needed_by_second_auditor`].
    pub proof_needed_by_second_auditor: bool,
}
/// Its name alone: a log line must not hold the hidden amounts.
impl core::fmt::Debug for SecondTaxShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondTaxShown")
    }
}

/// A proven taxed payment with C: its transaction's public bytes and what a wallet shows of it. Made by the builders only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProvenSecondTax {
    built: ProvenTax,
    shown: SecondTaxShown,
}
impl core::fmt::Debug for ProvenSecondTax {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenSecondTax").finish_non_exhaustive()
    }
}

/// The statement as its twin's, the second leg group's `u` in `u_fee` where it is the fee's alone; else, with the tax leg in it, by itself.
fn twin<'a>(a: &Aud2<'a>) -> Option<(Tax<'a>, Option<&'a [u8]>)> {
    let (u_pay, rest) = a.us.split_at_checked(PK_BYTES)?;
    let other = (!rest.is_empty()).then_some(rest);
    let taxed_apart = a.form.place.get(1)?.0 != 0;
    let t = Tax {
        header: a.header,
        block: a.block?,
        pk_f: a.pk_f,
        pk_payee: a.pks.get(..PK_BYTES)?,
        pk_tax: a.pks.get(PK_BYTES..2 * PK_BYTES)?,
        pk_fee: a.pks.get(2 * PK_BYTES..).filter(|k| !k.is_empty()),
        pk_a: a.pk_a,
        sigma: a.t,
        u_pay,
        u_fee: other.filter(|_| !taxed_apart),
        u_f: a.u_f,
        vs: a.vs,
        v_f: a.v_f,
        v_as: a.v_as,
    };
    Some((t, other.filter(|_| taxed_apart)))
}

impl ProvenSecondTax {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prove(
        plan: Plan,
        s: &Sender,
        d: &Draw,
        h: &Header,
        mode: Mode,
        key_version: u64,
        store: StoreId,
        proof_needed: bool,
    ) -> Checked<Self> {
        let second_auditor_reads_tax = plan.opening();
        let c = plan.second.as_ref().ok_or(Error::InternalFault)?;
        let (second_auditor, second_auditor_key_version) = (c.ua, c.version);
        let built = plan.prove(s, d, h, mode, key_version, store)?;
        let shown = SecondTaxShown {
            tax: built.shown().clone(),
            second_auditor,
            second_auditor_key_version,
            second_auditor_reads_tax,
            proof_needed_by_second_auditor: proof_needed,
        };
        Ok(Self { built, shown })
    }

    pub fn stmt(&self) -> &[u8] {
        self.built.stmt()
    }
    pub fn proof(&self) -> &[u8] {
        self.built.proof()
    }
    pub fn own_tag(&self) -> Word {
        self.built.own_tag()
    }
    /// `salt ‖ sealedMemo` on a `HASH` token, else empty.
    pub fn memo(&self) -> &[u8] {
        self.built.memo()
    }
    /// On a token with the opening: the payee's, the tax account's, `[the token's auditor's]`, C's, `[the fee payee's, [the token's auditor's]]`.
    pub fn openings(&self) -> &[Vec<u8>] {
        self.built.openings()
    }
    pub fn sealed_ref(&self) -> Option<&[u8]> {
        self.built.sealed_ref()
    }
    pub fn envelopes(&self) -> &[PayEnvelope] {
        self.built.envelopes()
    }
    pub fn shown(&self) -> &SecondTaxShown {
        &self.shown
    }

    /// The entry's arguments by name, `PqzPayWithTaxArgs` and `PqzTaxSecondAuditorArgs` (SAU-0030), as [`ProvenTax::args`] writes them.
    pub fn args(&self) -> Result<(Value, Value)> {
        let fault = Error::InternalFault;
        let a = parse_aud2(OP_TRANSFER_TAX_AUD2, self.stmt()).map_err(|_| fault)?;
        let (t, u_tax) = twin(&a).ok_or(fault)?;
        let (args, opening) = self.built.args_of(&t, true);
        let s = &self.shown;
        let second = json!({
            "auditorUA": to_hex(&s.tax.auditor), "auditorKeyVersion": s.tax.auditor_key_version.to_string(), "auditorCheck": 0,
            "secondAuditorUA": to_hex(&s.second_auditor), "secondAuditorKeyVersion": s.second_auditor_key_version.to_string(),
            "vNetSecondAuditor": to_hex(a.v_c(0).ok_or(fault)?), "uTax": to_hex(u_tax.unwrap_or_default()),
            "openingSecondAuditor": opening,
        });
        Ok((args, second))
    }

    /// The typed `PqzTaxSecondAuditorAuth` of this payment in the token's domain (SAU-0031), `bodyHash` and `proofHash` computed here.
    pub fn typed_data(&self) -> Result<TypedData> {
        let (s, t) = (&self.shown, &self.shown.tax);
        let auditor = NamedAuditor {
            ua: t.auditor,
            key_version: t.auditor_key_version,
            check: 0,
        };
        let (stmt, proof) = (self.stmt(), self.proof());
        let mut m = pqz_tax_auth_message(OP_TRANSFER_TAX_AUD2, stmt, t.class.id, proof, &auditor)?;
        let o = m.as_object_mut().ok_or(Error::InternalFault)?;
        o.insert("secondAuditorUA".into(), to_hex(&s.second_auditor).into());
        let version = s.second_auditor_key_version.to_string();
        o.insert("secondAuditorKeyVersion".into(), version.into());
        let name = "PqzTaxSecondAuditorAuth";
        scaas_typed_data(name, None, &t.token, t.chain_id, &t.chain_uid, &m)
    }

    /// The signature a payment lands with, purpose `pqz-tax-auth`, by `key`: refused as [`ProvenTax::sign`] refuses, C's two words
    /// among those shown.
    pub fn sign(&self, shown: &SecondTaxShown, key: &dyn Signer) -> Checked<UASig> {
        if *shown != self.shown {
            return Err(Refused::NotShown.into());
        }
        single_key_of(key, &shown.tax.from)?;
        one_store(self.built.store(), key.wallet_store())?;
        let td = self.typed_data()?;
        if td.names_word(&crate::pqz_pool_sink()) {
            return Err(Error::Argument.into());
        }
        let purpose = crate::pqz_tax_auth_purpose_tag();
        Ok(ua_sig_checked(&purpose, key, None, &td.digest()?)?)
    }
}

impl PqzKey {
    /// [`Self::prove_tax_payment`] with the second auditor `second_auditor` on the payee's leg (SAU-0024): on a token without the
    /// opening C gets the payment's reference from the payer, no envelope is sealed to it.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_tax_payment_second_auditor(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        second_auditor: &Word,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Checked<ProvenSecondTax> {
        if r.class != TokenKeyClass::Registry {
            return Err(Error::Argument.into());
        }
        self.second_tax_drawn(debit, r, pay, second_auditor, mode, cache, &Draw::os()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn second_tax_drawn(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        second_auditor: &Word,
        mode: Mode,
        cache: &mut KeyCache,
        d: &Draw,
    ) -> Checked<ProvenSecondTax> {
        let (plan, h, t, version) = words_plan(debit, r, pay, cache, self)?;
        let plan = plan.with_second(r, cache, *second_auditor, Some(&h.from_ua), Some(&self.pk))?;
        let proof_needed = r.class != TokenKeyClass::Registry;
        self.with_sender(&t, |s| {
            let store = self.store_id();
            Ok(ProvenSecondTax::prove(
                plan,
                s,
                d,
                &h,
                mode,
                version,
                store,
                proof_needed,
            ))
        })?
    }
}
