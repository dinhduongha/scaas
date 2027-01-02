// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the payments with a second auditor of both schemes share on the payer's side (SAU-0070): the option as a build takes it, the
//! review's word, the sentence of a public fee, and a fit against the chain's two limits. What each scheme says of its second auditor
//! is its own ([`super::zether_second`], [`super::pqz_second`]). UNAUDITED.
use crate::op::{field, unhex, Limits, ReviewField, Source};
use crate::tax::fit::{within, HiddenFeeFit, TaxFit, TaxFitOffer};
use crate::SdkError;

type W = [u8; 32];

/// The option as a payment builds with it.
#[derive(Clone)]
pub(super) struct Named {
    pub ua: W,
    pub pay_id: W,
    /// the word of the review the person confirmed; `None`: this call is that review
    pub confirm: Option<String>,
}

/// `s` as a UA somebody can be: `SecondAuditorRequired` for the zero one, as the token names it.
pub(super) fn ua(s: &str) -> Result<W, SdkError> {
    match word(s)? {
        ua if ua == [0; 32] => Err(SdkError::SecondAuditorRequired),
        ua => Ok(ua),
    }
}

fn word(s: &str) -> Result<W, SdkError> {
    let b = unhex(&s.to_ascii_lowercase())?;
    b.try_into().map_err(|_| SdkError::Argument)
}

/// The option `(ua, payId, confirm)` of a payment to build (`review`: of one to show). `ConfirmationMissing`: a payment that carries no
/// word.
pub(super) fn named(
    (who, pay_id, confirm): (&str, Option<&str>, Option<&String>),
    review: bool,
) -> Result<Named, SdkError> {
    let n = Named {
        ua: ua(who)?,
        pay_id: pay_id.map(word).transpose()?.unwrap_or_default(),
        confirm: confirm.filter(|_| !review).cloned(),
    };
    match review || n.confirm.is_some() {
        true => Ok(n),
        false => Err(SdkError::ConfirmationMissing),
    }
}

impl Named {
    /// The word of the review `fields` with `changes`; of a payment to build, `ConfirmationMissing` unless it is the one confirmed.
    pub(super) fn word(&self, fields: &[ReviewField]) -> Result<String, SdkError> {
        let none: [(); 0] = [];
        let w = shown(fields, &none)?;
        match self.confirm.as_ref().is_some_and(|c| *c != w) {
            true => Err(SdkError::ConfirmationMissing),
            false => Ok(w),
        }
    }
}

/// The word a person's confirmation of `fields` and `changes` is given by: another where one of them is.
pub(super) fn shown<T: serde::Serialize>(
    fields: &[ReviewField],
    changes: &[T],
) -> Result<String, SdkError> {
    let b = super::json_bytes(&(fields, changes))?;
    Ok(crate::op::hex(&scaas_ua::keccak256(&b)))
}

/// A line of the SDK's own.
pub(super) fn own(k: &str, v: String) -> ReviewField {
    field(k, &v, &v, Source::Derived)
}

/// `SecondAuditorFormUnsupported` for a call that has no form with a second auditor and was asked for one (SAU-0070).
#[cfg(feature = "zether")]
pub(super) fn unsupported(second: Option<&String>) -> Result<(), SdkError> {
    match second {
        Some(_) => Err(SdkError::SecondAuditorFormUnsupported),
        None => Ok(()),
    }
}

/// That a fee is public, for the person who had chosen a hidden one: `fee` base units to `payee`, or to whoever relays it.
pub(super) fn visible_fee(fee: &str, payee: Option<&str>) -> ReviewField {
    let to = payee.unwrap_or("whoever relays the payment");
    own(
        "warning.fee",
        format!("this fee is PUBLIC on the chain, its amount and its payee too: {fee} to {to}"),
    )
}

/// Whether a fee in base units is above 0.
#[cfg(feature = "pqz")]
pub(super) fn paid(fee: &str) -> bool {
    fee.bytes().any(|b| b != b'0')
}

/// The gas a payment asks against the chain's two limits, as [`TaxFit`] reports it; `None`: it fits.
pub(super) fn over(cost: (u64, u64), l: &Limits) -> Option<TaxFit> {
    (!within(cost, l.regular, l.block)).then_some(TaxFit {
        regular_gas: cost.0,
        total_gas: cost.1,
        regular_cap: l.regular,
        block_gas_limit: l.block,
        fits: vec![],
    })
}

/// A payment with a second auditor against the chain's limits (SAU-0070): `cost` its figures, `GasUnquoted` where the chain has no
/// measured row of it, never a guess; `public` those of the same payment with a public fee in the hidden one's place, where it has a
/// hidden one. `HiddenFeeUnfit`: that one fits and this one does not. No form is replaced here.
pub(crate) fn fits(
    cost: Option<(u64, u64)>,
    public: impl FnOnce() -> Result<Option<(u64, u64)>, SdkError>,
    l: &Limits,
) -> Result<(), SdkError> {
    let Some(over) = over(cost.ok_or(SdkError::GasUnquoted)?, l) else {
        return Ok(());
    };
    match public()?.filter(|c| within(*c, l.regular, l.block)) {
        Some(c) => Err(SdkError::HiddenFeeUnfit(Box::new(HiddenFeeFit {
            hidden: TaxFit {
                fits: vec![TaxFitOffer::WithoutHiddenFee],
                ..over
            },
            public_regular_gas: c.0,
            public_total_gas: c.1,
        }))),
        None => Err(SdkError::TxExceedsChainLimit(Box::new(over))),
    }
}
