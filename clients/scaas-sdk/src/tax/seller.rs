// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A seller compares a landed taxed payment with its invoice before it delivers (PTX-0015): the reference, the amount, and
//! whether the class the payment landed in matches the invoice under the tax words of the landing. The words come from the landed
//! call; without them nothing matches. What is known of the tax paid is reported apart. Nothing is read here. UNAUDITED.
use super::invoice::{fields, same, shielded, uint, InvoiceReference, Stated, TaxInvoice};
use super::TaxClassView;
use crate::SdkError;
use alloy::primitives::U256;
use scaas_ua::tax::{matching_classes, public_fee_floor, StatedTax, TaxClass, TaxWords};

/// A taxed payment to the seller as the chain holds it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxReceived {
    pub chain_uid: String,
    pub token: String,
    pub entry_ref: String,
    pub block: u64,
    pub from: String,
    pub payee: String,
    pub tax_account: String,
    pub pay_id: String,
    /// the class the payment's record names
    pub tax_class: u8,
    /// that class with the tax words the landed call carried; `None`: `terms not read`
    pub terms: Option<TaxClassView>,
    /// the reference out of the payee's envelope, `None` without one it can open
    pub reference: Option<InvoiceReference>,
    /// public base units a shielded unit, decimal
    pub shield_scale: String,
}

/// What the seller's own key opened of the payment, in shielded units.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxOpened {
    pub net: u64,
    /// on a token with the opening alone
    pub tax: Option<u64>,
}

// CLI-SDK-0002: a log line never holds the net, the tax or the price
crate::text::name_only!(TaxOpened, TaxKnown, TaxSellerMatch);

/// What the seller knows of the tax paid, in shielded units.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TaxKnown {
    /// an exact rate: the proof fixes the tax of the net opened
    Exact { tax: u64 },
    /// read by the seller's own opening
    Opened { tax: u64 },
    /// within these two, and no more is known: never the invoice's figure
    Bound { least: u64, most: u64 },
    /// the terms of the landing or the net were not read
    Unknown,
}

/// A part of the payment that differs from the invoice, or that could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TaxDifference {
    /// another payment reference than the invoice's
    Reference,
    /// another net than the invoice's price
    Amount,
    /// the net was not opened
    AmountNotOpened,
    /// the class of the landing does not match the invoice under the words of the landing
    Class,
    TermsNotRead,
    /// the tax the seller read is not the invoice's
    Tax,
}

/// The comparison, each value beside the invoice's.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxSellerMatch {
    /// the payment is the invoice's: nothing differs and everything the invoice states was compared
    pub paid: bool,
    pub differences: Vec<TaxDifference>,
    pub pay_id: String,
    /// the commitment of the invoice's reference
    pub invoice_pay_id: Option<String>,
    pub net: Option<u64>,
    /// the invoice's price in shielded units; `None` too where it is no whole number of them (a suggestion a buyer rounds)
    pub invoice_net: Option<u64>,
    pub tax_class: u8,
    pub terms: Option<TaxClassView>,
    pub tax: TaxKnown,
    /// the tax the invoice asks of the net paid: its amount, or its rate of that net
    pub invoice_tax: Option<u64>,
}

/// `terms` as an exact rate's.
fn exact(w: &TaxWords) -> bool {
    w.rate_lo == w.rate_hi && w.floor == 0 && w.cap == 0
}

/// `received` against the seller's own `invoice`. `Argument`: another chain, token or payee than the invoice's.
pub fn seller_match(
    received: &TaxReceived,
    invoice: &TaxInvoice,
    opened: Option<TaxOpened>,
) -> Result<TaxSellerMatch, SdkError> {
    if !same(&received.chain_uid, &invoice.chain_uid)
        || !same(&received.token, &invoice.token)
        || !same(&received.payee, &invoice.to)
    {
        return Err(SdkError::Argument);
    }
    // the expiry ends the offer, not a payment that landed: it is not compared
    let (stated, price, invoice_pay_id) = fields(invoice, 0)?;
    let scale = uint(&received.shield_scale)?;
    let net = opened.map(|o| o.net);
    let words = received.terms.as_ref().map(|t| TaxClass::from(t).words);
    let part = |rate: u32, amount: u64, net: u64| {
        u64::try_from(public_fee_floor(rate, amount, net)).unwrap_or(u64::MAX)
    };
    let (asked, invoice_tax) = match stated {
        Stated::Rate(r) => (Some(StatedTax::Rate(r)), net.map(|n| part(r, 0, n))),
        Stated::Amount(t) => {
            let tax = shielded(t, scale)?;
            let of = |net| StatedTax::Amount { net, tax };
            (net.map(of), Some(tax))
        }
        Stated::Nothing => (None, None),
    };
    let mut differences = vec![];
    if invoice_pay_id
        .as_ref()
        .is_some_and(|id| !same(id, &received.pay_id))
    {
        differences.push(TaxDifference::Reference);
    }
    match (net, price) {
        (None, _) => differences.push(TaxDifference::AmountNotOpened),
        // in public base units: beside a rate the price is a suggestion, which need not be a whole number of shielded units
        (Some(n), Some(p)) if U256::from(n).checked_mul(scale) != Some(p) => {
            differences.push(TaxDifference::Amount)
        }
        _ => {}
    }
    match (words, asked) {
        (None, _) => differences.push(TaxDifference::TermsNotRead),
        (Some(words), Some(asked)) => {
            let landed = TaxClass {
                id: received.tax_class,
                retired: false,
                words,
            };
            if matching_classes(&[landed], asked).is_empty() {
                differences.push(TaxDifference::Class);
            }
        }
        _ => {}
    }
    let tax = match (opened.and_then(|o| o.tax), words, net) {
        (Some(tax), ..) => TaxKnown::Opened { tax },
        (None, Some(w), Some(n)) if exact(&w) => TaxKnown::Exact {
            tax: part(w.rate_lo, 0, n),
        },
        (None, Some(w), Some(n)) => TaxKnown::Bound {
            least: part(w.rate_lo, w.floor, n),
            most: part(w.rate_hi, w.cap, n),
        },
        _ => TaxKnown::Unknown,
    };
    // an exact rate's tax follows from the class, which is compared above
    if matches!((tax, invoice_tax), (TaxKnown::Opened { tax }, Some(want)) if tax != want) {
        differences.push(TaxDifference::Tax);
    }
    Ok(TaxSellerMatch {
        paid: differences.is_empty(),
        differences,
        pay_id: received.pay_id.clone(),
        invoice_pay_id,
        net,
        invoice_net: price.and_then(|p| shielded(p, scale).ok()),
        tax_class: received.tax_class,
        terms: received.terms.clone(),
        tax,
        invoice_tax,
    })
}
