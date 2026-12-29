// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A seller's invoice for a taxed confidential payment (PTX-0015): the named fields of a decoded amount-hidden `pay-request`, what
//! its signature check said, the token's live classes and the buyer's own choices, turned into the one payment to build or a
//! refusal. Nothing is chosen for the person: not among several classes, not between a taxed and an untaxed payment. Nothing of
//! the invoice goes on chain but the payee, the token, the reference's commitment and the class. Amounts of the invoice are the
//! token's public base units; what is built is in shielded units. UNAUDITED.
use super::TaxClassView;
use crate::op::{hex, unhex};
use crate::SdkError;
use alloy::primitives::U256;
#[cfg(any(feature = "zether", feature = "pqz"))]
use scaas_ua::facade::pay_request as qr;
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use scaas_ua::tax::{
    matching_classes, payment_class, public_fee_floor, StatedTax, TaxClass, TaxRefusal,
};

/// An invoice's reference: `pay_no` committed to with `salt`, both `0x` + 64 hex.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceReference {
    pub salt: String,
    pub pay_no: String,
}

/// The reference of a payment its payer lists again, as its envelope or sealed form still holds it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TaxSentReference {
    /// the payment carries none
    NoEnvelope,
    /// it does not open again: its recipient's key of that version is another now, or is not there. Nothing is known of it
    Unavailable,
    Opened {
        reference: InvoiceReference,
    },
}

/// A decoded amount-hidden payment request, by its fields. An absent field is `None`, never a zero.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxInvoice {
    pub chain_uid: String,
    pub token: String,
    /// the seller's UA
    pub to: String,
    /// the only UA that may pay it
    pub payer: Option<String>,
    /// the price before tax, decimal public base units
    pub amount: Option<String>,
    pub tax_rate_ppm: Option<u32>,
    pub tax_amount: Option<String>,
    pub reference: Option<InvoiceReference>,
    /// unix seconds
    pub valid_until: Option<u64>,
}

/// The payee's signature over an invoice's fields, by a key of its own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceSigned {
    /// the key's kind
    pub kind: u16,
    /// the public key and the signature, `0x` hex
    pub key: String,
    pub signature: String,
}

/// An invoice as its seller hands it over. Whoever pays it checks it: nothing here says that `signed` is good.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct IssuedInvoice {
    pub invoice: TaxInvoice,
    /// `None`: not signed
    pub signed: Option<InvoiceSigned>,
}

/// An issued invoice after the check of its signature (the payment request format's own, by the seller's UA).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct CheckedInvoice {
    pub invoice: TaxInvoice,
    /// the payee signed these fields; `false`: no signature. A wrong one is refused, never told here
    pub signed: bool,
}

#[cfg(any(feature = "zether", feature = "pqz"))]
impl IssuedInvoice {
    /// The invoice on the chain of `chain_id` with what its signature says, checked here. `QrSignatureInvalid`: a signature that is
    /// wrong or not the payee's; `QrMalformed`: fields no request has.
    pub(crate) fn checked(&self, chain_id: u64) -> Result<CheckedInvoice, SdkError> {
        let q = request(&self.invoice, chain_id)?;
        q.digest().map_err(|_| SdkError::QrMalformed)?;
        if let Some(s) = &self.signed {
            let bad = |_| SdkError::QrSignatureInvalid;
            let key = unhex(&s.key).map_err(bad)?;
            let sig = unhex(&s.signature).map_err(bad)?;
            q.verify(s.kind, &key, &sig)
                .map_err(|_| SdkError::QrSignatureInvalid)?;
        }
        Ok(self.taken())
    }

    /// [`Self::checked`] for `buyer` on its own chain at `now`, with everything else that asks nothing: the chain first, since the
    /// signature is over the invoice's own word for it, then the signature, the fields, the expiry and the payer.
    pub(crate) fn for_buyer(
        &self,
        chain_uid: &str,
        chain_id: u64,
        buyer: &str,
        now: u64,
    ) -> Result<CheckedInvoice, SdkError> {
        if !same(&self.invoice.chain_uid, chain_uid) {
            return Err(SdkError::QrTokenNotAllowed);
        }
        let checked = self.checked(chain_id)?;
        fields(&checked.invoice, now)?;
        payable_by(&checked.invoice, buyer)?;
        Ok(checked)
    }

    /// The same once [`Self::checked`] passed it: a signature that is there is good.
    pub(crate) fn taken(&self) -> CheckedInvoice {
        CheckedInvoice {
            invoice: self.invoice.clone(),
            signed: self.signed.is_some(),
        }
    }
}

/// `i` as the wallet library signs and checks it. `QrMalformed`: fields no request has.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn request(i: &TaxInvoice, chain_id: u64) -> Result<qr::TaxInvoice, SdkError> {
    let bad = SdkError::QrMalformed;
    let small = |s: &str| u128::try_from(uint(s)?).map_err(|_| SdkError::QrMalformed);
    let word = |s: &str| id32(&s.to_ascii_lowercase());
    let amount = i.amount.as_deref().map(small).transpose()?;
    let tax = match (i.tax_rate_ppm, i.tax_amount.as_deref()) {
        (Some(r), None) => qr::InvoiceTax::Rate(r),
        (None, Some(t)) => qr::InvoiceTax::Amount(small(t)?),
        (None, None) => qr::InvoiceTax::Nothing,
        _ => return Err(bad),
    };
    Ok(qr::TaxInvoice {
        chain_uid: word(&i.chain_uid)?,
        chain_id,
        token: crate::op::addr20(&i.token.to_ascii_lowercase())?,
        to: word(&i.to)?,
        amount,
        tax,
        reference: match &i.reference {
            Some(r) => Some((word(&r.salt)?, word(&r.pay_no)?)),
            None => None,
        },
        valid_until: i.valid_until,
        payer: i.payer.as_deref().map(word).transpose()?,
    })
}

/// How the person pays an invoice that leaves it open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TaxChoice {
    /// in the tax class of this id
    Class { id: u8 },
    /// as a confidential transfer without tax, which carries no reference
    Untaxed,
}

/// What the buyer chose and confirmed.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceChoice {
    /// the price, decimal public base units; `None`: the invoice's
    pub price: Option<String>,
    pub pay: Option<TaxChoice>,
    /// the person saw that the invoice is not signed and goes on
    pub unsigned_confirmed: bool,
}

/// What the invoice is read against: the payment's chain and token, the buyer, the token's classes in force and its scale.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceToken {
    pub chain_uid: String,
    pub token: String,
    pub buyer: String,
    pub classes: Vec<TaxClassView>,
    /// public base units a shielded unit, decimal
    pub shield_scale: String,
}

/// The payment an invoice and a choice name, in shielded units.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoicePayment {
    pub payee: String,
    pub net: u64,
    /// `None`: an untaxed payment was chosen
    pub class: Option<u8>,
    pub tax: u64,
    /// the reference's commitment, `None` for an invoice without one and for an untaxed payment
    pub pay_id: Option<String>,
    pub signed: bool,
}

// CLI-SDK-0002: a log line never holds the hidden price or the reference
crate::text::variant_only!(TaxSentReference {
    NoEnvelope,
    Unavailable,
    Opened { .. },
});
crate::text::name_only!(
    InvoiceReference,
    TaxInvoice,
    InvoiceChoice,
    InvoicePayment,
    InvoiceOffer
);

/// What to show of an invoice before the person chooses.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceOffer {
    /// the classes the invoice can be paid in, in the token's order
    pub classes: Vec<TaxClassView>,
    /// the classes it could be paid in were they not retired, none of them a choice: what a buyer who paid in one before is told
    pub retired: Vec<TaxClassView>,
    /// the invoice states no tax: an untaxed payment is a choice too
    pub untaxed: bool,
    /// the invoice's price; editable unless `price_fixed`
    pub price: Option<String>,
    pub price_fixed: bool,
    pub signed: bool,
}

/// An invoice's fields once they agree with each other and with the payment.
struct Read {
    stated: Stated,
    /// the price in public base units
    price: Option<U256>,
    pay_id: Option<String>,
    scale: U256,
    classes: Vec<TaxClass>,
}

/// The tax the invoice states, an amount in public base units.
pub(crate) enum Stated {
    Rate(u32),
    Amount(U256),
    Nothing,
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub(crate) fn uint(s: &str) -> Result<U256, SdkError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SdkError::Argument);
    }
    U256::from_str_radix(s, 10).map_err(|_| SdkError::Argument)
}

fn id32(s: &str) -> Result<[u8; 32], SdkError> {
    unhex(s)?.try_into().map_err(|_| SdkError::Argument)
}

/// `x` public base units in shielded units.
pub(crate) fn shielded(x: U256, scale: U256) -> Result<u64, SdkError> {
    if scale.is_zero() || !(x % scale).is_zero() {
        return Err(SdkError::QrAmountNotScaled);
    }
    u64::try_from(x / scale).map_err(|_| TaxRefusal::AmountRange.into())
}

/// The invoice's own fields: every refusal that needs nothing of the token or the chain.
pub(crate) fn fields(
    invoice: &TaxInvoice,
    now: u64,
) -> Result<(Stated, Option<U256>, Option<String>), SdkError> {
    let price = invoice.amount.as_deref().map(uint).transpose()?;
    let stated = match (invoice.tax_rate_ppm, invoice.tax_amount.as_deref()) {
        (Some(r), None) if r <= 1_000_000 => Stated::Rate(r),
        (None, Some(t)) if price.is_some() => Stated::Amount(uint(t)?),
        (None, None) => Stated::Nothing,
        _ => return Err(SdkError::QrMalformed),
    };
    let pay_id = match &invoice.reference {
        None => None,
        Some(r) => {
            let salt = id32(&r.salt)?;
            // the signed digest fills an absent reference with zeros
            if salt == [0; 32] {
                return Err(SdkError::QrMalformed);
            }
            let meta = PayMeta {
                salt,
                pay_no: id32(&r.pay_no)?,
                save: false,
                schema: 0,
                body: vec![],
            };
            Some(hex(
                &meta_pay_id_v3(&meta).map_err(|_| SdkError::QrMalformed)?
            ))
        }
    };
    match invoice.valid_until {
        // as an absent expiry
        Some(0) => return Err(SdkError::QrMalformed),
        Some(v) if now > v => return Err(SdkError::QrExpired),
        _ => {}
    }
    Ok((stated, price, pay_id))
}

fn payable_by(invoice: &TaxInvoice, buyer: &str) -> Result<(), SdkError> {
    match &invoice.payer {
        Some(p) if !same(p, buyer) => Err(SdkError::QrPayerMismatch),
        _ => Ok(()),
    }
}

fn read(invoice: &TaxInvoice, token: &InvoiceToken, now: u64) -> Result<Read, SdkError> {
    let (stated, price, pay_id) = fields(invoice, now)?;
    if !same(&invoice.chain_uid, &token.chain_uid) || !same(&invoice.token, &token.token) {
        return Err(SdkError::QrTokenNotAllowed);
    }
    payable_by(invoice, &token.buyer)?;
    let classes: Vec<TaxClass> = token.classes.iter().map(TaxClass::from).collect();
    let taxed = !matches!(stated, Stated::Nothing) || pay_id.is_some();
    if taxed && classes.iter().all(|c| c.retired) {
        return Err(SdkError::QrFieldUnknown);
    }
    let scale = uint(&token.shield_scale)?;
    if let Stated::Amount(t) = stated {
        // both are fixed, so nothing the person chooses can mend the scale
        shielded(t, scale)?;
        shielded(price.ok_or(SdkError::QrMalformed)?, scale)?;
    }
    Ok(Read {
        stated,
        price,
        pay_id,
        scale,
        classes,
    })
}

impl Read {
    /// The stated tax in shielded units, the invoice's own price beside an amount.
    fn stated(&self) -> Result<StatedTax, SdkError> {
        Ok(match self.stated {
            Stated::Rate(r) => StatedTax::Rate(r),
            Stated::Nothing => StatedTax::Nothing,
            Stated::Amount(t) => StatedTax::Amount {
                net: shielded(self.price.ok_or(SdkError::QrMalformed)?, self.scale)?,
                tax: shielded(t, self.scale)?,
            },
        })
    }
}

/// What `invoice` offers against `token` at `now` (unix seconds): refused by name where it can be paid in no way.
pub fn invoice_offer(
    checked: &CheckedInvoice,
    token: &InvoiceToken,
    now: u64,
) -> Result<InvoiceOffer, SdkError> {
    let invoice = &checked.invoice;
    let r = read(invoice, token, now)?;
    let stated = r.stated()?;
    let ids = matching_classes(&r.classes, stated);
    if ids.is_empty() && stated != StatedTax::Nothing {
        return Err(TaxRefusal::NoMatchingClass.into());
    }
    let of = |retired: bool, ids: &[u8]| {
        let c = token.classes.iter();
        c.filter(|c| c.retired == retired && ids.contains(&c.id))
            .cloned()
            .collect()
    };
    let as_live = |c: &TaxClass| TaxClass {
        retired: false,
        ..*c
    };
    let every: Vec<TaxClass> = r.classes.iter().map(as_live).collect();
    Ok(InvoiceOffer {
        classes: of(false, &ids),
        retired: of(true, &matching_classes(&every, stated)),
        untaxed: stated == StatedTax::Nothing,
        price: invoice.amount.clone(),
        price_fixed: matches!(stated, StatedTax::Amount { .. }),
        signed: checked.signed,
    })
}

/// The one payment `choice` makes of `invoice`, or the refusal: nothing is read, encrypted, proven or signed here.
pub fn invoice_payment(
    checked: &CheckedInvoice,
    token: &InvoiceToken,
    choice: &InvoiceChoice,
    now: u64,
) -> Result<InvoicePayment, SdkError> {
    let invoice = &checked.invoice;
    let r = read(invoice, token, now)?;
    let stated = r.stated()?;
    let price = match choice.price.as_deref().map(uint).transpose()? {
        Some(p) if matches!(stated, StatedTax::Amount { .. }) && Some(p) != r.price => {
            return Err(SdkError::QrAmountNotAllowed)
        }
        Some(p) => p,
        // never zero in its place
        None => r.price.ok_or(SdkError::Argument)?,
    };
    let net = shielded(price, r.scale)?;
    let named = match choice.pay {
        Some(TaxChoice::Class { id }) => Some(id),
        Some(TaxChoice::Untaxed) if stated == StatedTax::Nothing => None,
        // a stated tax is not dropped on the buyer's word
        Some(TaxChoice::Untaxed) => return Err(TaxRefusal::ClassRequired.into()),
        None => None,
    };
    let (class, tax) = if choice.pay == Some(TaxChoice::Untaxed) {
        (None, 0)
    } else {
        let c = payment_class(&r.classes, stated, named)?;
        let tax = match stated {
            StatedTax::Amount { tax, .. } => tax,
            // the least the class takes at the price chosen
            _ => u64::try_from(public_fee_floor(c.words.rate_lo, c.words.floor, net))
                .map_err(|_| TaxRefusal::AmountRange)?,
        };
        (Some(c.id), tax)
    };
    let signed = checked.signed;
    if !signed && !choice.unsigned_confirmed {
        return Err(SdkError::InvoiceUnsigned);
    }
    Ok(InvoicePayment {
        payee: invoice.to.clone(),
        net,
        class,
        tax,
        pay_id: r.pay_id.filter(|_| class.is_some()),
        signed,
    })
}
