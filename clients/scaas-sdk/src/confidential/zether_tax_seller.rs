// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The receiving side of a taxed Zether payment (ZTX-0003, ZTX-0023): the credits of an account by its own `pendingSeq`, from
//! state alone; a seller's comparison of one with what its invoice meant; the invoice itself, signed by the seller's Zether key
//! or not, and the buyer's check of that signature.
//!
//! The credits are read as every read that feeds a decryption (spec §9.4), a set of words chosen by public ones; the envelope
//! is opened after the last request. A tax account's credit names no net and no rate. UNAUDITED.
use super::handle;
use super::tax_offer::{sign, InvoiceSigner};
use super::zether_received::walk;
use super::zether_second_read::ZetherSecondAuditorOf;
use super::zether_tax::{num, w32};
use crate::op::{evm, hex};
use crate::tax::invoice::{
    request, CheckedInvoice, InvoiceOffer, InvoiceReference, IssuedInvoice, TaxInvoice,
};
use crate::tax::TaxLanding;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_tax::{PayRef, Receiver, ZetherCredit};
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use scaas_ua::tax::{matching_classes, StatedTax, TaxClass};
use scaas_ua::wallet::PoolAmount;

/// The payment KEM family of the Zether routes.
const FAMILY: u8 = 1;

/// The credits of one Zether account to read, in the order they arrived.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxCreditsRequest {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    /// the last `pendingSeq` the caller has handled; 0 for the first call
    pub handled: u64,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
}

/// Which leg of a payment a credit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherTaxReceiver {
    /// the net
    Payee,
    /// the tax
    TaxAccount,
    /// the hidden fee
    FeePayee,
}

/// One taxed payment's credit to the account: its own leg's amount alone.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxReceived {
    pub pending_seq: u64,
    pub receiver: ZetherTaxReceiver,
    /// decimal, in shielded units
    pub amount: String,
    /// the payer and the payment's reference; `None`: paid from the pool, whose payer no state names
    pub from_ua: Option<String>,
    pub entry_ref: Option<String>,
    /// a payment from the pool: its spend's nullifier
    pub nullifier: Option<String>,
    /// the class of the payment's record, which the payer named
    pub tax_class: u8,
    /// that class and the other words the payment was held to, as they were when it landed
    pub landing: TaxLanding,
    pub pay_id: String,
    pub payee: String,
    pub tax_account: String,
    /// out of the envelope sealed to this account; `None` without one it can open
    pub reference: Option<InvoiceReference>,
    /// the second auditor the payment names; `None`: none
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditorOf>,
}

/// The taxed credits between `handled` and the last one read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxCredits {
    pub credits: Vec<ZetherTaxReceived>,
    /// credits whose words do not hold together, or that are above the bound: named, never a value
    pub refused: Vec<u64>,
    /// what the next call takes as `handled`
    pub handled: u64,
    /// the account's last credit is among them
    pub complete: bool,
    /// the final block they were read at
    pub block: u64,
    /// the nodes that served the read, each by its digest
    pub sources: Vec<String>,
}

/// What a seller's invoice meant: the net it states, in shielded units, the class it sells under, the tax it states as a rate or
/// as an amount in shielded units, or neither, and the reference it gave.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxMeant {
    pub net: String,
    pub class: u8,
    pub tax_rate_ppm: Option<u32>,
    pub tax_amount: Option<String>,
    pub reference: InvoiceReference,
}

/// A credit against an invoice. The seller delivers on `paid` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxMatch {
    pub net: bool,
    pub class: bool,
    /// the words of the landing match the tax the invoice states; true where it states none
    pub tax: bool,
    pub reference: bool,
    pub paid: bool,
}

/// A seller's invoice to make.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxInvoiceRequest {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    /// the price before tax, decimal public base units; `None`: the buyer's word
    pub amount: Option<String>,
    /// the tax as a rate or as an amount beside a price, or neither
    pub tax_rate_ppm: Option<u32>,
    pub tax_amount: Option<String>,
    /// the seller's `payNo`, `0x` + 64 hex, committed to with a fresh salt; `None`: no reference
    pub pay_no: Option<String>,
    pub payer: Option<String>,
    /// unix seconds
    pub valid_until: Option<u64>,
    /// sign it with the account's Zether key, the key that also spends
    pub sign: bool,
}

// CLI-SDK-0002: a log line never holds the hidden amounts, the reference or its salt
crate::text::name_only!(ZetherTaxReceived, ZetherTaxMeant, ZetherTaxInvoiceRequest);

/// `meta` as a commitment's input.
fn meta(r: &InvoiceReference) -> Result<PayMeta, SdkError> {
    Ok(PayMeta {
        salt: w32(&r.salt)?,
        pay_no: w32(&r.pay_no)?,
        save: false,
        schema: 0,
        body: vec![],
    })
}

fn receiver(r: Receiver) -> ZetherTaxReceiver {
    match r {
        Receiver::Payee => ZetherTaxReceiver::Payee,
        Receiver::TaxAccount => ZetherTaxReceiver::TaxAccount,
        Receiver::FeePayee => ZetherTaxReceiver::FeePayee,
    }
}

fn shown(r: PayRef) -> InvoiceReference {
    InvoiceReference {
        salt: hex(&r.salt),
        pay_no: hex(&r.pay_no),
    }
}

async fn credits(sdk: &Sdk, r: &ZetherTaxCreditsRequest) -> Result<ZetherTaxCredits, SdkError> {
    let kinds = &super::zether_tax_read::TAX_KINDS;
    let walked = walk(sdk, r, kinds, |seed, ua, read| {
        let (mut credits, mut refused) = (vec![], vec![]);
        for (seq, c, landing) in read {
            let c = match c {
                Ok(ZetherCredit::Taxed(c)) => c,
                Ok(ZetherCredit::PoolTaxed(c)) => {
                    let PoolAmount::Value(amount) = c.amount else {
                        refused.push(seq);
                        continue;
                    };
                    let reference = match &c.envelope {
                        Some((version, _)) => {
                            let kem = seed.wallet.payment_kem_key(*ua, FAMILY, *version)?;
                            kem.open_pool_envelope(&c)?
                        }
                        None => None,
                    };
                    credits.push(ZetherTaxReceived {
                        pending_seq: seq,
                        receiver: receiver(c.receiver),
                        amount: amount.to_string(),
                        from_ua: None,
                        entry_ref: None,
                        nullifier: Some(hex(&c.nf)),
                        tax_class: c.tax_class,
                        landing: landing.ok_or(SdkError::Internal)?,
                        pay_id: hex(&c.pay_id),
                        payee: hex(&c.payee),
                        tax_account: hex(&c.tax_account),
                        reference: reference.map(shown),
                        second_auditor: c.second.map(Into::into),
                    });
                    continue;
                }
                Ok(ZetherCredit::Unresolved { .. }) | Err(_) => {
                    refused.push(seq);
                    continue;
                }
                // no taxed payment; every kind by its name, so that a new one is placed here before it builds
                Ok(
                    ZetherCredit::Shield { .. }
                    | ZetherCredit::Transfer { .. }
                    | ZetherCredit::PoolPublic { .. }
                    | ZetherCredit::PoolRagequit { .. }
                    | ZetherCredit::PoolHidden { .. },
                ) => continue,
            };
            let landing = landing.ok_or(SdkError::Internal)?;
            let k = &c.credit;
            let reference = match &c.envelope {
                Some((version, _)) => {
                    let kem = seed.wallet.payment_kem_key(*ua, FAMILY, *version)?;
                    kem.open_zether_envelope(&c)?
                }
                None => None,
            };
            credits.push(ZetherTaxReceived {
                pending_seq: c.pending_seq,
                receiver: receiver(k.receiver),
                amount: k.amount.to_string(),
                from_ua: Some(hex(&k.from_ua)),
                entry_ref: Some(hex(&k.entry_ref)),
                nullifier: None,
                tax_class: k.tax_class,
                landing,
                pay_id: hex(&k.pay_id),
                payee: hex(&k.payee),
                tax_account: hex(&k.tax_account),
                reference: reference.map(shown),
                second_auditor: c.second.map(Into::into),
            });
        }
        Ok((credits, refused))
    })
    .await?;
    let (credits, refused) = walked.got;
    Ok(ZetherTaxCredits {
        credits,
        refused,
        handled: walked.handled,
        complete: walked.complete,
        block: walked.block,
        sources: walked.sources,
    })
}

impl super::Confidential {
    /// The taxed payments credited to the account since `handled`, from a balance or from the pool, at most 64 credits a call,
    /// untaxed ones passed over ([`Self::zether_received`]'s walk): its own leg's amount, the parties, the class, `payId`, and the reference out of its envelope. A seller compares one with its
    /// invoice ([`Self::zether_tax_match`]) and records what it handled. `TokenUncatalogued`: no token with tax classes;
    /// The codes of [`Self::zether_received`].
    pub async fn zether_tax_credits(
        &self,
        r: ZetherTaxCreditsRequest,
    ) -> Result<ZetherTaxCredits, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { credits(&sdk, &r).await }).await
    }

    /// `credit` against what the seller's invoice meant, line by line: the net, the class of the record, the tax it
    /// states against the class's words at the landing, the reference its `payId` commits to. A payment in another class or
    /// under another rate is one the seller does not deliver against, as one of a wrong amount. `Argument`: a tax account's or a
    /// fee payee's credit, words of another class than the credit's, a tax stated as a rate and as an amount. Asks nothing.
    pub async fn zether_tax_match(
        &self,
        credit: ZetherTaxReceived,
        meant: ZetherTaxMeant,
    ) -> Result<ZetherTaxMatch, SdkError> {
        if credit.receiver != ZetherTaxReceiver::Payee {
            return Err(SdkError::Argument);
        }
        let id = meta_pay_id_v3(&meta(&meant.reference)?).map_err(|_| SdkError::Argument)?;
        let landed = TaxClass::from(&credit.landing.terms);
        if landed.id != credit.tax_class {
            return Err(SdkError::Argument);
        }
        let stated = match (meant.tax_rate_ppm, &meant.tax_amount) {
            (Some(rate), None) => StatedTax::Rate(rate),
            (None, Some(tax)) => StatedTax::Amount {
                net: num(&credit.amount)?,
                tax: num(tax)?,
            },
            (None, None) => StatedTax::Nothing,
            _ => return Err(SdkError::Argument),
        };
        let (net, class, tax) = (
            num(&credit.amount)? == num(&meant.net)?,
            credit.tax_class == meant.class,
            !matching_classes(&[landed], stated).is_empty(),
        );
        let reference = w32(&credit.pay_id)? == id;
        Ok(ZetherTaxMatch {
            net,
            class,
            tax,
            reference,
            paid: net && class && tax && reference,
        })
    }

    /// The seller's invoice of its account's UA: the price, the tax as a rate or an amount, a reference under a fresh salt. It
    /// states no class. It claims no check. Signed with the account's Zether key
    /// where asked: an invoice without a signature is as good, the buyer's wallet shows that it is not signed. It refuses what
    /// [`Self::zether_tax_invoice_check`] would of the fields, signed or not: `QrMalformed`, `QrExpired`. It asks no node, so the
    /// token's own terms are not looked at here.
    pub async fn zether_tax_invoice(
        &self,
        r: ZetherTaxInvoiceRequest,
    ) -> Result<IssuedInvoice, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (_seed, key) = handle(&sdk, &r.seed, r.account)?;
                let (chain_profile, chain_id, _) = evm(&sdk, &r.chain)?;
                let reference = r.pay_no.as_deref().map(super::tax_offer::reference);
                let reference = reference.transpose()?;
                let invoice = TaxInvoice {
                    chain_uid: chain_profile.chain_uid.clone(),
                    token: r.token,
                    to: hex(&key.ua()),
                    payer: r.payer,
                    amount: r.amount,
                    tax_rate_ppm: r.tax_rate_ppm,
                    tax_amount: r.tax_amount,
                    reference,
                    valid_until: r.valid_until,
                };
                crate::tax::invoice::fields(&invoice, sdk.now())?;
                let formed = request(&invoice, chain_id)?.digest();
                formed.map_err(|_| SdkError::QrMalformed)?;
                if !r.sign {
                    return Ok(IssuedInvoice {
                        invoice,
                        signed: None,
                    });
                }
                let signer = InvoiceSigner::Zether {
                    seed: r.seed,
                    account: r.account,
                };
                sign(&sdk, &r.chain, &signer, invoice)
            })
            .await
    }

    /// The invoice `i` of `chain` as `buyer` takes it, checked here and never the sender's word: its chain, what its signature says,
    /// its fields, its expiry, its payer. Asks nothing. `QrSignatureInvalid`: a signature that is wrong or not the payee's;
    /// `QrTokenNotAllowed`: another chain's; `QrMalformed`, `QrExpired`, `QrPayerMismatch`.
    pub async fn zether_tax_invoice_check(
        &self,
        chain: String,
        buyer: String,
        i: IssuedInvoice,
    ) -> Result<CheckedInvoice, SdkError> {
        super::tax_offer::check(&self.sdk, &chain, &buyer, &i)
    }

    /// What a seller's invoice offers a buyer on its token now, for a payment from the balance and for one from a note of the
    /// pool alike: the classes it can be paid in, whether an untaxed payment is a choice, the price and whether it may be edited.
    /// Nothing is chosen. It reads the token's terms, and tells a node that this address did: ask for it when the person goes on to
    /// pay, after [`Self::zether_tax_invoice_check`] and the token were shown, since a payee who names a token in one invoice
    /// alone learns from that read that the invoice was opened and its signature good. The check's refusals, nothing read;
    /// `TokenUncatalogued`: no token with tax classes; the pool's codes.
    pub async fn zether_invoice_offer(
        &self,
        chain: String,
        buyer: String,
        invoice: IssuedInvoice,
    ) -> Result<InvoiceOffer, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let kinds = &super::zether_tax_read::TAX_KINDS;
                super::tax_offer::offer(&sdk, &chain, buyer, &invoice, kinds).await
            })
            .await
    }
}

#[cfg(all(test, feature = "zether-anon"))]
#[path = "zether_tax_seller_tests.rs"]
mod tests;
