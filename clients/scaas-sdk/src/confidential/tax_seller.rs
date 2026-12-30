// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seller's read of its incoming taxed payments (taxed-payment spec §6.5, PTX-0034, PTX-0035): the class and the reference
//! from the payment's record and blob, the tax words of its landing from the versions the record keeps (PFS-0012). No call's
//! data and no logged proof is a source of terms: what a transaction carried is not read.
//!
//! The payee's envelope is opened after the last request, so no request depends on what it holds. The net itself is not opened
//! here: the wallet library reads no single taxed credit of a registry key yet, and this SDK holds no scoped key. UNAUDITED.
use super::pqz::holder_ua;
use super::pqz_received::{walk, PqzReceivedFrom, PqzReceivedRequest, TAX_KINDS};
use super::tax_offer::{sign, InvoiceSigner};
use crate::op::{addr20, evm, hex, unhex, KeyRef};
use crate::tax::invoice::{request, InvoiceReference, IssuedInvoice, TaxInvoice};
use crate::tax::seller::{seller_match, TaxOpened, TaxReceived, TaxSellerMatch};
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz::MainBlob;

type W = [u8; 32];

/// The taxed payments to a seller among the credits of one call ([`super::Confidential::pqz_received`]'s place and bound).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxReceivedPage {
    pub received: Vec<TaxReceived>,
    /// the place the next call goes on from
    pub key_version: u64,
    pub handled: u64,
    /// the last credit of the last key version was looked at
    pub complete: bool,
    /// the final block they were read at
    pub block: u64,
    /// the nodes that served the read, each by its digest
    pub sources: Vec<String>,
}

/// A seller's invoice to make on a PQZ token with tax classes.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxInvoiceRequest {
    /// the seller's own UA key, whose UA is the payee
    pub signer: KeyRef,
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
    /// sign it with `signer`, the key that also spends
    pub sign: bool,
}

// CLI-SDK-0002: a log line never holds the hidden price, the reference or its salt
crate::text::name_only!(PqzTaxInvoiceRequest);

async fn invoice(sdk: &Sdk, r: PqzTaxInvoiceRequest) -> Result<IssuedInvoice, SdkError> {
    let (ua, ..) = holder_ua(sdk, &r.signer)?;
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    let reference = r.pay_no.as_deref().map(super::tax_offer::reference);
    let invoice = TaxInvoice {
        chain_uid: chain_profile.chain_uid.clone(),
        token: r.token,
        to: hex(&ua),
        payer: r.payer,
        amount: r.amount,
        tax_rate_ppm: r.tax_rate_ppm,
        tax_amount: r.tax_amount,
        reference: reference.transpose()?,
        valid_until: r.valid_until,
    };
    let formed = request(&invoice, chain_id)?.digest();
    formed.map_err(|_| SdkError::QrMalformed)?;
    super::tax_offer::sold(sdk, &r.chain, &invoice, &TAX_KINDS).await?;
    match r.sign {
        true => sign(
            sdk,
            &r.chain,
            &InvoiceSigner::Holder { key: r.signer },
            invoice,
        ),
        false => Ok(IssuedInvoice {
            invoice,
            signed: None,
        }),
    }
}

async fn received(sdk: &Sdk, r: &PqzReceivedRequest) -> Result<PqzTaxReceivedPage, SdkError> {
    // no payer of a shield is read for it
    let r = PqzReceivedRequest {
        payers: 0,
        ..r.clone()
    };
    let w = walk(sdk, &r, &TAX_KINDS, true).await?;
    // --- nothing is asked of a node past this line ---
    let (_, seed, ..) = holder_ua(sdk, &r.signer)?;
    let (chain_profile, ..) = crate::op::evm(sdk, &r.chain)?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let mut received = vec![];
    for c in w.taxed() {
        let b = MainBlob::parse(&c.main.code, &c.main.record).map_err(|_| SdkError::Internal)?;
        let (entry_ref, from) = match c.from {
            PqzReceivedFrom::Transfer {
                entry_ref, from_ua, ..
            } => (entry_ref, Some(from_ua)),
            PqzReceivedFrom::Pool { entry_ref, .. } => (entry_ref, None),
            // the walk gives a taxed payment's origin alone
            PqzReceivedFrom::Shield { .. } | PqzReceivedFrom::Unresolved { .. } => {
                return Err(SdkError::Internal)
            }
        };
        let reference = match b.envelopes[0] {
            None => None,
            Some(e) => {
                let k = seed.wallet.payment_kem_key(*w.ua(), 2, e.kem_version)?;
                let opened = k.open_pay_envelope(&uid, &token, &b)?;
                opened.map(|x| InvoiceReference {
                    salt: hex(&x.salt),
                    pay_no: hex(&x.pay_no),
                })
            }
        };
        received.push(TaxReceived {
            chain_uid: chain_profile.chain_uid.clone(),
            token: hex(&token),
            entry_ref,
            block: c.block,
            from,
            payee: hex(&b.payee),
            tax_account: hex(&b.tax_account),
            pay_id: hex(&b.pay_id),
            tax_class: c.main.record.tax_class,
            landing: c.landing.clone(),
            reference,
            shield_scale: w.scale().into(),
        });
    }
    let (key_version, handled, complete) = w.next;
    Ok(PqzTaxReceivedPage {
        received,
        key_version,
        handled,
        complete,
        block: w.block(),
        sources: w.sources,
    })
}

impl super::Confidential {
    /// The taxed payments, from a balance or from the pool, whose payee is `r.signer`'s UA, among the credits after `r`'s place:
    /// each with its class, the words of its landing, and the reference out of the seller's envelope. It is
    /// [`Self::pqz_received`]'s walk, so no event is needed; `payers` is not read. Its codes; `TokenUncatalogued`: a token without
    /// taxed payments.
    pub async fn pqz_tax_received(
        &self,
        r: PqzReceivedRequest,
    ) -> Result<PqzTaxReceivedPage, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { received(&sdk, &r).await })
            .await
    }

    /// The seller's invoice of `r.signer`'s UA: the price, the tax as a rate or an amount, a reference under a fresh salt. It
    /// states no class. Signed with that key where asked: an invoice without a signature is as good, the buyer's wallet
    /// shows that it is not signed. It reads the token's catalogue row and its terms, naming the token alone, and refuses what a
    /// buyer's wallet would: `QrMalformed`, `QrExpired`, `QrAmountNotScaled`, `QrFieldUnknown` (no live class),
    /// `TAX_NO_MATCHING_CLASS`; `TokenUncatalogued`: no PQZ token with tax classes; `Argument`: a signer that is no PQZ holder's; the pool's codes.
    pub async fn pqz_tax_invoice(
        &self,
        r: PqzTaxInvoiceRequest,
    ) -> Result<IssuedInvoice, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { invoice(&sdk, r).await }).await
    }

    /// `received` against the seller's `invoice`, with what its key opened of it (`None`: the net is then not compared, and the
    /// payment is not reported as paid). Asks nothing.
    pub async fn pqz_tax_seller_match(
        &self,
        received: TaxReceived,
        invoice: TaxInvoice,
        opened: Option<TaxOpened>,
    ) -> Result<TaxSellerMatch, SdkError> {
        self.sdk
            .spawn(async move { seller_match(&received, &invoice, opened) })
            .await
    }
}
