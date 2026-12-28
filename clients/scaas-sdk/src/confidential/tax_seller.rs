// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seller's read of its incoming taxed payments (taxed-payment spec §6.5, PTX-0034, PTX-0035): the class and the reference
//! from the payment's record and blob, the tax words of its landing from the versions the record keeps (PFS-0012). No call's
//! data and no logged proof is a source of terms: what a transaction carried is not read.
//!
//! The payee's envelope is opened after the last request, so no request depends on what it holds. The net itself is not opened
//! here: the wallet library reads no single taxed credit of a registry key yet, and this SDK holds no scoped key. UNAUDITED.
use super::pqz::holder_ua;
use super::pqz_received::{walk, PqzReceivedFrom, PqzReceivedRequest, TAX_KINDS};
use crate::op::{addr20, hex, unhex};
use crate::tax::invoice::{InvoiceReference, TaxInvoice};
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
