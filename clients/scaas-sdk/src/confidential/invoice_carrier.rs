// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An invoice's carrier, read and built (CLI-SDK-0043, CLI-SDK-0044, CLI-SDK-0045): the QR format's `pay-request` on its
//! `amount-hidden` path, as a text or as a chat's payment request. The format, its bounds and its refusals are `scaas-qr`'s.
//!
//! Neither call asks a node or a store, opens a key, or keeps anything. What the reader answers is the word of whoever made the
//! carrier: the invoice's check says whether its signature holds, and nothing here does. UNAUDITED.
use super::tax_offer::{sign, InvoiceSigner};
use crate::op::{evm, hex, unhex};
use crate::tax::invoice::{request, InvoiceReference, InvoiceSigned, IssuedInvoice, TaxInvoice};
use crate::{Sdk, SdkError};
use scaas_qr as qr;
use scaas_ua::facade::pay_request::InvoiceTax;

/// How an invoice reached this device.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(deny_unknown_fields)]
pub enum InvoiceCarrier {
    /// what was scanned or pasted: a `scaas:` URI of either form, or a `.scaasqr` file's lines
    Text { text: String },
    /// a `.scaasqr` file's text, in which a readable URI is no line
    File { text: String },
    /// a chat's payment request: its parts' bytes, `0x` hex, as the chat core hands them
    Chat { parts: Vec<String> },
}

/// What a carrier holds in the place of the payee's signature: bytes there or not, never whether they are good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum InvoiceSignature {
    Absent,
    /// in the invoice's `signed`, for the invoice's check
    Present,
    /// one this SDK has no check for (a group's, or a key whose UA under no kind is the payee): not in `signed`, so whoever goes on treats the invoice as
    /// one that is not signed
    Uncheckable,
}

/// An invoice as its carrier says it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct CarriedInvoice {
    pub invoice: IssuedInvoice,
    pub signature: InvoiceSignature,
    /// it came as a chat's payment request. The chat's sender is not the invoice's signer
    pub from_chat: bool,
}

/// An issued invoice's carrier, in each form the format has for it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct InvoiceCarried {
    /// each part's canonical bytes, `0x` hex, in file order: a chat's payment request, or one QR symbol each
    pub parts: Vec<String>,
    /// the parts as a `.scaasqr` text, a line each
    pub text: String,
    /// the readable URI; `None`: the format has none for this invoice
    pub readable: Option<String>,
}

// CLI-SDK-0002: a log line never holds the price, the reference or its salt
crate::text::name_only!(InvoiceCarrier, InvoiceCarried);

/// The pair of `chain` and the one row of the chain-key table a carrier for it may use.
fn chain_of(sdk: &Sdk, chain: &str) -> Result<(qr::ChainPair, u64, qr::ChainKeys), SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, chain)?;
    let pair = qr::ChainPair {
        chain_uid: word(&chain_profile.chain_uid)?,
        chain_id: Some(chain_id),
    };
    let row = qr::ChainKey {
        key: chain_profile.key.clone(),
        pair,
    };
    // a chain profile whose key the readable form cannot write has none
    let keys = qr::ChainKeys::new(vec![row]).or(qr::ChainKeys::new(vec![]))?;
    Ok((pair, chain_id, keys))
}

fn word(s: &str) -> Result<[u8; 32], SdkError> {
    let b = unhex(&s.to_ascii_lowercase())?;
    b.try_into().map_err(|_| SdkError::QrMalformed)
}

fn payload(carrier: &InvoiceCarrier, keys: &qr::ChainKeys) -> Result<qr::Payload, SdkError> {
    let parts = match carrier {
        InvoiceCarrier::Text { text } => return Ok(qr::Payload::from_paste(text, keys)?),
        InvoiceCarrier::File { text } => return Ok(qr::Payload::from_text(text)?),
        InvoiceCarrier::Chat { parts } => parts,
    };
    // the bounds before any hex is read
    if parts.len() > qr::LINES || parts.iter().any(|p| p.len() > 2 + 2 * qr::PART) {
        return Err(qr::QrError::TooLarge.into());
    }
    let mut bytes = vec![];
    for p in parts {
        let b = unhex(p).map_err(|_| SdkError::QrMalformed)?;
        // one form of the bytes, as every other text of the format
        if hex(&b) != *p {
            return Err(qr::QrError::NotCanonical.into());
        }
        bytes.push(b);
    }
    Ok(qr::Payload::from_parts(&bytes)?)
}

fn read(sdk: &Sdk, chain: &str, carrier: &InvoiceCarrier) -> Result<CarriedInvoice, SdkError> {
    let (pair, chain_id, keys) = chain_of(sdk, chain)?;
    let p = payload(carrier, &keys)?;
    let r = p.request;
    if r.chain != pair {
        return Err(qr::QrError::ChainUnknown.into());
    }
    if r.payment != qr::Payment::AmountHidden {
        // no invoice of a taxed confidential payment; the other two paths are not read yet
        return Err(qr::QrError::NotBuilt.into());
    }
    let invoice = TaxInvoice {
        chain_uid: hex(&r.chain.chain_uid),
        token: r.token.ok_or(SdkError::QrMalformed)?,
        to: hex(&r.to),
        payer: r.payer.map(|p| hex(&p)),
        amount: r.amount,
        tax_rate_ppm: r.tax_rate_ppm,
        tax_amount: r.tax_amount,
        reference: r.meta.map(|m| InvoiceReference {
            salt: hex(&m.salt),
            pay_no: hex(&m.pay_no),
        }),
        valid_until: r.valid_until,
    };
    // the digest of these very fields: the sender's word for it is only compared
    let q = request(&invoice, chain_id)?;
    let digest = q.digest().map_err(|_| SdkError::QrMalformed)?;
    let (signature, signed) = match p.signature {
        None => (InvoiceSignature::Absent, None),
        Some(s) if s.digest != digest => return Err(SdkError::QrDigestMismatch),
        // the object names no kind (§4.4): the payee's own, whose UA these key bytes are
        Some(s) => match q
            .payee_kind(&s.sig.key_data)
            .filter(|_| s.sig.members.is_empty())
        {
            None => (InvoiceSignature::Uncheckable, None),
            Some(kind) => {
                let signed = InvoiceSigned {
                    kind,
                    key: hex(&s.sig.key_data),
                    signature: hex(&s.sig.signature),
                };
                (InvoiceSignature::Present, Some(signed))
            }
        },
    };
    Ok(CarriedInvoice {
        invoice: IssuedInvoice { invoice, signed },
        signature,
        from_chat: matches!(carrier, InvoiceCarrier::Chat { .. }),
    })
}

fn build(sdk: &Sdk, chain: &str, i: &IssuedInvoice) -> Result<InvoiceCarried, SdkError> {
    let (pair, chain_id, keys) = chain_of(sdk, chain)?;
    if word(&i.invoice.chain_uid)? != pair.chain_uid {
        return Err(qr::QrError::ChainUnknown.into());
    }
    // a signature that is not the payee's is handed to nobody
    i.checked(chain_id)?;
    // the fields as signed, each in its one form
    let q = request(&i.invoice, chain_id)?;
    let (tax_rate_ppm, tax_amount) = match q.tax {
        InvoiceTax::Rate(r) => (Some(r), None),
        InvoiceTax::Amount(t) => (None, Some(t.to_string())),
        InvoiceTax::Nothing => (None, None),
    };
    let signature = match &i.signed {
        None => None,
        Some(s) => Some(qr::PayeeSignature {
            digest: q.digest().map_err(|_| SdkError::QrMalformed)?,
            sig: qr::UaSig {
                key_data: unhex(&s.key)?,
                signature: unhex(&s.signature)?,
                members: vec![],
            },
        }),
    };
    let p = qr::Payload {
        request: qr::PayRequest {
            chain: pair,
            payment: qr::Payment::AmountHidden,
            to: q.to,
            token: Some(hex(&q.token)),
            amount: q.amount.map(|a| a.to_string()),
            payer: q.payer,
            token_policy: qr::TokenPolicy::Exact,
            tax_rate_ppm,
            tax_amount,
            meta: q.reference.map(|(salt, pay_no)| qr::Meta {
                salt,
                pay_no,
                save: false,
                schema: 0,
                body: vec![],
            }),
            valid_until: q.valid_until,
            relayer: None,
            pool: None,
        },
        signature,
        payout: None,
    };
    Ok(InvoiceCarried {
        parts: p.parts(qr::DATA)?.iter().map(|b| hex(b)).collect(),
        text: p.to_text(qr::DATA)?,
        readable: match p.readable(&keys) {
            Ok(line) => Some(line),
            Err(qr::QrError::NoReadableForm | qr::QrError::ChainUnknown) => None,
            Err(e) => return Err(e.into()),
        },
    })
}

impl super::Confidential {
    /// The invoice `carrier` holds, by its named fields, on `chain`: one reader for a scanned or pasted text and for a chat's payment
    /// request. Every field is the word of whoever made it, a text of it is bytes and is not followed. It says whether a
    /// signature is there and never that one is good: the invoice's check does, against the buyer. Asks no node and no
    /// store, opens no key, keeps nothing. Refused by the format's own names; `ChainProfileMismatch`: another chain's;
    /// `QrDigestMismatch`: signed over other fields than it holds; `QrNotBuilt`: a public or an anonymous request, or another payload.
    pub fn tax_invoice_read(
        &self,
        chain: String,
        carrier: InvoiceCarrier,
    ) -> Result<CarriedInvoice, SdkError> {
        read(&self.sdk, &chain, &carrier)
    }

    /// The carrier of an issued invoice, the same bytes for the same invoice: what a seller shows as QR symbols, writes to a file or
    /// sends in a chat. It holds what the invoice holds, the salt of its reference included, and nothing of this device; it is
    /// sent nowhere. `QrSignatureInvalid`: a signature that is wrong or not the payee's; `ChainProfileMismatch`; `QrMalformed`.
    pub fn tax_invoice_carrier(
        &self,
        chain: String,
        invoice: IssuedInvoice,
    ) -> Result<InvoiceCarried, SdkError> {
        build(&self.sdk, &chain, &invoice)
    }

    /// A payment request's carrier, not signed: [`Self::tax_invoice_carrier`] of `invoice` as its named fields say it. A payer is told
    /// that nobody signed it. `QrExpired` beside that call's refusals.
    pub fn tax_invoice_request(
        &self,
        chain: String,
        invoice: TaxInvoice,
    ) -> Result<InvoiceCarried, SdkError> {
        crate::tax::invoice::fields(&invoice, self.sdk.now())?;
        let signed = None;
        build(&self.sdk, &chain, &IssuedInvoice { invoice, signed })
    }

    /// `invoice` signed by its payee's own key, its every field as given here and shown before. `Argument`: a payee that is not the
    /// signer's UA; `QrExpired`, `QrMalformed`; `QrTokenNotAllowed`: another chain's. Asks no node.
    pub async fn tax_invoice_sign(
        &self,
        chain: String,
        signer: InvoiceSigner,
        invoice: TaxInvoice,
    ) -> Result<IssuedInvoice, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                crate::tax::invoice::fields(&invoice, sdk.now())?;
                sign(&sdk, &chain, &signer, invoice)
            })
            .await
    }
}
