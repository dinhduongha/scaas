// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a seller's invoice comes to before anything of it is paid, one code for the two families (PTX-0015, CLI-SDK-0046,
//! CLI-SDK-0047): the check that asks nothing, the offer behind it, the seller's own invoice under the buyer's rules (its fields
//! for both families, the token's terms for a PQZ token alone) and its payee's signature.
//!
//! The one read here names the token and nothing else of the invoice, and is made only for an invoice that passed the check. The
//! token is the payee's word: a payee who names it in one invoice alone, and watches a node this wallet reads from, learns
//! that the invoice was opened and its signature good, when, and from which address. The caller asks for an offer when the
//! person goes on to pay, never on a scan. UNAUDITED.
use super::words::{class_kind, rec_slot, word, CLASS_TOKEN};
use crate::line::{read_one, view_at};
use crate::op::{addr20, evm, hex, unhex, KeyRef};
use crate::tax::invoice::{
    invoice_offer, request, CheckedInvoice, InvoiceOffer, InvoiceReference, InvoiceSigned,
    InvoiceToken, IssuedInvoice, TaxInvoice,
};
use crate::tax::terms::{classes, shieldScaleCall};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;

/// The payee's own key, by its family.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(deny_unknown_fields)]
pub enum InvoiceSigner {
    /// the Zether key of an account
    Zether { seed: String, account: u32 },
    /// a PQZ holder's UA key
    Holder { key: KeyRef },
}

/// `i` as `buyer` takes it on `chain`: its chain, its signature, its fields, its expiry and its payer. Asks nothing.
pub(super) fn check(
    sdk: &Sdk,
    chain: &str,
    buyer: &str,
    i: &IssuedInvoice,
) -> Result<CheckedInvoice, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, chain)?;
    i.for_buyer(&chain_profile.chain_uid, chain_id, buyer, sdk.now())
}

/// The classes and the scale of `token`, a catalogued token of one of `kinds`, now. `TokenUncatalogued`: any other.
async fn token_of(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    buyer: String,
    kinds: &'static [u16],
) -> Result<InvoiceToken, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory)?);
    let to = Address::from(addr20(&token.to_ascii_lowercase())?);
    let p = &pool;
    let read = read_one(p, BlockChoice::Latest, Purpose::Plain, |at| async move {
        let rec = word(p, &at, factory, &rec_slot(&to.into_array())).await?;
        let (class, kind) = class_kind(&rec);
        // nothing is asked of a contract the factory does not list as such a token
        if class != CLASS_TOKEN || !kinds.contains(&kind) {
            return Ok(None);
        }
        let c = classes(p, &at, to).await?;
        Ok(Some((c, view_at(p, &at, to, shieldScaleCall {}).await?)))
    });
    let (classes, scale) = read.await?.ok_or(SdkError::TokenUncatalogued)?;
    Ok(InvoiceToken {
        chain_uid: chain_profile.chain_uid.clone(),
        token: token.into(),
        buyer,
        classes,
        shield_scale: scale.to_string(),
    })
}

/// What `i` offers `buyer` on its token now.
pub(super) async fn offer(
    sdk: &Sdk,
    chain: &str,
    buyer: String,
    i: &IssuedInvoice,
    kinds: &'static [u16],
) -> Result<InvoiceOffer, SdkError> {
    let checked = check(sdk, chain, &buyer, i)?;
    let token = token_of(sdk, chain, &checked.invoice.token, buyer, kinds).await?;
    invoice_offer(&checked, &token, sdk.now())
}

/// `invoice` as its seller makes it: refused where no buyer could pay it on its token as it stands.
#[cfg(feature = "pqz")]
pub(super) async fn sold(
    sdk: &Sdk,
    chain: &str,
    invoice: &TaxInvoice,
    kinds: &'static [u16],
) -> Result<(), SdkError> {
    // its own fields first: a refusal of them asks nothing
    crate::tax::invoice::fields(invoice, sdk.now())?;
    // whoever it names, or anyone
    let payer = invoice.payer.clone().unwrap_or_default();
    let token = token_of(sdk, chain, &invoice.token, payer, kinds).await?;
    if token.classes.iter().all(|c| c.retired) {
        return Err(SdkError::QrFieldUnknown);
    }
    let i = IssuedInvoice {
        invoice: invoice.clone(),
        signed: None,
    };
    invoice_offer(&i.taken(), &token, sdk.now()).map(drop)
}

/// A fresh salt of the system's randomness.
pub(super) fn salt32() -> Result<[u8; 32], SdkError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
    Ok(b)
}

/// A reference to `pay_no` under a salt of this call's own.
pub(super) fn reference(pay_no: &str) -> Result<InvoiceReference, SdkError> {
    let pay_no: [u8; 32] = unhex(&pay_no.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    Ok(InvoiceReference {
        salt: hex(&salt32()?),
        pay_no: hex(&pay_no),
    })
}

/// `invoice` signed by `signer`, its payee.
pub(super) fn sign(
    sdk: &Sdk,
    chain: &str,
    signer: &InvoiceSigner,
    invoice: TaxInvoice,
) -> Result<IssuedInvoice, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, chain)?;
    if !invoice
        .chain_uid
        .eq_ignore_ascii_case(&chain_profile.chain_uid)
    {
        return Err(SdkError::QrTokenNotAllowed);
    }
    let q = request(&invoice, chain_id)?;
    q.digest().map_err(|_| SdkError::QrMalformed)?;
    let signed = match signer {
        #[cfg(feature = "zether")]
        InvoiceSigner::Zether { seed, account } => {
            let (_seed, key) = super::handle(sdk, seed, *account)?;
            InvoiceSigned {
                kind: super::ZETHER_KIND,
                key: hex(&key.y()),
                signature: hex(&key.sign_pay_request(&q, &q)?),
            }
        }
        #[cfg(feature = "pqz")]
        InvoiceSigner::Holder { key } => {
            let (_, seed, account, index) = super::pqz::holder_ua(sdk, key)?;
            let KeyRef::Ua { kind, .. } = key else {
                return Err(SdkError::Argument);
            };
            let key = seed.wallet.ua_key(*kind, account, index)?;
            InvoiceSigned {
                kind: *kind,
                key: hex(&key.key_data()),
                signature: hex(&q.sign_by_payee(&q, &key)?),
            }
        }
        #[cfg(not(all(feature = "zether", feature = "pqz")))]
        _ => return Err(SdkError::FeatureMissing),
    };
    Ok(IssuedInvoice {
        invoice,
        signed: Some(signed),
    })
}
