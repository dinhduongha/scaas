// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The receiving side of a taxed Zether payment (ZTX-0003, ZTX-0023): the credits of an account by its own `pendingSeq`, from
//! state alone; a seller's comparison of one with what its invoice meant; the invoice itself, signed by the seller's Zether key
//! or not, and the buyer's check of that signature.
//!
//! The credits are read as every read that feeds a decryption (spec §9.4), a set of words chosen by public ones; the envelope
//! is opened after the last request. A tax account's credit names no net and no rate. UNAUDITED.
use super::read::{field, ns};
use super::words::{
    add, be, bytes_at, class_kind, code_within, map_slot, pointed, rec_slot, word, Words,
    CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use super::zether_tax::{num, w32};
use super::{handle, set, ZETHER_KIND};
use crate::line::{malformed, At};
use crate::op::{addr20, evm, final_block, hex, unhex};
use crate::tax::invoice::{uint, InvoiceReference, InvoiceSignature, TaxInvoice};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pay_request as qr;
use scaas_ua::facade::zether_tax::{PayRef, Receiver};
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use serde_json::{json, Value};

/// The most credits one call reads.
const CREDITS_MAX: u64 = 64;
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
    pub from_ua: String,
    pub entry_ref: String,
    /// the class of the payment's record, which the payer named
    pub tax_class: u8,
    pub pay_id: String,
    pub payee: String,
    pub tax_account: String,
    /// out of the envelope sealed to this account; `None` without one it can open
    pub reference: Option<InvoiceReference>,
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
}

/// What a seller's invoice meant: the net it states, in shielded units, the class it sells under, the reference it gave.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxMeant {
    pub net: String,
    pub class: u8,
    pub reference: InvoiceReference,
}

/// A credit against an invoice. The seller delivers on `paid` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxMatch {
    pub net: bool,
    pub class: bool,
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

/// An invoice as its seller hands it over.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxInvoice {
    pub invoice: TaxInvoice,
    /// the seller's Zether key `Y` and its signature, `0x` hex; both or neither
    pub key: Option<String>,
    pub signature: Option<String>,
}

// CLI-SDK-0002: a log line never holds the hidden amounts, the reference or its salt
crate::text::name_only!(ZetherTaxReceived, ZetherTaxMeant, ZetherTaxInvoiceRequest);

type Words2 = (W, W);

/// One credit's words, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Credit {
    index: Words2,
    taxed: Option<Taxed>,
}

#[derive(Clone, Debug, PartialEq)]
struct Taxed {
    record: [Words2; 3],
    envelopes: Option<([u8; 20], Vec<u8>)>,
    entry: Words,
    ptr: W,
    /// a taxed payment's record is behind its pointer, its memo in `memos`
    memo: Words,
    blob: Option<([u8; 20], Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    last: u64,
    credits: Vec<Credit>,
    number: u64,
}

fn low20(w: &W) -> [u8; 20] {
    let mut a = [0; 20];
    a.copy_from_slice(&w[12..]);
    a
}

/// The credits after `handled` at the read's block: which words are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    ua: &W,
    handled: u64,
) -> Result<Raw, ReadError> {
    let at = &at;
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &slot("psid")?).await?;
    let counters = add(&map_slot(ua, &slot("acct[U].accSeq")?), 4);
    let counters = word(pool, at, token, &counters).await?;
    let last = field(&counters, "acct[U].pendingSeq").map_err(|_| malformed(at, "layout"))?;
    let of = map_slot(ua, &slot("taxedCredits[U][3]")?);
    let mut credits = vec![];
    for seq in (handled.saturating_add(1)..=last).take(CREDITS_MAX as usize) {
        let s = map_slot(&be(seq), &of);
        let entry_ref = word(pool, at, token, &s).await?;
        let index = (s, entry_ref);
        if entry_ref == [0; 32] {
            credits.push(Credit { index, taxed: None });
            continue;
        }
        let r = map_slot(&entry_ref, &slot("taxedEntries[V].envelopes")?);
        let mut record = [([0; 32], [0; 32]); 3];
        for (i, x) in (0..).zip(&mut record) {
            let s = add(&r, i);
            *x = (s, word(pool, at, token, &s).await?);
        }
        let envelopes = pointed(pool, at, &record[0].1).await?;
        let entry = map_slot(&entry_ref, &slot("entries[V]")?);
        let ptr = word(
            pool,
            at,
            token,
            &map_slot(&entry_ref, &slot("entryPtrs[V]")?),
        )
        .await?;
        let memo = map_slot(&entry_ref, &slot("memos[V]")?);
        let taxed = Taxed {
            memo: bytes_at(pool, at, token, memo).await?,
            envelopes: envelopes.map(|c| (low20(&record[0].1), c)),
            record,
            entry: bytes_at(pool, at, token, entry).await?,
            blob: pointed(pool, at, &ptr).await?.map(|c| (low20(&ptr), c)),
            ptr,
        };
        credits.push(Credit {
            index,
            taxed: Some(taxed),
        });
    }
    Ok(Raw {
        rec,
        code,
        psid,
        last,
        credits,
        number: at.number,
    })
}

fn slots(w: &[Words2]) -> Value {
    w.iter()
        .map(|(s, w)| json!({"slot": hex(s), "word": hex(w)}))
        .collect()
}

fn blob((address, code): &([u8; 20], Vec<u8>)) -> Value {
    json!({"address": hex(address), "code": hex(code)})
}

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

/// `i` as the wallet library signs and checks it. `QrMalformed`: fields no request has.
fn request(i: &TaxInvoice, chain_id: u64) -> Result<qr::TaxInvoice, SdkError> {
    let bad = SdkError::QrMalformed;
    let small = |s: &str| u128::try_from(uint(s)?).map_err(|_| SdkError::QrMalformed);
    let amount = i.amount.as_deref().map(small).transpose()?;
    let tax = match (i.tax_rate_ppm, i.tax_amount.as_deref()) {
        (Some(r), None) => qr::InvoiceTax::Rate(r),
        (None, Some(t)) => qr::InvoiceTax::Amount(small(t)?),
        (None, None) => qr::InvoiceTax::Nothing,
        _ => return Err(bad),
    };
    Ok(qr::TaxInvoice {
        chain_uid: w32(&i.chain_uid)?,
        chain_id,
        token: addr20(&i.token.to_ascii_lowercase())?,
        to: w32(&i.to)?,
        amount,
        tax,
        reference: match &i.reference {
            Some(r) => Some((w32(&r.salt)?, w32(&r.pay_no)?)),
            None => None,
        },
        valid_until: i.valid_until,
        payer: i.payer.as_deref().map(w32).transpose()?,
    })
}

async fn credits(sdk: &Sdk, r: &ZetherTaxCreditsRequest) -> Result<ZetherTaxCredits, SdkError> {
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let ua = key.ua();
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let uid = w32(&chain_profile.chain_uid)?;
    let (p, at) = (&pool, (factory, Address::from(token)));
    let read = |b: At| fetch(p, b, at, &ua, r.handled);
    let raw = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, read)
        .await?
        .value;
    // --- nothing is asked of a node past this line ---
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !super::zether_tax_read::TAX_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    if r.handled > raw.last {
        return Err(SdkError::Argument);
    }
    let handled = r.handled + raw.credits.len() as u64;
    let mut words = vec![];
    for (seq, c) in (r.handled + 1..).zip(&raw.credits) {
        let mut v = json!({"family": "evm", "chainId": chain_id, "chainUid": hex(&uid), "token": hex(&token),
            "block": raw.number, "psid": hex(&raw.psid), "ua": hex(&ua), "pendingSeq": seq,
            "indexWords": slots(&[c.index])});
        for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
            if let Some(b) = b {
                set(&mut v, k, json!(b))?;
            }
        }
        if let Some(t) = &c.taxed {
            set(&mut v, "taxWords", slots(&t.record))?;
            set(&mut v, "entryWords", slots(&t.entry))?;
            set(&mut v, "entryPtr", json!(hex(&t.ptr)))?;
            set(&mut v, "memoWords", slots(&t.memo))?;
            if let Some(b) = &t.envelopes {
                set(&mut v, "envelopeBlob", blob(b))?;
            }
            if let Some(b) = &t.blob {
                set(&mut v, "blob", blob(b))?;
            }
        }
        words.push(serde_json::to_vec(&v).map_err(|_| SdkError::Internal)?);
    }
    let after = r.handled;
    sdk.heavy(move || {
        let mut out = ZetherTaxCredits {
            credits: vec![],
            refused: vec![],
            handled,
            complete: handled == raw.last,
        };
        for (seq, c) in (after + 1..).zip(key.read_taxed_credits(after, &words)?) {
            let c = match c {
                Ok(Some(c)) => c,
                Ok(None) => continue,
                // one that does not hold together hides no other
                Err(_) => {
                    out.refused.push(seq);
                    continue;
                }
            };
            let k = &c.credit;
            let reference = match &c.envelope {
                Some((version, _)) => {
                    let kem = seed.wallet.payment_kem_key(ua, FAMILY, *version)?;
                    kem.open_zether_envelope(&c)?
                }
                None => None,
            };
            out.credits.push(ZetherTaxReceived {
                pending_seq: c.pending_seq,
                receiver: match k.receiver {
                    Receiver::Payee => ZetherTaxReceiver::Payee,
                    Receiver::TaxAccount => ZetherTaxReceiver::TaxAccount,
                    Receiver::FeePayee => ZetherTaxReceiver::FeePayee,
                },
                amount: k.amount.to_string(),
                from_ua: hex(&k.from_ua),
                entry_ref: hex(&k.entry_ref),
                tax_class: k.tax_class,
                pay_id: hex(&k.pay_id),
                payee: hex(&k.payee),
                tax_account: hex(&k.tax_account),
                reference: reference.map(|PayRef { salt, pay_no }| InvoiceReference {
                    salt: hex(&salt),
                    pay_no: hex(&pay_no),
                }),
            });
        }
        Ok(out)
    })
    .await
}

impl super::Confidential {
    /// The taxed payments credited to the account since `handled`, at most 64 credits a call, untaxed ones passed over: its own
    /// leg's amount, the parties, the class, `payId`, and the reference out of its envelope. A seller compares one with its
    /// invoice ([`Self::zether_tax_match`]) and records what it handled. `TokenUncatalogued`: no token with tax classes;
    /// `Argument`: `handled` past the account's last credit; the pool's codes.
    pub async fn zether_tax_credits(
        &self,
        r: ZetherTaxCreditsRequest,
    ) -> Result<ZetherTaxCredits, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { credits(&sdk, &r).await }).await
    }

    /// `credit` against what the seller's invoice meant, line by line: the net, the class of the record, the reference its
    /// `payId` commits to. A payment in another class is one the seller does not deliver against, as one of a wrong amount.
    /// `Argument`: a tax account's or a fee payee's credit. Asks nothing.
    pub async fn zether_tax_match(
        &self,
        credit: ZetherTaxReceived,
        meant: ZetherTaxMeant,
    ) -> Result<ZetherTaxMatch, SdkError> {
        if credit.receiver != ZetherTaxReceiver::Payee {
            return Err(SdkError::Argument);
        }
        let id = meta_pay_id_v3(&meta(&meant.reference)?).map_err(|_| SdkError::Argument)?;
        let (net, class) = (
            num(&credit.amount)? == num(&meant.net)?,
            credit.tax_class == meant.class,
        );
        let reference = w32(&credit.pay_id)? == id;
        Ok(ZetherTaxMatch {
            net,
            class,
            reference,
            paid: net && class && reference,
        })
    }

    /// The seller's invoice of its account's UA: the price, the tax as a rate or an amount, a reference under a fresh salt. It
    /// states no class. Signed with the account's Zether key where asked: an invoice without a signature is as good, the
    /// buyer's wallet shows that it is not signed. `QrMalformed`: fields no invoice has.
    pub async fn zether_tax_invoice(
        &self,
        r: ZetherTaxInvoiceRequest,
    ) -> Result<ZetherTaxInvoice, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (_seed, key) = handle(&sdk, &r.seed, r.account)?;
                let (chain_profile, chain_id, _) = evm(&sdk, &r.chain)?;
                let reference = match &r.pay_no {
                    Some(no) => Some(InvoiceReference {
                        salt: hex(&super::zether_tax::salt32()?),
                        pay_no: hex(&w32(no)?),
                    }),
                    None => None,
                };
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
                    signature: InvoiceSignature::Unsigned,
                };
                let q = request(&invoice, chain_id)?;
                q.digest().map_err(|_| SdkError::QrMalformed)?;
                if !r.sign {
                    return Ok(ZetherTaxInvoice {
                        invoice,
                        key: None,
                        signature: None,
                    });
                }
                let sig = key.sign_pay_request(&q, &q)?;
                Ok(ZetherTaxInvoice {
                    invoice: TaxInvoice {
                        signature: InvoiceSignature::Valid,
                        ..invoice
                    },
                    key: Some(hex(&key.y())),
                    signature: Some(hex(&sig)),
                })
            })
            .await
    }

    /// The invoice `i` of `chain` as a buyer takes it: with what its signature says, checked here and never the sender's word.
    /// `QrSignatureInvalid`: a signature that is wrong or not the payee's, with nothing read and nothing built.
    pub async fn zether_tax_invoice_check(
        &self,
        chain: String,
        i: ZetherTaxInvoice,
    ) -> Result<TaxInvoice, SdkError> {
        let (_, chain_id, _) = evm(&self.sdk, &chain)?;
        let q = request(&i.invoice, chain_id)?;
        q.digest().map_err(|_| SdkError::QrMalformed)?;
        let signature = match (&i.key, &i.signature) {
            (None, None) => InvoiceSignature::Unsigned,
            (Some(y), Some(sig)) => {
                let (y, sig) = (unhex(y), unhex(sig));
                let (Ok(y), Ok(sig)) = (y, sig) else {
                    return Err(SdkError::QrSignatureInvalid);
                };
                q.verify(ZETHER_KIND, &y, &sig)
                    .map_err(|_| SdkError::QrSignatureInvalid)?;
                InvoiceSignature::Valid
            }
            _ => return Err(SdkError::QrSignatureInvalid),
        };
        Ok(TaxInvoice {
            signature,
            ..i.invoice
        })
    }
}
