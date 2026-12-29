// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payee's signature of an invoice for a taxed confidential payment (CLI-QR-0002, the QR spec's §3.2: a `pay-request` on the
//! `amount-hidden` path). Both sides take the request's named fields and rebuild its EIP-712 digest here: no call takes a digest.
//! The other paths of a `pay-request` are not built; its wire form is `clients/scaas-qr`'s. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#[cfg(feature = "zether")]
use super::zether::ZetherKey;
#[cfg(any(feature = "zether", feature = "pqz"))]
use crate::wallet::Error;
use crate::wallet::{to_hex, TypedData};
#[cfg(feature = "pqz")]
use crate::wallet::{ua_sig_checked, Signer};
use serde_json::{json, Value};

type Word = [u8; 32];

/// The tax an invoice states, in the unit of its price.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InvoiceTax {
    /// `tax_rate_ppm`, at most 1,000,000
    Rate(u32),
    /// `tax_amount`, beside a price only
    Amount(u128),
    /// neither field
    Nothing,
}

/// The fields of an `amount-hidden` `pay-request`. An absent field is `None`, never a zero.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxInvoice {
    /// The chain pair of the pinned profile.
    pub chain_uid: Word,
    pub chain_id: u64,
    pub token: [u8; 20],
    /// The payee.
    pub to: Word,
    /// The price before tax, in the token's public base units.
    pub amount: Option<u128>,
    pub tax: InvoiceTax,
    /// `meta`'s `(salt, pay_no)`.
    pub reference: Option<(Word, Word)>,
    pub valid_until: Option<u64>,
    /// The only UA that may pay it.
    pub payer: Option<Word>,
}

/// The variant alone: a stated amount is the hidden one.
impl core::fmt::Debug for InvoiceTax {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            InvoiceTax::Rate(_) => "Rate(..)",
            InvoiceTax::Amount(_) => "Amount(..)",
            InvoiceTax::Nothing => "Nothing",
        })
    }
}

/// The type alone: a log line holds neither the price nor `payNo` and its salt (ZTX-0005).
impl core::fmt::Debug for TaxInvoice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TaxInvoice")
    }
}

/// Why an invoice is refused, by the QR spec's names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceRefusal {
    /// Fields that no request has.
    Malformed,
    /// The signature is not the payee's over these fields.
    SignatureInvalid,
}
impl InvoiceRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Malformed => "QrMalformed",
            Self::SignatureInvalid => "QrSignatureInvalid",
        }
    }
}

/// `(name, type)` of every member of the signed `PaymentRequest`, in order, then of the structs it names.
const TYPES: [(&str, &str); 4] = [
    ("PaymentRequest", "bytes32 chainUid,string token,bytes32 to,string payment,bool hasAmount,uint256 amount,bytes32 salt,bytes32 payNo,bool save,uint16 schema,bytes body,uint256 validUntil,bool hasTaxRate,uint32 taxRatePpm,bool hasTaxAmount,uint256 taxAmount,bytes32 payer,string relayer,PoolRequest pool,string tokenPolicy,TokenAmount[] tokens"),
    ("PoolRequest", "uint8 family,uint64 kemVersion,bytes32 kemPkHash,bytes kemPk,uint32 k,bytes aK,RequestBundle bundle"),
    ("RequestBundle", "uint8 scope,uint64 version,bytes pqzKey,bytes32 pqzKeyHash,bytes openKem,bytes32 openKemHash"),
    ("TokenAmount", "string token,uint256 amount"),
];

impl TaxInvoice {
    /// Whether the fields are a request's own. A zero stands for an absent field in the digest, so none is taken as a value.
    fn formed(&self) -> bool {
        let tax = match self.tax {
            InvoiceTax::Rate(r) => r <= 1_000_000,
            InvoiceTax::Amount(_) => self.amount.is_some(),
            InvoiceTax::Nothing => true,
        };
        let ids = [Some(self.chain_uid), Some(self.to), self.payer];
        tax && !ids.contains(&Some([0; 32]))
            && self.token != [0; 20]
            && self.valid_until != Some(0)
            && self.reference.is_none_or(|(salt, _)| salt != [0; 32])
    }

    /// The digest the payee signs under [`crate::pay_request_purpose_tag`]; what the type has beside these fields is zero.
    pub fn digest(&self) -> Result<Word, InvoiceRefusal> {
        let bad = InvoiceRefusal::Malformed;
        if !self.formed() {
            return Err(bad);
        }
        let types: Value = TYPES
            .iter()
            .map(|(name, fields)| {
                let fields: Value = fields
                    .split(',')
                    .filter_map(|f| f.split_once(' '))
                    .map(|(ty, name)| json!({"name": name, "type": ty}))
                    .collect();
                (name.to_string(), fields)
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        let (rate, tax_amount) = match self.tax {
            InvoiceTax::Rate(r) => (Some(r), None),
            InvoiceTax::Amount(t) => (None, Some(t)),
            InvoiceTax::Nothing => (None, None),
        };
        let n = |x: Option<u128>| x.unwrap_or(0).to_string();
        let word = |w: Option<Word>| to_hex(&w.unwrap_or_default());
        let typed = json!({
            "types": types,
            "primaryType": "PaymentRequest",
            "domain": {"name": "SCaaS payment request", "version": "1", "chainId": self.chain_id.to_string(),
                "salt": to_hex(&self.chain_uid)},
            "message": {
                "chainUid": to_hex(&self.chain_uid), "token": to_hex(&self.token), "to": to_hex(&self.to),
                "payment": "amount-hidden",
                "hasAmount": self.amount.is_some(), "amount": n(self.amount),
                "salt": word(self.reference.map(|r| r.0)), "payNo": word(self.reference.map(|r| r.1)),
                "validUntil": self.valid_until.unwrap_or(0).to_string(),
                "hasTaxRate": rate.is_some(), "taxRatePpm": rate.unwrap_or(0),
                "hasTaxAmount": tax_amount.is_some(), "taxAmount": n(tax_amount),
                "payer": word(self.payer),
            },
        });
        TypedData::from_json(typed.to_string().as_bytes())
            .and_then(|t| t.digest())
            .map_err(|_| bad)
    }

    /// The kind the payee's signature is checked by, found from its key bytes: the signature object names none. A UA commits to its
    /// kind and its key, so at most one kind's UA is `to`, and no signer chooses its rule. `None`: a signer [`Self::verify`] has
    /// no rule for with these bytes alone (a native address, a group, an `msig`, a PQ kind of a build without it), to be
    /// shown as one that is not signed.
    pub fn payee_kind(&self, key_data: &[u8]) -> Option<u16> {
        let checked = |k: u16| match k {
            0x0110..=0x0113 | 0x0120 => false,
            0x0130..=0x0135 => cfg!(feature = "pq"),
            _ => true,
        };
        let kinds = crate::KINDS.iter().filter(|k| !k.native).map(|k| k.kind);
        let its = |k: &u16| crate::derive_ua(*k, key_data, false).is_ok_and(|ua| ua == self.to);
        kinds.filter(|k| checked(*k)).find(its)
    }

    /// The signature `sig` of the payee's own key (`kind`, `key_data`) over these fields.
    pub fn verify(&self, kind: u16, key_data: &[u8], sig: &[u8]) -> Result<(), InvoiceRefusal> {
        let digest = self.digest()?;
        let payee = crate::derive_ua(kind, key_data, false).is_ok_and(|ua| ua == self.to);
        let message = crate::ua_message(kind, &crate::pay_request_purpose_tag(), &digest);
        match message {
            Ok(m) if payee && crate::verify::verify(kind, key_data, &m, sig, false, true) => Ok(()),
            _ => Err(InvoiceRefusal::SignatureInvalid),
        }
    }
}

#[cfg(feature = "pqz")]
impl TaxInvoice {
    /// The signature of this invoice by its payee's single UA key `key`, its every field the one the person was shown (`shown`).
    /// `Argument`, the key not used: a field that differs, a payee that is not `key`'s UA, an `msig` or a native key, fields that no
    /// request has.
    pub fn sign_by_payee(
        &self,
        shown: &TaxInvoice,
        key: &dyn Signer,
    ) -> crate::wallet::Result<Vec<u8>> {
        if self != shown {
            return Err(Error::Argument);
        }
        crate::pqz3k::single_key_of(key, &self.to).map_err(|_| Error::Argument)?;
        let digest = self.digest().map_err(|_| Error::Argument)?;
        let purpose = crate::pay_request_purpose_tag();
        Ok(ua_sig_checked(&purpose, key, None, &digest)?.signature)
    }
}

#[cfg(feature = "zether")]
impl ZetherKey {
    /// This key's signature of its own invoice `request`, whose every field is the one the person was shown (`shown`). `Argument`, the
    /// key not used: a field that differs, a payee that is not this key's UA, fields that no request has.
    pub fn sign_pay_request(
        &self,
        request: &TaxInvoice,
        shown: &TaxInvoice,
    ) -> crate::wallet::Result<Vec<u8>> {
        if request != shown || request.to != self.ua() {
            return Err(Error::Argument);
        }
        let digest = request.digest().map_err(|_| Error::Argument)?;
        let purpose = crate::pay_request_purpose_tag();
        let m =
            zether_prover::schnorr::ua_message::<zether_prover::curve::Bls12381>(&purpose, &digest);
        self.with_key(|k| {
            zether_prover::schnorr::sign(k, &m, &mut rand_core::OsRng)
                .map_err(crate::facade::zether::prover_error)
        })
    }
}
