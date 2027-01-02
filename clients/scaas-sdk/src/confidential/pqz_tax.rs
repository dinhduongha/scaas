// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment of a PQZ token (`mtxConfidentialPayWithTax`; taxed-payment spec §6.5): one call reads what the
//! payment is built from ([`super::tax_read`], once per payment), takes the payee, the price and the class from the caller or from
//! a seller's invoice ([`crate::tax::invoice`]), decides from the chain's own limits whether it fits ([`crate::tax::fit`]),
//! proves, and answers a prepared operation whose review shows the net, the tax, the fee and the class. `submit` signs the
//! buyer's `PqzTaxAuth` over exactly the terms shown, then the entry.
//!
//! The order is CLI-SDK-0010's: every request precedes the prove call, and nothing is encrypted under a refusal of this file.
//!
//! The payer's key is of the class the token reads: the registry's, or on a token of the off-chain verifier with its own key that key,
//! under the payer's acceptance ([`super::pqz_key`]). UNAUDITED.
use super::pqz::{read, PqzRead};
use super::pqz_debit::{opening_debit, requested};
use super::pqz_key::{AcceptPqzTokenKeyExposure, HolderKey, Opens, Statement};
use super::pqz_pool::ask;
use super::pqz_second::{self, PqzSecondAuditor, PqzSecondReview};
use super::second_shared::{own, paid, visible_fee};
use super::tax_offer::salt32;
use super::tax_read::{build_read, reference_name, Ask, Record, Slot};
use crate::op::follow;
use crate::op::{
    dec, evm, field, hex, state, unhex, Draft, KeyRef, Op, OpState, Prepared, ReviewField, Source,
};
use crate::tax::invoice::{fields, invoice_payment};
use crate::tax::invoice::{
    CheckedInvoice, InvoiceChoice, InvoiceOffer, InvoicePayment, InvoiceToken, IssuedInvoice,
};
use crate::wallet::{put_envelope, Envelope};
use crate::{Sdk, SdkError};
use alloy::primitives::U256;
use scaas_ua::facade::pqz::{
    bind_mode, envelope_binding, HiddenFee, Mode, PayReference, PqzEnvelope, ProvenSecondTax,
    ProvenTax, SealTo, TaxError, TaxPayment, TaxShown, Verification,
};
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use scaas_ua::pqz3k::Refused;
use scaas_ua::tax::StatedTax;
use serde_json::{json, Map, Value};
use std::sync::Arc;

type W = [u8; 32];
const NAME: &str = "UAPqzPayWithTax";
const ENTRY: &str = "mtxConfidentialPayWithTax";
/// The same with a second auditor (SAU-0031).
const NAME_SECOND: &str = "UAPqzPayWithTaxSecondAuditor";
/// Above the bytes of any payment's calldata: a proof of at most 98,304 beside its ciphertexts and envelopes.
pub(super) const CALLDATA: usize = 160 * 1024;
/// The longest id a caller gives a payment.
pub(super) const PAYMENT_MAX: usize = 128;

/// What is paid.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
// one is made for a call and read once; the bindings take no `Box`
#[allow(clippy::large_enum_variant)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzTaxPay {
    /// the caller's own amounts, in shielded units (decimal), in tax class `class`
    Amounts {
        payee: String,
        net: String,
        tax: String,
        class: u8,
    },
    /// a seller's invoice and what the buyer chose of it
    Invoice {
        invoice: IssuedInvoice,
        choice: InvoiceChoice,
    },
}

/// A relayer's fee paid inside the payment, its amount hidden from everyone but the relayer (and the auditor): decimal shielded
/// units. An amount of 0 is no fee, and the payment carries none.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzHiddenFee {
    pub payee: String,
    pub amount: String,
}

/// Whether the payment carries its reference (`payNo` with its salt) sealed, and to whom.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzTaxSeal {
    /// not carried: the buyer hands `payNo` and the salt to the seller
    #[default]
    HandedOver,
    /// in an envelope to the payee
    Payee,
    /// in an envelope to the payee and one to its tax account
    PayeeAndTaxAccount,
}

/// The payment's reference. Its commitment goes on chain with a fresh salt; the salt and the number are in the review as
/// `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxReference {
    /// `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
    pub pay_no: Option<String>,
    pub seal: PqzTaxSeal,
    /// no reference at all, which the chain shows as such
    pub without: bool,
}

/// A taxed confidential payment from the holder's account (the UA key `signer`, PQZ key version `key_version`).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxPayment {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub key_version: u64,
    /// the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
    pub payment: String,
    pub pay: PqzTaxPay,
    pub hidden_fee: Option<PqzHiddenFee>,
    /// give the auditor its copy where the token leaves it to the payer
    pub audited: bool,
    pub reference: PqzTaxReference,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// other sellers to ask about in the same read: it may reduce what the node learns and guarantees nothing (an envelope's own
    /// read names its reader); no answer about them is kept
    pub read_with: Vec<String>,
    /// read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs.
    /// `TAX_READ_UNVERIFIED` where the chain profile lists fewer than three
    pub read_agreed: bool,
    /// the operations [`PqzTaxReview::paid`] named, once the person saw that this reference, or this payment, is already paid and
    /// goes on
    pub paid_confirmed: Vec<String>,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
    /// a second auditor for this payment, named by the payer alone (SAU-0070): [`PqzTaxReview::second`] is what it will do, and the
    /// payment takes its word. It names no reference of its own: the payment's is the one
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<PqzSecondAuditor>,
}

// CLI-SDK-0002: a log line never holds the hidden amounts, the reference or its salt
crate::text::name_only!(PqzTaxPay, PqzHiddenFee, PqzTaxReference, PqzTaxPayment);

/// What a taxed payment comes to before anything of it is proven.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxReview {
    /// its figures against the chain's limits: `None` where it fits, or where the chain has no measured gas of its form
    pub fit: Option<crate::tax::fit::TaxFit>,
    /// what to be wary of: `warning.live`, the operations of this payment that may still land, each with its deadline (unix
    /// seconds) and nothing built of it before; `warning.record`, what an operation of it was built from was lost;
    /// `warning.paid`, what was handed back of `paid`
    pub warnings: Vec<ReviewField>,
    /// the operations by which this payment, or another under its reference, was paid or may be, where one of them was not handed
    /// back in `paid_confirmed`: the prepare is `PayIdPaid` until all are, and `fit` says nothing yet. Beside a landed one, each
    /// operation of this payment whose own nonce another call spent is here too. What was pruned of a payment is here by the
    /// payment's own name
    pub paid: Vec<String>,
    /// of a payment with a second auditor: everything it will do, for the person to confirm; `None` beside `fit` or `paid`
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second: Option<PqzSecondReview>,
}

/// The payee, the amounts and the class of a payment, in shielded units.
pub(super) struct Pay {
    pub payee: W,
    pub net: u64,
    pub tax: u64,
    pub stated: StatedTax,
    pub class: u8,
    pub invoice: Option<InvoicePayment>,
}

impl From<TaxError> for SdkError {
    fn from(e: TaxError) -> Self {
        match e {
            TaxError::Tax(t) => t.into(),
            TaxError::Sender(Refused::Wallet(e)) => e.into(),
            TaxError::Sender(Refused::MsigRecipient) => SdkError::PqzOpeningUnsupported,
            TaxError::Sender(_) => SdkError::Argument,
        }
    }
}

pub(super) fn w32(s: &str) -> Result<W, SdkError> {
    unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

pub(super) fn num(s: &str) -> Result<u64, SdkError> {
    s.parse().map_err(|_| SdkError::Argument)
}

/// `PayIdPaid`, naming all of `paid`, unless the person was shown each of them.
pub(super) fn told_of(paid: &[String], shown: &[String]) -> Result<(), SdkError> {
    match paid.iter().all(|op| shown.contains(op)) {
        true => Ok(()),
        false => Err(SdkError::PayIdPaid(paid.to_vec())),
    }
}

/// The token's refusals that name a value of the build read as no longer the token's, or may stand for one: an auditor or its key
/// replaced since is refused by name, another party's key as a statement the buyer did not sign, and so is a debit that landed in
/// between.
const CHANGED: [&str; 18] = [
    "AuthRejected()",
    "TaxAccountMismatch(bytes32,bytes32)",
    "TaxTermsMismatch()",
    "FeeFloorMismatch()",
    "ConfTaxClassRetired(uint8)",
    "ConfTaxClassUnknown(uint8)",
    // the last live class retired
    "ConfTaxNotConfigured()",
    // a reorganisation removed a key the read saw
    "AccountNotRegistered(bytes32)",
    "PayEnvelopeNoKey(bytes32,uint64)",
    // a party's new key is another party's
    "KeyReused(bytes32)",
    "StaleKeyVersion(bytes32,uint64,uint64)",
    "AuditorForbidden()",
    "AuditorRequired()",
    "AuditorNotListed(bytes32)",
    "AuditorKeyMoved(bytes32,uint64,uint64)",
    "SecondAuditorKeyMissing(bytes32)",
    "SecondAuditorKeyMoved(bytes32,uint64,uint64)",
    "SecondAuditorAsParty(bytes32)",
];

/// Whether `row`'s last refusal names a changed value, as the endpoint or the gateway decoded it or by its selector.
pub(super) fn changed(row: &state::Row) -> bool {
    let Some(why) = row.refusal.as_deref() else {
        return false;
    };
    CHANGED.iter().any(|e| crate::op::row::names(why, e))
}

impl super::Confidential {
    /// The invoice `invoice` of `chain` as `buyer` takes it, checked here and never the sender's word: its chain, what its signature
    /// says, its fields, its expiry, its payer. Asks nothing. `QrSignatureInvalid`: a signature that is wrong or not the
    /// payee's; `QrTokenNotAllowed`: another chain's; `QrMalformed`, `QrExpired`, `QrPayerMismatch`.
    pub async fn pqz_tax_invoice_check(
        &self,
        chain: String,
        buyer: String,
        invoice: IssuedInvoice,
    ) -> Result<CheckedInvoice, SdkError> {
        super::tax_offer::check(&self.sdk, &chain, &buyer, &invoice)
    }

    /// What a seller's invoice offers a buyer on its token now: the classes it can be paid in, whether an untaxed payment is a
    /// choice, the price and whether it may be edited. Nothing is chosen. It reads the token's terms, and tells a node
    /// that this address did: ask for it when the person goes on to pay, after [`Self::pqz_tax_invoice_check`] and the token
    /// were shown, since a payee who names a token in one invoice alone learns from that read that the invoice was
    /// opened and its signature good. The check's refusals, nothing read; `TokenUncatalogued`: no token with tax classes; the pool's codes.
    pub async fn pqz_invoice_offer(
        &self,
        chain: String,
        buyer: String,
        invoice: IssuedInvoice,
    ) -> Result<InvoiceOffer, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let kinds = &super::pqz_received::TAX_KINDS;
                super::tax_offer::offer(&sdk, &chain, buyer, &invoice, kinds).await
            })
            .await
    }

    /// Prepares the taxed payment `r` from the record its review ([`Self::pqz_tax_fit`]) read and kept; writes nothing.
    /// `TaxReadUnconfirmed`: no such record, or its review asked something else of the read: review it again; a refusal of the
    /// token named, or may stand for, a value that is no longer the record's, a new read waits for the person, or the record lacks
    /// what this call asks (the relayer's account, an envelope's key, the agreement of three nodes):
    /// [`Self::pqz_tax_reread`] first.
    /// `TX_EXCEEDS_CHAIN_LIMIT` before the proof ([`Self::pqz_tax_fit`] has the figures). `PayIdPaid`, `InvoiceUnsigned` until
    /// the caller says the person confirmed. `LaneCommitted`: an operation of the payment may still land, whoever refused it and
    /// whatever the person confirmed; it is waited for until its deadline, or its nonce is cancelled and the
    /// payment is then made under a new id. An expiry frees nothing until a review writes it. `PaymentNonceSpent`: the
    /// nonce of one is spent and it was not seen to land, which no confirmation opens. The names of the tax rule, of the invoice
    /// and of the read (`TAX_…`, `PAY_…`, `Qr…`); [`Self::prepare_pqz_transfer`]'s codes of the holder's side;
    /// On a token of the off-chain verifier with its own key,
    /// `TokenKeyExposureNotAccepted` without the payer's acceptance; its verdict is asked once it is submitted, by its own statement.
    pub async fn prepare_pqz_tax_payment(
        &self,
        r: PqzTaxPayment,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { prepare(&sdk, r).await }).await
    }

    /// The review of a taxed payment before its proof: its figures against the chain's limits, and what of it may still land with
    /// its last moment. The first call of a payment reads what it is built from and keeps it, every later one takes that record.
    /// Proves nothing. [`Self::prepare_pqz_tax_payment`]'s refusals but `LaneCommitted`, and `PayIdPaid`, which it answers with
    /// [`PqzTaxReview::paid`]; one carries no warning, so where this answers
    /// `TaxReadUnconfirmed` an operation of the payment may still land, which the review after that read says.
    pub async fn pqz_tax_fit(&self, r: PqzTaxPayment) -> Result<PqzTaxReview, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let mut warnings = vec![];
                let ready = before_proof(&sdk, &r, true, &mut warnings).await;
                let (fit, paid, second) = match ready {
                    Ok(p) => (None, vec![], p.second.map(|s| s.1)),
                    Err(SdkError::TxExceedsChainLimit(f)) => (Some(*f), vec![], None),
                    Err(SdkError::PayIdPaid(ops)) => (None, ops, None),
                    Err(e) => return Err(e),
                };
                Ok(PqzTaxReview {
                    fit,
                    warnings,
                    paid,
                    second,
                })
            })
            .await
    }
}

/// Everything of a payment that is decided before its proof.
struct Ready {
    record: Record,
    /// the record's place under the payment's name, and the payment's operations as this build saw them
    slot: Slot,
    past: state::Past,
    /// the other payments of its reference, each of them handed back
    told: state::Told,
    pay: Pay,
    reference: PayReference,
    /// `(salt, payNo)`
    meta: Option<(W, W)>,
    ua: W,
    opens: Opens,
    key: HolderKey,
    /// on a token of the off-chain verifier: when the request of its verdict leaves
    commitment: Option<ask::Commitment>,
    words: super::pqz::PqzRead,
    reads: crate::op::Reads,
    batch: U256,
    /// the payment's second auditor with what was shown of it
    second: Option<(W, PqzSecondReview)>,
}

/// What the buyer pays, from the caller or from the invoice against the record's own classes.
pub(super) fn amounts(
    pay: &PqzTaxPay,
    token: &str,
    record: &Record,
    buyer: &W,
    uid: &str,
    now: u64,
) -> Result<Pay, SdkError> {
    match pay {
        PqzTaxPay::Amounts {
            payee,
            net,
            tax,
            class,
        } => Ok(Pay {
            payee: w32(payee)?,
            net: num(net)?,
            tax: num(tax)?,
            stated: StatedTax::Nothing,
            class: *class,
            invoice: None,
        }),
        PqzTaxPay::Invoice {
            invoice: issued,
            choice,
        } => {
            let invoice = &issued.invoice;
            let token = InvoiceToken {
                chain_uid: uid.into(),
                token: token.to_owned(),
                buyer: hex(buyer),
                classes: record.read.classes.clone(),
                shield_scale: record.read.shield_scale.clone(),
            };
            let p = invoice_payment(&issued.taken(), &token, choice, now)?;
            Ok(Pay {
                payee: w32(&p.payee)?,
                net: p.net,
                tax: p.tax,
                stated: match (invoice.tax_rate_ppm, invoice.tax_amount.is_some()) {
                    (Some(rate), _) => StatedTax::Rate(rate),
                    (None, true) => StatedTax::Amount {
                        net: p.net,
                        tax: p.tax,
                    },
                    (None, false) => StatedTax::Nothing,
                },
                // an untaxed payment is a confidential transfer, not this entry
                class: p.class.ok_or(SdkError::Argument)?,
                invoice: Some(p),
            })
        }
    }
}

/// Whom `pay` pays.
pub(super) fn payee_of(pay: &PqzTaxPay, now: u64) -> Result<W, SdkError> {
    w32(match pay {
        PqzTaxPay::Amounts { payee, .. } => payee,
        PqzTaxPay::Invoice { invoice, .. } => {
            // an invoice that builds nothing asks nothing of a node
            fields(&invoice.invoice, now)?;
            &invoice.invoice.to
        }
    })
}

/// The hidden fee's leg; none for a fee of 0.
pub(super) fn fee_leg(f: &Option<PqzHiddenFee>) -> Result<Option<HiddenFee>, SdkError> {
    let Some(f) = f else {
        return Ok(None);
    };
    let leg = HiddenFee {
        payee: w32(&f.payee)?,
        amount: num(&f.amount)?.into(),
    };
    Ok((leg.amount != 0).then_some(leg))
}

/// What the build read of a payment asks; `read`: the other sellers asked about, and whether by agreement.
pub(super) fn asked(
    payee: W,
    fee: Option<HiddenFee>,
    reference: &PqzTaxReference,
    (with, majority): (&[String], bool),
) -> Result<Ask, SdkError> {
    let sealed = !reference.without;
    Ok(Ask {
        payee,
        fee_payee: fee.map(|f| f.payee),
        envelopes: [
            sealed && reference.seal != PqzTaxSeal::HandedOver,
            sealed && reference.seal == PqzTaxSeal::PayeeAndTaxAccount,
        ],
        also: with.iter().map(|u| w32(u)).collect::<Result<_, _>>()?,
        majority,
        ..Ask::default()
    })
}

/// `(salt, payNo)` of the payment's reference: the invoice's, else the person's number under a fresh salt; none: without one.
pub(super) fn meta_of(pay: &PqzTaxPay, r: &PqzTaxReference) -> Result<Option<(W, W)>, SdkError> {
    Ok(match (pay, r.without) {
        (PqzTaxPay::Invoice { invoice, .. }, _) if invoice.invoice.reference.is_some() => {
            let i = invoice.invoice.reference.as_ref();
            let i = i.ok_or(SdkError::Internal)?;
            Some((w32(&i.salt)?, w32(&i.pay_no)?))
        }
        (_, true) => None,
        _ => {
            let no = r.pay_no.as_deref().map(w32).transpose()?;
            Some((salt32()?, no.unwrap_or_default()))
        }
    })
}

/// The payment's `payId` with its reference as the builder takes it.
pub(super) fn referenced(
    meta: Option<(W, W)>,
    seal: PqzTaxSeal,
    opening: bool,
) -> Result<(W, PayReference), SdkError> {
    let Some((salt, pay_no)) = meta else {
        return Ok(([0; 32], PayReference::None));
    };
    let meta = PayMeta {
        salt,
        pay_no,
        save: false,
        schema: 0,
        body: vec![],
    };
    let pay_id = meta_pay_id_v3(&meta).map_err(|_| SdkError::Argument)?;
    let to = match seal {
        PqzTaxSeal::HandedOver => return Ok((pay_id, PayReference::HandedOver { pay_id })),
        // an opening token has one form of it, which every reader of the payment opens
        _ if opening => SealTo::PaymentGroup,
        PqzTaxSeal::Payee => SealTo::Payee,
        PqzTaxSeal::PayeeAndTaxAccount => SealTo::PayeeAndTaxAccount,
    };
    Ok((pay_id, PayReference::Sealed { meta, to }))
}

/// What was sent of a payment, as the chain has it now.
pub(super) struct Sent {
    /// every row of the store but a hidden set's
    pub rows: Vec<state::Row>,
    /// as the store has it, and with what the look added
    pub past: state::Past,
    pub all: state::Past,
    pub stubs: state::References,
    /// the operations by which it was paid or may have been; empty: none landed
    pub paid: Vec<String>,
}

impl Sent {
    /// Whether an attempt of the payment `name` from a balance may still land: whatever the pool pays for it could be paid twice
    /// (OPL-0010, 2b).
    pub(super) fn balance_open(&self, name: &str) -> bool {
        let mut own = self.rows.iter().filter(|x| x.pays(name));
        own.any(|x| x.pqz_pool.is_none() && x.may_land())
    }

    /// The attempts of the payment `name` from a balance that landed, or whose nonce is spent and no landing of them was seen.
    pub(super) fn balance_paid(&self, name: &str) -> Vec<&str> {
        let own = self.rows.iter().filter(|x| x.pays(name));
        let over = |x: &&state::Row| {
            x.pqz_pool.is_none() && matches!(x.state.as_str(), "landed" | "consumed")
        };
        own.filter(over).map(|x| x.op.as_str()).collect()
    }
}

/// The payment `name`'s operations looked at; `write`: noted on the rows, which a review alone does (OPL-0010, 3).
pub(super) async fn sent(sdk: &Arc<Sdk>, name: &str, write: bool) -> Result<Sent, SdkError> {
    let (rows, ..) = state::rows_and_past(sdk, name, None).await?;
    // a prepare writes nothing: what is over now frees nothing before a review wrote it down (OPL-0010, 3)
    let own = rows.iter().filter(|x| x.pays(name));
    let looks = follow::attempts(sdk, own, write).await?;
    // OPL-0010, 2: what was sent of the payment decides, as the chain has it now and before anything is asked about the payee
    let (mut rows, past, stubs) = state::rows_and_past(sdk, name, None).await?;
    // a hidden set's payment is shown in that set alone (ZAP-0078)
    rows.retain(|x| x.hidden.is_none());
    let all = past.with(looks.iter().map(|(x, now, _)| (*x, now))).0;
    let mut paid: Vec<String> = vec![];
    if all.landed() {
        let seen = |x: &state::Row| looks.iter().find(|(y, ..)| y.op == x.op).map(|l| &l.1);
        let own = || rows.iter().filter(|x| x.pays(name));
        let landed = |x: &&state::Row| {
            x.state == "landed" || matches!(seen(x), Some(OpState::Landed { .. }))
        };
        let landed: Vec<_> = own().filter(landed).collect();
        paid.extend(landed.iter().map(|x| x.op.clone()));
        if all.pruned() || paid.is_empty() {
            paid.push(name.to_owned());
        }
        // a nonce spent that is no landed one's: nobody can say that this one was not paid too. A note another attempt spent is no
        // such nonce: this one paid nothing (OPL-0010, 2c)
        let spent = |x: &&state::Row| {
            let over = x.state == "consumed" || matches!(seen(x), Some(OpState::Consumed { .. }));
            over && !x.spends_note() && !landed.iter().any(|l| l.same_nonce(x))
        };
        paid.extend(own().filter(spent).map(|x| x.op.clone()));
    }
    Ok(Sent {
        rows,
        past,
        all,
        stubs,
        paid,
    })
}

/// The payment's record that serves a build asking `ask`, read and kept here where none is and the call is a review (`fresh`).
/// `refused`: whether a refusal named a changed value of one of these builds, by their salts. `TaxReadUnconfirmed`: it does not serve.
pub(super) async fn kept_read(
    sdk: &Sdk,
    (chain, token): (&str, &str),
    ask: &Ask,
    (slot, held): (&mut Slot, Option<Record>),
    fresh: bool,
    refused: impl Fn(&[String]) -> bool,
) -> Result<Record, SdkError> {
    let Some(mut k) = held else {
        if !fresh {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        let read = build_read(sdk, chain, token, ask).await?;
        let k = Record::new(read, ask.clone());
        slot.keep(sdk, &k).await?;
        return Ok(k);
    };
    if k.ask != *ask {
        if !fresh {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        // what a whole reread asks: this call's, never an earlier one's
        k.ask = ask.clone();
        slot.keep(sdk, &k).await?;
    }
    let since = k.salts.get(k.answered..).unwrap_or_default();
    if k.proposed.is_some() || refused(since) || !k.read.holds(ask) {
        return Err(SdkError::TaxReadUnconfirmed);
    }
    Ok(k)
}

/// `fresh`: for a review, which may read about the payee and keeps what it read. `warnings`: what the person must know of the
/// payment.
async fn before_proof(
    sdk: &Arc<Sdk>,
    r: &PqzTaxPayment,
    fresh: bool,
    warnings: &mut Vec<ReviewField>,
) -> Result<Ready, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    crate::op::kind_enabled(&chain_profile, "pqz")?;
    if r.payment.is_empty() || r.payment.len() > PAYMENT_MAX {
        return Err(SdkError::Argument);
    }
    // an invoice's signature is checked here, before anything is read (PTX-0015)
    if let PqzTaxPay::Invoice { invoice, .. } = &r.pay {
        invoice.checked(chain_id)?;
    }
    let on = (r.chain.as_str(), r.token.as_str());
    let accept = r.accept_token_key_exposure.as_ref();
    // a locked wallet asks nothing of a node
    super::pqz::holder_ua(sdk, &r.signer)?;
    let space = super::pqz::key_space_served(sdk, on, r.read_agreed).await?;
    let opens = Opens::over(space, accept)?;
    let named = match &r.second_auditor {
        // the payment's own reference is the one it has
        Some(s) if s.pay_id.is_some() => return Err(SdkError::Argument),
        Some(s) => Some(s.named(fresh)?),
        None => None,
    };
    if named.is_some() {
        pqz_second::verdict_form(opens.offchain())?;
    }
    let (ua, key) = opens.key(sdk, (&r.signer, r.key_version))?;
    let t = crate::op::addr20(&r.token.to_ascii_lowercase())?;
    let batch = dec(&json!(r.batch))?;
    let payee = payee_of(&r.pay, sdk.now())?;
    let fee = fee_leg(&r.hidden_fee)?;
    let mut ask = asked(payee, fee, &r.reference, (&r.read_with, r.read_agreed))?;
    ask.second = named.as_ref().map(|n| n.ua);
    // the record before the rows: a build sent in between is among the rows, and its write is what the slot is held to
    let (mut slot, held) = Slot::load(sdk, (&key.seed, ua), &r.payment, &payee).await?;
    // one of another token or chain is a lost one, as one that does not open: what was sent there answers below, by its rows
    let held = held.filter(|k| (k.read.chain.as_str(), k.read.token) == (r.chain.as_str(), t));
    let lost = slot.was.is_some() && held.is_none();
    let Sent {
        rows,
        past,
        stubs,
        all,
        mut paid,
    } = sent(sdk, &slot.name, fresh).await?;
    told_of(&paid, &r.paid_confirmed)?;
    // its nonce is spent and no landing of it was seen: nobody can say that it was not paid
    if all.spent() {
        return Err(SdkError::PaymentNonceSpent);
    }
    let live = rows.iter().filter(|x| x.pays(&slot.name) && x.may_land());
    let live: Vec<_> = live
        .map(|x| format!("{} until {}", x.op, x.valid_until))
        .collect();
    let mut warn = |name: &str, v: &str| warnings.push(field(name, v, v, Source::Derived));
    if !live.is_empty() {
        if !fresh {
            return Err(SdkError::LaneCommitted);
        }
        let v = format!("still able to land: {}", live.join(", "));
        warn("warning.live", &v);
    }
    let refused = |since: &[String]| {
        rows.iter().any(|row| {
            [ENTRY, crate::tax::fit::ENTRY_SECOND].contains(&row.entry.as_str())
                && changed(row)
                && row
                    .message
                    .get("args")
                    .and_then(|a| a.get("salt")?.as_str())
                    .is_some_and(|s| since.iter().any(|x| x == s))
        })
    };
    let to = (r.chain.as_str(), r.token.as_str());
    let record = kept_read(sdk, to, &ask, (&mut slot, held), fresh, refused).await?;
    let salt = |x: &state::Row| Some(x.message.pointer("/args/salt")?.as_str()?.to_owned());
    let known = |x: &state::Row| salt(x).is_some_and(|s| record.salts.contains(&s));
    let own = hex(&ua);
    let ours = |x: &state::Row| x.pays(&slot.name) && x.from.eq_ignore_ascii_case(&own);
    if lost || rows.iter().any(|x| ours(x) && !known(x)) {
        let v = "what this payment was built from was lost and is read anew";
        warn("warning.record", v);
    }
    let opening = record.read.class().opening();
    let pay = amounts(
        &r.pay,
        &r.token,
        &record,
        &ua,
        &chain_profile.chain_uid,
        sdk.now(),
    )?;
    let meta = meta_of(&r.pay, &r.reference)?;
    let (pay_id, reference) = referenced(meta, r.reference.seal, opening)?;
    let token = hex(&t);
    let name = reference_name(&key.seed, (&w32(&chain_profile.chain_uid)?, &t), &pay_id)?;
    let at = (r.chain.as_str(), token.as_str());
    let told = state::same_reference(&rows, &stubs, &slot.name, at, &hex(&pay_id), name);
    // one whose rows are pruned by the payment's own name
    paid.extend(told.others.iter().map(|x| x.1.clone()));
    told_of(&paid, &r.paid_confirmed)?;
    if !paid.is_empty() {
        let v = paid.join(", ");
        let v = format!("this payment or its reference is already paid, or is on its way: {v}");
        warn("warning.paid", &v);
    }
    // OPL-0005: what keeps it back, then the holder's own words, the lane's nonce, the chain's time and its limits: the last
    // requests before the proof
    let held = super::hold::debit(sdk, &r.chain, (&t, "pqz"), &ua, Some(batch)).await?;
    let pk = key.own_pk();
    let words = read(sdk, &r.chain, &r.token, ua, r.key_version, &pk, false, None).await?;
    let mut reads = Op::reads(sdk, &r.chain, "pqz", &r.signer, Some((t, &ua, batch, None)))
        .await?
        .held_by(held.over(words.block));
    // a review builds nothing: the payment's own operation on the nonce is what it says, not what refuses it
    if fresh && reads.held().iter().all(|x| x.pays(&slot.name)) {
        reads = reads.opened();
    }
    let mut reads = reads.with_quote(sdk, &r.chain, &r.signer, t).await?;
    let offchain = super::pqz::field(&words.slot0, "pqzVerifyMode") == 1;
    let commitment = match offchain {
        true => Some(ask::commitment(sdk, &r.chain, &r.token, ENTRY).await?),
        false => None,
    };
    if offchain {
        reads = reads.with_check(sdk, &r.chain, &t).await?;
    }
    let audited = match record.read.auditor_mode {
        0 => false,
        2 => r.audited,
        _ => true,
    };
    let form = crate::tax::fit::TaxForm {
        opening,
        offchain,
        hidden_fee: fee.is_some(),
        audited,
        envelopes: ask.envelopes.iter().map(|b| u8::from(*b)).sum(),
        reference: false,
        signer: crate::op::quote::key_kind(sdk, &r.signer, None).await?,
        proof_store: record.read.proof_store,
        // ABS-0008: written for every audited entry of a token created with bit 32, by which alone an epoch moves
        auditor_word: audited && super::pqz::auditor_list(&words.slot0),
        credits: words.credits,
        materialised: words.materialised(),
        memo: super::pqz::field(&words.slot0, "disclosureMode") == 1,
        version: words.first_at_version(),
        public_fee: r.envelope.fee.bytes().any(|b| b != b'0'),
        second: named.is_some(),
    };
    let second = match &named {
        Some(n) => {
            let of = (&pay, fee.as_ref(), meta, audited);
            let mut shown = second_shown(r, &record, (ua, n.ua), of)?;
            shown.push(pqz_second::record_mode(form.memo));
            Some((n.ua, pqz_second::reviewed(n, &shown)?))
        }
        None => None,
    };
    reads.tax_fits(sdk, &chain_profile, &form)?;
    state::room(sdk, state::row_room(CALLDATA)).await?;
    Ok(Ready {
        record,
        slot,
        past,
        told,
        pay,
        reference,
        meta,
        ua,
        opens,
        key,
        commitment,
        words,
        reads,
        batch,
        second,
    })
}

/// Everything a payment with the second auditor `to` will do, its refusals before (SAU-0004, SAU-0040). The reference's salt is not
/// here: a build draws its own.
fn second_shown(
    r: &PqzTaxPayment,
    record: &Record,
    (ua, to): (W, W),
    (pay, fee, meta, audited): (&Pay, Option<&HiddenFee>, Option<(W, W)>, bool),
) -> Result<Vec<ReviewField>, SdkError> {
    let k = &record.read;
    let second = pqz_second::second_of(k, to)?;
    let parties = [ua, k.payee, k.tax_account].into_iter();
    let parties = parties.chain(fee.map(|f| f.payee));
    let parties = parties.chain(audited.then_some(k.auditor));
    second.apart(&parties.collect::<Vec<_>>())?;
    k.registered(&[k.payee, k.tax_account])?;
    k.registered(fee.map(|f| f.payee).as_slice())?;
    let mut out = vec![
        own("payment.chain", r.chain.clone()),
        own("payment.token", hex(&k.token)),
        own("payment.from", hex(&ua)),
        own("payment.batch", r.batch.clone()),
        own("payment.payee", hex(&pay.payee)),
        own("payment.net", pay.net.to_string()),
        own("payment.tax", pay.tax.to_string()),
        own("payment.taxAccount", hex(&k.tax_account)),
        own("payment.taxClass", pay.class.to_string()),
    ];
    if let Some(f) = fee {
        out.push(own("payment.hiddenFee", f.amount.to_string()));
        out.push(own("payment.hiddenFeePayee", hex(&f.payee)));
    }
    let e = &r.envelope;
    if paid(&e.fee) {
        out.push(visible_fee(&e.fee, e.fee_recipient.as_deref()));
    }
    let with = if audited { "include" } else { "omit" };
    out.push(own("auditor", with.into()));
    if let Some((a, v)) = k.auditor_key().filter(|_| audited) {
        out.push(own("auditor.ua", hex(&a)));
        out.push(own("auditor.keyVersion", v.to_string()));
    }
    if let Some((_, no)) = meta {
        out.push(own("reference.payNo", hex(&no)));
    }
    let none = meta.is_none().then_some([0; 32]);
    out.extend(second.told(pqz_second::Form::Taxed, none));
    Ok(out)
}

/// The debit's words of the read `w` on a token without the opening; `bound`: its statement's envelope word.
pub(super) fn plain_debit(
    w: &PqzRead,
    chain_id: u64,
    until: u64,
    fee: u64,
    bound: &W,
) -> Result<Value, SdkError> {
    let mut debit = w.words.clone();
    let o = debit.as_object_mut().ok_or(SdkError::Internal)?;
    o.remove("forOp7");
    o.insert("chainId".into(), json!(chain_id));
    o.insert("registry".into(), json!(hex(&w.registry)));
    o.insert("validUntilBlock".into(), json!(until));
    o.insert("shieldIn".into(), json!(0));
    o.insert("fee".into(), json!(fee));
    o.insert("envelopeBinding".into(), json!(hex(bound)));
    Ok(debit)
}

async fn prepare(sdk: &Arc<Sdk>, r: PqzTaxPayment) -> Result<Arc<Prepared>, SdkError> {
    let mut warnings = vec![];
    let Ready {
        record,
        slot,
        past,
        told,
        pay,
        reference,
        meta,
        ua,
        opens,
        key,
        commitment,
        words,
        reads,
        batch,
        second,
    } = before_proof(sdk, &r, false, &mut warnings).await?;
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    let uid = w32(&chain_profile.chain_uid)?;
    let t = crate::op::addr20(&r.token.to_ascii_lowercase())?;
    let nonce = reads.nonce().ok_or(SdkError::Internal)?;
    let word = |x: U256| x.to_be_bytes::<32>();
    let e = &r.envelope;
    let binding = envelope_binding(
        chain_id,
        &uid,
        &t,
        &PqzEnvelope {
            from: ua,
            batch: word(batch),
            nonce: word(nonce),
            valid_until: word(U256::from(e.valid_until)),
            mode: word(U256::from(e.mode)),
            relayer: super::pqz_debit::addr_word(&e.relayer)?,
            fee: word(dec(&json!(e.fee))?),
            fee_recipient: super::pqz_debit::addr_word(&e.fee_recipient)?,
        },
    );
    let mode = if super::pqz::field(&words.slot0, "disclosureMode") == 1 {
        Mode::Hash
    } else {
        Mode::Bundle
    };
    // the statement's envelope word: the token folds its mode into the binding (`PqzCore._bindMode`)
    let (verification, public_fee) = match commitment {
        Some(_) => {
            let verifier_fee = words.verifier_fee;
            (Verification::Offchain { verifier_fee }, verifier_fee)
        }
        None => (Verification::Precompile, 0),
    };
    let debit = match opening_debit(&words, chain_id, r.valid_until_block, &binding) {
        Some(o) => Value::Object(o),
        None => {
            let bound = bind_mode(&binding, mode, verification);
            plain_debit(&words, chain_id, r.valid_until_block, public_fee, &bound)?
        }
    };
    let debit = serde_json::to_vec(&debit).map_err(|_| SdkError::Internal)?;
    let hidden_fee = match &r.hidden_fee {
        Some(f) => Some(HiddenFee {
            payee: w32(&f.payee)?,
            amount: num(&f.amount)?.into(),
        }),
        None => None,
    };
    let payment = TaxPayment {
        payee: pay.payee,
        net: pay.net.into(),
        tax: pay.tax.into(),
        stated: pay.stated,
        class: Some(pay.class),
        hidden_fee,
        audited: r.audited,
        reference,
    };
    let kept = record.read.clone();
    let reads = reads.hash_carry(super::pqz::hash_carry(&words.slot0));
    // off the async workers; the seed stays open meanwhile
    let with = second.as_ref().map(|s| s.0);
    let proven = sdk
        .heavy(move || match with {
            None => {
                let of = (&words.slot0, &words.psid);
                let p = kept.with(|b| key.prove_tax_payment(of, &debit, b, &payment, mode))?;
                Ok(Proven::Taxed(Box::new(p?)))
            }
            Some(c) => {
                let of = (&payment, &c);
                let p = kept.with(|b| key.prove_tax_payment_second_auditor(&debit, b, of, mode))?;
                Ok(Proven::Second(Box::new(p?)))
            }
        })
        .await?;
    warnings.extend(second.into_iter().flat_map(|s| {
        let of = |f: &ReviewField| f.name.starts_with("secondAuditor.");
        s.1.fields.into_iter().filter(of)
    }));
    warnings.extend(opens.shown());
    let verdict = match commitment {
        Some(c) => {
            let shown = proven.shown();
            let words = [
                ("auditorUA", json!(hex(&shown.auditor))),
                (
                    "auditorKeyVersion",
                    json!(shown.auditor_key_version.to_string()),
                ),
                ("auditorCheck", json!(0)),
            ];
            let rest = words.map(|(k, v)| (k.to_owned(), v)).into_iter().collect();
            let Value::Object(args) = proven.named_args()?.0 else {
                return Err(SdkError::Internal);
            };
            let of = (r.chain.as_str(), r.token.as_str());
            let made = (proven.stmt(), hex(proven.proof()));
            let made = (made.0, made.1.as_str());
            Some(requested(
                c,
                of,
                (ENTRY, &binding, args, rest),
                made,
                &ua,
                &mut warnings,
            )?)
        }
        None => None,
    };
    let p = build(
        sdk,
        r,
        (record, slot, past, told),
        (pay, warnings),
        meta,
        proven,
        nonce,
        reads,
        (verdict, public_fee),
    )?;
    opens.mark(&p);
    Ok(p)
}

/// A proven payment, with a second auditor or without one.
enum Proven {
    Taxed(Box<ProvenTax>),
    Second(Box<ProvenSecondTax>),
}

impl Proven {
    fn shown(&self) -> &TaxShown {
        match self {
            Proven::Taxed(p) => p.shown(),
            Proven::Second(p) => &p.shown().tax,
        }
    }
    fn stmt(&self) -> &[u8] {
        match self {
            Proven::Taxed(p) => p.stmt(),
            Proven::Second(p) => p.stmt(),
        }
    }
    fn proof(&self) -> &[u8] {
        match self {
            Proven::Taxed(p) => p.proof(),
            Proven::Second(p) => p.proof(),
        }
    }
    /// The entry's arguments and, with a second auditor, its own.
    fn named_args(&self) -> Result<(Value, Option<Value>), SdkError> {
        Ok(match self {
            Proven::Taxed(p) => (p.args()?, None),
            Proven::Second(p) => {
                let (args, second) = p.args()?;
                (args, Some(second))
            }
        })
    }
    fn typed_data(&self) -> Result<scaas_ua::wallet::TypedData, SdkError> {
        Ok(match self {
            Proven::Taxed(p) => p.typed_data()?,
            Proven::Second(p) => p.typed_data()?,
        })
    }
}

/// The prepared operation of a proven payment: its named arguments, the buyer's statement with the terms it is checked against,
/// and the review.
#[allow(clippy::too_many_arguments)]
fn build(
    sdk: &Arc<Sdk>,
    r: PqzTaxPayment,
    (mut record, slot, seen, told): (Record, Slot, state::Past, state::Told),
    (pay, warnings): (Pay, Vec<ReviewField>),
    meta: Option<(W, W)>,
    proven: Proven,
    nonce: U256,
    reads: crate::op::Reads,
    (verdict, public_fee): (Option<Value>, u64),
) -> Result<Arc<Prepared>, SdkError> {
    let shown = proven.shown();
    let (args, second) = proven.named_args()?;
    let (name, statement) = match second {
        Some(_) => (NAME_SECOND, "PqzTaxSecondAuditorAuth"),
        None => (NAME, "PqzTaxAuth"),
    };
    let salt = args
        .get("salt")
        .and_then(Value::as_str)
        .ok_or(SdkError::Internal)?
        .to_string();
    let mut message = Map::new();
    message.insert("from".into(), json!(hex(&shown.from)));
    message.insert("args".into(), args);
    match second {
        // the auditor's three words among the second one's
        Some(s) => {
            message.insert("second".into(), s);
        }
        // CTR-GOV-0037: the auditor of the copy, its key's version and no check of an assignment asked, as the builder signs them
        None => {
            message.insert("auditorUA".into(), json!(hex(&shown.auditor)));
            let v = shown.auditor_key_version.to_string();
            message.insert("auditorKeyVersion".into(), json!(v));
            message.insert("auditorCheck".into(), json!(0));
        }
    }
    message.insert("proof".into(), json!(hex(proven.proof())));
    message.insert("accHint".into(), json!("0x"));
    put_envelope(&mut message, &r.batch, &r.envelope);
    message.insert("nonce".into(), json!(nonce.to_string()));
    let w = shown.class.words;
    let class = record.read.classes.iter().find(|c| c.id == shown.class.id);
    let tax_mode = class.and_then(|c| c.mode).ok_or(SdkError::Internal)?;
    let mut review = vec![
        own("payment.payee", hex(&shown.payee)),
        own("payment.net", shown.net.to_string()),
        own("payment.tax", shown.tax.to_string()),
        own("payment.taxAccount", hex(&shown.tax_account)),
        own("payment.taxClass", shown.class.id.to_string()),
        own("payment.taxMode", tax_mode.to_string()),
        own("payment.taxRateLo", w.rate_lo.to_string()),
        own("payment.taxFloor", w.floor.to_string()),
        own("payment.taxRateHi", w.rate_hi.to_string()),
        own("payment.taxCap", w.cap.to_string()),
        own("payment.hiddenFee", shown.hidden_fee.to_string()),
        own("payment.hiddenFeePayee", hex(&shown.fee_payee)),
        own("payment.auditor", hex(&shown.auditor)),
        own(
            "payment.auditorKeyVersion",
            shown.auditor_key_version.to_string(),
        ),
    ];
    for ua in &shown.pay_no_readers {
        review.push(own("payment.payNoReader", hex(ua)));
    }
    if let Some(i) = &pay.invoice {
        let signed = if i.signed { "signed" } else { "NOT SIGNED" };
        review.push(field("invoice", signed, signed, Source::Request));
    }
    if let Some((salt, no)) = meta {
        review.push(own("reference.payNo", hex(&no)));
        review.push(own("reference.salt", hex(&salt)));
    }
    review.extend(warnings);
    let auth = proven
        .typed_data()?
        .to_value()
        .get("message")
        .cloned()
        .ok_or(SdkError::Internal)?;
    let mut extra = Map::new();
    extra.insert("pqzVerdict".into(), super::pqz_debit::no_verdict());
    if verdict.is_some() {
        // CTR-PQZ-0036: an `OFFCHAIN` debit names its proved fee word for the node
        extra.insert("pqz_fee".into(), json!(public_fee.to_string()));
    }
    let p = Op::build(
        sdk,
        Draft {
            chain: r.chain,
            name,
            kind: "pqz",
            contract: shown.token,
            message: Value::Object(message),
            extra: Value::Object(extra),
            signer: r.signer,
            expect: None,
            review,
            touched: vec![],
            opaque: false,
            ids: false,
            relay_call: None,
            owner: Some((statement, "pqzAuth", auth)),
            key_index: U256::ZERO,
            target: None,
        },
        None,
        reads,
        verdict,
    )?;
    // the one route that signs this statement is the builder's own, over exactly the terms shown (PTX-0042)
    let proven = match proven {
        Proven::Taxed(p) => Statement::Taxed(p),
        Proven::Second(p) => Statement::SecondTaxed(p),
    };
    p.t.tax.set(proven).map_err(|_| SdkError::Internal)?;
    record.salts.push(salt);
    let paying = state::Paying {
        read_at: None,
        record: Some(slot.seal(&record)?),
        name: slot.name,
        seen,
        told,
    };
    p.t.paying.set(paying).map_err(|_| SdkError::Internal)?;
    Ok(p)
}
