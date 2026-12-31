// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment from a Zether balance (`mtxConfidentialPayWithTax` on kinds 10 and 11; part 1's §6.5,
//! ZTX-0003 to ZTX-0005, ZTX-0030).
//!
//! Two calls make one: [`super::Confidential::zether_tax_review`] reads what the payment is built from, once per payment
//! ([`super::zether_tax_read`]), takes the payee, the price and the class from the caller or from a seller's invoice, decides
//! whether it fits the chain, and answers everything the person is to see with one word for it. Nothing is encrypted or proven
//! there. [`super::Confidential::prepare_zether_tax_payment`] takes that word: it asks a node nothing about the seller, builds
//! from the kept record only what the word names, and answers a prepared operation as every other Zether debit.
//!
//! The order is CLI-SDK-0010's: every request precedes the prove call. UNAUDITED.
use super::tax_offer::salt32;
use super::zether::{binding, ZetherAuditorChoice, ZetherAuditorOf};
use super::zether_second::{signed_apart, ua as second_ua, visible_fee, Form, SecondAsk};
use super::zether_tax_fit::{bounds, TaxForm};
use super::zether_tax_read::{
    last_account, pay_name, reference_name, refresh, sealed, sealer, Ask, Built, Chosen, Place,
    Record, Slot, ZetherTaxChange,
};
use super::{call, handle, read, set, ZETHER_KIND};
use crate::events::OpState;
use crate::op::follow;
use crate::op::rebuild::{self, attempt, payment_words, reopened};
use crate::op::state::{self, Row};
use crate::op::{dec, evm, field, hex, unhex, Draft, KeyRef, Op, Prepared, ReviewField, Source};
use crate::tax::invoice::{fields, invoice_payment};
use crate::tax::invoice::{InvoiceChoice, InvoicePayment, InvoiceToken, IssuedInvoice};
use crate::vault::OpenSeed;
use crate::wallet::{put_envelope, Envelope};
use crate::{Sdk, SdkError};
use alloy::primitives::U256;
use scaas_ua::facade::tax_read::{HiddenFee, KemCache, PayReference, SealTo, TaxPayment};
use scaas_ua::facade::zether_tax::{ZetherTaxDebit, ZetherTaxError};
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use scaas_ua::tax::{payment_class, FeeLeg, StatedTax, TaxClass, TaxRefusal, TaxedAmounts};
use serde_json::{json, Map, Value};
use std::sync::Arc;

type W = [u8; 32];
const NAME: &str = "UAZetherPayWithTax";
const ENTRY: &str = "mtxConfidentialPayWithTax";
/// The same with a second auditor (SAU-0031).
const NAME_SECOND: &str = "UAZetherPayWithTaxSecondAuditor";
const ENTRY_SECOND: &str = "mtxConfidentialPayWithTaxSecondAuditor";
/// The longest id a caller gives a payment.
pub(super) const PAYMENT_MAX: usize = 128;
/// The bytes of the relayed entry's calldata beside the proof, the memo and the envelopes, unsigned.
const CALLDATA: usize = 4 + 32 * 102;

/// What is paid.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
// one is made for a call and read once; the bindings take no `Box`
#[allow(clippy::large_enum_variant)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherTaxPay {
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
pub struct ZetherHiddenFee {
    pub payee: String,
    pub amount: String,
}

/// Whether the payment carries its reference (`payNo` with its salt) sealed, and to whom.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherTaxSeal {
    /// not carried: the buyer hands `payNo` and the salt to the seller
    #[default]
    HandedOver,
    /// in an envelope to the payee
    Payee,
    /// in an envelope to the payee and one to its tax account
    PayeeAndTaxAccount,
}

/// The payment's reference. Its commitment goes on chain with a fresh salt, one for every try of the payment; the salt and the
/// number are in the review as `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxReference {
    /// `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
    pub pay_no: Option<String>,
    pub seal: ZetherTaxSeal,
    /// no reference at all, which the chain shows as such
    pub without: bool,
}

/// A taxed confidential payment from the holder's Zether account (`seed`, `account`).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxPayment {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub batch: String,
    /// the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
    pub payment: String,
    pub pay: ZetherTaxPay,
    pub hidden_fee: Option<ZetherHiddenFee>,
    /// the hidden-fee accounts of other relayers a retry may turn to: read and kept with the payment's own
    pub relayers: Vec<String>,
    /// give the auditor its copy where the token leaves it to the payer (`None`: the token's default)
    pub auditor: Option<ZetherAuditorChoice>,
    /// whose auditor the payment names (`None`: the sender's); the recipient's side is the payee's alone
    pub auditor_of: Option<ZetherAuditorOf>,
    /// 0 none, 1 the auditor is the sender's, 2 the payee's
    pub auditor_check: u8,
    pub reference: ZetherTaxReference,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// other accounts to ask about in the same read, each what the payee is asked, in one order: that read does not show which of
    /// them is paid; nothing of them is kept
    pub read_with: Vec<String>,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
    /// the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never
    /// proposes one). The review says who it is and what it learns, and its word covers that
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

// CLI-SDK-0002: a log line never holds the hidden amounts, the reference or its salt, nor the word of a review, a hash without a salt
// from which the amounts can be guessed
crate::text::name_only!(
    ZetherTaxPay,
    ZetherHiddenFee,
    ZetherTaxReference,
    ZetherTaxPayment,
    ZetherTaxReview
);

/// What a taxed payment will do, for the person to see before anything is proven.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxReview {
    /// the amounts, the class with its bounds, the accounts, the auditor, who reads the reference, what to be wary of
    /// (`warning.…`)
    pub fields: Vec<ReviewField>,
    /// what a new read replaced since the person last confirmed this payment
    pub changes: Vec<ZetherTaxChange>,
    /// what [`super::Confidential::prepare_zether_tax_payment`] takes once the person has seen all of it
    pub confirm: String,
}

/// The payee, the amounts and the class of a payment, in shielded units.
pub(super) struct Pay {
    pub payee: W,
    pub net: u64,
    pub tax: u64,
    stated: StatedTax,
    pub class: TaxClass,
    invoice: Option<InvoicePayment>,
}

impl From<ZetherTaxError> for SdkError {
    fn from(e: ZetherTaxError) -> Self {
        match e {
            ZetherTaxError::Tax(t) => t.into(),
            ZetherTaxError::Wallet(e) => e.into(),
            ZetherTaxError::Input(_) => SdkError::Argument,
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

fn meta_of((salt, pay_no): (W, W)) -> PayMeta {
    PayMeta {
        salt,
        pay_no,
        save: false,
        schema: 0,
        body: vec![],
    }
}

impl ZetherTaxPay {
    /// The same once its invoice's signature is checked on the chain of `chain_id`, before anything is read (ZTX-0003).
    /// `QrSignatureInvalid`.
    pub(super) fn checked(&self, chain_id: u64) -> Result<ZetherTaxPay, SdkError> {
        if let ZetherTaxPay::Invoice { invoice, .. } = self {
            invoice.checked(chain_id)?;
        }
        Ok(self.clone())
    }

    /// The payee, once an invoice's own fields agree with each other: one that builds nothing asks nothing of a node.
    pub(super) fn payee(&self, now: u64) -> Result<W, SdkError> {
        match self {
            ZetherTaxPay::Amounts { payee, .. } => w32(payee),
            ZetherTaxPay::Invoice { invoice, .. } => {
                fields(&invoice.invoice, now)?;
                w32(&invoice.invoice.to)
            }
        }
    }

    /// The payment in shielded units, against the record's own classes.
    pub(super) fn amounts(
        &self,
        k: &Record,
        buyer: &W,
        uid: &str,
        now: u64,
    ) -> Result<Pay, SdkError> {
        let classes: Vec<TaxClass> = k.read.classes.iter().map(TaxClass::from).collect();
        let (payee, net, tax, stated, class, invoice) = match self {
            ZetherTaxPay::Amounts {
                payee,
                net,
                tax,
                class,
            } => (
                w32(payee)?,
                num(net)?,
                num(tax)?,
                StatedTax::Nothing,
                *class,
                None,
            ),
            ZetherTaxPay::Invoice {
                invoice: issued,
                choice,
            } => {
                let invoice = &issued.invoice;
                let token = InvoiceToken {
                    chain_uid: uid.into(),
                    token: hex(&k.read.token),
                    buyer: hex(buyer),
                    classes: k.read.classes.clone(),
                    shield_scale: k.read.shield_scale.clone(),
                };
                let p = invoice_payment(&issued.taken(), &token, choice, now)?;
                let stated = match (invoice.tax_rate_ppm, invoice.tax_amount.is_some()) {
                    (Some(rate), _) => StatedTax::Rate(rate),
                    (None, true) => StatedTax::Amount {
                        net: p.net,
                        tax: p.tax,
                    },
                    (None, false) => StatedTax::Nothing,
                };
                // an untaxed payment is a confidential transfer, not this entry
                let class = p.class.ok_or(SdkError::Argument)?;
                (w32(&p.payee)?, p.net, p.tax, stated, class, Some(p))
            }
        };
        Ok(Pay {
            payee,
            net,
            tax,
            stated,
            class: payment_class(&classes, stated, Some(class))?,
            invoice,
        })
    }
}

/// Everything of a payment that is decided before the person confirms it.
struct Plan {
    record: Record,
    pay: Pay,
    fee: Option<HiddenFee>,
    auditor: Option<Chosen>,
    payment: TaxPayment,
    form: TaxForm,
    fields: Vec<ReviewField>,
    confirm: String,
    tries: Tries,
    /// the other payments of its reference that `fields` names
    told: state::Told,
}

/// Whether the structs `a` and `b` are of one route, a second auditor or none: attempts of one payment may differ in that.
fn same_route(a: &str, b: &str) -> bool {
    let bare = |n: &str| n.replace("SecondAuditor", "");
    bare(a) == bare(b)
}

/// What this wallet has sent of one payment, by either route and from every account of the seed, as its rows and the chain have it.
/// The rows say it, never the record, which may be lost.
pub(super) struct Tries {
    pub name: String,
    pub rows: Vec<Row>,
    pub past: state::Past,
    pub stubs: state::References,
    /// the record kept of the payment was one of another token or chain ([`Slot::load`])
    replaced: bool,
}

impl Tries {
    /// The operations of the payment of `slot` on (chain, token) and on the route of the struct `route`, from the account `from` (`0x` hex; empty: from a
    /// note), `hidden` the set it is made in (none: a main one), each as the chain has it now. `PaymentLanded`: one of them
    /// landed; `PaymentNonceSpent`: the nonce of one from a balance is spent and it was not seen to land; `LaneCommitted`: one of
    /// the other route, of another account, token or chain may still land, and what is built beside it could land too. `fresh`: of a
    /// review, which writes to the rows what it saw; a prepare writes nothing ([`ended`]).
    pub(super) async fn read(
        sdk: &Arc<Sdk>,
        slot: &Slot<'_>,
        (chain, token): (&str, &str),
        (route, from): (&str, &str),
        hidden: Option<&str>,
        fresh: bool,
    ) -> Result<Tries, SdkError> {
        let name = slot.name.as_str();
        let (rows, ..) = state::rows_and_past(sdk, name, hidden).await?;
        let here = |r: &Row| r.chain == chain && r.contract.eq_ignore_ascii_case(token);
        // the attempts from a note are read as their group is (`pool_withdraw::Group`), those of another pool here
        let grouped = |r: &Row| same_route(&r.name, route) && r.pool.is_some() && here(r);
        let own = rows.iter().filter(|r| r.pays(name) && !grouped(r));
        let looks = follow::attempts(sdk, own, fresh).await?;
        let (mut rows, past, stubs) = state::rows_and_past(sdk, name, hidden).await?;
        match ended(&past, looks.iter().map(|(r, now, _)| (*r, now))) {
            // a review wrote that end to the rows, which say below what may still land. A payment's own end stands as told: the
            // send may have moved its row on meanwhile, and then nothing was written
            Err(SdkError::LaneCommitted) if fresh => {}
            end => end?,
        }
        seen(&mut rows, hidden);
        let t = Tries {
            name: name.to_owned(),
            rows,
            past,
            stubs,
            replaced: slot.lost,
        };
        let other =
            |r: &Row| !same_route(&r.name, route) || !r.from.eq_ignore_ascii_case(from) || !here(r);
        let taken = t.live().any(other);
        match taken {
            true => Err(SdkError::LaneCommitted),
            false => Ok(t),
        }
    }

    pub(super) fn own(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|r| r.pays(&self.name))
    }

    /// Those that may still land.
    pub(super) fn live(&self) -> impl Iterator<Item = &Row> {
        self.own().filter(|r| r.may_land())
    }

    /// The reference `now` of a payment whose record holds `held`. `LaneCommitted`: another one than that of an operation which
    /// may still land. A record read anew after a loss is no such operation's, and fixes none.
    pub(super) fn keeps(&self, held: Option<&Record>, now: Option<(W, W)>) -> Result<(), SdkError> {
        let fixed = |k: &&Record| k.rows(&self.rows).iter().any(|(_, r)| r.may_land());
        match held.filter(fixed).is_some_and(|k| k.meta != now) {
            true => Err(SdkError::LaneCommitted),
            false => Ok(()),
        }
    }

    /// The operations of the account and the route of the record `k` that are not in it: the one they were built from is lost.
    fn unknown(&self, k: &Record) -> impl Iterator<Item = &Row> {
        let known: Vec<_> = k.rows(&self.rows).iter().map(|x| x.1.op.clone()).collect();
        let from = k.read.from.map(|ua| hex(&ua));
        self.own().filter(move |x| {
            let ours = match &from {
                Some(ua) => x.pool.is_none() && x.from.eq_ignore_ascii_case(ua),
                None => x.pool.is_some(),
            };
            ours && !known.contains(&x.op)
        })
    }

    /// Says of a lost record that this review replaces it, outside the word: the build is of the new one, which lost nothing.
    pub(super) fn replaces(&self, fields: &mut Vec<ReviewField>) {
        if self.replaced && !fields.iter().any(|f| f.name == "warning.record") {
            fields.push(own("warning.record", LOST.into()));
        }
    }

    /// Whether one of them may still land.
    pub(super) fn lost(&self, k: &Record) -> bool {
        self.unknown(k).any(Row::may_land)
    }

    /// Of a build of values whose refusal a new read did not explain: `LaneCommitted` while one of the payment may land, then
    /// `TaxRefusalStands` until a review reads anew ([`refresh`]). The review itself names what may land and goes on.
    pub(super) fn standing(&self, k: &Record) -> Result<(), SdkError> {
        match (k.stands(), self.live().next()) {
            (true, None) => Err(SdkError::TaxRefusalStands),
            (true, Some(_)) => Err(SdkError::LaneCommitted),
            _ => Ok(()),
        }
    }
}

/// The refusal of a payment of which the rows and the stub say `past` and the chain has `seen` now (OPL-0010, 2), once every operation
/// was looked at: a landing of any before all else; then a balance's spent nonce with no landing seen, of which nobody can say that
/// it was not paid; then one that can land no more, which frees nothing before a review wrote it down (3).
pub(super) fn ended<'a>(
    past: &state::Past,
    seen: impl Iterator<Item = (&'a Row, &'a OpState)>,
) -> Result<(), SdkError> {
    match past.with(seen) {
        (p, _) if p.landed() => Err(SdkError::PaymentLanded),
        (p, _) if p.spent() => Err(SdkError::PaymentNonceSpent),
        (_, true) => Err(SdkError::LaneCommitted),
        _ => Ok(()),
    }
}

const LOST: &str = "what this payment was built from was lost and is read anew";

pub(super) fn own(k: &str, v: String) -> ReviewField {
    field(k, &v, &v, Source::Derived)
}

/// The word `k` of the terms a taxed payment's row carries, from either route.
pub(super) fn term<'a>(r: &'a Row, k: &str) -> Option<&'a str> {
    r.term(k)
}

/// The UA `r` pays by `leg`: a payment from a note names it by `word`, one from a balance by the key that the UA is the hash of.
fn receiver(r: &Row, (word, leg): (&str, &str)) -> Option<W> {
    if let Some(p) = term(r, word) {
        return w32(p).ok();
    }
    let y = |k| {
        unhex(
            r.message
                .pointer(&format!("/args/{leg}/yTo/{k}"))?
                .as_str()?,
        )
        .ok()
    };
    let y: Option<Vec<Vec<u8>>> = ["x0", "x1", "y0", "y1"].map(y).into_iter().collect();
    scaas_ua::derive_ua(ZETHER_KIND, &y?.concat(), false).ok()
}

/// The payee of `r`.
pub(super) fn payee_of(r: &Row) -> Option<W> {
    receiver(r, ("payee", "net"))
}

/// The tax account of `r`.
pub(super) fn tax_account_of(r: &Row) -> Option<W> {
    receiver(r, ("taxAccount", "tax"))
}

/// The word for what the person is shown: over all of it, the changes too.
pub(super) fn shown(
    fields: &[ReviewField],
    changes: &[ZetherTaxChange],
) -> Result<String, SdkError> {
    let b = super::json_bytes(&(fields, changes))?;
    Ok(hex(&scaas_ua::keccak256(&b)))
}

/// The rows a review for the set `hidden` (none: a main one) may speak of: a hidden set's payment is shown in that set alone.
pub(super) fn seen(rows: &mut Vec<Row>, hidden: Option<&str>) {
    rows.retain(|r| r.hidden.is_none() || r.hidden.as_deref() == hidden);
}

/// The reference to commit to: the invoice's, or the request's number under the salt this payment already has.
pub(super) fn meta(
    pay: &ZetherTaxPay,
    reference: &ZetherTaxReference,
    held: Option<(W, W)>,
) -> Result<Option<(W, W)>, SdkError> {
    if let ZetherTaxPay::Invoice { invoice, .. } = pay {
        if let Some(i) = &invoice.invoice.reference {
            return Ok(Some((w32(&i.salt)?, w32(&i.pay_no)?)));
        }
    }
    if reference.without {
        return Ok(None);
    }
    let no = reference.pay_no.as_deref().map(w32).transpose()?;
    let no = no.unwrap_or_default();
    match held.filter(|(_, n)| *n == no) {
        Some(m) => Ok(Some(m)),
        None => Ok(Some((salt32()?, no))),
    }
}

/// An envelope to the payee, one to its tax account.
pub(super) fn envelopes(r: &ZetherTaxReference) -> [bool; 2] {
    let sealed = !r.without;
    [
        sealed && r.seal != ZetherTaxSeal::HandedOver,
        sealed && r.seal == ZetherTaxSeal::PayeeAndTaxAccount,
    ]
}

/// What is paid on either route, once the record names every party.
pub(super) struct Paying<'a> {
    pub record: &'a Record,
    pub tries: &'a Tries,
    pub pay: &'a Pay,
    /// the hidden fee
    pub leg: Option<HiddenFee>,
    /// the public one
    pub fee: u64,
    pub auditor: Option<&'a Chosen>,
    pub auditor_check: u8,
    /// what the payment's form tells the second auditor, where the record names one
    pub second: Form,
    pub seal: ZetherTaxSeal,
    /// the seller's tax account of this seed's latest other payment to it
    pub last_account: Option<W>,
    /// what names the reference: the seed, and the chain's uid
    pub by: (&'a OpenSeed, W),
}

impl Paying<'_> {
    /// The rule over the amounts, the reference to build with, what both routes show of the payment, and the other payments of its
    /// reference that this names.
    pub(super) fn side(&self) -> Result<(PayReference, Vec<ReviewField>, state::Told), SdkError> {
        let (k, pay, r) = (self.record, self.pay, &self.record.read);
        match self.leg.map(|f| r.own_key(&f.payee)) {
            None | Some(Some(true)) => {}
            Some(Some(false)) => return Err(TaxRefusal::RecipientKeyMismatch.into()),
            Some(None) => return Err(TaxRefusal::ReadUnverified.into()),
        }
        TaxedAmounts {
            net: pay.net.into(),
            tax: pay.tax.into(),
            fee_leg: self.leg.map(|f| FeeLeg {
                amount: f.amount,
                rate_lo: r.fee_rate_lo,
                floor: r.fee_floor,
            }),
            fee: self.fee.into(),
        }
        .check(&pay.class.words, r.min_amt, None)?;
        let copies = self.auditor.filter(|a| a.audited);
        let id = match k.meta {
            Some(m) => meta_pay_id_v3(&meta_of(m)).map_err(|_| SdkError::Argument)?,
            None => [0; 32],
        };
        let reference = match (k.meta, self.seal) {
            (None, _) => PayReference::None,
            (Some(_), ZetherTaxSeal::HandedOver) => PayReference::HandedOver { pay_id: id },
            (Some(m), seal) => PayReference::Sealed {
                meta: meta_of(m),
                to: if seal == ZetherTaxSeal::Payee {
                    SealTo::Payee
                } else {
                    SealTo::PayeeAndTaxAccount
                },
            },
        };
        let mut envelopes = vec![];
        if let PayReference::Sealed { to, .. } = &reference {
            envelopes.push(("payee", r.payee));
            if *to == SealTo::PayeeAndTaxAccount {
                envelopes.push(("taxAccount", r.tax_account));
            }
        }
        let w = pay.class.words;
        let mode = r.classes.iter().find(|c| c.id == pay.class.id);
        let mode = mode.and_then(|c| c.mode).ok_or(SdkError::Internal)?;
        let mut fields = vec![
            own("payment.payee", hex(&pay.payee)),
            own("payment.net", pay.net.to_string()),
            own("payment.tax", pay.tax.to_string()),
            own("payment.taxAccount", hex(&r.tax_account)),
            own("payment.taxClass", pay.class.id.to_string()),
            own("payment.taxMode", mode.to_string()),
            own("payment.taxRateLo", w.rate_lo.to_string()),
            own("payment.taxFloor", w.floor.to_string()),
            own("payment.taxRateHi", w.rate_hi.to_string()),
            own("payment.taxCap", w.cap.to_string()),
        ];
        if let Some(f) = &self.leg {
            fields.push(own("payment.hiddenFee", f.amount.to_string()));
            fields.push(own("payment.hiddenFeePayee", hex(&f.payee)));
        }
        fields.push(own(
            "auditor",
            if copies.is_some() { "include" } else { "omit" }.into(),
        ));
        if let Some(a) = copies {
            fields.push(own("auditor.ua", hex(&a.ua)));
            fields.push(own("auditor.chosen", a.how.into()));
            fields.push(own("auditor.check", self.auditor_check.to_string()));
        }
        if let Some(c) = &r.second {
            // a payment from a note names no payer (SAU-0004)
            let parties = r.from.into_iter().chain([r.payee, r.tax_account]);
            let parties = parties.chain(self.leg.map(|f| f.payee));
            let parties: Vec<W> = parties.chain(copies.map(|a| a.ua)).collect();
            c.apart(&parties)?;
            fields.extend(c.told(self.second, None));
        }
        for (who, ua) in &envelopes {
            let v = r.kem_version(ua);
            let v = v.ok_or_else(|| SdkError::PayEnvelopeNoKey { ua: hex(ua) })?;
            fields.push(own(&format!("envelope.{who}"), hex(ua)));
            fields.push(own(&format!("envelope.{who}.kemVersion"), v.to_string()));
        }
        if let Some(i) = &pay.invoice {
            let signed = if i.signed { "signed" } else { "NOT SIGNED" };
            fields.push(field("invoice", signed, signed, Source::Request));
        }
        if let Some((salt, no)) = k.meta {
            fields.push(own("reference.payNo", hex(&no)));
            fields.push(own("reference.salt", hex(&salt)));
        }
        let token = hex(&r.token);
        let t = self.tries;
        let name = reference_name(self.by.0, (&self.by.1, &r.token), &id)?;
        let at = (r.chain.as_str(), token.as_str());
        let told = state::same_reference(&t.rows, &t.stubs, &t.name, at, &hex(&id), name);
        if !told.others.is_empty() {
            // each by name: the word to confirm is another once there is one more
            let ops: Vec<_> = told.others.iter().map(|x| x.1.as_str()).collect();
            let ops = ops.join(", ");
            let v = format!("a payment of this wallet already carries this reference: {ops}");
            fields.push(own("warning.paid", v));
        }
        if let Some(v) = self.refused_and_live(&token) {
            fields.push(own("warning.live", v));
        }
        if t.unknown(k).next().is_some() {
            let v = match t.lost(k) {
                true => "what this payment was built from was lost and is read anew; an operation of it may still land",
                false => LOST,
            };
            fields.push(own("warning.record", v.into()));
        }
        if let Some(last) = self.last_account.filter(|a| *a != r.tax_account) {
            fields.push(own("warning.taxAccount", hex(&last)));
        }
        Ok((reference, fields, told))
    }

    /// The operations of this wallet to the same payee that a relayer refused and the chain may still take, with their last moment:
    /// another payment's, and this one's where the refusal stands. A second payment beside one may be one too many.
    fn refused_and_live(&self, token: &str) -> Option<String> {
        let (r, t) = (&self.record.read, self.tries);
        let own = |x: &Row| x.pays(&t.name);
        let of: Vec<String> = t
            .rows
            .iter()
            .filter(|x| x.chain == r.chain && x.contract.eq_ignore_ascii_case(token))
            .filter(|x| x.payment.is_some() && x.may_land())
            // the caller may have reported it: then the record says so and the row does not
            .filter(|x| match own(x) {
                true => self.record.stands(),
                false => x.refusal.is_some() && payee_of(x) == Some(r.payee),
            })
            .map(|x| match &x.pool {
                Some(p) => format!("{} until block {}", x.op, p.until),
                None => format!("{} until {}", x.op, x.valid_until),
            })
            .collect();
        (!of.is_empty()).then(|| {
            let of = of.join(", ");
            format!("refused by a relayer and still able to land: {of}")
        })
    }

    pub(super) fn payment(&self, reference: PayReference) -> TaxPayment {
        TaxPayment {
            payee: self.pay.payee,
            net: self.pay.net.into(),
            tax: self.pay.tax.into(),
            stated: self.pay.stated,
            class: Some(self.pay.class.id),
            hidden_fee: self.leg,
            audited: self.auditor.is_some_and(|a| a.audited),
            reference,
        }
    }

    /// The payment's form on the entry of `of`, which names the entry, the route's columns and its calldata.
    pub(super) fn form(&self, of: TaxForm) -> Result<TaxForm, SdkError> {
        let r = &self.record.read;
        let credits = [
            Some(self.pay.payee),
            Some(r.tax_account),
            self.leg.map(|f| f.payee),
        ];
        Ok(TaxForm {
            bounds: bounds(&self.pay.class, r.min_amt)?,
            fee_leg: self.leg.is_some(),
            fee_rate: r.fee_rate_lo != 0,
            audited: self.auditor.is_some_and(|a| a.audited),
            credits: credits
                .into_iter()
                .flatten()
                .map(|u| r.occupied(&u))
                .collect(),
            ..of
        })
    }
}

impl ZetherTaxPayment {
    fn ask(&self, from: W, payee: W) -> Result<(Ask, Option<HiddenFee>), SdkError> {
        let fee = match &self.hidden_fee {
            Some(f) => Some(HiddenFee {
                payee: w32(&f.payee)?,
                amount: num(&f.amount)?.into(),
            })
            // no leg for a fee of 0
            .filter(|f| f.amount != 0),
            None => None,
        };
        let ids = |v: &[String]| v.iter().map(|u| w32(u)).collect::<Result<Vec<W>, _>>();
        let mut fee_payees = ids(&self.relayers)?;
        fee_payees.extend(fee.as_ref().map(|f| f.payee));
        fee_payees.sort_unstable();
        fee_payees.dedup();
        let of = self.auditor_of.clone().unwrap_or_default();
        if let ZetherAuditorOf::Listed { ua } = &of {
            w32(ua)?;
        }
        let ask = Ask {
            from: Some(from),
            payee,
            fee_payees,
            envelopes: envelopes(&self.reference),
            auditor_of: of,
            second: self.second_auditor.as_deref().map(second_ua).transpose()?,
            also: ids(&self.read_with)?,
        };
        Ok((ask, fee))
    }

    /// The payment as the record `k` holds it: every rule of the token's, the review and its word. Asks nothing.
    fn plan(
        &self,
        k: Record,
        (from, fee): (W, Option<HiddenFee>),
        (seed, uid, now): (&OpenSeed, &str, u64),
        tries: Tries,
        last_account: Option<W>,
    ) -> Result<Plan, SdkError> {
        let pay = self.pay.amounts(&k, &from, uid, now)?;
        let r = &k.read;
        let of = self.auditor_of.clone().unwrap_or_default();
        let auditor = r.auditor(&of, self.auditor_check, self.auditor)?;
        let of = Paying {
            record: &k,
            tries: &tries,
            pay: &pay,
            leg: fee,
            fee: 0,
            auditor: auditor.as_ref(),
            auditor_check: self.auditor_check,
            second: Form::Taxed,
            seal: self.reference.seal,
            last_account,
            by: (seed, w32(uid)?),
        };
        let (reference, mut fields, told) = of.side()?;
        let paid = SecondAsk::paid(&self.envelope);
        // SAU-0070: a payer that had chosen a hidden fee sees that this one is public
        if paid && r.second.is_some() {
            let e = &self.envelope;
            fields.push(visible_fee(&e.fee, e.fee_recipient.as_deref()));
        }
        let form = of.form(TaxForm {
            entry: match r.second {
                Some(_) => ENTRY_SECOND,
                None => ENTRY,
            },
            envelopes: envelopes(&self.reference).map(u8::from).iter().sum(),
            route: String::new(),
            signer: Some(ZETHER_KIND),
            paid_relayer: paid,
            calldata: CALLDATA,
            ..TaxForm::default()
        })?;
        let payment = of.payment(reference);
        let changes = k.changes();
        let confirm = shown(&fields, &changes)?;
        Ok(Plan {
            record: k,
            pay,
            fee,
            auditor,
            payment,
            form,
            fields,
            confirm,
            tries,
            told,
        })
    }
}

/// The payment as `r` asks for it. `fresh`: the refresh rule may ask a node about the seller; otherwise only what the kept
/// record already holds is used, and `TaxReadUnconfirmed` says it does not hold it.
async fn plan(
    sdk: &Arc<Sdk>,
    r: &ZetherTaxPayment,
    fresh: bool,
    reported: Option<&str>,
) -> Result<Plan, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    if r.payment.is_empty() || r.payment.len() > PAYMENT_MAX || r.auditor_check > 2 {
        return Err(SdkError::Argument);
    }
    let r = &ZetherTaxPayment {
        pay: r.pay.checked(chain_id)?,
        ..r.clone()
    };
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let from = key.ua();
    let h = sealer(&seed, from)?;
    let payee = r.pay.payee(sdk.now())?;
    let (ask, fee) = r.ask(from, payee)?;
    // the record before the rows: a build sent in between is among the rows, and its write is what the slot is held to
    let name = pay_name(&seed, &r.payment, &payee)?;
    let at = (r.chain.as_str(), r.token.as_str());
    let (mut slot, held) = Slot::load(Place::State(sdk, &h), name, at).await?;
    let own = hex(&from);
    let mut tries = Tries::read(sdk, &slot, at, (NAME, &own), None, fresh).await?;
    if let (Some(why), Some(k)) = (reported, &held) {
        k.report(sdk, &tries.rows, why).await?;
        tries = Tries::read(sdk, &slot, at, (NAME, &own), None, fresh).await?;
    }
    // the word below is over the reference too: a build takes the one that was shown
    let meta = meta(&r.pay, &r.reference, held.as_ref().and_then(|k| k.meta))?;
    tries.keeps(held.as_ref(), meta)?;
    let mut k = match fresh {
        true => refresh(sdk, &mut slot, held, at, &ask, &tries.rows).await?,
        false => Record::held(held, &ask, &tries.rows)?,
    };
    if !fresh {
        tries.standing(&k)?;
    }
    if fresh && meta != k.meta {
        k.meta = meta;
        slot.keep(&k).await?;
    }
    #[cfg(feature = "zether-anon")]
    let last = {
        let at = super::pool_deposit::At::of(sdk, &r.chain, &r.token)?;
        let (set, h) = super::pool::spend(sdk, &r.seed, from, at.chain_uid, at.token)?;
        let shelf = at.shelf(&r.seed, &set, from)?;
        last_account(
            sdk,
            &seed,
            Some((&shelf, &h)),
            &slot.name,
            &k.read,
            &tries.rows,
        )
        .await?
    };
    #[cfg(not(feature = "zether-anon"))]
    let last = last_account(sdk, &seed, &slot.name, &k.read, &tries.rows).await?;
    let at = (&*seed, chain_profile.chain_uid.as_str(), sdk.now());
    k.meta = meta;
    r.plan(k, (from, fee), at, tries, last)
}

impl super::Confidential {
    /// Everything the taxed payment `r` will do, before anything of it is proven: the net, the tax and its class, the hidden
    /// fee, the tax account, the auditor, who can read the reference and under which key version, and what to be wary of (a
    /// reference already paid, an operation to this payee that a relayer refused and the chain may still take, a lost record,
    /// another tax account than the seller's last). The first call of a payment id reads what it is
    /// built from and keeps it; a later one reads again only where a refusal showed a value changed, the record is lost, or
    /// a fee payee is new, and then says what changed (ZTX-0005). `reported`: what a relayer said its simulation refused the
    /// payment's last operation with, where this SDK did not see it itself; it can make a read, never a value. `QrSignatureInvalid`:
    /// an invoice with a signature that is not the payee's, before anything is read. `TX_EXCEEDS_CHAIN_LIMIT` where it does not fit;
    /// the names of the tax rule, of the invoice and of the read (`TAX_…`, `PAY_…`, `Qr…`); `PaymentLanded`, by either route;
    /// `LaneCommitted`: what was sent of it from a note, from another account or of another token or chain may still land, which a
    /// review by that route, account, token and chain names (`warning.live`, `live.<n>`); or this is another reference than that of
    /// an operation that may;
    /// `PaymentNonceSpent`: the nonce of one sent from a balance is spent and it was not seen to land, whether it landed is not
    /// known; `PreparedStale`: another call changed the payment
    /// meanwhile, review it again; `AuditorNotListed`, `AuditorNotAssigned`;
    /// `TokenUncatalogued`: no token with tax classes.
    pub async fn zether_tax_review(
        &self,
        r: ZetherTaxPayment,
        reported: Option<String>,
    ) -> Result<ZetherTaxReview, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let p = plan(&sdk, &r, true, reported.as_deref()).await?;
                let (chain_profile, _, _) = evm(&sdk, &r.chain)?;
                let signer = signer(&r);
                let t = p.record.read.token;
                let reads = Op::reads(&sdk, &r.chain, "zether", &signer, None)
                    .await?
                    .with_quote(&sdk, &r.chain, &signer, t)
                    .await?;
                p.form
                    .fits(&sdk, &chain_profile, &reads.limits(&sdk, &chain_profile)?)?;
                let mut fields = p.fields;
                p.tries.replaces(&mut fields);
                Ok(ZetherTaxReview {
                    changes: p.record.changes(),
                    fields,
                    confirm: p.confirm,
                })
            })
            .await
    }

    /// Prepares the taxed payment `r` the person confirmed as [`Self::zether_tax_review`] showed it (`confirm`), from the kept
    /// record alone: nothing is asked about the seller. `TaxReadUnconfirmed`: what would be built is not what was shown, or a
    /// new read is due: review it again, nothing proven. `TaxRefusalStands`: the token refused these very values and nothing sent of
    /// the payment may still land: review it again, which reads anew. `TX_EXCEEDS_CHAIN_LIMIT` before the proof. `RollOverNeeded`: the
    /// balance does not cover the payment and the received, not rolled-over amount does. A payment built before goes on its
    /// own nonce; once that is spent, `PaymentLanded` where an attempt of it landed and `PaymentNonceSpent` where none did (ABS-0007);
    /// [`Self::prepare_zether_transfer`]'s codes of the holder's side.
    pub async fn prepare_zether_tax_payment(
        &self,
        r: ZetherTaxPayment,
        confirm: String,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { prepare(&sdk, r, &confirm).await })
            .await
    }
}

fn signer(r: &ZetherTaxPayment) -> KeyRef {
    KeyRef::Ua {
        seed: r.seed.clone(),
        kind: ZETHER_KIND,
        account: r.account,
        index: 0,
    }
}

async fn prepare(
    sdk: &Arc<Sdk>,
    r: ZetherTaxPayment,
    confirm: &str,
) -> Result<Arc<Prepared>, SdkError> {
    let p = plan(sdk, &r, false, None).await?;
    if p.confirm != confirm {
        return Err(SdkError::TaxReadUnconfirmed);
    }
    // its reference and what its proof was checked against are gone with the record: it is waited for (OPL-0010, 5)
    if p.tries.lost(&p.record) {
        return Err(SdkError::LaneCommitted);
    }
    let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
    let t = p.record.read.token;
    let batch = dec(&json!(r.batch))?;
    let key = handle(sdk, &r.seed, r.account)?;
    let (y, ua) = (key.1.y(), key.1.ua());
    // ABS-0007: a payment built before is built on its own nonce, no other lane beside it
    // (one whose attempts are all past their deadline holds none: it is a first one again)
    let earlier = match p.tries.live().last() {
        Some(x) => {
            let names = [NAME, NAME_SECOND];
            let e = rebuild::earlier(sdk, &x.op, &r.chain, &t, &ua, batch, &names).await;
            Some(e.map_err(|e| match e {
                SdkError::Argument => SdkError::LaneCommitted,
                e => e,
            })?)
        }
        None => None,
    };
    state::room(sdk, state::row_room(p.form.calldata())).await?;
    // OPL-0005: what keeps it back, then the holder's own words, the lane's nonce, the chain's time and its limits: the last
    // requests before the proof
    let held = super::hold::debit(sdk, &r.chain, (&t, "zether"), &ua, Some(batch)).await?;
    let read = read::zether(sdk, &r.chain, &r.token, Some(&y), ua, &[]).await?;
    let (block, mut words) = (read.block, read.words);
    for (k, v) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
        if let Some(v) = v {
            set(&mut words, k, json!(v))?;
        }
    }
    let signer = signer(&r);
    let reads = Op::reads(
        sdk,
        &r.chain,
        "zether",
        &signer,
        Some((t, &ua, batch, None)),
    )
    .await?
    .held_by(held.over(block));
    let nonce = reads.nonce().ok_or(SdkError::Internal)?;
    let lane = (chain_profile.chain_uid.as_str(), &t, &ua, batch, nonce);
    // ours and the one the payee knows
    let id = json!([r.payment, p.record.meta.map(|(s, n)| (hex(&s), hex(&n)))]);
    let owed = vec![(p.pay.payee, p.pay.net.to_string())];
    let what = payment_words(lane, owed, id)?;
    let tag = hex(&key.1.payment_tag(&what)?);
    let (reads, beside) = match &earlier {
        Some(e) => {
            let holds = |r: &Row| p.record.proof_holds(r);
            let same = |t: &[u8]| Ok(key.1.is_payment_tag(t, &what)?);
            reopened(sdk, e, reads, same, holds).await?
        }
        None => (reads, vec![]),
    };
    let reads = reads.with_quote(sdk, &r.chain, &signer, t).await?;
    p.form
        .fits(sdk, &chain_profile, &reads.limits(sdk, &chain_profile)?)?;
    let at = (
        chain_id,
        chain_profile.chain_uid.to_ascii_lowercase(),
        hex(&t),
    );
    let (_, bound) = binding(
        sdk,
        (&r.seed, r.account),
        &at,
        &ua,
        (batch, nonce),
        &r.envelope,
    )
    .await?;
    let by = sealer(&key.0, ua)?;
    let payment = p.payment.clone();
    let (kept, auditor) = (p.record.read.clone(), p.auditor.clone());
    let account = serde_json::to_vec(&words).map_err(|_| SdkError::Internal)?;
    let (until, check) = (r.valid_until_block, r.auditor_check);
    // off the async workers; the seed stays open meanwhile
    let proven = sdk
        .heavy(move || {
            let (_seed, k) = key;
            let d = ZetherTaxDebit {
                account: &account,
                fee: 0,
                beneficiary: [0; 32],
                auditor_check: check,
                valid_until_block: until,
                envelope_binding: Some(bound),
            };
            let cache = &mut KemCache::default();
            kept.with(auditor.as_ref(), |b| match &kept.second {
                None => (k.prove_tax_payment(&d, b, &payment, cache)).map(|p| (p, None)),
                Some(c) => {
                    let p = k.prove_tax_payment_second_auditor(&d, b, &payment, &c.key(), cache)?;
                    Ok((p.tax().clone(), Some(p.second_args().clone())))
                }
            })
        })
        .await?;
    let (proven, second) = match proven {
        Ok(b) => b,
        Err(e) => {
            let e = SdkError::from(e);
            let short = matches!(e, SdkError::Tax(TaxRefusal::BalanceBelowTotal));
            return Err(match short && covered(sdk, &r, &p, words).await? {
                true => SdkError::RollOverNeeded,
                false => e,
            });
        }
    };
    let shown = proven.shown();
    let args = proven.args().clone();
    let salt = args
        .get("salt")
        .and_then(Value::as_str)
        .ok_or(SdkError::Internal)?
        .to_string();
    let mut message = Map::new();
    message.insert("from".into(), json!(hex(&ua)));
    message.insert("args".into(), args);
    message.insert("auditorUA".into(), json!(hex(&shown.auditor)));
    message.insert("auditorCheck".into(), json!(shown.auditor_check));
    message.insert("proof".into(), json!(hex(proven.proof())));
    let (name, extra) = match &second {
        None => (NAME, json!({})),
        Some(args) => (NAME_SECOND, signed_apart(&mut message, args)?),
    };
    put_envelope(&mut message, &r.batch, &r.envelope);
    message.insert("nonce".into(), json!(nonce.to_string()));
    let form = p.form.variant();
    let d = Draft {
        chain: r.chain,
        name,
        kind: "zether",
        contract: t,
        message: Value::Object(message),
        extra,
        signer,
        expect: None,
        review: p.fields,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: U256::ZERO,
        target: None,
    };
    let out = Op::build(sdk, d, None, reads, None)?;
    out.t
        .gas_variants
        .set(vec![form])
        .map_err(|_| SdkError::Internal)?;
    let attempt = attempt(earlier.as_ref(), &out, tag, beside);
    let set = out.t.attempt.set(attempt);
    set.map_err(|_| SdkError::Internal)?;
    let mut record = p.record;
    record.was = None;
    record.built.push(Built {
        salt,
        statement: hex(proven.statement()),
        note: None,
    });
    let paying = state::Paying {
        read_at: Some(record.read.block),
        record: Some(sealed(&by, &p.tries.name, &record)?),
        name: p.tries.name,
        seen: p.tries.past,
        told: p.told,
    };
    let set = out.t.paying.set(paying);
    set.map_err(|_| SdkError::Internal)?;
    Ok(out)
}

/// Whether the holder's balance and its received, not rolled-over amount together cover the payment: from the words already
/// read, nothing asked.
async fn covered(
    sdk: &Arc<Sdk>,
    r: &ZetherTaxPayment,
    p: &Plan,
    words: Value,
) -> Result<bool, SdkError> {
    let mut sum = 0u128;
    for cmd in ["balance", "pendingBalance"] {
        let v = call(sdk, handle(sdk, &r.seed, r.account)?, cmd, words.clone()).await?;
        let amount = v.get("amount").and_then(Value::as_str);
        let amount: u128 = amount
            .and_then(|a| a.parse().ok())
            .ok_or(SdkError::Internal)?;
        sum = sum.saturating_add(amount);
    }
    let fee = p.fee.map_or(0, |f| f.amount);
    Ok(sum >= u128::from(p.pay.net) + u128::from(p.pay.tax) + fee)
}

#[cfg(test)]
#[path = "zether_tax_tests.rs"]
pub(super) mod tests;
