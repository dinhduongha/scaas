// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the PQZ pool as one operation (PPX-0013, PPX-0030, PPX-0050, PPX-0060): a step A for `N + T + F`, its link
//! where the token has one, and the taxed step B that pays the seller, its tax account and, hidden, a fee payee.
//!
//! ```text
//! review     the read of the seller's side, once a payment and kept; the withdraw's own reads; the fit of every transaction; the
//!            values to show. Nothing encrypted, proved or sent
//! pay        after the one confirmation: step A, proved with no further read
//! continue   after step A is sent: the link, then, its record in a committed scan, the taxed step B from what was kept and confirmed.
//!            A value that is no longer what was confirmed is a new review, never a silent rebuild
//! ```
//!
//! The payment's checks, its values and its count of feasible deposits are `scaas-ua`'s ([`PqzPoolTaxPay`]); the withdraw is
//! [`super::spend`]'s whole, so that a step A does not show that its payout is taxed. The plain step B of the payment is built only on
//! the person's own word. PQZ != Zether. UNAUDITED.
use super::auth::party;
use super::availability::Fit;
use super::door::{Handle, Tier, W};
use super::gas::{Entry, Modes};
use super::kept::Kept;
use super::lines::{End, Line as NoteLine, Words};
use super::ops::{Class, Ends, Tx};
use super::owed::{
    as_chosen, displayed, owed, sender, tries_of, Finish, PqzAnonOwed, PqzAnonOwedBy,
};
use super::pages::{el, token_json, Deposit, Reader, CHAIN_DERIVED, HIDDEN, LANDED, NAMED_ASP};
use super::paid_second;
use super::price::{fresh_slots, Later};
use super::public::{finish, line, At, Built, Place};
use super::relay::{child_bound, said, Fees, Offer};
use super::scan::{held, spend_handle, spent, word32, On, PqzAnonNoteId, PqzAnonScanRequest};
use super::spend::{
    draft, entered, modes_of, own_confirmed, units, Drafted, PqzAnonCarrier, PqzAnonPayout,
    PqzAnonWithdraw, Turn,
};
use super::tax::{self, calldata, Others, Verifier, ENTRY, ENTRY_SECOND};
use super::tip::Tip;
use super::tries::Tries;
use super::withdraw::{field as word_of, nullifier_key};
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::pqz_second::{self, PqzSecondAuditor};
use crate::confidential::pqz_tax::{
    amounts, asked, changed, fee_leg, kept_read, meta_of, payee_of, referenced, sent, told_of, Pay,
    PqzHiddenFee, PqzTaxPay, PqzTaxReference, PqzTaxSeal, Sent, PAYMENT_MAX,
};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::confidential::second_shared::{ua as second_ua, visible_fee};
use crate::confidential::tax_read::{
    confirmed, reference_name, reread, Ask, Kept as Read, PqzTaxReread, Record, Slot,
};
use crate::confidential::Confidential;
use crate::op::pool_door::{reviewed, Way};
use crate::op::{
    addr20, evm, field, final_block, hex, state, unhex, KeyRef, Op, Prepared, Reads, ReviewField,
    Source, NATIVE_EVM,
};
use crate::tax::fit::{Tables, TaxForm};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz::{HiddenFee, KeyCache, TaxError, TaxPayment};
use scaas_ua::facade::pqz_pool::{
    PqzPoolDomain, PqzPoolHandles, PqzPoolRules, PqzPoolSender, PqzPoolStepARecord,
    PqzPoolStepASecond, PqzPoolTaxConfirmed, PqzPoolTaxDeposits, PqzPoolTaxFeasible,
    PqzPoolTaxLanded, PqzPoolTaxPay, PqzPoolTaxPrepared, PqzPoolTaxShown, PqzPoolTaxWarning,
    PqzPoolToken,
};
use scaas_ua::tax::StatedTax;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// The count of feasible deposits under which its size is shown where the caller sets none (PPX-0050).
const FEW: u64 = 10;

/// A taxed payment from a note of the PQZ pool: [`Confidential::pqz_anon_tax_review`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonTaxPay {
    /// the pool and the UA whose note it is; its `asp` stays empty, as a withdraw's
    pub scan: PqzAnonScanRequest,
    pub note: PqzAnonNoteId,
    /// the live note's leaf as the note list showed it, as a withdraw's
    pub position: u32,
    /// the caller's id of this payment, one for every try of it: the seller's side is read once under it
    pub payment: String,
    pub terms: PqzAnonTaxTerms,
    /// who sends step A and, at the fees it fixes, what follows. The own account pays itself no fee: `fee_b` "0", no hidden fee
    pub by: PqzAnonCarrier,
    /// under `CREATOR`: whom the change pays; none: the wallet itself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// the change that payee receives, when the person chose it
    #[serde(default)]
    pub change: Option<String>,
    /// the blocks from the head to step A's `validUntilBlock`, and from there to the taxed step B's
    pub valid_blocks: u64,
    pub after_blocks: u64,
    /// other sellers to ask about in the seller's read, as [`crate::PqzTaxPayment::read_with`]
    #[serde(default)]
    pub read_with: Vec<String>,
    /// read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs
    #[serde(default)]
    pub read_agreed: bool,
    /// the operations `PayIdPaid` named, once the person saw them and goes on
    #[serde(default)]
    pub paid_confirmed: Vec<String>,
    /// the review shows how many deposits can have funded the payment where they are fewer than this; none: 10
    #[serde(default)]
    pub least_deposits: Option<u64>,
    /// a second auditor for this payment alone, `0x` + 64 hex (none: none, and the SDK never proposes one). The review says everything of
    /// it (`secondAuditor.…`) and its one confirmation is for that too; the reference is the payment's own
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// What a taxed payment pays and says.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonTaxTerms {
    pub pay: PqzTaxPay,
    /// a relayer's fee paid inside the payment, its amount hidden, beside a public `fee_b` of 0; its payee is the account the relayer
    /// named to the person
    #[serde(default)]
    pub hidden_fee: Option<PqzHiddenFee>,
    /// what that relayer asked, in shielded units: a hidden fee above it is warned of
    #[serde(default)]
    pub quote: Option<String>,
    #[serde(default)]
    pub reference: PqzTaxReference,
}

/// The next transaction of a taxed payment whose step A was sent: [`Confidential::pqz_anon_tax_continue`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonTaxContinue {
    pub scan: PqzAnonScanRequest,
    /// the nullifier step A spent
    pub nullifier: String,
    pub payment: String,
    /// the seller, `0x` + 64 hex
    pub payee: String,
    /// none: the sender that was confirmed
    #[serde(default)]
    pub by: Option<PqzAnonOwedBy>,
    /// the blocks from the head to its `validUntilBlock` where the confirmed one is past
    pub valid_blocks: u64,
    /// another split, class, fee or reference than confirmed, or, where the kept payment is lost, all of it again. It is shown and waits
    #[serde(default)]
    pub terms: Option<PqzAnonTaxTerms>,
    /// pay the seller by the plain step B, no tax paid by it: the person's own choice, never the SDK's
    #[serde(default)]
    pub untaxed: bool,
    #[serde(default)]
    pub read_with: Vec<String>,
    #[serde(default)]
    pub read_agreed: bool,
}

crate::text::name_only!(PqzAnonTaxPay, PqzAnonTaxTerms, PqzAnonTaxContinue);

/// Where a taxed payment stands, at the app's call.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize))]
pub enum PqzAnonTaxNext {
    /// its next transaction, or why there is none now; nothing changed since the confirmation
    Owed(PqzAnonOwed),
    /// a value is not what was confirmed, or nothing kept says what was: shown, and nothing is built before
    /// [`Confidential::pqz_anon_tax_pay`]
    #[cfg_attr(
        feature = "wasm",
        serde(serialize_with = "crate::wasm::handle::serialize")
    )]
    Confirm(Arc<PqzAnonTaxReview>),
}

/// A taxed payment prepared and shown, nothing of it proved (opaque, of this process). It serves one [`Confidential::pqz_anon_tax_pay`].
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PqzAnonTaxReview {
    fields: Vec<ReviewField>,
    one_deposit: bool,
    ready: Mutex<Option<Ready>>,
}

impl std::fmt::Debug for PqzAnonTaxReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqzAnonTaxReview")
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl PqzAnonTaxReview {
    /// Every value of the operation, its warnings among them (`warning.…`), for the one confirmation.
    pub fn fields(&self) -> Vec<ReviewField> {
        self.fields.clone()
    }

    /// Whether the payment shows, or may show, which deposit paid: that is confirmed on its own.
    pub fn one_deposit(&self) -> bool {
        self.one_deposit
    }
}

enum Ready {
    StepA(Box<StepA>),
    StepB(Box<StepB>),
}

/// What a payment's record keeps of what it is built from beside the read: its place, and what its operations were.
struct Bound {
    record: Record,
    slot: Slot,
    past: state::Past,
    told: state::Told,
}

struct StepA {
    draft: Drafted,
    scan: PqzAnonScanRequest,
    prepared: PqzPoolTaxPrepared,
    step: Step,
    bound: Bound,
}

struct StepB {
    scan: PqzAnonScanRequest,
    prepared: PqzPoolTaxPrepared,
    landed: PqzPoolTaxLanded,
    step: Step,
    bound: Bound,
    fields: Vec<ReviewField>,
    from: super::facts::From,
    reads: Reads,
    modes: Modes,
    place: Place,
    until: u64,
    payee: W,
    t: super::public::Terms,
}

/// What a payment from the pool keeps beside its read, of each step A made for it.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Side {
    pub steps: Vec<Step>,
}

/// One step A as it was confirmed: what the taxed step B after it is built from, with no question where nothing changed.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    /// step A's own, by which its landing says which attempt it was
    salt: String,
    terms: Terms,
    by: By,
    /// [`words`] of the values confirmed
    shown: Value,
    /// the second auditor it names
    #[serde(default)]
    second: Option<W>,
    /// the last block confirmed for the taxed step B
    until: u64,
    /// none: a restore, no number is given
    deposits: Option<Candidates>,
    /// [`PqzAnonTaxPay::least_deposits`], for a step B that is shown again
    #[serde(default)]
    least_deposits: Option<u64>,
}

/// The confirmed sender of the taxed step B.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct By {
    relayer: [u8; 20],
    fee_recipient: W,
    /// none: no gateway's
    door: Option<String>,
    margin: u64,
}

impl By {
    /// The confirmed sender once more, by the rule of every continuation ([`super::relay::next`]): `NoFreeRelayer` while an attempt it
    /// was given can still land, with the first block at which it is free; `Argument`: the step B ended.
    fn again(&self, tried: &[super::relay::Tried]) -> Result<By, SdkError> {
        let ask = match self.door {
            Some(_) => super::relay::Ask::NextRelayer,
            None => super::relay::Ask::Own { linked: true },
        };
        let only = Offer {
            door: self.door.clone().unwrap_or_default(),
            relayer: self.relayer,
            fee_recipient: self.fee_recipient,
            fees: Fees::default(),
            margin: self.margin,
        };
        super::relay::next(Tx::StepB, tried, &[only], ask)?;
        Ok(self.clone())
    }
}

/// The payment in shielded units.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    net: u64,
    tax: u64,
    class: u8,
    /// the invoice's rate, or that it stated the tax as an amount
    rate: Option<u32>,
    stated: bool,
    /// whether the invoice was signed; none: no invoice
    signed: Option<bool>,
    fee: Option<(W, u64)>,
    quote: Option<u64>,
    /// `(salt, payNo)`
    meta: Option<(W, W)>,
    seal: PqzTaxSeal,
}

/// The candidates of one step A (PPX-0050), its own exits left out: how many of each denomination, a hidden deposit's `None`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Candidates {
    of: Vec<(Option<u64>, u32)>,
    /// the ragequit entries that are not of a line this wallet knows
    foreign: u64,
}

crate::text::name_only!(Side, Step, Terms, Candidates);

impl Candidates {
    fn with(&self, fees: u64) -> PqzPoolTaxDeposits {
        let all = self.of.iter();
        let all = all.flat_map(|(v, n)| std::iter::repeat_n(*v, *n as usize));
        PqzPoolTaxDeposits {
            step_a_fees: fees,
            admitted: (0..).zip(all).collect(),
            own_ended: vec![],
            foreign_ragequits: self.foreign,
        }
    }
}

impl Terms {
    fn of(t: &PqzAnonTaxTerms, pay: &Pay) -> Result<Terms, SdkError> {
        let fee = fee_leg(&t.hidden_fee)?;
        let fee = fee.map(|f| {
            Ok::<_, SdkError>((
                f.payee,
                u64::try_from(f.amount).map_err(|_| SdkError::Argument)?,
            ))
        });
        Ok(Terms {
            net: pay.net,
            tax: pay.tax,
            class: pay.class,
            rate: match pay.stated {
                StatedTax::Rate(r) => Some(r),
                _ => None,
            },
            stated: matches!(pay.stated, StatedTax::Amount { .. }),
            signed: pay.invoice.as_ref().map(|i| i.signed),
            fee: fee.transpose()?,
            quote: t.quote.as_deref().map(units).transpose()?,
            meta: meta_of(&t.pay, &t.reference)?,
            seal: t.reference.seal,
        })
    }

    fn total(&self) -> Result<u64, SdkError> {
        let f = self.fee.map_or(0, |f| f.1);
        let sum = self
            .net
            .checked_add(self.tax)
            .and_then(|n| n.checked_add(f));
        sum.ok_or(SdkError::Argument)
    }

    /// The payment as the builder takes it, with its `payId`.
    fn payment(&self, read: &Read) -> Result<(TaxPayment, W), SdkError> {
        let opening = read.class().opening();
        let (pay_id, reference) = referenced(self.meta, self.seal, opening)?;
        let stated = match (self.rate, self.stated) {
            (Some(r), _) => StatedTax::Rate(r),
            (None, true) => StatedTax::Amount {
                net: self.net,
                tax: self.tax,
            },
            (None, false) => StatedTax::Nothing,
        };
        let payment = TaxPayment {
            payee: read.payee,
            net: self.net.into(),
            tax: self.tax.into(),
            stated,
            class: Some(self.class),
            hidden_fee: self.fee.map(|(payee, amount)| HiddenFee {
                payee,
                amount: amount.into(),
            }),
            // a pool payout carries the auditor's copy wherever the token has one
            audited: true,
            reference,
        };
        Ok((payment, pay_id))
    }
}

/// A taxed payment's side of its step A's draft ([`super::spend::draft`]).
pub(super) struct Taxed<'a> {
    pub read: &'a Read,
    terms: &'a Terms,
}

/// What the draft found for it.
pub(super) struct TaxedDraft {
    pub lines: Vec<tax::Line>,
    pub deposits: Candidates,
}

/// `verdict`: what the signatures of the token's verifier add ([`Fit::verdict`]).
fn tables<'a>(
    (sdk, c): (&'a Sdk, &'a ChainProfile),
    precompiled: &'a [u16],
    verdict: (u64, u64),
    second: bool,
) -> Tables<'a> {
    Tables {
        entry: if second { ENTRY_SECOND } else { ENTRY },
        calldata,
        rows: &c.gas,
        opt_in: &c.gas_opt_in,
        registry: c.registry.as_deref(),
        tables: &sdk.gas_tables,
        precompiled,
        verdict,
    }
}

/// Whether the plain taxed step B with a second auditor, one without an envelope, a hidden fee or a reference, fits the chain: the other way
/// out of an untaxed step A that names one. `GasUnquoted`: no measured row of it.
pub(super) fn way_fits(
    c: (&Sdk, &ChainProfile),
    (fit, modes): (&Fit, &Modes),
    reads: &Reads,
) -> Result<bool, SdkError> {
    let l = reads.limits(c.0, c.1)?;
    let t = tables(c, &l.precompiled, fit.verdict(c)?, modes.second);
    let f = TaxForm {
        second: modes.second,
        offchain: modes.offchain,
        audited: modes.audited,
        auditor_word: fit.copies(modes),
        signer: NATIVE_EVM,
        ..TaxForm::default()
    };
    let cost = t.cost(&f)?.ok_or(SdkError::GasUnquoted)?;
    Ok(crate::tax::fit::within(cost, l.regular, l.block))
}

impl Taxed<'_> {
    /// The form of the taxed step B, by which its gas rows go.
    fn form(&self, fit: &Fit, modes: &Modes) -> TaxForm {
        let sealed = self.terms.meta.is_some() && self.terms.seal != PqzTaxSeal::HandedOver;
        let opening = self.read.class().opening();
        TaxForm {
            opening,
            second: modes.second,
            offchain: modes.offchain,
            hidden_fee: self.terms.fee.is_some(),
            audited: modes.audited,
            envelopes: match self.terms.seal {
                _ if !sealed || opening => 0,
                PqzTaxSeal::PayeeAndTaxAccount => 2,
                _ => 1,
            },
            reference: sealed && opening,
            proof_store: self.read.proof_store,
            auditor_word: fit.copies(modes),
            // nobody signs it, and it folds no account of the payer's
            signer: NATIVE_EVM,
            credits: 0,
            materialised: false,
            // a payout keeps no memo and makes no debit's record
            memo: false,
            version: false,
            // its fee is step A's, paid from the pool
            public_fee: false,
        }
    }

    /// Whether every transaction of the payment fits the chain's limits, before the first is built, and what is said of the ways out.
    pub(super) fn fits(
        &self,
        c: (&Sdk, &ChainProfile),
        (fit, modes): (&Fit, &Modes),
        (first, fees, link): (Entry, &Fees, bool),
        reads: &Reads,
        v: &Verifier,
    ) -> Result<Vec<tax::Line>, SdkError> {
        let paid = |f: Option<u64>| f.is_some_and(|f| f > 0);
        let l = Later::Link {
            after_step_a: true,
            fee: fees.fee > 0,
            link_fee: paid(fees.fee_l),
        };
        let b = Later::StepB {
            fee: paid(fees.fee_b),
            auditor: fit.copies(modes),
        };
        let link = link.then(|| fit.cost(c, modes, (Entry::Link, fresh_slots(l))));
        let o = Others {
            step_a: fit.cost(c, modes, (first, 0))?,
            link: link.transpose()?,
            untaxed_step_b: fit.cost(c, modes, (Entry::StepB, fresh_slots(b)))?,
        };
        let l = reads.limits(c.0, c.1)?;
        let t = tables(c, &l.precompiled, fit.verdict(c)?, modes.second);
        let fits = tax::operation_fits(&t, &self.form(fit, modes), &o, l.regular, l.block)?;
        Ok(tax::lines(fits, v, modes.second))
    }

    /// The taxed step B alone, before one is built after step A; its quote is then over the same rows.
    fn step_b_fits(
        &self,
        c: (&Sdk, &ChainProfile),
        (fit, modes): (&Fit, &Modes),
        reads: &mut Reads,
    ) -> Result<(), SdkError> {
        let l = reads.limits(c.0, c.1)?;
        let t = tables(c, &l.precompiled, fit.verdict(c)?, modes.second);
        let f = self.form(fit, modes);
        let sum = crate::tax::fit::execution(t.rows, t.opt_in, t.tables, t.entry, &f)?;
        let sum = sum.ok_or(SdkError::GasUnquoted)?;
        tax::form_fits(&t, &f, l.regular, l.block)?;
        reads.quoted_over(Some(sum))
    }

    /// The deposits that may have funded a spend made now, from the pages at hand and never from a read made for it.
    pub(super) async fn deposits(
        &self,
        w: &Words<'_>,
        tip: &Tip,
        l: &NoteLine,
    ) -> Result<Candidates, SdkError> {
        let of = |no: u64| w.deposit(no);
        let all: Vec<Deposit> = match tip.association {
            // those the head's root admits
            CHAIN_DERIVED => tip.deposits.clone(),
            _ => (0..w.f.deposits).map_while(of).collect(),
        };
        // the list whose root the spent note's own path is held to
        let listed = match tip.association {
            NAMED_ASP => {
                let label = super::asp::label(&w.token, l.deposit_no)?;
                let lists = super::asp::lists(w.kept, &w.token, (&[], &tip.head.asp), None);
                let mut held = lists.await?.held;
                let mut roots = tip.head.asp.iter();
                let l = roots.find_map(|r| held.remove(r).filter(|l| l.labels.contains(&label)));
                Some(l.ok_or(SdkError::Argument)?.labels)
            }
            _ => None,
        };
        let lines = w.lines(&held(w).await?).await?;
        let ended = lines.iter().filter(|l| l.end == End::Ragequit);
        let ended: BTreeSet<u64> = ended.map(|l| l.deposit_no).collect();
        let mut of = BTreeMap::<Option<u64>, u32>::new();
        for (no, d) in (0..).zip(&all) {
            let out = d.status != LANDED
                || ended.contains(&no)
                || (tip.association == CHAIN_DERIVED && d.excluded);
            // ponytail: one label hash a deposit; a list by position would spare it
            let admitted = |l: &BTreeSet<_>| Ok(l.contains(&super::asp::label(&w.token, no)?));
            if out || !listed.as_ref().map_or(Ok::<_, SdkError>(true), admitted)? {
                continue;
            }
            let v = (d.source != HIDDEN).then_some(d.denomination);
            let n = of.entry(v).or_default();
            *n = n.saturating_add(1);
        }
        let log = w.h.spends.iter().take(w.f.spends as usize);
        let exits = log.filter(|s| s.spendEvent == 2).count();
        Ok(Candidates {
            of: of.into_iter().collect(),
            foreign: exits.saturating_sub(ended.len()) as u64,
        })
    }
}

/// The values of `s` a confirmation holds the taxed step B to: all of them but the salt, the last block, which are each build's own, and
/// what step A alone showed.
fn words(s: &PqzPoolTaxShown) -> Result<Value, SdkError> {
    let mut b = s.step_b.clone();
    let o = b.as_object_mut().ok_or(SdkError::Internal)?;
    o.remove("salt");
    o.remove("validUntilBlock");
    let a = s.auditor.map(|(ua, epoch, v)| json!([hex(&ua), epoch, v]));
    let readers: Vec<String> = s.pay_no_readers.iter().map(|u| hex(u)).collect();
    let warned = s.warnings.iter();
    let warned = warned.filter(|w| **w != PqzPoolTaxWarning::CreatorRecognizes);
    let warned: Vec<&str> = warned.map(|w| warning(*w).0).collect();
    Ok(
        json!({"payee": hex(&s.payee), "stepB": b, "net": s.net, "tax": s.tax, "hiddenFee": s.hidden_fee,
        "feeB": s.fee_b, "auditor": a, "readers": readers, "envelopes": s.envelopes, "warnings": warned,
        "feasible": feasible(s.feasible, FEW).1}),
    )
}

/// What the review says of the payment's second auditor, and its refusals before (SAU-0004, SAU-0040); `before`: no step A is out yet, which
/// is when what the pool costs and the private way are said, and that only a payout that names it can follow.
fn second_lines(
    read: &Read,
    ua: W,
    terms: &Terms,
    (pay_id, before): (W, bool),
) -> Result<Vec<ReviewField>, SdkError> {
    let second = pqz_second::second_of(read, ua)?;
    let parties = [read.payee, read.tax_account].into_iter();
    let parties = parties.chain(terms.fee.map(|f| f.0));
    let parties = parties.chain((read.auditor != [0; 32]).then_some(read.auditor));
    second.apart(&parties.collect::<Vec<_>>())?;
    let form = pqz_second::Form::Pool {
        steps: before,
        taxed: true,
    };
    let mut out = second.told(form, Some(pay_id));
    if before {
        out.push(paid_second::reference(&pay_id));
    } else {
        let past = ["secondAuditor.cost", "secondAuditor.private"];
        out.retain(|f| !past.contains(&&*f.name));
    }
    Ok(out)
}

/// A warning's name and what a wallet shows.
fn warning(w: PqzPoolTaxWarning) -> (&'static str, &'static str) {
    match w {
        PqzPoolTaxWarning::FeeAboveQuote => (
            "warning.feeAboveQuote",
            "the hidden fee is above what the relayer asked",
        ),
        PqzPoolTaxWarning::FeeAboveFloor => (
            "warning.feeAboveFloor",
            "the hidden fee is above the token's public floor, and no quote says why",
        ),
        PqzPoolTaxWarning::PaidPayId => (
            // the operations themselves are the review's own row, `warning.paid`
            "warning.reference",
            "another payment of this wallet carries this reference",
        ),
        PqzPoolTaxWarning::BundleDiffers => (
            "warning.bundle",
            "the seller's own keys are not the registry's: the registry's are used",
        ),
        PqzPoolTaxWarning::CreatorRecognizes => (
            "warning.creator",
            "whoever made the note that is spent will recognize this payment",
        ),
    }
}

/// The count as a line, and as a word that tells two of them apart.
fn feasible(f: PqzPoolTaxFeasible, few: u64) -> (Option<ReviewField>, String) {
    match f {
        PqzPoolTaxFeasible::Unknown => (
            Some(line(
                "warning.deposit",
                "how many deposits could have paid is unknown: this payment may show which deposit paid",
            )),
            "unknown".into(),
        ),
        PqzPoolTaxFeasible::One => (
            Some(line(
                "warning.deposit",
                "one feasible deposit: this payment shows which deposit paid",
            )),
            "one".into(),
        ),
        PqzPoolTaxFeasible::MaybeOne => (
            Some(line(
                "warning.deposit",
                "possibly one feasible deposit: this payment may show which deposit paid",
            )),
            "maybe-one".into(),
        ),
        PqzPoolTaxFeasible::Of(n) => (
            (n < few).then(|| line("deposits.feasible", &n.to_string())),
            n.to_string(),
        ),
    }
}

/// The hidden fee's share of the whole amount paid, in millionths, never below what it is.
fn share(s: &PqzPoolTaxShown) -> u128 {
    let fee = u128::from(s.hidden_fee) * 10u128.pow(6);
    fee.div_ceil(u128::from(s.total).max(1))
}

/// Everything the person confirms.
fn fields(
    s: &PqzPoolTaxShown,
    terms: &Terms,
    read: &Read,
    said: &[tax::Line],
    few: u64,
) -> Result<Vec<ReviewField>, SdkError> {
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let class = read.classes.iter().find(|c| c.id == s.class.id);
    let mode = class.and_then(|c| c.mode).ok_or(SdkError::Internal)?;
    let w = s.class.words;
    let account = s.step_b.get("taxAccount").ok_or(SdkError::Internal)?;
    let mut out = vec![
        line("payment.payee", &hex(&s.payee)),
        line("payment.net", &s.net.to_string()),
        line("payment.tax", &s.tax.to_string()),
        line("payment.taxAccount", &text(account)),
        line("payment.taxClass", &s.class.id.to_string()),
        line("payment.taxMode", &mode.to_string()),
        line("payment.taxRateLo", &w.rate_lo.to_string()),
        line("payment.taxFloor", &w.floor.to_string()),
        line("payment.taxRateHi", &w.rate_hi.to_string()),
        line("payment.taxCap", &w.cap.to_string()),
        line("payment.hiddenFee", &s.hidden_fee.to_string()),
        line("payment.hiddenFeePpm", &share(s).to_string()),
        line("payment.feeB", &s.fee_b.to_string()),
        line("payment.total", &s.total.to_string()),
    ];
    if let Some((value, change)) = s.note {
        out.push(line("note.value", &value.to_string()));
        out.push(line("note.change", &change.to_string()));
    }
    // the auditor in force when step A lands is the one that reads the payment (PPX-0030)
    if let Some((ua, epoch, version)) = s.auditor {
        out.extend([
            line("payment.auditor", &hex(&ua)),
            line("payment.auditorEpoch", &epoch.to_string()),
            line("payment.auditorKeyVersion", &version.to_string()),
        ]);
    }
    let coming = read.announced.iter().find(|(c, _)| *c == s.class.id);
    if let Some((_, at)) = coming {
        out.push(line("payment.taxClassChangesAt", &at.to_string()));
    }
    if let Some((least, at)) = read.min_announced {
        out.push(line("payment.minAmtAnnounced", &least.to_string()));
        out.push(line("payment.minAmtChangesAt", &at.to_string()));
    }
    let readers = s.pay_no_readers.iter();
    out.extend(readers.map(|ua| line("payment.payNoReader", &hex(ua))));
    if let Some(signed) = terms.signed {
        let signed = if signed { "signed" } else { "NOT SIGNED" };
        out.push(field("invoice", signed, signed, Source::Request));
    }
    if let Some((salt, no)) = &terms.meta {
        out.push(line("reference.payNo", &hex(no)));
        out.push(line("reference.salt", &hex(salt)));
    }
    for (role, version) in &s.envelopes {
        let role = if *role == 0 { "payee" } else { "taxAccount" };
        out.push(line(&format!("envelope.{role}"), &version.to_string()));
    }
    let structs = [
        ("stepA", s.step_a.as_ref()),
        ("link", s.link.as_ref()),
        ("stepB", Some(&s.step_b)),
    ];
    for (name, v) in structs {
        for (k, v) in v.and_then(Value::as_object).into_iter().flatten() {
            out.push(line(&format!("{name}.{k}"), &text(v)));
        }
    }
    let n = structs.iter().filter(|(_, v)| v.is_some()).count();
    out.push(line("transactions", &n.to_string()));
    out.extend(s.warnings.iter().map(|w| {
        let (name, v) = warning(*w);
        line(name, v)
    }));
    out.extend(feasible(s.feasible, few).0);
    if s.auditor.is_some() {
        let v = "the token's auditor can tell the deposit from fewer than the public can";
        out.push(line("deposits.auditor", v));
    }
    out.extend(said.iter().map(|(name, v)| line(name, v)));
    Ok(out)
}

/// The builder's refusals by their own names.
fn checked<T>(r: Result<T, TaxError>) -> Result<T, SdkError> {
    r.map_err(SdkError::from)
}

fn spender(h: Handle) -> Result<scaas_ua::facade::pqz_pool::PqzPoolSpend, SdkError> {
    match h {
        Handle::Spend(k) => Ok(k),
        _ => Err(SdkError::Internal),
    }
}

/// The payment's operations as the chain has them, those of its reference handed back in `confirmed`.
fn told(
    seed: &crate::vault::OpenSeed,
    (chain, at): (&str, &At<'_>),
    (name, before): (&str, &Sent),
    pay_id: &W,
    confirmed: Option<&[String]>,
) -> Result<state::Told, SdkError> {
    let of = reference_name(seed, (&at.chain_uid, &at.token), pay_id)?;
    let token = hex(&at.token);
    let to = (chain, token.as_str());
    let told = state::same_reference(&before.rows, &before.stubs, name, to, &hex(pay_id), of);
    if let Some(c) = confirmed {
        let others: Vec<String> = told.others.iter().map(|x| x.1.clone()).collect();
        told_of(&others, c)?;
    }
    Ok(told)
}

/// Whether a refusal of the chain, the node or the verifier names a changed value of one of the builds `since`, or may stand for one: a
/// proof that no longer verifies is how a key rotated inside its epoch shows (PPX-0013).
fn refused(rows: &[state::Row], name: &str, since: &[String]) -> bool {
    let proof = |r: &state::Row| {
        let why = r.refusal.as_deref().unwrap_or_default();
        crate::op::row::names(why, "ProofRejected()")
            || (why.contains("POOL_NOT_ADMITTED") && why.contains("proof"))
    };
    rows.iter().any(|r| {
        let salt = r.message.get("salt").and_then(Value::as_str);
        r.pays(name)
            && [ENTRY, ENTRY_SECOND].contains(&r.entry.as_str())
            && salt.is_some_and(|s| since.iter().any(|x| x == s))
            && (changed(r) || proof(r))
    })
}

/// The kept record of `payment` where it is of this chain and token.
async fn place(
    sdk: &Sdk,
    seed: (&crate::vault::OpenSeed, W),
    (payment, payee): (&str, &W),
    (chain, token): (&str, &[u8; 20]),
) -> Result<(Slot, Option<Record>), SdkError> {
    if payment.is_empty() || payment.len() > PAYMENT_MAX {
        return Err(SdkError::Argument);
    }
    let (slot, r) = Slot::load(sdk, seed, payment, payee).await?;
    let r = r.filter(|r| (r.read.chain.as_str(), &r.read.token) == (chain, token));
    Ok((slot, r))
}

/// The own account pays itself nothing: no hidden fee, no public one for step B (PQP-0093).
fn own_pays_nothing(by: &PqzAnonCarrier, t: &PqzAnonTaxTerms) -> Result<(), SdkError> {
    let PqzAnonCarrier::Own { fee_b, fee_l, .. } = by else {
        return Ok(());
    };
    for f in [fee_b, fee_l].into_iter().flatten() {
        if units(f)? != 0 {
            return Err(SdkError::Argument);
        }
    }
    match fee_leg(&t.hidden_fee)? {
        Some(_) => Err(SdkError::Argument),
        None => Ok(()),
    }
}

async fn review(sdk: &Arc<Sdk>, r: PqzAnonTaxPay) -> Result<Arc<PqzAnonTaxReview>, SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, &r.scan.chain)?;
    crate::op::kind_enabled(&chain_profile, "pqz")?;
    own_confirmed(Some(&r.by))?;
    own_pays_nothing(&r.by, &r.terms)?;
    if r.after_blocks == 0 {
        return Err(SdkError::Argument);
    }
    if let PqzTaxPay::Invoice { invoice, .. } = &r.terms.pay {
        invoice.checked(chain_id)?;
    }
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let (ua, seed) = (word32(&r.scan.ua)?, sdk.open_seed(&r.scan.seed)?);
    let payee = payee_of(&r.terms.pay, sdk.now())?;
    let second = r.second_auditor.as_deref().map(second_ua).transpose()?;
    let mut ask = asked(
        payee,
        fee_leg(&r.terms.hidden_fee)?,
        &r.terms.reference,
        (&r.read_with, r.read_agreed),
    )?;
    ask.second = second;
    let of = (r.scan.chain.as_str(), &at.token);
    let (mut slot, kept) = place(sdk, (&seed, ua), (&r.payment, &payee), of).await?;
    let lost = slot.was.is_some() && kept.is_none();
    let before = sent(sdk, &slot.name, true).await?;
    told_of(&before.paid, &r.paid_confirmed)?;
    // a balance's nonce is spent and no landing of it was seen: nobody can say that it was not paid. A note another attempt spent
    // is no such nonce, and one from the pool that may land is looked at below, against this note
    if before.all.spent() {
        return Err(SdkError::PaymentNonceSpent);
    }
    if before.balance_open(&slot.name) {
        return Err(SdkError::LaneCommitted);
    }
    let to = (r.scan.chain.as_str(), r.scan.token.as_str());
    let name = slot.name.clone();
    let stale = |s: &[String]| refused(&before.rows, &name, s);
    let record = kept_read(sdk, to, &ask, (&mut slot, kept), true, stale).await?;
    let pay = amounts(
        &r.terms.pay,
        &r.scan.token,
        &record,
        &ua,
        &chain_profile.chain_uid,
        sdk.now(),
    )?;
    let terms = Terms::of(&r.terms, &pay)?;
    let (payment, pay_id) = terms.payment(&record.read)?;
    let told = told(
        &seed,
        (&r.scan.chain, &at),
        (&slot.name, &before),
        &pay_id,
        Some(&r.paid_confirmed),
    )?;
    let paid = match told.others.is_empty() {
        true => vec![],
        false => vec![pay_id],
    };
    // a step A of this payment that may still land: this is another attempt of it, on the same note
    let live = |x: &&state::Row| x.pays(&slot.name) && x.may_land() && x.pqz_pool.is_some();
    let live: Vec<_> = before.rows.iter().filter(live).collect();
    let group = live.last().and_then(|x| x.pqz_pool.as_ref());
    let turn = match group {
        None => Turn::First,
        Some(p) => Turn::Next {
            of: p.group.clone(),
            by: Some(r.by.clone()),
        },
    };
    let ask = PqzAnonWithdraw {
        scan: r.scan.clone(),
        note: r.note,
        position: r.position,
        payout: PqzAnonPayout::Hidden {
            request: String::new(),
        },
        amount: terms.total()?.to_string(),
        by: r.by.clone(),
        payee: r.payee.clone(),
        confirmed: r.confirmed.clone(),
        change: r.change.clone(),
        valid_blocks: r.valid_blocks,
        second_auditor: second.map(|ua| PqzSecondAuditor {
            ua: hex(&ua),
            pay_id: Some(hex(&pay_id)),
            confirm: None,
        }),
    };
    let mut of_second = match second {
        Some(c) => second_lines(&record.read, c, &terms, (pay_id, true))?,
        None => vec![],
    };
    let x = Taxed {
        read: &record.read,
        terms: &terms,
    };
    let d = draft(sdk, ask, turn, Some(&x)).await?;
    let found = d.taxed.as_ref().ok_or(SdkError::Internal)?;
    let until = d.until.checked_add(r.after_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    child_bound(d.until, until, d.o.margin)?;
    let by = sender_of(&d.o, until);
    let fees = d.o.fees;
    let deposits = found.deposits.clone();
    let counted = deposits.with(fees.fee.saturating_add(fees.fee_l.unwrap_or(0)));
    let link = d.modes.link.then_some(by);
    let args = json!({"args": d.body.get("args").ok_or(SdkError::Internal)?});
    let (read, quote) = (record.read.clone(), terms.quote);
    let k = spender(spend_handle(sdk, &r.scan)?)?;
    let prepared = sdk
        .heavy(move || {
            let none = PqzPoolHandles::default();
            let made = read.with(|b| {
                let p = PqzPoolTaxPay {
                    read: b,
                    pay: &payment,
                    sender: by,
                    bundle: None,
                    quote,
                    paid: &paid,
                    deposits: Some(&counted),
                    second_auditor: second,
                };
                let cache = &mut KeyCache::default();
                let fee_b = fees.fee_b.unwrap_or(0);
                k.with_spend_args(&args, &none, |a| {
                    k.prepare_tax_payment(a, fee_b, link, &p, cache)
                })
            })?;
            checked(made?)
        })
        .await?;
    let shown = prepared.shown();
    let step_a = shown.step_a.as_ref().ok_or(SdkError::Internal)?;
    let key = nullifier_key(&word_of(step_a, "nullifier")?);
    let same = |x: &&state::Row| match x.pqz_pool.as_ref().map(|p| &p.ends) {
        Some(Ends::FirstSpend { key: k, .. }) => *k == key,
        _ => false,
    };
    // from another note both would pay
    if !live.iter().all(same) {
        return Err(SdkError::LaneCommitted);
    }
    let mut out = fields(
        shown,
        &terms,
        &record.read,
        &found.lines,
        r.least_deposits.unwrap_or(FEW),
    )?;
    if lost {
        let v = "what this payment was built from was lost and is read anew";
        out.push(line("warning.record", v));
    }
    let named: Vec<&str> = before.paid.iter().map(String::as_str).collect();
    let others = told.others.iter().map(|x| x.1.as_str());
    let named: Vec<&str> = named.into_iter().chain(others).collect();
    if !named.is_empty() {
        let v = named.join(", ");
        let v = format!("this payment or its reference is already paid, or is on its way: {v}");
        out.push(line("warning.paid", &v));
    }
    // a public fee beside a second auditor may stand where a hidden one did not fit: the person sees that it is public
    if second.is_some() && fees.fee > 0 {
        let to = Some(d.o.fee_recipient).filter(|f| *f != [0; 32]);
        let to = to.map(|f| hex(&f));
        of_second.push(visible_fee(&fees.fee.to_string(), to.as_deref()));
    }
    out.extend(of_second);
    out.extend(own_lines(&r.by, &d.o));
    let step = Step {
        salt: hex(&word_of(step_a, "salt")?),
        shown: words(shown)?,
        terms,
        second,
        by: By {
            relayer: d.o.relayer,
            fee_recipient: d.o.fee_recipient,
            door: Some(d.o.door.clone()).filter(|d| !d.is_empty()),
            margin: d.o.margin,
        },
        until,
        deposits: Some(deposits),
        least_deposits: r.least_deposits,
    };
    let one_deposit = asks(shown);
    let past = before.past;
    let ready = StepA {
        draft: d,
        scan: r.scan,
        prepared,
        step,
        bound: Bound {
            record,
            slot,
            past,
            told,
        },
    };
    Ok(Arc::new(PqzAnonTaxReview {
        fields: out,
        one_deposit,
        ready: Mutex::new(Some(Ready::StepA(Box::new(ready)))),
    }))
}

fn asks(s: &PqzPoolTaxShown) -> bool {
    !matches!(s.feasible, PqzPoolTaxFeasible::Of(_))
}

fn sender_of(o: &Offer, until: u64) -> PqzPoolSender {
    PqzPoolSender {
        relayer: o.relayer,
        fee_recipient: o.fee_recipient,
        valid_until_block: until,
    }
}

fn own_lines(by: &PqzAnonCarrier, o: &Offer) -> Vec<ReviewField> {
    match by {
        PqzAnonCarrier::Relayer { .. } => vec![],
        PqzAnonCarrier::Own { .. } => Way::Own(Address::from(o.relayer)).lines(
            "this account sends it: the chain shows it beside this withdrawal, its nullifier and its payout, for good",
        ),
    }
}

async fn pay(
    sdk: &Arc<Sdk>,
    review: &PqzAnonTaxReview,
    one_deposit: bool,
) -> Result<Arc<Prepared>, SdkError> {
    if review.one_deposit && !one_deposit {
        return Err(SdkError::ConfirmationMissing);
    }
    let ready = {
        let mut r = review.ready.lock().unwrap_or_else(PoisonError::into_inner);
        r.take()
    };
    let p = match ready.ok_or(SdkError::Argument)? {
        Ready::StepA(a) => step_a(sdk, *a, one_deposit).await?,
        Ready::StepB(b) => step_b(sdk, *b, one_deposit).await?,
    };
    reviewed(sdk, p).await
}

/// `p` with what `submit` checks and writes beside its row: `step` in the payment's record.
fn bind(p: &Prepared, mut b: Bound, step: Step) -> Result<(), SdkError> {
    let side = b.record.pool.get_or_insert_with(Side::default);
    side.steps.retain(|s| s.salt != step.salt);
    side.steps.push(step);
    let paying = state::Paying {
        read_at: None,
        record: Some(b.slot.seal(&b.record)?),
        name: b.slot.name,
        seen: b.past,
        told: b.told,
    };
    p.t.paying.set(paying).map_err(|_| SdkError::Internal)
}

/// Step A of the confirmed payment: the pool's own, nothing in it says "taxed".
async fn step_a(sdk: &Arc<Sdk>, a: StepA, one_deposit: bool) -> Result<Arc<Prepared>, SdkError> {
    let k = spender(spend_handle(sdk, &a.scan)?)?;
    let args = json!({"args": a.draft.body.get("args").ok_or(SdkError::Internal)?});
    let prepared = a.prepared;
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let built = sdk
        .heavy(move || {
            let c = PqzPoolTaxConfirmed {
                shown: prepared.shown().clone(),
                one_deposit,
            };
            let none = PqzPoolHandles::default();
            let b = k.with_spend_args(&args, &none, |a| k.prove_tax_step_a(a, &prepared, &c))?;
            let b = checked(b)?;
            Ok(json!({"op": b.op, "stmt": hex(&b.stmt), "proof": hex(&b.proof), "a": b.second}))
        })
        .await?;
    let p = entered(sdk, a.draft, built).await?;
    bind(&p, a.bound, a.step)?;
    Ok(p)
}

/// The taxed step B of the confirmed payment.
async fn step_b(sdk: &Arc<Sdk>, b: StepB, one_deposit: bool) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &b.scan.chain, &b.scan.token)?;
    super::public::room(sdk, 1).await?;
    let k = spender(spend_handle(sdk, &b.scan)?)?;
    let (prepared, landed) = (b.prepared, b.landed);
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let built = sdk
        .heavy(move || {
            let c = PqzPoolTaxConfirmed {
                shown: prepared.shown().clone(),
                one_deposit,
            };
            checked(k.prove_tax_step_b(&prepared, &landed, &c))
        })
        .await?;
    let mut bound = b.bound;
    bound.record.salts.push(hex(&word_of(&built.op, "salt")?));
    let key = nullifier_key(&word_of(&built.op, "nullifier")?);
    let args = json!({"b": built.op.clone(), "out": built.out, "proof": hex(&built.proof),
        "pqzVerdict": no_verdict()});
    // the caller's own account, or the seller: never the payer as such (VS-0003)
    let made = json!({"stmt": hex(&built.stmt), "proof": hex(&built.proof)});
    let own = b.step.by.door.is_none();
    let (subject, by) = party(own, &b.step.by.relayer, &b.payee, &b.scan)?;
    let of_entry = (Entry::PayWithTax.called(&b.modes), &args);
    let verdict = super::auth::verdict(
        (&at, &b.t),
        of_entry,
        &made,
        (&subject, Some(by)),
        Some(&b.payee),
    )?;
    let p = finish(Built {
        at: &at,
        name: match b.modes.second {
            true => "PqzPoolPayWithTaxSecondAuditor",
            false => "PqzPoolPayWithTax",
        },
        class: Class::Continuation,
        args,
        message: built.op,
        signer: KeyRef::Signed {
            signer: hex(&b.payee),
        },
        kind: NATIVE_EVM,
        reads: b.reads,
        hash_carry: b.t.hash_carry,
        review: b.fields,
        ends: Ends::Continuation {
            key,
            event: if b.modes.second { 10 } else { 6 },
        },
        until: b.until,
        from: b.from,
        entry: Entry::PayWithTax,
        modes: b.modes,
        place: b.place,
        verdict,
    })?;
    bind(&p, bound, b.step)?;
    Ok(p)
}

/// What the public words make certain of a hidden fee: what a gateway counts it as, and what its row says it pays.
fn certain(read: &Read, terms: &Terms) -> u64 {
    let least = read.fee_floor_at_least();
    terms.fee.map_or(0, |f| f.1.min(least))
}

/// What the person must know before the seller's step B where the payment `name` left from a balance too, and that one is over: refusing
/// would strand the amount, which step A holds for the seller alone. `None`: none did, or it can never have paid.
fn twice(before: &Sent, name: &str) -> Option<ReviewField> {
    let ops = before.balance_paid(name).join(", ");
    (!ops.is_empty()).then(|| {
        let v = format!("this payment may already have been paid from a balance ({ops}): pay the seller now as well, or leave the amount in step A");
        line("warning.paid", &v)
    })
}

async fn next(sdk: &Arc<Sdk>, r: PqzAnonTaxContinue) -> Result<PqzAnonTaxNext, SdkError> {
    if let Some(by) = &r.by {
        displayed(by)?;
    }
    if r.valid_blocks == 0 {
        return Err(SdkError::Argument);
    }
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let (ua, seed) = (word32(&r.scan.ua)?, sdk.open_seed(&r.scan.seed)?);
    let payee = word32(&r.payee)?;
    let of = (r.scan.chain.as_str(), &at.token);
    let (mut slot, kept) = place(sdk, (&seed, ua), (&r.payment, &payee), of).await?;
    if r.untaxed {
        let by = r.by.unwrap_or(PqzAnonOwedBy::Relayer);
        let before = sent(sdk, &slot.name, true).await?;
        let finish = Finish::Untaxed {
            balance_open: before.balance_open(&slot.name),
            twice: twice(&before, &slot.name),
        };
        let o = owed(sdk, r.scan, r.nullifier, by, r.valid_blocks, finish).await?;
        return Ok(PqzAnonTaxNext::Owed(o));
    }
    let nf = r.nullifier.to_ascii_lowercase();
    let key = nullifier_key(&unhex(&nf)?);
    let h = spend_handle(sdk, &r.scan)?;
    let on = On::of(sdk, &r.scan, &h, Tier::Spend)?;
    let (chain_profile, chain_id, pool) = evm(sdk, &r.scan.chain)?;
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let Some(seen) = pages.seen.clone() else {
        return Ok(PqzAnonTaxNext::Owed(PqzAnonOwed::Waits));
    };
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let reader = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let token = token_json(&reader, &seen.facts);
    let w = Words::new(&on.who, (&pages, &st.held, &seen.facts), token.clone());
    let record = w.spend(&nf)?;
    let linked =
        |s: &super::pages::Spend| el(&s.link.linkCommit) == super::pages::El::ZERO || s.link.linked;
    let Some(s) = record.filter(|s| linked(s)) else {
        // the link first, and before the record is in a committed scan nothing but it
        let k = kept.ok_or(SdkError::TaxReadUnconfirmed)?;
        if k.proposed.is_some() {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        let by = r.by.unwrap_or(PqzAnonOwedBy::Relayer);
        let finish = Finish::Taxed(&k.read);
        let o = owed(sdk, r.scan, r.nullifier, by, r.valid_blocks, finish).await?;
        return Ok(PqzAnonTaxNext::Owed(o));
    };
    let a = &s.stepA;
    // its step B names the second auditor of its step A, under the reference that one fixed
    let second = match super::pages::seconded(s) {
        true => {
            let s = st.held.second.get(&alloy::primitives::B256::from(key));
            let s = s.ok_or_else(super::pages::node_fault)?;
            Some(PqzPoolStepASecond {
                ua: s.secondAuditorUA.0,
                pay_id: s.payId.0,
            })
        }
        false => None,
    };
    if !(second.is_some() || s.nullifier.kind == 3) || a.recipient.0 != payee {
        return Err(SdkError::Argument);
    }
    // the record is not believed against what was confirmed here: by the row of its step A, or by the payment's record below
    let named = second.map(|c| (c.ua, c.pay_id));
    as_chosen(sdk, of, (key, s), named).await?;
    if a.consumed {
        return Ok(PqzAnonTaxNext::Owed(PqzAnonOwed::Landed));
    }
    let digest = |e: &super::pages::El| -> [u64; 8] {
        let mut out = [0; 8];
        for (o, w) in out.iter_mut().zip(e.as_slice().as_chunks::<8>().0) {
            *o = u64::from_be_bytes(*w);
        }
        out
    };
    let nullifier = unhex(&nf)?;
    let landed = PqzPoolTaxLanded {
        record: PqzPoolStepARecord {
            nullifier: digest(
                &super::pages::El::try_from(nullifier.as_slice())
                    .map_err(|_| SdkError::Argument)?,
            ),
            salt: s.nullifier.salt.0,
            cw: digest(&el(&a.cw)),
            w_memo: a.wMemo.0,
            recipient: payee,
        },
        fee_b: a.feeB,
        auditor_epoch: a.auditorEpoch.into(),
        second_auditor: second,
    };
    let fees_a = s.nullifier.fee.checked_add(s.link.feeL);
    let fees_a = fees_a.ok_or_else(super::pages::node_fault)?;
    let salt = hex(&landed.record.salt);
    let current = |ua: &W| st.keys.version(ua);

    let before = sent(sdk, &slot.name, true).await?;
    // step A landed, and the person was told so and paid from a balance too: the seller's step B waits for its end
    if before.balance_open(&slot.name) {
        return Err(SdkError::LaneCommitted);
    }
    let step = kept.as_ref().and_then(|k| k.pool.as_ref());
    let step = step.and_then(|p| p.steps.iter().find(|s| s.salt == salt));
    let step = step.cloned();
    if let Some(s) = &step {
        let pay_id = referenced(s.terms.meta, s.terms.seal, false)?.0;
        if s.second.map(|ua| (ua, pay_id)) != named {
            return Err(super::pages::node_fault());
        }
    }
    let ask = match (&r.terms, &kept) {
        (Some(t), _) => {
            if payee_of(&t.pay, sdk.now())? != payee {
                return Err(SdkError::Argument);
            }
            if let PqzTaxPay::Invoice { invoice, .. } = &t.pay {
                invoice.checked(chain_id)?;
            }
            let read = (r.read_with.as_slice(), r.read_agreed);
            Ask {
                second: second.map(|c| c.ua),
                ..asked(payee, fee_leg(&t.hidden_fee)?, &t.reference, read)?
            }
        }
        (None, Some(k)) if step.is_some() => k.ask.clone(),
        // nothing kept says what was confirmed: the person gives the payment again
        (None, _) => return Err(SdkError::TaxReadUnconfirmed),
    };
    let anew = kept.is_none();
    let to = (r.scan.chain.as_str(), r.scan.token.as_str());
    let name = slot.name.clone();
    let stale = |s: &[String]| refused(&before.rows, &name, s);
    let record = kept_read(sdk, to, &ask, (&mut slot, kept), r.terms.is_some(), stale).await?;
    if anew {
        tax::as_late(&record.read, seen.block.number)?;
    }
    tax::serves(&record.read, landed.auditor_epoch)?;
    // a key the last scan saw replaced: a proof under the old one is refused (PPX-0013)
    let auditor = record.read.auditor_key();
    let seller = record.read.key_version(&payee).map(|v| (payee, v));
    let named = match second {
        Some(c) => Some((c.ua, record.read.second_version(&c.ua)?)),
        None => None,
    };
    for (ua, v) in auditor.into_iter().chain(seller).chain(named) {
        if current(&ua).is_some_and(|now| now != v) {
            return Err(SdkError::TaxReadUnconfirmed);
        }
    }
    let terms = match &r.terms {
        Some(t) => {
            let uid = &chain_profile.chain_uid;
            let pay = amounts(&t.pay, &r.scan.token, &record, &ua, uid, sdk.now())?;
            Terms::of(t, &pay)?
        }
        None => step.as_ref().ok_or(SdkError::Internal)?.terms.clone(),
    };
    // --- the withdraw's own reads, naming no party ---
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let tip = reader.tip(st.held.leaves.len(), false).await?;
    let fit = Fit::read(sdk, &r.scan.chain, at.token, None).await?;
    let gateways = match r.by {
        Some(PqzAnonOwedBy::Relayer) => said(sdk, &r.scan.chain, &at.token).await?,
        _ => vec![],
    };
    let signer = KeyRef::Signed {
        signer: hex(&payee),
    };
    let mut reads = Op::reads(sdk, &r.scan.chain, "pqz", &signer, None)
        .await?
        .with_quote(sdk, &r.scan.chain, &signer, at.token)
        .await?
        .checked(fit.check((sdk, &chain_profile))?)?;
    let tries = tries_of(sdk, (&r.scan.chain, &at.token), key).await?;
    // --- no request from here ---
    // of a note of this wallet's own
    spent(&w, &nf).await?;
    let x = Taxed {
        read: &record.read,
        terms: &terms,
    };
    let modes = match second.is_some() {
        true => paid_second::modes(modes_of(&t))?,
        false => modes_of(&t),
    };
    x.step_b_fits((sdk, &chain_profile), (&fit, &modes), &mut reads)?;
    let tried = tries.as_ref().map(Tries::tried).unwrap_or_default();
    let by = match (&r.by, &step) {
        (Some(by), _) => {
            let (o, door) = match sender(
                by,
                (&gateways, t.offchain),
                (Tx::StepB, landed.fee_b),
                &tried,
            )? {
                Ok(o) => o,
                Err(e) => return Ok(PqzAnonTaxNext::Owed(e)),
            };
            // whoever sends it from an account of the person's is paid nothing hidden (PQP-0093)
            if !door && terms.fee.is_some() {
                return Err(SdkError::Argument);
            }
            By {
                relayer: o.relayer,
                fee_recipient: o.fee_recipient,
                door: door.then_some(o.door),
                margin: o.margin,
            }
        }
        (None, Some(s)) => s.by.again(&tried)?,
        (None, None) => return Err(SdkError::SubmitPathNone),
    };
    let head = tip.head.number;
    let until = match &step {
        Some(s) if s.until > head.saturating_add(by.margin) => s.until,
        _ => head.checked_add(r.valid_blocks).ok_or(SdkError::Argument)?,
    };
    let (payment, pay_id) = terms.payment(&record.read)?;
    let of_second = match second {
        // step A fixed the reference: another one's step B is refused
        Some(c) if c.pay_id != pay_id => return Err(SdkError::Argument),
        Some(c) => second_lines(&record.read, c.ua, &terms, (pay_id, false))?,
        None => vec![],
    };
    let told = told(
        &seed,
        (&r.scan.chain, &at),
        (&slot.name, &before),
        &pay_id,
        None,
    )?;
    let paid = match told.others.is_empty() {
        true => vec![],
        false => vec![pay_id],
    };
    let candidates = step.as_ref().and_then(|s| s.deposits.clone());
    let counted = candidates.as_ref().map(|c| c.with(fees_a));
    let pool_token = PqzPoolToken::read(&token)?;
    let domain = PqzPoolDomain {
        contract: at.token,
        chain_id: at.chain_id,
        chain_uid: at.chain_uid,
    };
    let rules = PqzPoolRules {
        creator: tip.creator,
        association: tip.association != 0,
        auditor_link: tip.link,
        withdraw_form: tip.form,
        auditor: tip.auditor,
        opening: tip.opening,
        key_scope: tip.scope,
        reads_agreed: true,
    };
    let send = PqzPoolSender {
        relayer: by.relayer,
        fee_recipient: by.fee_recipient,
        valid_until_block: until,
    };
    drop(w);
    drop((pages, st));
    let (read, quote) = (record.read.clone(), terms.quote);
    let k = spender(h)?;
    let prepared = sdk
        .heavy(move || {
            let made = read.with(|b| {
                let p = PqzPoolTaxPay {
                    read: b,
                    pay: &payment,
                    sender: send,
                    bundle: None,
                    quote,
                    paid: &paid,
                    deposits: counted.as_ref(),
                    second_auditor: second.map(|c| c.ua),
                };
                let cache = &mut KeyCache::default();
                k.prepare_tax_step_b(
                    &pool_token,
                    &domain,
                    &rules,
                    &landed,
                    fees_a,
                    None,
                    &p,
                    cache,
                )
            })?;
            checked(made)
        })
        .await?;
    let shown = prepared.shown();
    let now = words(shown)?;
    let same = step.as_ref().is_some_and(|s| s.shown == now);
    let least = step.as_ref().and_then(|s| s.least_deposits);
    let few = least.unwrap_or(FEW);
    let mut out = fields(shown, &terms, &record.read, &[], few)?;
    out.extend(of_second);
    if by.door.is_none() && by.relayer != [0; 20] {
        out.extend(Way::Own(Address::from(by.relayer)).lines(
            "this account sends it: the chain shows it beside the withdrawal's record, whose recipient is public, for good",
        ));
    }
    let twice = twice(&before, &slot.name);
    let same = same && twice.is_none();
    out.extend(twice);
    let one_deposit = asks(shown);
    let place = Place {
        group: tries.as_ref().map(|t| t.id.clone()),
        n: tries.as_ref().map_or(0, |t| t.count(Tx::StepB)),
        relayer: (by.relayer != [0; 20]).then_some(by.relayer),
        fee: landed.fee_b.saturating_add(certain(&record.read, &terms)),
        door: by.door.clone(),
    };
    let b = StepB {
        scan: r.scan,
        prepared,
        landed,
        step: Step {
            salt,
            terms,
            second: second.map(|c| c.ua),
            by,
            shown: now,
            until,
            deposits: candidates,
            least_deposits: least,
        },
        bound: Bound {
            record,
            slot,
            past: before.past,
            told,
        },
        fields: out.clone(),
        from,
        reads,
        modes,
        place,
        until,
        payee,
        t,
    };
    if same {
        // what was confirmed, the deposit's own confirmation with it
        let p = step_b(sdk, b, true).await?;
        let prepared = reviewed(sdk, p).await?;
        return Ok(PqzAnonTaxNext::Owed(PqzAnonOwed::Ready { prepared }));
    }
    Ok(PqzAnonTaxNext::Confirm(Arc::new(PqzAnonTaxReview {
        fields: out,
        one_deposit,
        ready: Mutex::new(Some(Ready::StepB(Box::new(b)))),
    })))
}

impl Confidential {
    /// Everything of a taxed payment from a note of the PQZ pool that is decided before the person confirms it (PPX-0030, PPX-0060).
    /// The seller's side is read once under `payment` and kept, sealed; every other read is a withdraw's and names no party. Every
    /// transaction is held to the chain's limits first. Nothing is encrypted, proved or sent.
    ///
    /// A withdraw's refusals ([`Self::pqz_anon_withdraw`]); the names of the tax rule, of the invoice and of the read (`TAX_…`, `PAY_…`,
    /// `Qr…`); `TX_EXCEEDS_CHAIN_LIMIT` with what fits; `GasUnquoted`: the chain's rows do not price the payment's form, and after step A
    /// nothing takes the amount back; `PayIdPaid` until the person saw the operations it names; `TaxReadUnconfirmed`: a new read waits, or a
    /// refusal named a value of the kept one ([`Self::pqz_anon_tax_reread`]); `LaneCommitted`: a step A of the payment from another note,
    /// or an attempt of it from a balance, may still land; `PaymentNonceSpent`: the nonce of one from a balance is spent and it was not
    /// seen to land; `Argument`: a token whose hidden payout takes no step A, a fee beside the own account.
    pub async fn pqz_anon_tax_review(
        &self,
        req: PqzAnonTaxPay,
    ) -> Result<Arc<PqzAnonTaxReview>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { review(&sdk, req).await }).await
    }

    /// Builds the transaction `review` is of, once the person confirmed every field of it: step A, or a taxed step B that was shown
    /// again. No read is made. `one_deposit`: the person confirmed on its own that the payment shows, or may show, which deposit paid
    /// ([`PqzAnonTaxReview::one_deposit`]); `ConfirmationMissing` without it, and the review still serves. Else it serves this one call:
    /// `Argument` on a second.
    pub async fn pqz_anon_tax_pay(
        &self,
        review: Arc<PqzAnonTaxReview>,
        one_deposit: bool,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { pay(&sdk, &review, one_deposit).await })
            .await
    }

    /// The next transaction of a taxed payment whose step A was sent: its link, then its taxed step B, one a call, until `Landed`. Built
    /// from what was kept and confirmed, with no read that names a party and no second question; what changed is shown and waits.
    ///
    /// `TaxReadUnconfirmed`: the kept read does not serve (another auditor in force when step A landed, a key the scan saw replaced, a
    /// refusal that names a value): [`Self::pqz_anon_tax_reread`], then this call again; or nothing kept says what was confirmed: this
    /// call with `terms`. `NoFreeRelayer`: the confirmed relayer holds an attempt that can still land, with the block after it; `by` names
    /// another sender, which is shown first. `LaneCommitted`: the step B, taxed or not, waits while an attempt of the payment from a
    /// balance may still land; one that landed, or whose nonce is spent, is shown by name before the step B (`warning.paid`). `Argument`: no such spend of this wallet, or another seller's; the names of the tax rule for `terms` that are
    /// not the amount step A holds (`POOL_TAX_SUM`).
    pub async fn pqz_anon_tax_continue(
        &self,
        req: PqzAnonTaxContinue,
    ) -> Result<PqzAnonTaxNext, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { next(&sdk, req).await }).await
    }

    /// Reads the seller's side of the payment `payment` to `payee` anew, or a new relayer's fee account `fee_payee` alone, as
    /// [`Self::pqz_tax_reread`] does for a balance: what changed is returned and waits for [`Self::pqz_anon_tax_confirm`].
    /// `TAX_READ_UNVERIFIED`: an answer older than the last scan.
    pub async fn pqz_anon_tax_reread(
        &self,
        scan: PqzAnonScanRequest,
        payment: String,
        payee: String,
        fee_payee: Option<String>,
    ) -> Result<PqzTaxReread, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &scan)?;
                let on = On::of(&sdk, &scan, &h, Tier::Spend)?;
                let (_, _, pool) = evm(&sdk, &scan.chain)?;
                let (pages, _) = Kept::load(&on.at, &pool, false).await?;
                let at = pages.seen.as_ref().map_or(0, |s| s.block.number);
                let (ua, seed) = (word32(&scan.ua)?, sdk.open_seed(&scan.seed)?);
                reread(&sdk, (&seed, ua), &payment, &payee, fee_payee, at).await
            })
            .await
    }

    /// The person saw the changes [`Self::pqz_anon_tax_reread`] returned with `confirm`.
    pub async fn pqz_anon_tax_confirm(
        &self,
        scan: PqzAnonScanRequest,
        payment: String,
        payee: String,
        confirm: String,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (ua, seed) = (word32(&scan.ua)?, sdk.open_seed(&scan.seed)?);
                confirmed(&sdk, (&seed, ua), &payment, &payee, &confirm).await
            })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "tax_pay_tests.rs"]
mod tests;
