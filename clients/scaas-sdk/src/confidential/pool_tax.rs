// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the Zether pool (`mtxPoolPayWithTax` on kinds 10 and 11; ZPX-0001 to ZPX-0017): a note pays a seller, its
//! tax account and, with a hidden fee, that fee's payee, and what stays of it is the change.
//!
//! It is a withdraw of the pool SDK and takes its rules whole (`pool_withdraw`): a gateway by default, an own account only on
//! the confirmation that names the link, the head's roots, the expiry, one group of attempts. Two calls make one payment, as
//! from a balance (`zether_tax`): [`super::Confidential::zether_anon_tax_review`] shows everything with one word for it,
//! [`super::Confidential::zether_anon_tax_pay`] takes the word and proves. Both ask the same: the token's own words, the gateways'
//! announces, what the seller's side is built from (once a payment, then its sealed record's), the scan's pages and the head's
//! roots; the note decides nothing before all of it is read, and nothing is asked after. UNAUDITED.
use super::pool::{hidden_id, json_bytes, spend};
use super::pool_deposit::{strip, text, At, ZetherAnonRelayer, NAMED_ASP};
use super::pool_notes::{scanned_with_head, Now, Paid, ZetherAnonNoteRef, ZetherAnonScanRequest};
use super::pool_read::{field, taxed_hash, terms, HeadRoots, Terms, HIDDEN};
use super::pool_store::Shelf;
use super::pool_withdraw::{
    able, association, attempt, delivery_hash, line, offsets, word, Choice, Group, Kept, Payout,
    CHAIN_DERIVED,
};
use super::receive::{AnonPayee, AnonPayeeTerms};
use super::second_shared::ua as second_ua;
use super::words::W;
use super::zether::{ZetherAuditorChoice, ZetherAuditorOf};
use super::zether_second::Form;
use super::zether_tax::{
    ended, envelopes, meta, num, own, shown, Paying, Tries, ZetherTaxPay, ZetherTaxReference,
    ZetherTaxReview, PAYMENT_MAX,
};
use super::zether_tax_fit::TaxForm;
use super::zether_tax_read::{
    last_account, pay_name, refresh, Ask, Building, Built, Chosen, Deposits, Kept as Read, Place,
    Record, Slot,
};
use crate::op::pool_door::{linked, own as own_account, tax_doors, tied, Job, TaxDoor, Way};
use crate::op::row::{Counted, Ends, PoolAttempt, PoolRow};
use crate::op::state;
use crate::op::{
    evm, final_block, hex, ConfirmPayerLink, Draft, KeyRef, Op, Prepared, ReviewField, NATIVE_EVM,
};
use crate::{Sdk, SdkError};
use scaas_ua::facade::tax_read::{HiddenFee, KemCache, TaxPayment};
use scaas_ua::facade::zether_pool::typed::{pay_with_tax, pay_with_tax_second_auditor, PoolDomain};
use scaas_ua::facade::zether_tax::ZetherTaxError;
use scaas_ua::tax::TaxRefusal;
use scaas_ua::wallet::{PoolTaxPayment, ZetherPoolSpend};
use serde_json::{json, Value};
use std::sync::Arc;

const ENTRY: &str = "mtxPoolPayWithTax";
const NAME: &str = "ZetherPoolPayWithTaxCtx";
/// The same with a second auditor (SAU-0033).
const ENTRY_SECOND: &str = "mtxPoolPayWithTaxSecondAuditor";
const NAME_SECOND: &str = "ZetherPoolPayWithTaxSecondAuditorCtx";
/// The bytes of the entry's calldata beside the range proofs and the envelopes, and those of the change's delivery record.
const CALLDATA: usize = 8_676;
/// What the entry with a second auditor has beside [`TaxForm`]'s own part of one: its struct holds the envelopes and the memo, so a tail.
const TAIL: usize = 32;
const DELIVERY: usize = 1_696;
const CREATOR_MEMO: usize = 64;
/// The label's column in the note's proof, committed with the auditor link alone.
const LINK_COLUMN: usize = 32;

/// A taxed payment from a note of the wallet's: `zether_anon_tax_review`, then `zether_anon_tax_pay`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonTaxPay {
    /// the pool, the UA whose note it is and how it is scanned
    pub scan: ZetherAnonScanRequest,
    pub note: ZetherAnonNoteRef,
    /// the caller's id of this payment, one for every try of it: the seller's side is read once under it
    pub payment: String,
    pub pay: ZetherTaxPay,
    /// a fee paid to the gateway inside the payment, its amount hidden: decimal shielded units. What the token's floor makes
    /// certain of it lowers the public fee; its payee is the account the gateway names. `None`, 0: no such fee
    #[serde(default)]
    pub hidden_fee: Option<String>,
    /// the gateway to go through, by its index in the chain's list (`None`: the first that takes it)
    #[serde(default)]
    pub gateway: Option<u32>,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
    /// and no fee, no gateway asked. Never a default; `Argument` beside a relayer
    #[serde(default)]
    pub own_account: Option<String>,
    /// that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
    /// give the auditor its copies where the token leaves it to the payer (`None`: the token's default)
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    #[serde(default)]
    pub reference: ZetherTaxReference,
    /// under `CREATOR`: whom the change pays; none: the wallet itself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
    pub valid_blocks: u64,
    /// other accounts to ask about in the seller's read, each what the seller is asked, in one order: that read does not show which
    /// of them is paid
    #[serde(default)]
    pub read_with: Vec<String>,
    /// the review says to wait where fewer deposits than this are certain to be able to have funded the payment
    #[serde(default)]
    pub least_deposits: Option<u64>,
    /// the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never proposes
    /// one). The review says who it is, what it learns and what naming it costs a payer from a note
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

// CLI-SDK-0002: a log line never holds the payment's amounts or its reference
crate::text::name_only!(ZetherAnonTaxPay);

/// Everything of a payment that is decided before the person confirms it, and what its proof takes.
struct Plan {
    h: ZetherPoolSpend,
    ua: W,
    record: Record,
    payment: TaxPayment,
    auditor: Option<Chosen>,
    form: TaxForm,
    fields: Vec<ReviewField>,
    confirm: String,
    way: Way,
    counted: Counted,
    reads: crate::op::Reads,
    signer: KeyRef,
    terms: Terms,
    now: Now,
    head: HeadRoots,
    group: Option<Group>,
    choice: Choice,
    label: W,
    opening: Value,
    association: Value,
    /// the payment's name with the record's text it was planned from, and its operations then
    slot: (String, Option<String>),
    past: state::Past,
    /// the other payments of its reference that `fields` names
    told: state::Told,
    hidden: bool,
}

/// What the token's floor makes certain of a hidden fee, in shielded units (ZPX-0015's `floorBase` before the scale).
fn fee_floor(r: &Read) -> Option<u128> {
    let by_rate = u128::from(r.fee_rate_lo).checked_mul(r.min_amt.into())? / 1_000_000;
    by_rate.checked_add(r.fee_floor.into())
}

/// The gateway the payment is built for and its public fee: the one the caller names, else the first that may take another
/// attempt. `NoFreeRelayer`: each holds an earlier one; `Tax(RecipientKeyMismatch)`: one names a hidden-fee account whose key is
/// another's; `SubmitPathNone`: none takes this payment, its hidden fee among the reasons.
fn door(
    all: Vec<TaxDoor>,
    r: &ZetherAnonTaxPay,
    read: &Read,
    leg: Option<u64>,
    free: impl Fn(&str) -> bool,
) -> Result<(Way, Counted, Option<HiddenFee>), SdkError> {
    let scale: u128 = read.shield_scale.parse().map_err(|_| SdkError::Argument)?;
    let floor = fee_floor(read).and_then(|f| f.checked_mul(scale));
    let floor = floor.ok_or(SdkError::Argument)?;
    let (mut held, mut mismatch) = (false, false);
    for d in all {
        if r.gateway.is_some_and(|g| g != d.gateway) {
            continue;
        }
        // a hidden fee to nobody this gateway names is counted nowhere and paid to a stranger
        let own = d.hidden.and_then(|u| read.own_key(&u));
        let fee = match (leg, d.hidden) {
            (None, _) => None,
            (Some(amount), Some(payee)) if own == Some(true) => Some(HiddenFee {
                payee,
                amount: amount.into(),
            }),
            _ => {
                mismatch |= own == Some(false);
                continue;
            }
        };
        let Some(at) = d.at(fee.map_or(0, |_| floor), scale) else {
            continue;
        };
        if !free(&at.source) {
            held = true;
            continue;
        }
        let public = u128::from(at.fee).checked_mul(scale);
        let counted = Counted {
            public: public.ok_or(SdkError::Argument)?.to_string(),
            hidden: fee.map(|f| (hex(&f.payee), floor.to_string())),
        };
        return Ok((Way::Gateway(at), counted, fee));
    }
    Err(match held {
        true => SdkError::NoFreeRelayer(None),
        false if mismatch => TaxRefusal::RecipientKeyMismatch.into(),
        false => SdkError::SubmitPathNone,
    })
}

/// The pool's admitted deposits as this scan has them (ZPX §6.2): from its pages alone, nothing asked and no note named.
fn deposits(now: &Now, head: &HeadRoots, mode: u8) -> Result<Deposits, SdkError> {
    let (all, spends) = (&now.kept.deposits, &now.kept.spends);
    let mut out = Deposits {
        from: (all.len() as u64, spends.len() as u64),
        ..Deposits::default()
    };
    let lists: Vec<_> = match mode {
        NAMED_ASP => {
            let roots = head.asp_window()?;
            roots.iter().filter_map(|r| now.asp.get(r)).collect()
        }
        _ => vec![],
    };
    for (i, [label, _, word, reference]) in all.iter().enumerate() {
        let admitted = match mode {
            CHAIN_DERIVED => {
                let p = head.assoc.as_ref().and_then(|a| a.positions.get(i));
                p.is_some_and(|p| !p.excluded)
            }
            NAMED_ASP => lists.iter().any(|l| l.labels.contains(label)),
            _ => true,
        };
        if !admitted {
            continue;
        }
        match public_value(word, reference)? {
            Some(v) => *out.public.entry(v).or_default() += 1,
            None => out.hidden += 1,
        }
    }
    for [_, record, _] in spends {
        out.ragequits += u64::from(record[31] == RAGEQUIT);
    }
    Ok(out)
}

/// A spend record's kind of a ragequit (ZAP-0013).
const RAGEQUIT: u8 = 2;

/// What a deposit made in public holds (`denomination ‖ salt`); `None`: one made hidden.
fn public_value(word: &W, reference: &W) -> Result<Option<u64>, SdkError> {
    if field(word, "deposits[V].source")? == u64::from(HIDDEN) {
        return Ok(None);
    }
    let v = reference.first_chunk::<8>().ok_or(SdkError::Internal)?;
    Ok(Some(u64::from_be_bytes(*v)))
}

impl Deposits {
    /// `K_max`, what is shown, and `K_min`, what is decided on: how many deposits can have funded a payment that debits at least
    /// `least`, `own` being the value of the wallet's own (`None`: made hidden).
    fn funding(&self, least: u128, own: Option<u64>) -> (u64, u64) {
        let of = |v: u64| u128::from(v) >= least;
        let public: u64 = self
            .public
            .iter()
            .filter(|(v, _)| of(**v))
            .map(|x| x.1)
            .sum();
        let others = public.saturating_sub(u64::from(own.is_some_and(of)));
        let least = others.saturating_add(1).saturating_sub(self.ragequits);
        (public.saturating_add(self.hidden), least.max(1))
    }
}

impl ZetherAnonTaxPay {
    /// The amount of the hidden fee: none for one of 0.
    fn leg(&self) -> Result<Option<u64>, SdkError> {
        let f = self.hidden_fee.as_deref().map(num).transpose()?;
        Ok(f.filter(|f| *f != 0))
    }

    /// What the seller's read asks. Every gateway's account goes in the first one, so a later attempt elsewhere asks nothing;
    /// after it only the account of the gateway the caller names is new.
    fn ask(&self, payee: W, doors: &[TaxDoor], held: Option<&Record>) -> Result<Ask, SdkError> {
        let mut fee_payees: Vec<W> = match self.leg()? {
            None => vec![],
            Some(_) => {
                let named = |d: &&TaxDoor| held.is_none() || self.gateway == Some(d.gateway);
                doors
                    .iter()
                    .filter(named)
                    .filter_map(|d| d.hidden)
                    .collect()
            }
        };
        fee_payees.sort_unstable();
        fee_payees.dedup();
        let also = self.read_with.iter().map(|u| word(u));
        Ok(Ask {
            from: None,
            payee,
            fee_payees,
            envelopes: envelopes(&self.reference),
            auditor_of: ZetherAuditorOf::Sender,
            second: self.second_auditor.as_deref().map(second_ua).transpose()?,
            also: also.collect::<Result<_, _>>()?,
        })
    }
}

/// The attempts of the payment so far: every one of its rows as the chain has it now, and the group a further one joins while an
/// earlier may still land, its record `k` lost or not. `PaymentLanded`.
async fn earlier(
    sdk: &Arc<Sdk>,
    k: Option<&Record>,
    tries: &mut Tries,
    (fresh, reported): (bool, Option<&str>),
) -> Result<Option<Group>, SdkError> {
    let last = tries.own().filter_map(attempt).last();
    let Some(group) = last.map(|a| a.group.clone()) else {
        return Ok(None);
    };
    let g = Group::read(sdk, &group, fresh).await?;
    ended(&tries.past, g.rows.iter().map(|(r, now, _)| (r, now)))?;
    if g.rows.iter().any(|(r, ..)| r.state == "landed") {
        return Err(SdkError::PaymentLanded);
    }
    // what its gateway says the last attempt was refused with is a relayer's word: it can make a read, never a value
    let said = match g.live().last() {
        Some((_, _, Job::Is(s))) => s.reason.clone(),
        _ => None,
    };
    match (reported.map(str::to_owned).or(said), k) {
        (Some(why), Some(k)) if fresh => k.report(sdk, &tries.rows, &why).await?,
        // a prepare minds it and writes it nowhere
        (Some(why), Some(k)) => {
            let last = k.rows(&tries.rows).pop().map(|(_, r)| r.op.clone());
            let mut rows = tries.rows.iter_mut();
            if let Some(r) = rows.find(|r| Some(&r.op) == last.as_ref()) {
                r.refusal = Some(why);
            }
        }
        _ => (),
    }
    let live = g.live().next().is_some();
    Ok(live.then_some(g))
}

/// The review of a payment that cannot be built now while attempts of it may land: which, and the last block of each. Its word
/// confirms no build.
fn waiting(g: &Group) -> Result<ZetherTaxReview, SdkError> {
    let of = g.live().map(|(x, ..)| {
        let until = x.pool.as_ref().map_or(0, |p| p.until);
        format!("{} until block {until}", x.op)
    });
    let v = format!("still able to land: {}", of.collect::<Vec<_>>().join(", "));
    let mut fields = vec![own("warning.live", v)];
    fields.extend(attempts(g)?);
    Ok(ZetherTaxReview {
        confirm: shown::<crate::confidential::ZetherTaxChange>(&fields, &[])?,
        fields,
        changes: vec![],
    })
}

/// A line of each attempt of `g` that may still land.
fn attempts(g: &Group) -> Result<Vec<ReviewField>, SdkError> {
    let of = |x: &state::Row| {
        let name = format!("live.{}", attempt(x).map_or(0, |a| a.n));
        Ok(own(&name, able(x)?))
    };
    g.live().map(|(x, ..)| of(x)).collect()
}

/// The payment as `r` asks for it. `fresh`: the refresh rule may ask a node about the seller; otherwise only what the kept
/// record already holds is used, and `TaxReadUnconfirmed` says it does not hold it. `Ok(Err(…))`: of a review alone, what is shown
/// of a payment that cannot be built now and may still land.
async fn plan(
    at: &At<'_>,
    r: &ZetherAnonTaxPay,
    fresh: bool,
    reported: Option<&str>,
) -> Result<Result<Plan, ZetherTaxReview>, SdkError> {
    let (named, link) = (
        r.gateway.is_some() || r.leg()?.is_some(),
        r.own_link.as_ref(),
    );
    // no gateway, so no fee of one either, its hidden leg included
    let by = own_account(r.own_account.as_ref(), named)?;
    // the review shows the account, so its word covers the choice; the confirmation is asked before anything is built
    if !fresh || link.is_some() {
        linked(by, link)?;
    }
    super::pool_srs::ready()?;
    let sdk = at.sdk;
    if r.payment.is_empty()
        || r.payment.len() > PAYMENT_MAX
        || !offsets(sdk, at.chain)?.contains(&r.valid_blocks)
    {
        return Err(SdkError::Argument);
    }
    let (chain_profile, chain_id, _) = evm(sdk, at.chain)?;
    let r = &ZetherAnonTaxPay {
        pay: r.pay.checked(chain_id)?,
        ..r.clone()
    };
    let ua = word(&r.scan.ua)?;
    let (seller, leg) = (r.pay.payee(sdk.now())?, r.leg()?);
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), false)
        .await?;
    let (set, h) = spend(sdk, &r.scan.seed, ua, at.chain_uid, at.token)?;
    let shelf: Shelf<'_> = at.shelf(&r.scan.seed, &set, ua)?;
    let (place, hidden) = (Place::Pool(&shelf, &h), hidden_id(sdk, &r.scan.seed)?);
    // --- every read first (CLI-SDK-0010, BCF-0003): the same ones whatever the note or its value ---
    let t = terms(
        sdk,
        at.chain,
        at.token,
        &[0; 32],
        final_block(&chain_profile),
    )
    .await?;
    let doors = match by {
        Some(_) => vec![],
        // no gateway announces a minimum of the entry with a second auditor yet
        None if r.second_auditor.is_some() => vec![],
        None => match tax_doors(sdk, at.chain, &at.token).await {
            Err(SdkError::SubmitPathNone) => vec![],
            doors => doors?,
        },
    };
    // the record before the rows: a build sent in between is among the rows, and its write is what the slot is held to
    let name = pay_name(&set, &r.payment, &seller)?;
    let pool = (at.chain, r.scan.token.as_str());
    let (mut slot, held) = Slot::load(place, name, pool).await?;
    let of = (NAME, "");
    let mut tries = Tries::read(sdk, &slot, pool, of, hidden.as_deref(), fresh).await?;
    let group = earlier(sdk, held.as_ref(), &mut tries, (fresh, reported)).await?;
    if fresh {
        // as that look at the chain left them
        tries = Tries::read(sdk, &slot, pool, of, hidden.as_deref(), fresh).await?;
    }
    if doors.is_empty() && by.is_none() {
        return match &group {
            Some(g) if fresh => Ok(Err(waiting(g)?)),
            _ => Err(SdkError::SubmitPathNone),
        };
    }
    let known = meta(&r.pay, &r.reference, held.as_ref().and_then(|k| k.meta))?;
    tries.keeps(held.as_ref(), known)?;
    let ask = r.ask(seller, &doors, held.as_ref())?;
    let mut k = match fresh {
        true => refresh(sdk, &mut slot, held, pool, &ask, &tries.rows).await?,
        false => Record::held(held, &ask, &tries.rows)?,
    };
    if !fresh {
        tries.standing(&k)?;
    }
    let signer = KeyRef::Signed {
        signer: hex(&seller),
    };
    let reads = Op::reads(sdk, at.chain, "zether", &signer, None)
        .await?
        .with_quote(sdk, at.chain, &signer, at.token)
        .await?;
    let (h2, mut now) = scanned_with_head(sdk, &r.scan).await?;
    // --- and nothing asked from here: the head was read before the scan matched anything, whatever the note ---
    let mut head = now.head.take().ok_or(SdkError::Internal)?;
    let live = now.live(&r.note);
    let position = live.as_ref().ok().map(|l| l.position);
    let label_at = live.as_ref().ok().and_then(|l| {
        let i = now.kept.deposits.iter().position(|d| d[0] == l.label)?;
        u64::try_from(i).ok()
    });
    let deposit = label_at.filter(|_| t.association == CHAIN_DERIVED);
    let follow = head.follow(&now.kept.leaves, position, deposit);
    follow.map_err(|_| SdkError::VaultFormat)?;
    let live = live?;
    // one payment of one note while an earlier attempt can land: its nullifier is what makes them one
    let nf = live.nf.map(|n| hex(&n));
    let same = |r: &state::Row| match r.pool.as_ref().map(|p| &p.ends) {
        Some(Ends::Withdraw { nf: of, .. }) => nf.as_ref() == Some(of),
        _ => false,
    };
    if !tries.live().all(same) {
        return Err(SdkError::LaneCommitted);
    }
    let free = |source: &str| group.as_ref().is_none_or(|g| g.free(source, &head));
    let way = match (&group, by) {
        // a gateway read a job of it dead: no further attempt joins these
        (Some(g), _) if g.open().is_err() => Err(SdkError::LaneCommitted),
        (_, Some(a)) => {
            let nothing = Counted {
                public: "0".into(),
                hidden: None,
            };
            Ok((Way::Own(a), nothing, None))
        }
        _ => door(doors, r, &k.read, leg, free),
    };
    let (way, counted, leg) = match (way, &group) {
        (Ok(d), _) => d,
        (
            Err(SdkError::LaneCommitted | SdkError::NoFreeRelayer(_) | SdkError::SubmitPathNone),
            Some(g),
        ) if fresh => return Ok(Err(waiting(g)?)),
        (Err(e), _) => return Err(e),
    };
    let mut own_notes = live.openings.into_iter();
    let mut own_notes = own_notes.by_ref().filter(|(o, _)| o.get("kept").is_some());
    let ((opening, v), None) = (
        own_notes.next().ok_or(SdkError::Argument)?,
        own_notes.next(),
    ) else {
        return Err(SdkError::Argument);
    };
    if request.is_some() && !t.creator {
        return Err(SdkError::Argument);
    }
    let association = association(&now, &head, t.association, &live.label, label_at)?;
    let uid = hex(&at.chain_uid);
    let pay = r.pay.amounts(&k, &ua, &uid, sdk.now())?;
    let auditor = k.read.shared_auditor(r.auditor)?;
    let total = [
        Some(pay.net),
        Some(pay.tax),
        leg.and_then(|f| u64::try_from(f.amount).ok()),
    ];
    let total = total
        .iter()
        .flatten()
        .try_fold(0u64, |a, x| a.checked_add(*x));
    let total = total.ok_or(TaxRefusal::AmountRange)?;
    let rest = v.checked_sub(total).and_then(|c| c.checked_sub(way.fee()));
    let rest = rest.ok_or(TaxRefusal::BalanceBelowTotal)?;
    let counts = match &k.deposits {
        Some(d) => d.clone(),
        None => deposits(&now, &head, t.association)?,
    };
    // the word below is over both: a build takes the ones that were shown
    if known != k.meta || k.deposits.as_ref() != Some(&counts) {
        if !fresh {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        (k.meta, k.deposits) = (known, Some(counts.clone()));
        slot.keep(&k).await?;
    }
    let last_account = last_account(
        sdk,
        &set,
        Some((&shelf, &h)),
        &slot.name,
        &k.read,
        &tries.rows,
    )
    .await?;
    let of = Paying {
        record: &k,
        tries: &tries,
        pay: &pay,
        leg,
        fee: way.fee(),
        auditor: auditor.as_ref(),
        auditor_check: 0,
        second: Form::PoolTaxed,
        seal: r.reference.seal,
        last_account,
        by: (&*set, at.chain_uid),
    };
    let (reference, mut fields, told) = of.side()?;
    let delivery = request.is_some();
    let entry = match k.read.second {
        Some(_) => ENTRY_SECOND,
        None => ENTRY,
    };
    let form = of.form(TaxForm {
        entry,
        envelopes: envelopes(&r.reference).map(u8::from).iter().sum(),
        route: route(&t, k.read.auditor_link, delivery)?,
        signer: None,
        paid_relayer: way.fee() != 0,
        calldata: CALLDATA
            + if k.read.second.is_some() { TAIL } else { 0 }
            + if k.read.auditor_link { LINK_COLUMN } else { 0 }
            + if delivery { DELIVERY } else { 0 }
            + if delivery && t.creator {
                CREATOR_MEMO
            } else {
                0
            },
        ..TaxForm::default()
    })?;
    let own_value = label_at.and_then(|i| now.kept.deposits.get(usize::try_from(i).ok()?));
    let [_, _, word_of, reference_of] = own_value.ok_or(SdkError::Internal)?;
    // D_min: what every reader of the chain knows the payment took of its note
    let w = pay.class.words;
    let least = u128::from(k.read.min_amt)
        + u128::from(w.rate_lo) * u128::from(k.read.min_amt) / 1_000_000
        + u128::from(w.floor)
        + leg
            .map_or(Some(0), |_| fee_floor(&k.read))
            .ok_or(SdkError::Argument)?
        + u128::from(way.fee());
    let (most, sure) = counts.funding(least, public_value(word_of, reference_of)?);
    let choice = Choice {
        op: String::new(),
        scan: ZetherAnonScanRequest {
            asp: None,
            ..r.scan.clone()
        },
        note: r.note.clone(),
        position: Some(live.position),
        payout: Payout::Taxed,
        recipient: hex(&seller),
        amount: total,
        relayers: match &way {
            Way::Gateway(d) => vec![ZetherAnonRelayer {
                gateway: d.gateway,
                relayer: hex(&d.relayer),
                fee: d.fee.to_string(),
            }],
            Way::Own(_) => vec![],
        },
        request,
        confirmed: r.confirmed.clone(),
        change: None,
        valid_blocks: r.valid_blocks,
        rest,
    };
    fields.extend(note_side(&choice, &way, k.read.auditor_link, least));
    if let Way::Own(a) = &way {
        let of = ("zether", at.chain, &at.token, entry);
        fields.extend(tied(at.sdk, of, Some(*a)).await?);
    }
    fields.push(own(
        "deposits",
        format!(
            "at most {most} deposits can have funded this payment; the real number may be smaller"
        ),
    ));
    if sure == 1 || r.least_deposits.is_some_and(|n| sure < n) {
        fields.push(own(
            "warning.deposits",
            format!(
                "wait: this wallet can be sure of {sure} only, and one deposit is this note's own"
            ),
        ));
    }
    if let Some(g) = &group {
        fields.extend(attempts(g)?);
    }
    let confirm = shown(&fields, &k.changes())?;
    if fresh {
        tries.replaces(&mut fields);
    }
    Ok(Ok(Plan {
        payment: of.payment(reference),
        h: h2,
        ua,
        auditor,
        form,
        fields,
        confirm,
        way,
        counted,
        reads,
        signer,
        terms: t,
        now,
        head,
        group,
        choice,
        label: live.label,
        opening,
        association,
        record: k,
        slot: (slot.name, slot.was),
        past: tries.past,
        told,
        hidden: hidden.is_some(),
    }))
}

/// The pool's columns of the form: which of the hidden circuits, the change's delivery and how the token discloses.
fn route(t: &Terms, link: bool, delivery: bool) -> Result<String, SdkError> {
    let association = *["all", "derived", "asp"]
        .get(usize::from(t.association))
        .ok_or(SdkError::Argument)?;
    let delivery = match (delivery, t.creator) {
        (false, _) => "no-delivery",
        (true, false) => "delivery",
        (true, true) => "delivery-memo",
    };
    let columns = [
        association,
        if t.creator { "creator" } else { "lineage" },
        if link { "link" } else { "no-link" },
        delivery,
        if t.compact { "compact" } else { "bundle" },
    ];
    Ok(columns.join("."))
}

/// The withdraw's own lines of the review: the public fee and its relayer or the own account that sends, the change and whom it pays, what
/// the payment shows.
fn note_side(c: &Choice, way: &Way, link: bool, least: u128) -> Vec<ReviewField> {
    let mut out = match way {
        Way::Gateway(d) => vec![
            line("relayer", &hex(&d.relayer)),
            line("gateway", &d.gateway.to_string()),
            line(
                "self-relay",
                "an own account that sends it is public: the chain ties that account to this purchase from this seller",
            ),
        ],
        own => own.lines(
            "this account sends it: the chain shows it beside this purchase and its seller for good",
        ),
    };
    out.extend([
        line("fee", &way.fee().to_string()),
        line("change", &c.rest.to_string()),
        line(
            "reveals",
            "the seller, its tax account, the tax class, the relayer, the public fee and the time, and that at least \
             payment.least was taken of the note",
        ),
        line("payment.least", &least.to_string()),
    ]);
    if link {
        out.push(line(
            "auditor.link",
            "the token's auditor can tell which deposit this payment comes from",
        ));
    }
    match &c.confirmed {
        None => out.push(line("payee", "self")),
        Some(p) => out.extend([
            line("payee.recipient", &p.recipient),
            line("payee.kemVersion", &p.kem_version.to_string()),
            line("payee.kemPkHash", &p.kem_pk_hash),
            line("payee.k", &p.k.to_string()),
            line("payee.aK", &p.a_k),
            line("payee.amount", &c.rest.to_string()),
        ]),
    }
    out
}

impl super::Confidential {
    /// Everything the taxed payment `r` will do, before anything of it is proven: what a payment from a balance shows
    /// ([`Self::zether_tax_review`]), and of the note's side the public fee with its relayer, the change and whom it pays, what the
    /// chain will show, and at most how many deposits can have funded it. The first call of a payment id reads the seller's side
    /// and keeps it sealed; a later one asks nothing about the seller but where that rule asks for a new read. `reported`: a
    /// refusal a gateway gave that its job does not say. A `warning.deposits` line: the wallet waits for the person before it
    /// goes on. That call's refusals; the withdraw's ([`Self::zether_anon_withdraw`]); `SubmitPathNone`: no gateway takes the
    /// entry, or none names the account a hidden fee would be paid to; one whose attempts may still land and that no gateway can
    /// be given now is shown by these alone (`warning.live`, each with its last block), under a word no build takes;
    /// `LaneCommitted` for another note or another reference than those of an attempt that may still land, and where one from a
    /// balance may.
    pub async fn zether_anon_tax_review(
        &self,
        r: ZetherAnonTaxPay,
        reported: Option<String>,
    ) -> Result<ZetherTaxReview, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &r.scan.chain, &r.scan.token)?;
                let p = match Box::pin(plan(&at, &r, true, reported.as_deref())).await? {
                    Ok(p) => p,
                    Err(waits) => return Ok(waits),
                };
                p.fits(&at)?;
                Ok(ZetherTaxReview {
                    changes: p.record.changes(),
                    fields: p.fields,
                    confirm: p.confirm,
                })
            })
            .await
    }

    /// Prepares the taxed payment `r` the person confirmed as [`Self::zether_anon_tax_review`] showed it (`confirm`), proved here
    /// for its gateway once every read is made; `submit` sends it there, `Op::submit_linked` from the user's own account on the
    /// confirmation that names it. Reviewed with `own_account`, it is built for that account once `own_link` names it
    /// (`ConfirmationMissing`: nothing read or proved), with no fee of either kind, no gateway asked, and `submit` sends it from there.
    /// `TaxReadUnconfirmed`: what would be built is not what was shown, or a new read is due: review
    /// it again, nothing proven. A retry is the same two calls under the same id: it joins the attempts that may still land.
    /// `NoFreeRelayer`: each gateway holds one; `LaneCommitted`: one of them read a job of it dead, so the attempts are waited for.
    /// That call's refusals.
    pub async fn zether_anon_tax_pay(
        &self,
        r: ZetherAnonTaxPay,
        confirm: String,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &r.scan.chain, &r.scan.token)?;
                let p = Box::pin(plan(&at, &r, false, None)).await?;
                let p = p.map_err(|_| SdkError::Internal)?;
                if p.confirm != confirm {
                    return Err(SdkError::TaxReadUnconfirmed);
                }
                p.fits(&at)?;
                // a hidden set's row stays in the session
                if !p.hidden {
                    state::room(&sdk, state::row_room(p.form.calldata())).await?;
                }
                Box::pin(prove(&at, p)).await
            })
            .await
    }
}

impl Plan {
    fn fits(&self, at: &At<'_>) -> Result<(), SdkError> {
        let (chain_profile, _, _) = evm(at.sdk, at.chain)?;
        let l = self.reads.limits(at.sdk, &chain_profile)?;
        self.form.fits(at.sdk, &chain_profile, &l)
    }
}

/// The proof, off the runtime's own threads, and the prepared operation over it, offline.
async fn prove(at: &At<'_>, p: Plan) -> Result<Arc<Prepared>, SdkError> {
    let (c, t, link) = (&p.choice, &p.terms, p.record.read.auditor_link);
    let index = c.position.ok_or(SdkError::Internal)?;
    let (_, from, pages) = p.now.page(index).ok_or(SdkError::Internal)?;
    let path = p.head.path.ok_or(SdkError::Internal)?;
    let until = p.head.block.checked_add(c.valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    let told = c.confirmed.as_ref();
    let body = strip(json!({
        "args": {"domain": at.domain(), "creator": t.creator, "auditorLink": link,
            "auditorEpoch": p.auditor.as_ref().map_or(0, |_| p.record.read.auditor_epoch),
            "index": index, "from": from, "pages": pages, "path": path.iter().map(|w| hex(w)).collect::<Vec<_>>(),
            "opening": p.opening, "association": p.association, "relayer": hex(&p.way.relayer()), "fee": p.way.fee(),
            "validUntilBlock": until, "payee": c.request},
        "shown": told.map(|q| json!({"payee": q, "amount": c.rest})),
    }));
    #[cfg(test)]
    at.sdk
        .proofs
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (read, auditor, payment, h) = (p.record.read.clone(), p.auditor.clone(), p.payment, p.h);
    let proven = at.sdk.heavy(move || {
        let body = json_bytes(&body)?;
        let cache = &mut KemCache::default();
        read.with(auditor.as_ref(), |b| match &read.second {
            None => {
                let p = h.pool_pay_with_tax(&body, b, &payment, cache)?;
                Ok::<_, ZetherTaxError>((p.entry_args(), p, None))
            }
            Some(c) => {
                let p = h.pool_pay_with_tax_second_auditor(&body, b, &payment, &c.key(), cache)?;
                Ok((p.entry_args(), p.payment, Some(p.c_a2)))
            }
        })
    });
    let (args, proven, copy): (Value, PoolTaxPayment, _) = proven.await??;
    let mut fields = args.clone();
    let f = fields.as_object_mut().ok_or(SdkError::Internal)?;
    for k in ["sigma", "rangeProofs", "proof"] {
        f.remove(k);
    }
    f.insert("linkOn".into(), json!(link));
    let w = f.get_mut("p").and_then(Value::as_object_mut);
    w.ok_or(SdkError::Internal)?.remove("chainUid");
    let domain = PoolDomain {
        contract: at.token,
        chain_id: at.chain_id,
        chain_uid: at.chain_uid,
    };
    let (name, typed) = match copy {
        None => (NAME, pay_with_tax(&domain, &fields)?.statement),
        Some(_) => {
            let typed = pay_with_tax_second_auditor(&domain, &fields)?;
            (NAME_SECOND, typed.statement)
        }
    };
    let typed = typed.ok_or(SdkError::Internal)?;
    let mut typed = typed.to_value();
    let d = Draft {
        chain: at.chain.to_owned(),
        name,
        kind: "zether",
        contract: at.token,
        message: typed
            .get_mut("message")
            .map(Value::take)
            .ok_or(SdkError::Internal)?,
        extra: args.clone(),
        signer: p.signer,
        expect: None,
        review: p.fields,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    let paid = (hex(&p.way.relayer()), p.way.fee());
    let out = Op::build(
        at.sdk,
        d,
        Some((Value::Null, NATIVE_EVM)),
        p.reads.by(p.way),
        None,
    )?;
    // the id the gateway answers under is the statement's digest (ZAP-0090), and it is the proven one
    if out.id() != hex(&proven.out.digest) {
        return Err(SdkError::Internal);
    }
    let delivery = match &c.request {
        Some(_) => Some(delivery_hash(
            args.get("delivery").ok_or(SdkError::Internal)?,
        )?),
        None => None,
    };
    let (nf, leaf) = (hex(&proven.out.nf), hex(&proven.out.change_leaf));
    let variants = vec![p.form.variant()];
    // another operation's attempts over the same note, still able to land (ZAP-0059)
    let (group, n) = match &p.group {
        Some(g) => (g.id.clone(), g.rows.len()),
        None => (crate::vault::uuid4()?, 0),
    };
    let others = state::rows(at.sdk).await?.into_iter().filter(|r| {
        let same = matches!(r.pool.as_ref().map(|p| &p.ends), Some(Ends::Withdraw { nf: n, .. }) if *n == nf);
        same && r.holds_nonce() && attempt(r).is_none_or(|a| a.group != group)
    });
    for (i, r) in others.enumerate() {
        out.add_review(line(&format!("live.other.{i}"), &able(&r)?));
    }
    let row = PoolRow {
        paid: Some(paid),
        ends: ends(&proven, copy.as_ref(), delivery, p.counted)?,
        from: (
            p.now.kept.deposits.len() as u64,
            p.now.kept.spends.len() as u64,
        ),
        until,
        attempt: Some(PoolAttempt {
            group,
            n: u32::try_from(n).map_err(|_| SdkError::Internal)?,
            deliveries: p.now.cursor.delivery,
            roots: (hex(&proven.out.root), hex(&proven.out.asp_root)),
            variants: variants.clone(),
            dead: false,
        }),
        signer: None,
        variants: vec![],
    };
    let to_other = match &c.request {
        Some(request) => Some((
            leaf,
            Paid {
                request: request.clone(),
                kem_pk_hash: text(request, "kemPkHash")?.to_owned(),
                from: json!({"change": {"v": c.rest, "label": hex(&p.label), "nf": nf}}),
                creator_memo: None,
            },
        )),
        None => None,
    };
    let built = Built {
        salt: hex(&proven.out.digest),
        statement: String::new(),
        note: c.position,
    };
    let read_at = Some(p.record.read.block);
    let kept = Kept {
        choice: p.choice,
        ua: p.ua,
        paid: to_other,
        tax: Some(Building::new(p.slot.clone(), p.record, built)),
    };
    // the record is written on its shelf, just before the row
    let paying = state::Paying {
        read_at,
        name: p.slot.0,
        seen: p.past,
        told: p.told,
        record: None,
    };
    let set = out.t.gas_variants.set(variants).is_ok()
        && out.t.paying.set(paying).is_ok()
        && out.t.pool.set(row).is_ok()
        && out.t.choice.set(kept).is_ok();
    set.then_some(out).ok_or(SdkError::Internal)
}

/// What tells on the chain that the build `p` is the one that landed (ZPX-0012): every value its record keeps, `delivery` the hash
/// of an in-pool change's record, `counted` what its fees count at its gateway; `copy` the second auditor's of the payee's leg.
pub(crate) fn ends(
    p: &PoolTaxPayment,
    copy: Option<&[u8; 128]>,
    delivery: Option<String>,
    counted: Counted,
) -> Result<Ends, SdkError> {
    let (s, o) = (&p.statement, &p.out);
    let copies = o.legs.first().is_some_and(|l| l.c_a != [0; 128]);
    let mut record = vec![];
    for (i, (y, l)) in s.keys.iter().zip(&o.legs).enumerate() {
        record.extend([y, &l.c, &o.d_w, &l.c_a, &l.d_a].into_iter().flatten());
        // SAU-0039: after the payee's own
        record.extend(copy.filter(|_| i == 0).into_iter().flatten());
    }
    let mut flags = u8::from(o.legs.len() == 3) | u8::from(copies) << 1;
    let mut envelopes = vec![];
    for e in &o.envelopes {
        flags |= 4 << e.role as u8;
        envelopes.extend(&e.bytes);
        envelopes.extend(e.kem_version.to_be_bytes());
    }
    let mut head = [0u8; 32];
    (head[30], head[31]) = (flags, s.tax_class);
    let mut memo = [0u8; 32];
    let to = memo.last_chunk_mut::<24>().ok_or(SdkError::Internal)?;
    to.copy_from_slice(&o.split_memo);
    let b = &s.block;
    let tax = [head, b.payee, b.tax_account, b.fee_payee, b.pay_id, memo];
    let hash = taxed_hash(&record, &tax, &envelopes);
    Ok(Ends::Withdraw {
        nf: hex(&o.nf),
        leaf: hex(&o.change_leaf),
        fee: s.fee,
        amount: None,
        credit: Some((hex(&o.wmemo), hex(&hash))),
        delivery,
        taxed: Some(counted),
    })
}

#[cfg(test)]
#[path = "pool_tax_tests.rs"]
mod tests;
