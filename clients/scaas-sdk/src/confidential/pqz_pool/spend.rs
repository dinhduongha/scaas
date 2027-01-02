// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The first spend of a note as a prepared operation (PQZ anonymity L4 Task 30; PQP-0116's withdraw row with its Change of 2026-12-09,
//! PQP-0092, PQP-0093, PQP-0114): a public payout, a merged hidden one, or the step A of a two-step one. No key signs it: its proof is
//! the authority, binds one relayer with its fees, and the person confirms it by `submit`. Everything asked of a node comes first and is
//! the same whatever the note: the gateways' announces, the token's words, its verifier, the scan's pages, the head. Then the refusals
//! that depend on the note, what the spend commits to later priced among them, then the proof, and nothing asked after it (CLI-SDK-0010).
//! PQZ != Zether. UNAUDITED.
use super::auth::party;
use super::availability::Fit;
use super::door::{Handle, Tier, Token};
use super::gas::{Entry, Modes};
use super::kept::Kept;
use super::keys::Current;
use super::lines::{number, Line, Words};
use super::ops::{over, Class, End, OpEnd, Tx};
use super::pages::{node_fault, token_json, Reader, HIDDEN};
use super::paid_second::{self as second, Paid};
use super::price;
use super::public::{finish, line, paid, At, Built, Keep, Outgoing, Place, Terms};
use super::records::Kind;
use super::relay::{
    child_least, chosen, next, offers, said, Amounts, Ask, Fees, Job, Next, Offer, Override,
};
use super::scan::{live, scan, spend_handle, On, PqzAnonNoteId, PqzAnonScanRequest};
use super::tax_pay::{Taxed, TaxedDraft};
use super::tip::Tip;
use super::tries::{kept, rows_of, Choice, Tries};
use super::withdraw::{bound_relayer, ends, hidden_payee, Account, Form};
use crate::confidential::pool_shelf::Scope;
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::pqz_second::{PqzSecondAuditor, PqzSecondReview};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::confidential::words::W;
use crate::confidential::Confidential;
use crate::events::InFlight;
use crate::line::{receiver_accepted, Receiver};
use crate::op::pool_door::{reviewed, Way};
use crate::op::{
    addr20, dec, evm, field, final_block, hex, state, unhex, KeyRef, Op, OpState, Prepared,
    ReviewField, Source, NATIVE_EVM,
};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde_json::{json, Value};
use std::sync::Arc;

/// Where a withdraw pays.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonPayout {
    /// `amount` to the public balance of the recipient, `0x` + 64 hex
    Public { recipient: String },
    /// a hidden credit of the payee's PQZ account, by its payment request with a payout-key bundle (PQP-0092), as JSON text
    Hidden { request: String },
}

/// What one relayer takes a withdraw for, each fee fixed by the first spend.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRelayer {
    /// `0x` + 40 hex
    pub relayer: String,
    /// `0x` + 64 hex
    pub fee_recipient: String,
    pub fee: String,
    /// step B's; none: the payout has none
    #[serde(default)]
    pub fee_b: Option<String>,
    /// the auditor link's; none: the token has none
    #[serde(default)]
    pub fee_l: Option<String>,
}

/// Who sends the first spend.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonCarrier {
    /// one of [`Confidential::pqz_anon_withdraw_relayers`], its fees as shown or the caller's own
    Relayer { relayer: PqzAnonRelayer },
    /// the user's own account at fee 0: the chain then ties it to the withdrawal. `linked`: the person was shown that and chose it
    Own {
        account: String,
        linked: bool,
        #[serde(default)]
        fee_b: Option<String>,
        #[serde(default)]
        fee_l: Option<String>,
    },
}

/// `pqz_anon_withdraw`: a payout of a note, the rest its change.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonWithdraw {
    /// the pool and the UA whose note it is; its `asp` stays empty: the lists are the last scan's
    pub scan: PqzAnonScanRequest,
    pub note: PqzAnonNoteId,
    /// the live note's leaf as the note list showed it ([`super::scan::PqzAnonNote`]): the one this payout is of. Once a spend moved
    /// the note on, the same request is `Argument`, never a second payment from its change (PQP-0092)
    pub position: u32,
    pub payout: PqzAnonPayout,
    pub amount: String,
    pub by: PqzAnonCarrier,
    /// under `CREATOR`: whom the change pays; none: the wallet itself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// the change that payee receives, when the person chose it (PQP-0093)
    #[serde(default)]
    pub change: Option<String>,
    /// the blocks from the head to its `validUntilBlock`
    pub valid_blocks: u64,
    /// a second auditor for a hidden payout alone ([`PqzSecondAuditor`]; none: none, and the SDK never proposes one), reviewed first by
    /// [`Confidential::pqz_pool_withdraw_second_auditor_review`]. `SecondAuditorFormUnsupported` with a public one. A next attempt keeps
    /// it, its reference too
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<PqzSecondAuditor>,
}

crate::text::name_only!(PqzAnonPayout, PqzAnonWithdraw);

pub(super) fn units(s: &str) -> Result<u64, SdkError> {
    u64::try_from(dec(&json!(s))?).map_err(|_| SdkError::Argument)
}

fn some_units(s: Option<&String>) -> Result<Option<u64>, SdkError> {
    s.map(|s| units(s)).transpose()
}

pub(super) fn word(s: &str) -> Result<W, SdkError> {
    let b = unhex(&s.to_ascii_lowercase())?;
    b.try_into().map_err(|_| SdkError::Argument)
}

/// Whom the proof is made for, from the confirmed inputs and the announces: a relayer's own terms, or the user's account.
/// `SubmitPathNone`: no gateway takes the entry by that relayer; `Argument`:
/// a fee of a continuation there is none of, another fee recipient than the gateway's.
fn carried(
    by: &PqzAnonCarrier,
    all: &[super::relay::Announced],
    form: Form,
    link: bool,
) -> Result<(Offer, bool), SdkError> {
    let owed: Vec<_> = form.owed(link).into_iter().map(|o| o.1).collect();
    match by {
        PqzAnonCarrier::Own {
            account,
            fee_b,
            fee_l,
            ..
        } => {
            let fees = Fees {
                fee: 0,
                fee_b: some_units(fee_b.as_ref())?,
                fee_l: some_units(fee_l.as_ref())?,
            };
            let has = |p| owed.contains(&p);
            let same = (fees.fee_b.is_some(), fees.fee_l.is_some())
                == (
                    has(super::relay::Priced::StepB),
                    has(super::relay::Priced::Link),
                );
            if !same {
                return Err(SdkError::Argument);
            }
            let o = Offer {
                door: String::new(),
                relayer: addr20(&account.to_ascii_lowercase())?,
                fee_recipient: [0; 32],
                fees,
                margin: 0,
            };
            Ok((o, false))
        }
        PqzAnonCarrier::Relayer { relayer: r } => {
            let list = offers(all, form.first(), &owed)?;
            let own = Override {
                relayer: Some(addr20(&r.relayer.to_ascii_lowercase())?),
                fees: Some(Fees {
                    fee: units(&r.fee)?,
                    fee_b: some_units(r.fee_b.as_ref())?,
                    fee_l: some_units(r.fee_l.as_ref())?,
                }),
            };
            let o = chosen(list.first().ok_or(SdkError::Internal)?, &own, &list, all)?;
            if o.fee_recipient != word(&r.fee_recipient)? {
                return Err(SdkError::Argument);
            }
            Ok((o, true))
        }
    }
}

/// An auditor's key as the proving call takes it.
pub(super) fn reader(ua: &W, k: &Current) -> Result<Value, SdkError> {
    let mut v = json!({"ua": hex(ua), "pqzKey": hex(&k.key.0), "record": {"scope": k.scope, "version": k.version,
        "pqzKeyHash": hex(&k.key.1), "openKemHash": hex(&k.open_kem.1)}});
    if !k.open_kem.0.is_empty() {
        super::door::set(&mut v, "openKem", hex(&k.open_kem.0).into())?;
    }
    Ok(v)
}

/// The words of its deposit a received note is held to on a token with openings.
pub(super) async fn origin(w: &Words<'_>, tip: &Tip, l: &Line) -> Result<Option<Value>, SdkError> {
    if !tip.opening || l.received.is_none() {
        return Ok(None);
    }
    let mut s = json!({"depositCount": w.f.deposits.to_string(),
        "deposit": w.deposit_row(l.deposit_no).ok_or(SdkError::Internal)?});
    if let Some(c) = w.sink_rows([l.deposit_no]).await?.pop() {
        super::door::set(&mut s, "sinkCredit", c)?;
    }
    Ok(Some(s))
}

/// The spent note's part of the proving call: its place at the head, its kept entry, and what the token asks beside them.
async fn note(w: &Words<'_>, tip: &Tip, l: &Line, form: Form) -> Result<Value, SdkError> {
    let at = l.notes.last().and_then(|n| n.position);
    let at = at.ok_or(SdkError::Argument)?;
    let mut n = tip.note(&w.token, &w.h.leaves, at)?;
    let entry = l.entry.clone().ok_or(SdkError::Argument)?;
    super::door::set(&mut n, "opening", json!({"kept": entry}))?;
    if let Some(s) = origin(w, tip, l).await? {
        super::door::set(&mut n, "line", s)?;
    }
    if form.reads_association(tip.association != 0) {
        let a = tip.association(&w.token, w.kept, l.deposit_no).await?;
        super::door::set(&mut n, "association", a)?;
    }
    Ok(n)
}

/// A hidden payout's `to`: the payee's request, checked, with the key the pages gave for its bundle's version; and its recipient.
pub(super) async fn pay_to(
    w: &Words<'_>,
    t: &Token,
    tip: &Tip,
    request: &Value,
) -> Result<(Value, String), SdkError> {
    let of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let recipient = of(request, "recipient").ok_or(SdkError::Argument)?;
    let version = request.get("bundle").and_then(|b| of(b, "version"));
    let held = match version {
        Some(v) => {
            let v: [u8; 8] = unhex(&v)?.try_into().map_err(|_| SdkError::Argument)?;
            let ua = word(&recipient)?;
            w.kept.key(w.h, &ua, u64::from_be_bytes(v)).await?
        }
        None => None,
    };
    let held = held.map(|k| unhex(&k.key)).transpose()?;
    let account = Account {
        scope: tip.scope,
        opening: tip.opening,
        held: held.as_deref(),
    };
    hidden_payee(t, request, &account)?;
    let mut to = json!({"request": request});
    if let Some(h) = &held {
        super::door::set(&mut to, "held", hex(h).into())?;
    }
    Ok((to, recipient))
}

/// Which attempt of an operation is built.
pub(super) enum Turn {
    First,
    /// none yet: what the first would be, for its review
    Shown,
    /// the next of the operation `of`, for the carrier the person named; none: the next free relayer
    Next {
        of: String,
        by: Option<PqzAnonCarrier>,
    },
}

/// A first spend with every read of it made and every refusal but the prover's passed.
pub(super) struct Drafted {
    r: PqzAnonWithdraw,
    /// the proving call's name and its body
    call: &'static str,
    pub body: Value,
    name: &'static str,
    form: Form,
    recipient: String,
    signer: KeyRef,
    pub o: Offer,
    by_gateway: bool,
    rest: u64,
    owed: usize,
    lines: Vec<&'static str>,
    pub until: u64,
    from: super::facts::From,
    entry: Entry,
    pub modes: Modes,
    reads: crate::op::Reads,
    pub t: Terms,
    request: Option<Value>,
    tries: Option<Tries>,
    /// of a taxed payment alone
    pub taxed: Option<TaxedDraft>,
    /// the payout's second auditor, with the token's own where that has a copy
    second: Option<(Paid, Option<(W, Current)>)>,
    /// what the person confirms of it, the word with it; a taxed payment's review says it itself
    said: Option<PqzSecondReview>,
}

/// `Unconfirmed` until the person was shown what an own account's transaction links.
pub(super) fn own_confirmed(by: Option<&PqzAnonCarrier>) -> Result<(), SdkError> {
    match by {
        Some(PqzAnonCarrier::Own { linked: false, .. }) => Err(SdkError::ConfirmationMissing),
        _ => Ok(()),
    }
}

async fn withdraw(
    sdk: &Arc<Sdk>,
    r: PqzAnonWithdraw,
    turn: Turn,
) -> Result<Arc<Prepared>, SdkError> {
    let mut d = draft(sdk, r, turn, None).await?;
    let h = spend_handle(sdk, &d.r.scan)?;
    let body = std::mem::take(&mut d.body);
    let built = match d.second.clone() {
        Some((c, auditor)) => second::first(sdk, h, body, (d.entry, c), auditor).await?,
        None => prove(sdk, h, d.call, body).await?,
    };
    entered(sdk, d, built).await
}

/// Everything of a first spend before its proof; `taxed`: a taxed payment's step A, whose payout has no request.
pub(super) async fn draft(
    sdk: &Arc<Sdk>,
    mut r: PqzAnonWithdraw,
    turn: Turn,
    taxed: Option<&Taxed<'_>>,
) -> Result<Drafted, SdkError> {
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let mut amounts = Amounts {
        v: 0,
        w: units(&r.amount)?,
        q: some_units(r.change.as_ref())?,
    };
    // a chosen change is a payee's; the lists are the last scan's
    if (amounts.q.is_some() && r.payee.is_none()) || r.scan.asp.is_some() || r.valid_blocks == 0 {
        return Err(SdkError::Argument);
    }
    let payout = match &r.payout {
        PqzAnonPayout::Public { recipient } => Err(hex(&word(recipient)?)),
        PqzAnonPayout::Hidden { .. } if taxed.is_some() => {
            let payee = taxed.map(|t| hex(&t.read.payee));
            Ok(json!({ "recipient": payee }))
        }
        PqzAnonPayout::Hidden { request } => {
            Ok(serde_json::from_str::<Value>(request).map_err(|_| SdkError::Argument)?)
        }
    };
    // a next attempt is of what was confirmed once; a taxed payment is confirmed as a whole
    let whole = taxed.is_some() || !matches!(turn, Turn::First);
    let named = r.second_auditor.as_ref().map(|s| s.named(whole));
    let named = named.transpose()?;
    if named.is_some() && payout.is_err() {
        return Err(SdkError::SecondAuditorFormUnsupported);
    }
    // the own account is confirmed before anything is read
    let by = match &turn {
        Turn::First | Turn::Shown => Some(&r.by),
        Turn::Next { by, .. } => by.as_ref(),
    };
    own_confirmed(by)?;
    // --- every read first (CLI-SDK-0010, BCF-0003): the same ones whatever the note ---
    // a public recipient by its registry record (PQP-0116); a hidden payout's is not looked up (PQP-0092)
    if let Err(to) = &payout {
        receiver_accepted(sdk, &r.scan.chain, at.token, &word(to)?, Receiver::Payee).await?;
    }
    let (chain_profile, _, pool) = evm(sdk, &r.scan.chain)?;
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let modes = match named.is_some() {
        true => second::modes(modes_of(&t))?,
        false => modes_of(&t),
    };
    let request = paid(&at, &t, r.payee.as_ref(), r.confirmed.as_ref()).await?;
    // the request kept with the operation is the one every build takes, never the caller's again (PQP-0093)
    if let Some(q) = &request {
        r.payee = Some(AnonPayee::Request {
            request: q.to_string(),
        });
    }
    let (tries, by) = match turn {
        Turn::First | Turn::Shown => (None, Some(r.by.clone())),
        Turn::Next { of, by } => {
            let t = Tries::read(sdk, &of).await?;
            t.open()?;
            (Some(t), by)
        }
    };
    let gateways = match &by {
        Some(PqzAnonCarrier::Own { .. }) => vec![],
        _ => said(sdk, &r.scan.chain, &at.token).await?,
    };
    let fit = Fit::read(sdk, &r.scan.chain, at.token, None).await?;
    super::ask::listed(
        sdk,
        &r.scan.chain,
        fit.side.as_ref(),
        &[price::SIG_MAX_FLOOR],
    )?;
    let h = spend_handle(sdk, &r.scan)?;
    let on = On::of(sdk, &r.scan, &h, Tier::Spend)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let reader_ = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    // the gas check before the pages (CLI-SDK-0042): by the request and the token's own words, never by a note
    let has = reader_.withdraw_form().await?;
    let form = Form::of(payout.is_ok(), has)?;
    // the token has the merged form on `PRECOMPILE` alone: a node that says otherwise is not believed
    if t.offchain && form == Form::Merged {
        return Err(node_fault());
    }
    // only a step A leaves its payout to a later transaction (PPX-0002)
    if taxed.is_some() && form != Form::TwoStep {
        return Err(SdkError::Argument);
    }
    let tried = tries.as_ref().map(Tries::tried).unwrap_or_default();
    let (o, by_gateway) = match &by {
        Some(by) => {
            let (o, gateway) = carried(by, &gateways, form, t.link)?;
            let ask = match gateway {
                true => Ask::NextRelayer,
                false => Ask::Own { linked: true },
            };
            next(Tx::First, &tried, std::slice::from_ref(&o), ask)?;
            (o, gateway)
        }
        None => {
            let owed: Vec<_> = form.owed(t.link).into_iter().map(|o| o.1).collect();
            let list = offers(&gateways, form.first(), &owed)?;
            match next(Tx::First, &tried, &list, Ask::NextRelayer)? {
                Next::Relayer(o) => (o.clone(), true),
                Next::Own => return Err(SdkError::Internal),
            }
        }
    };
    bound_relayer(t.offchain, &o.relayer)?;
    let d = Some(request.is_some());
    let entry = match form {
        Form::Public => Entry::Withdraw { delivery: d },
        Form::Merged => Entry::WithdrawHidden { delivery: d },
        Form::TwoStep => Entry::StepA { delivery: d },
    };
    let owed: Vec<_> = form.owed(t.link).into_iter().map(|x| x.0).collect();
    // a taxed payment's transactions have a rule and a name of their own (PTX-0041)
    if taxed.is_none() {
        // no figure is guessed for a payout with a second auditor (SAU-0070)
        if modes.second {
            fit.cost((sdk, &chain_profile), &modes, (entry, 0))?;
        }
        fit.takes((sdk, &chain_profile), &modes, entry, 0)?;
    }
    if taxed.is_none() && !owed.is_empty() {
        let lean = sdk.lean(&r.scan.chain);
        let all = (owed.as_slice(), &o.fees);
        let later = fit.owed(
            (sdk, &chain_profile),
            lean.as_deref(),
            sdk.now(),
            &modes,
            all,
        )?;
        price::withdraw(&later)?;
    }
    scan(&on, &r.scan, None).await?;
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let seen = pages.seen.clone().ok_or(SdkError::Internal)?;
    let tip = reader_.tip(st.held.leaves.len(), false).await?;
    // both are fixed at the token's creation
    if (tip.form, tip.link) != (has, t.link) {
        return Err(node_fault());
    }
    // the ways out of a taxed payment depend on who decides that a payout lands
    let verifier = match taxed {
        Some(_) => Some(reader_.verifier().await?),
        None => None,
    };
    // a taxed payment's own read has its key, and its review says everything of it
    let seconded = match &named {
        Some(n) if taxed.is_none() => {
            let (key, has_tax) = reader_.second_key(n.ua).await?;
            Some((Paid::of(&tip, (n.ua, n.pay_id), key)?, has_tax))
        }
        _ => None,
    };
    let signer = |ua: &str| KeyRef::Signed { signer: ua.into() };
    let to = match &payout {
        Ok(q) => q.get("recipient").and_then(Value::as_str),
        Err(recipient) => Some(recipient.as_str()),
    };
    let signer = signer(to.ok_or(SdkError::Argument)?);
    let reads = Op::reads(sdk, &r.scan.chain, "pqz", &signer, None)
        .await?
        .with_quote(sdk, &r.scan.chain, &signer, at.token)
        .await?
        .checked(fit.check((sdk, &chain_profile))?)?;
    // --- and nothing asked from here ---
    let mut of_second = vec![];
    if let Some((c, has_tax)) = &seconded {
        let to = word(to.ok_or(SdkError::Argument)?)?;
        second::apart(&c.ua, &to, tip.reader.as_ref().map(|a| &a.0))?;
        of_second = c.told(&tip, form == Form::TwoStep)?;
        // the record a step A leaves has two ways out on such a token: what is said where the other one does not fit
        if form == Form::TwoStep && *has_tax {
            let c = (sdk.as_ref(), &chain_profile);
            if !super::tax_pay::way_fits(c, (&fit, &modes), &reads)? {
                of_second.push(second::only_untaxed());
            }
        }
    }
    let mut said_of = vec![];
    if let (Some(x), Some(v)) = (taxed, &verifier) {
        let c = (sdk.as_ref(), &chain_profile);
        said_of = x.fits(c, (&fit, &modes), (entry, &o.fees, t.link), &reads, v)?;
    }
    let token = token_json(&reader_, &seen.facts);
    let w = Words::new(&on.who, (&pages, &st.held, &seen.facts), token.clone());
    let l = live(&w, &r.note).await?;
    // the note moved on since the person chose it: another one, and no second payment from its change (PQP-0092)
    if l.notes.last().and_then(|n| n.position) != Some(r.position) {
        return Err(SdkError::Argument);
    }
    let v = l.notes.last().and_then(|n| n.v.as_deref());
    amounts.v = number(v.ok_or(SdkError::Argument)?)?;
    let rest = amounts.change(&o.fees)?;
    if request.is_some() && !tip.creator {
        return Err(SdkError::Argument);
    }
    let until = tip.head.number.checked_add(r.valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    // a continuation with no room after it is one no relayer of this one takes
    child_least(until, o.margin)?;
    let mut body = json!({"args": {
        "token": token,
        "domain": {"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)},
        "rules": tip.rules(),
        "note": note(&w, &tip, &l, form).await?,
        "sender": {"relayer": hex(&o.relayer), "feeRecipient": hex(&o.fee_recipient), "validUntilBlock": until},
        "fee": o.fees.fee, "feeL": o.fees.fee_l.unwrap_or(0),
    }, "amount": amounts.w});
    let mut lines: Vec<&'static str> = vec![];
    if let Some(q) = &request {
        let hidden = w.deposit(l.deposit_no).is_some_and(|d| d.source == HIDDEN);
        lines.push("publishesDelivery");
        if tip.opening && hidden {
            lines.push("learnsDeposit");
        }
        let shown = json!({"payee": super::deposit::payee(&t.token, q, false)?, "change": rest, "lines": lines});
        let args = body.get_mut("args").ok_or(SdkError::Internal)?;
        super::door::set(
            args,
            "pass",
            json!({"request": q, "hiddenLine": hidden, "shown": shown}),
        )?;
    }
    let (call, name) = match form {
        Form::Public => ("poolWithdraw", "PqzPoolWithdraw"),
        Form::Merged => ("poolWithdrawHidden", "PqzPoolWithdrawHidden"),
        Form::TwoStep => ("poolWithdrawStepA", "PqzPoolWithdrawStepA"),
    };
    let recipient = match &payout {
        Err(recipient) => {
            super::door::set(&mut body, "recipient", recipient.clone().into())?;
            recipient.clone()
        }
        Ok(q) if taxed.is_some() => {
            let to = q.get("recipient").and_then(Value::as_str);
            to.ok_or(SdkError::Internal)?.to_owned()
        }
        Ok(q) => {
            let (to, recipient) = pay_to(&w, &t.token, &tip, q).await?;
            super::door::set(&mut body, "to", to)?;
            recipient
        }
    };
    match form {
        Form::TwoStep => super::door::set(&mut body, "feeB", o.fees.fee_b.unwrap_or(0).into())?,
        // a payout with a second auditor takes the token's own beside it
        Form::Merged if tip.auditor && named.is_none() => {
            let (ua, k) = tip.reader.as_ref().ok_or(SdkError::Argument)?;
            super::door::set(&mut body, "auditor", reader(ua, k)?)?;
        }
        _ => {}
    }
    let taxed = match taxed {
        None => None,
        Some(x) => Some(TaxedDraft {
            lines: said_of,
            deposits: x.deposits(&w, &tip, &l).await?,
        }),
    };
    drop(w);
    drop((l, pages, st));
    let said = match (&named, taxed.is_none()) {
        (Some(n), true) => {
            let fields = payment((&at, &r), (&recipient, rest), (&o, &tip));
            Some(second::reviewed(n, fields, &of_second)?)
        }
        _ => None,
    };
    let auditor = match (&named, tip.auditor) {
        (Some(_), true) => Some(tip.reader.clone().ok_or(SdkError::Argument)?),
        _ => None,
    };
    // with the rows of what it owes, a first spend being the last moment they can be refused at
    super::public::room(sdk, owed.len().saturating_add(1)).await?;
    r.by = carrier(&o, by_gateway);
    Ok(Drafted {
        r,
        call,
        body,
        name,
        form,
        recipient,
        signer,
        o,
        by_gateway,
        rest,
        owed: owed.len(),
        lines,
        until,
        from,
        entry,
        modes,
        reads,
        t,
        request,
        tries,
        taxed,
        second: seconded.map(|(c, _)| (c, auditor)),
        said,
    })
}

/// The payout itself as the review of its second auditor begins with: what the person asked for, the note it spends, whom the change pays
/// and how much, and every fee it fixes. Its last block is of each build's own head, and no line of it.
fn payment(
    (at, r): (&At<'_>, &PqzAnonWithdraw),
    (recipient, rest): (&str, u64),
    (o, tip): (&Offer, &Tip),
) -> Vec<ReviewField> {
    let mut out = vec![
        line("payment.chain", at.chain),
        line("payment.token", &hex(&at.token)),
        line("payment.recipient", recipient),
        line("payment.amount", &r.amount),
        line(
            "note",
            &match r.note {
                PqzAnonNoteId::Deposit { deposit_no } => format!("deposit {deposit_no}"),
                PqzAnonNoteId::Leaf { index } => format!("leaf {index}"),
            },
        ),
        line("note.position", &r.position.to_string()),
        line("payment.validBlocks", &r.valid_blocks.to_string()),
        line("payment.relayer", &hex(&o.relayer)),
        line("payment.feeRecipient", &hex(&o.fee_recipient)),
        line("payment.fee", &o.fees.fee.to_string()),
    ];
    for (n, f) in [
        ("payment.feeB", o.fees.fee_b),
        ("payment.feeL", o.fees.fee_l),
    ] {
        out.extend(f.map(|f| line(n, &f.to_string())));
    }
    match &tip.reader {
        Some((ua, k)) => out.extend([
            line("payment.auditor", &hex(ua)),
            line("payment.auditorKeyVersion", &k.version.to_string()),
        ]),
        None => out.push(line("payment.auditor", "none")),
    }
    out.extend(change(r, rest));
    out
}

/// The change `rest` and whom it pays, by the terms the person confirmed.
fn change(r: &PqzAnonWithdraw, rest: u64) -> Vec<ReviewField> {
    let named = |n: &str, v: &str| field(n, v, v, Source::Request);
    let mut out = vec![line("change", &rest.to_string())];
    match &r.confirmed {
        None => out.push(line("payee", "self")),
        Some(p) => out.extend([
            named("payee.recipient", &p.recipient),
            named("payee.kemVersion", &p.kem_version.to_string()),
            named("payee.kemPkHash", &p.kem_pk_hash),
            named("payee.k", &p.k.to_string()),
            named("payee.aK", &p.a_k),
            line("payee.amount", &rest.to_string()),
        ]),
    }
    out
}

/// The prepared entry of `d` from what its proving call answered; nothing is asked.
pub(super) async fn entered(
    sdk: &Arc<Sdk>,
    d: Drafted,
    built: Value,
) -> Result<Arc<Prepared>, SdkError> {
    let Drafted {
        r,
        name,
        form,
        recipient,
        signer,
        o,
        by_gateway,
        rest,
        owed,
        lines,
        until,
        from,
        entry,
        modes,
        reads,
        t,
        request,
        tries,
        taxed,
        said,
        ..
    } = d;
    let seconded = modes.second;
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let of = |k: &str| built.get(k).cloned().ok_or(SdkError::Internal);
    let op = of("op")?;
    let mut args = json!({"w": op.clone(), "proof": of("proof")?, "pqzVerdict": no_verdict()});
    if form == Form::Merged {
        super::door::set(&mut args, "out", of("out")?)?;
    }
    let name = match (seconded, form) {
        (false, _) => name,
        (true, Form::Merged) => "PqzPoolWithdrawHiddenSecondAuditor",
        (true, _) => "PqzPoolWithdrawStepASecondAuditor",
    };
    if seconded {
        super::door::set(&mut args, "a", of("a")?)?;
    }
    // the caller's own account, or the payout's recipient: never the note's owner as such (VS-0003)
    let (subject, by) = party(!by_gateway, &o.relayer, &word(&recipient)?, &r.scan)?;
    let of_entry = (entry.called(&modes), &args);
    let verdict = super::auth::verdict((&at, &t), of_entry, &built, (&subject, Some(by)), None)?;
    let keep = Keep {
        seed: r.scan.seed.clone(),
        scope: Scope::Pool {
            chain_uid: at.chain_uid,
            ua: word(&r.scan.ua)?,
            token: at.token,
        },
        of: match request {
            Some(request) => Some((Kind::Passed, passed(request, rest, &op)?)),
            None => None,
        },
        choice: Some(Choice {
            op: String::new(),
            rest,
            ask: r.clone(),
            taxed: taxed.is_some(),
        }),
    };
    let p = finish(Built {
        at: &at,
        name,
        class: Class::FirstSpend,
        signer,
        kind: NATIVE_EVM,
        reads,
        hash_carry: t.hash_carry,
        review: {
            let mut all = review(
                &r,
                (form, &recipient),
                (&o, by_gateway),
                (rest, owed.saturating_add(1), &lines),
            );
            let of_second = said.into_iter().flat_map(|s| s.fields);
            all.extend(of_second.filter(|f| f.name.starts_with("secondAuditor.")));
            all
        },
        ends: ends((form, seconded), &op)?,
        message: second::message(op, &args)?,
        args,
        until,
        from,
        entry,
        modes,
        place: Place {
            group: tries.as_ref().map(|t| t.id.clone()),
            n: tries.as_ref().map_or(0, |t| t.count(Tx::First)),
            relayer: Some(o.relayer),
            fee: o.fees.fee,
            door: by_gateway.then_some(o.door),
        },
        verdict,
    })?;
    if let Some(t) = &tries {
        earlier(sdk, t, &p).await?;
    }
    let kept = p.t.pqz_keep.set(keep).is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// What a gas row of the pool's spends goes by: the token's own words, no page among them.
pub(super) fn modes_of(t: &Terms) -> Modes {
    Modes {
        association: t.association != 0,
        creator: t.creator,
        link: t.link,
        opening: t.opening,
        poseidon2: t.token.hash_matrix == 1,
        ..t.modes(t.auditor)
    }
}

/// The proof, off the runtime's own threads.
pub(super) async fn prove(
    sdk: &Sdk,
    h: Handle,
    call: &'static str,
    body: Value,
) -> Result<Value, SdkError> {
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    sdk.heavy(move || h.call(call, &body, &PqzPoolHandles::default()))
        .await
}

/// What the payer of a passed change needs later: neither the seed nor the chain gives the paid request again.
fn passed(request: Value, rest: u64, op: &Value) -> Result<Outgoing, SdkError> {
    let of = |k: &str| op.get(k).ok_or(SdkError::Internal);
    let leaf = of("changeLeaf")?;
    let part = |k: &str| leaf.get(k).and_then(Value::as_str).map(unhex);
    let (w0, w1) = part("w0").zip(part("w1")).ok_or(SdkError::Internal)?;
    let delivery = super::deposit::delivery_hash(of("delivery")?)?;
    Ok(Outgoing {
        request,
        value: rest,
        salt: of("salt")?.as_str().ok_or(SdkError::Internal)?.into(),
        commitment: hex(&[w0?, w1?].concat()),
        delivery: hex(&delivery.ok_or(SdkError::Internal)?),
    })
}

/// The carrier an attempt was built for, as its choice keeps it.
fn carrier(o: &Offer, by_gateway: bool) -> PqzAnonCarrier {
    let text = |f: Option<u64>| f.map(|f| f.to_string());
    let (fee_b, fee_l) = (text(o.fees.fee_b), text(o.fees.fee_l));
    match by_gateway {
        true => PqzAnonCarrier::Relayer {
            relayer: PqzAnonRelayer {
                relayer: hex(&o.relayer),
                fee_recipient: hex(&o.fee_recipient),
                fee: o.fees.fee.to_string(),
                fee_b,
                fee_l,
            },
        },
        false => PqzAnonCarrier::Own {
            account: hex(&o.relayer),
            linked: true,
            fee_b,
            fee_l,
        },
    }
}

/// Adds to the review of a later attempt what each earlier one still able to land pays and leaves, as sealed with it.
async fn earlier(sdk: &Arc<Sdk>, t: &Tries, p: &Prepared) -> Result<(), SdkError> {
    for a in t.all.iter().filter(|a| !a.state.is_terminal()) {
        let (Some(c), Some(row)) = (kept(sdk, &a.row).await?, a.row.pqz_pool.as_ref()) else {
            continue;
        };
        let named = |k: &str| format!("live.{}.{k}", row.n);
        p.add_review(line(&named("amount"), &c.ask.amount));
        p.add_review(line(&named("change"), &c.rest.to_string()));
        p.add_review(line(&named("fee"), &row.fee.to_string()));
        let (fee_b, fee_l) = match &c.ask.by {
            PqzAnonCarrier::Relayer { relayer: r } => (&r.fee_b, &r.fee_l),
            PqzAnonCarrier::Own { fee_b, fee_l, .. } => (fee_b, fee_l),
        };
        for (n, f) in [("feeB", fee_b), ("feeL", fee_l)] {
            if let Some(f) = f {
                p.add_review(line(&named(n), f));
            }
        }
        p.add_review(line(
            &named("relayer"),
            &hex(&row.relayer.unwrap_or_default()),
        ));
    }
    Ok(())
}

/// The next attempt of the withdraw `op` is one of, from its latest choice; `revise`: the person's other change, payout or both.
pub(crate) async fn again(
    sdk: &Arc<Sdk>,
    op: &str,
    by: Option<PqzAnonCarrier>,
    revise: Option<(Option<String>, Option<String>)>,
) -> Result<Arc<Prepared>, SdkError> {
    let row = state::row(sdk, op).await?;
    let own = row.pqz_pool.filter(|p| p.class == Class::FirstSpend);
    let group = own.ok_or(SdkError::Argument)?.group;
    let rows = rows_of(sdk, &group).await?;
    let first = |r: &&state::Row| r.pqz_pool.as_ref().is_some_and(|p| p.tx() == Tx::First);
    let last = rows.iter().rfind(first).ok_or(SdkError::Internal)?;
    let locked = SdkError::Ua(scaas_ua::wallet::Error::WalletLocked);
    let mut c = kept(sdk, last).await?.ok_or(locked)?;
    // a taxed payment's next attempt is its own two calls again, under its id
    if c.taxed {
        return Err(SdkError::Argument);
    }
    if let Some((change, payout)) = revise {
        let now = Amounts {
            v: 0,
            w: units(&c.ask.amount)?,
            q: some_units(c.ask.change.as_ref())?,
        };
        let new = now.revised(some_units(change.as_ref())?, some_units(payout.as_ref())?)?;
        (c.ask.amount, c.ask.change) = (new.w.to_string(), new.q.map(|q| q.to_string()));
    }
    let turn = Turn::Next { of: group, by };
    let p = Box::pin(withdraw(sdk, c.ask, turn)).await?;
    reviewed(sdk, p).await
}

/// One attempt of a withdraw as [`Confidential::pqz_anon_withdraw_state`] shows it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAttempt {
    /// the operation id its `submit` answered
    pub op: String,
    /// the contract function: the first spend's, `mtxPoolWithdrawStepB` or `mtxPoolLink`
    pub entry: String,
    /// by a chain fact alone: whatever its relayer answers, it may land until its last block
    pub state: OpState,
    /// `0x` + 40 hex; none: a continuation anyone may send
    pub relayer: Option<String>,
    pub fee: String,
    pub valid_until_block: Option<u64>,
    /// what its gateway reports of the job, its words: a hint that ends nothing
    pub job: Option<String>,
    pub job_reason: Option<String>,
    /// the payout and the change a first spend was confirmed with; none while the wallet that keeps them is not open
    pub amount: Option<String>,
    pub change: Option<String>,
}

crate::text::name_only!(PqzAnonAttempt);

/// A withdraw over all its attempts (PQP-0116 "When an operation ends").
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonWithdrawState {
    pub group: String,
    /// the first spend's until it landed: what may still land, else how the last one ended. Then `Landed` only once each transaction it
    /// owes has landed by an operation of this install ([`Confidential::pqz_anon_withdraw_owed`] says it by the chain's records); before
    /// that its last attempt's, `InFlight` where none can land
    pub state: OpState,
    /// the contract functions still owed after a first spend that landed: `mtxPoolWithdrawStepB`, `mtxPoolLink`
    pub owes: Vec<String>,
    pub attempts: Vec<PqzAnonAttempt>,
    /// a job of it read `dead`: no further first spend is built for it, a new withdraw is a new call
    pub dead: bool,
}

async fn operation(sdk: &Arc<Sdk>, op: &str) -> Result<PqzAnonWithdrawState, SdkError> {
    let row = state::row(sdk, op).await?;
    let spend = |c| matches!(c, Class::FirstSpend | Class::Continuation);
    let own = row.pqz_pool.filter(|p| spend(p.class));
    let t = Tries::read(sdk, &own.ok_or(SdkError::Argument)?.group).await?;
    let first = || t.all.iter().filter(|a| a.tried.tx == Tx::First);
    let landed = first().find(|a| a.tried.end == End::Landed);
    let live = || first().rfind(|a| !a.state.is_terminal());
    let rows: Vec<_> = t.all.iter().map(|a| (a.tried.tx, a.tried.end)).collect();
    let needs = landed.and_then(|a| Some(a.row.pqz_pool.as_ref()?.needs()));
    let needs = needs.unwrap_or_default();
    // PQP-0116: over when each transaction it needs has landed
    let owed: Vec<Tx> = needs
        .iter()
        .copied()
        .filter(|n| over(&rows, &[*n]) != OpEnd::Landed)
        .collect();
    let last = |tx: &Tx| t.all.iter().rfind(|a| a.tried.tx == *tx);
    let state = match owed.first() {
        Some(tx) => match last(tx).filter(|a| !a.state.is_terminal()) {
            Some(a) => a.state.clone(),
            None => OpState::InFlight {
                detail: InFlight::TxIncluded,
            },
        },
        None => {
            let state = needs.last().and_then(last).or(landed);
            let state = state.filter(|a| a.tried.end == End::Landed);
            let state = state.or(landed).or_else(live);
            let state = state.or_else(|| first().next_back());
            // a continuation alone, made again after a restore, stands for itself
            state
                .or(t.all.last())
                .ok_or(SdkError::Internal)?
                .state
                .clone()
        }
    };
    // what its step A named decides which step B it owes
    let second = landed.is_some_and(|a| a.row.entry.ends_with("SecondAuditor"));
    let modes = Modes {
        second,
        ..Modes::default()
    };
    let owes = owed.iter().map(|tx| match tx {
        Tx::Link => Entry::Link.name().to_owned(),
        _ => Entry::StepB.called(&modes).to_owned(),
    });
    let mut attempts = vec![];
    for a in &t.all {
        let p = a.row.pqz_pool.as_ref().ok_or(SdkError::Internal)?;
        let c = match a.tried.tx {
            Tx::First => kept(sdk, &a.row).await?,
            _ => None,
        };
        attempts.push(PqzAnonAttempt {
            op: a.row.op.clone(),
            entry: a.row.entry.clone(),
            state: a.state.clone(),
            relayer: p.relayer.map(|r| hex(&r)),
            fee: p.fee.to_string(),
            valid_until_block: p.until,
            job: a.job.as_ref().map(|j| j.state.clone()),
            job_reason: a.job.as_ref().and_then(|j| j.reason.clone()),
            amount: c.as_ref().map(|c| c.ask.amount.clone()),
            change: c.as_ref().map(|c| c.rest.to_string()),
        });
    }
    let dead = t.all.iter().any(|a| a.tried.job == Job::Dead);
    Ok(PqzAnonWithdrawState {
        owes: owes.collect(),
        group: t.id,
        state,
        attempts,
        dead,
    })
}

/// The review's lines beside the struct's own fields (PQP-0093, PQP-0114).
fn review(
    r: &PqzAnonWithdraw,
    (form, recipient): (Form, &str),
    (o, by_gateway): (&Offer, bool),
    (rest, transactions, lines): (u64, usize, &[&str]),
) -> Vec<ReviewField> {
    let named = |n: &str, v: &str| field(n, v, v, Source::Request);
    let mut out = vec![
        named("request.amount", &r.amount),
        named("request.recipient", recipient),
        line("fee", &o.fees.fee.to_string()),
        line("feeRecipient", &hex(&o.fee_recipient)),
        line("transactions", &transactions.to_string()),
        line(
            "reveals",
            match form {
                Form::Public => "the recipient, the amount, the relayer, the fee and the time",
                _ => "the recipient, the relayer, the fees and the time",
            },
        ),
    ];
    for (n, f) in [("feeB", o.fees.fee_b), ("feeL", o.fees.fee_l)] {
        if let Some(f) = f {
            out.push(line(n, &f.to_string()));
        }
    }
    if !by_gateway {
        out.extend(Way::Own(Address::from(o.relayer)).lines(
            "this account sends it: the chain shows it beside this withdrawal, its nullifier and its payout, for good",
        ));
    }
    out.extend(change(r, rest));
    out.extend(told(lines));
    out
}

/// The lines the proving call was told are shown, as the review has them (PQP-0114).
fn told(lines: &[&str]) -> Vec<ReviewField> {
    let of = lines.iter().map(|l| match *l {
        "learnsDeposit" => line(
            "payee.learns",
            "the payee learns the number of the deposit this note came from and the amount of its step 1",
        ),
        _ => line(
            "payee.delivery",
            "the pass publishes a delivery: the chain shows that the change went to another owner",
        ),
    });
    of.collect()
}

impl Confidential {
    /// The relayers a withdraw from `token`'s PQZ pool may go through, each with its fees for the payout's form (`hidden`: a hidden
    /// one), for the person to confirm (PQP-0116's Change of 2026-12-09). `SubmitPathNone`: none.
    pub async fn pqz_anon_withdraw_relayers(
        &self,
        req: PqzAnonScanRequest,
        hidden: bool,
    ) -> Result<Vec<PqzAnonRelayer>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &req.chain, &req.token)?;
                let (chain_profile, _, pool) = evm(&sdk, &req.chain)?;
                let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
                let r = Reader {
                    pool: &pool,
                    factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
                    chain_uid: at.chain_uid,
                    token: Address::from(at.token),
                    ua: [0; 32],
                };
                let (form, link) = r.form().await?;
                let form = Form::of(hidden, form)?;
                let owed: Vec<_> = form.owed(link).into_iter().map(|o| o.1).collect();
                let all = said(&sdk, &req.chain, &at.token).await?;
                let text = |f: Option<u64>| f.map(|f| f.to_string());
                let all = offers(&all, form.first(), &owed)?.into_iter();
                Ok(all
                    .map(|o| PqzAnonRelayer {
                        relayer: hex(&o.relayer),
                        fee_recipient: hex(&o.fee_recipient),
                        fee: o.fees.fee.to_string(),
                        fee_b: text(o.fees.fee_b),
                        fee_l: text(o.fees.fee_l),
                    })
                    .collect())
            })
            .await
    }

    /// Prepares the first spend of a withdraw (PQP-0116), proved here for the one relayer the caller names once every read is made. A
    /// hidden payout of a two-step token, and any on a token with the auditor link, owes later transactions: they are priced first.
    /// `Argument`: no such live note of this wallet, a label with no path at the head, an amount the note does not cover, a chosen
    /// change that is not what is left, a change payee without `CREATOR`; `AnonContinuationUnfit`, `PayoutBundleRequired`,
    /// `SignerPathUnconfigured`, `NoFittingPath` (an `OFFCHAIN` token no signer of whose verifier, or too few, can be asked, or whose
    /// verdict the chain would not take), `GasAboveTxCap` (told before the pages are read),
    /// `PayoutBundleMismatch`, `AnonRequestForeign`, `KemHashMismatch`, `SubmitPathNone`, `ConfirmationMissing`: nothing is proved.
    pub async fn pqz_anon_withdraw(&self, req: PqzAnonWithdraw) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, withdraw(&sdk, req, Turn::First).await?).await })
            .await
    }

    /// What [`Self::pqz_anon_withdraw`] with a second auditor ([`PqzAnonWithdraw::second_auditor`]) will do, before anything is proved: the
    /// payout and its fees, who the second auditor is and under which version of its key, that its UA stands on the payment for good and
    /// what that costs in the pool, the private way in its place, what it reads, its reference, and, before a step A, that only a payout
    /// that names it can follow and which of the ways out fit this chain. The payout takes the word of it in
    /// [`PqzSecondAuditor::confirm`]. `Argument`: no second auditor; `SecondAuditorFormUnsupported`: a public payout;
    /// `SecondAuditorKeyMissing`, `SecondAuditorAsParty`; `AnonContinuationUnfit`: its step B does not fit; `GasUnquoted`: this chain has no
    /// measured row of one of its transactions; `PoolReleaseUnsupported`: a token of an off-chain verifier.
    pub async fn pqz_pool_withdraw_second_auditor_review(
        &self,
        req: PqzAnonWithdraw,
    ) -> Result<PqzSecondReview, SdkError> {
        if req.second_auditor.is_none() {
            return Err(SdkError::Argument);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let d = draft(&sdk, req, Turn::Shown, None).await?;
                d.said.ok_or(SdkError::Internal)
            })
            .await
    }

    /// Prepares the next attempt of the withdraw `op` is an attempt of (PQP-0092, PQP-0093): what was confirmed and kept with it, proved
    /// again at the head for `by`, or without one for the next relayer of the list that holds no attempt of it which can still land, one it
    /// refused among them; its relayer and fees in the review beside every earlier attempt that can still land. `NoFreeRelayer`: every one
    /// holds one, with the first block at which one is free; `Argument`: a job of it read `dead`, it ended (a new withdraw is a new call),
    /// or the new fees do not leave a chosen change ([`crate::op::Op::revise`]); `WalletLocked`: the wallet's pool was not opened in this
    /// session. In each of them nothing is proved or posted.
    pub async fn pqz_anon_withdraw_next(
        &self,
        op: String,
        by: Option<PqzAnonCarrier>,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { again(&sdk, &op, by, None).await })
            .await
    }

    /// The withdraw `op` is a transaction of, over all its attempts: told from the pool's records at the final block; what a gateway
    /// reports stands beside it and ends nothing. `Argument`: no withdraw.
    pub async fn pqz_anon_withdraw_state(
        &self,
        op: String,
    ) -> Result<PqzAnonWithdrawState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { operation(&sdk, &op).await })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "spend_tests.rs"]
pub(super) mod tests;
