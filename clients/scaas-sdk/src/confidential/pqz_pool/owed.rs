// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a first spend still owes, as an operation of its own (PQZ anonymity L4 Tasks 30 and 31 as changed by the key-refresh plan's
//! Task 7; PQP-0092, PQP-0093, PQP-0116, PKR-0003, PKR-0004): a step B, or the auditor's link, proved again from the seed and the
//! chain's words by the spending wallet alone, at each call of the app until it landed. Before its record is in a committed scan it is
//! built from what the first spend was proved with; afterwards from the entries that scan holds, never from a read of a destination.
//! Its fee was fixed by the first spend: no quote that takes it is a state with its exits, and nothing is sent of itself. PQZ != Zether.
//! UNAUDITED.
use super::auth::{party, verdict};
use super::availability::Fit;
use super::door::{set, Tier, W};
use super::gas::Entry;
use super::kept::Kept;
use super::keys::{Current, Got, KeySpace, Keys};
use super::lines::Words;
use super::ops::{Class, End, Ends, Tx};
use super::pages::{el, node_fault, step_a, token_json, El, Reader, Spend, KIND_SECOND_STEP_A};
use super::paid_second::{self as second, Paid, StepB};
use super::price::{fresh_slots, Later};
use super::public::{finish, line, At, Built, Place};
use super::relay::{child_bound, continues, next, said, Ask, Continues, Exit, Next, Offer, Priced};
use super::scan::{live, spend_handle, spent, On, PqzAnonScanRequest};
use super::spend::{modes_of, pay_to, prove, reader, word, PqzAnonPayout};
use super::tries::{kept, Tries};
use super::withdraw::{field, nullifier_key, units};
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::Confidential;
use crate::line::{receiver_accepted, Receiver};
use crate::op::pool_door::{reviewed, Way};
use crate::op::{
    addr20, evm, final_block, hex, state, unhex, KeyRef, Op, Prepared, ReviewField, NATIVE_EVM,
};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz_pool::{PqzPoolDomain, PqzPoolSender, PqzPoolToken};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Who sends what a spend owes.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonOwedBy {
    /// the next relayer of the list that takes it at its fixed fee and holds no job of it
    Relayer,
    /// no relayer: whoever has its bytes may send it, from the recipient's own account or one the person names. `linked`: the person
    /// was shown what that account's transaction links and chose it; the account is confirmed again at `submit_linked`.
    /// `fee_recipient`: whom the fee fixed by the first spend pays, `0x` + 64 hex as confirmed; the proof binds it. None: that fee is 0,
    /// else `Argument`
    Anyone {
        linked: bool,
        #[serde(default)]
        fee_recipient: Option<String>,
    },
    /// an account the person names, bound as its relayer. `linked`, `fee_recipient`: as above
    Own {
        account: String,
        linked: bool,
        #[serde(default)]
        fee_recipient: Option<String>,
    },
}

/// A way out of a fee below every quote (PQP-0093), each only on the person's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonOwedExit {
    /// [`PqzAnonOwedBy::Anyone`], sent from the recipient's own account
    RecipientsAccount,
    /// [`PqzAnonOwedBy::Anyone`], sent from an account the person names
    NamedAccount,
    /// [`PqzAnonOwedBy::Own`]
    NamedRelayer,
    /// a later quote
    Wait,
}

/// Where what a spend owes stands, at the app's call.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize))]
pub enum PqzAnonOwed {
    /// nothing is owed: the spend's payout and its link are on the chain, by the last scan
    Landed,
    /// no scan holds, by the present list and policy, what it is built from: after the next one
    Waits,
    /// the fee fixed by the first spend is below every relayer's quote
    FeeBelowEveryQuote { exits: Vec<PqzAnonOwedExit> },
    /// to be sent
    Ready {
        #[cfg_attr(
            feature = "wasm",
            serde(serialize_with = "crate::wasm::handle::serialize")
        )]
        prepared: Arc<Prepared>,
    },
}

/// The words of the first spend its continuation is built from.
struct Parent {
    nullifier: Value,
    salt: Value,
    /// step B's: its commitment, its memo, its recipient, its fee
    pays: Option<(Value, Value, W, u64)>,
    /// the link's: its commitment and its fee
    link: Option<(Value, u64)>,
    /// its own fee, paid with its link
    fee: u64,
    /// by the struct of a first spend that is out: no committed scan has its record
    sent: bool,
    /// whom its payout pays: a party of its continuations' verifier requests (VS-0003); none: its record names nobody
    to: Option<W>,
    deposit_no: u64,
    /// the auditor of the epoch of what is owed first: the link's, else step A's
    auditor: Option<W>,
    /// its last block while it may still land; none once its record is in a committed scan
    until: Option<u64>,
    /// the payee's request its step A was made for, before then
    request: Option<Value>,
}

fn digest(e: El) -> Value {
    hex(e.as_slice()).into()
}

impl Parent {
    /// By its public record `s` in a committed scan; whose deposit it was is the wallet's own notes' to say.
    fn of(s: &Spend, nf: &str, auditors: &[W]) -> Parent {
        let (a, l) = (&s.stepA, &s.link);
        let commit = el(&l.linkCommit);
        let link = (commit != El::ZERO && !l.linked).then(|| (digest(commit), l.feeL));
        // the nullifier's own epoch is its payout's: 0 until that is there
        let epoch = match link {
            Some(_) => l.auditorEpoch,
            None => a.auditorEpoch,
        };
        Parent {
            nullifier: nf.into(),
            salt: hex(s.nullifier.salt.as_slice()).into(),
            pays: (step_a(s) && !a.consumed).then(|| {
                let memo = hex(a.wMemo.as_slice()).into();
                (digest(el(&a.cw)), memo, a.recipient.0, a.feeB)
            }),
            link,
            fee: s.nullifier.fee,
            sent: false,
            // a step A leaves it to its own record
            to: [a.recipient.0, s.nullifier.recipient.0]
                .into_iter()
                .find(|to| *to != [0; 32]),
            deposit_no: 0,
            auditor: auditors.get(epoch as usize).copied(),
            until: None,
            request: None,
        }
    }

    /// By the struct `op` of a first spend that is out.
    fn sent(
        op: &Value,
        nf: &str,
        auditor: Option<W>,
        until: Option<u64>,
    ) -> Result<Parent, SdkError> {
        let text = |k: &str| -> Result<Value, SdkError> { Ok(hex(&field(op, k)?).into()) };
        let has = |k: &str| op.get(k).is_some();
        let pays = match has("cw") {
            true => {
                let to = field(op, "recipient")?.try_into();
                let to: W = to.map_err(|_| SdkError::Internal)?;
                Some((text("cw")?, text("wMemo")?, to, units(op, "feeB")?))
            }
            false => None,
        };
        let link = match has("linkCommit") && field(op, "linkCommit")? != [0; 64] {
            true => Some((text("linkCommit")?, units(op, "feeL")?)),
            false => None,
        };
        Ok(Parent {
            nullifier: nf.into(),
            salt: text("salt")?,
            pays,
            link,
            fee: units(op, "fee")?,
            sent: true,
            to: field(op, "recipient")?.try_into().ok(),
            deposit_no: 0,
            auditor,
            until,
            request: None,
        })
    }
}

impl Parent {
    /// The slots its `tx` at `fee` may create; `copies`: the payout's auditor copy has a word of its own.
    fn later(&self, tx: Tx, fee: u64, copies: bool) -> (Entry, Later) {
        match tx {
            Tx::Link => (
                Entry::Link,
                Later::Link {
                    after_step_a: self.pays.is_some(),
                    fee: self.fee > 0,
                    link_fee: fee > 0,
                },
            ),
            _ => (
                Entry::StepB,
                Later::StepB {
                    fee: fee > 0,
                    auditor: copies,
                },
            ),
        }
    }
}

/// `ua`'s key as the last scan holds it; `None`: a part `opening` asks for was not in its answers, or its word states no key.
fn held(keys: &Keys, space: &KeySpace, ua: &W, opening: bool) -> Option<Current> {
    let part = |o| match keys.part(ua, o) {
        Got::Part(p) => Some((p.bytes.to_vec(), p.hash)),
        _ => None,
    };
    let open_kem = match space.scope.is_some() && opening {
        true => part(true)?,
        false => part(true).unwrap_or_default(),
    };
    Some(Current {
        scope: space.number(),
        version: keys.version(ua)?,
        key: part(false)?,
        open_kem,
    })
}

/// A restored wallet, or one whose rows were pruned, cannot tell a taxed payment's step A from another's: the chain shows them alike.
const ORIGIN_UNKNOWN: &str = "this wallet has no record of how this payment was begun; if it was begun as a taxed one, this pays the seller without tax";

/// How the payout of a step A is finished.
pub(super) enum Finish<'a> {
    /// by the plain step B; `ConfirmationMissing` where the payment is known as a taxed one, [`ORIGIN_UNKNOWN`] where nothing is known
    Plain,
    /// by the plain step B of a taxed payment: the person's own choice, `LaneCommitted` while an attempt of it from a balance may land
    /// (`balance_open`); `twice`: what [`super::tax_pay::twice`] says of those that are over
    Untaxed {
        balance_open: bool,
        twice: Option<ReviewField>,
    },
    /// by the taxed step B, which is not built here: the link alone is, to the auditor of this read
    Taxed(&'a crate::confidential::tax_read::Kept),
}

/// This install's rows on the note whose spend goes by `key`.
async fn rows_on(
    sdk: &Arc<Sdk>,
    (chain, token): (&str, &[u8; 20]),
    key: W,
) -> Result<Vec<state::Row>, SdkError> {
    let of_key = |p: &super::ops::PoolRow| match &p.ends {
        Ends::FirstSpend { key: k, .. } | Ends::Continuation { key: k, .. } => *k == key,
        _ => false,
    };
    let mut rows = state::rows(sdk).await?;
    let token = hex(token);
    rows.retain(|x| {
        let here = x.chain == chain && x.contract.eq_ignore_ascii_case(&token);
        here && x.pqz_pool.as_ref().is_some_and(of_key)
    });
    Ok(rows)
}

/// `node_fault` where the record `s` of a first spend names `named` as its second auditor and its reference, and the one this install
/// made it by names another or none: an answer no landing can have left, and what follows would be sealed to a key the node chose. An
/// attempt is the record's by its salt or by its amount's memo, which a row that ended still has: a record with neither opens nothing.
pub(super) async fn as_chosen(
    sdk: &Arc<Sdk>,
    of: (&str, &[u8; 20]),
    (key, s): (W, &Spend),
    named: Option<(W, W)>,
) -> Result<(), SdkError> {
    for r in rows_on(sdk, of, key).await? {
        let first = |p: &super::ops::PoolRow| matches!(p.ends, Ends::FirstSpend { .. });
        let m = &r.message;
        let is = |k: &str, v: &[u8]| field(m, k).is_ok_and(|x| x == v);
        let its = is("salt", s.nullifier.salt.as_slice()) || is("wMemo", s.stepA.wMemo.as_slice());
        if !r.pqz_pool.as_ref().is_some_and(first) || !its {
            continue;
        }
        let same = match named {
            Some((ua, pay_id)) => is("secondAuditorUA", &ua) && is("payId", &pay_id),
            None => m.get("secondAuditorUA").is_none(),
        };
        if !same {
            return Err(node_fault());
        }
    }
    Ok(())
}

/// The operation of this install on the note whose spend goes by `key`.
pub(super) async fn tries_of(
    sdk: &Arc<Sdk>,
    of: (&str, &[u8; 20]),
    key: W,
) -> Result<Option<Tries>, SdkError> {
    let rows = rows_on(sdk, of, key).await?;
    let own = rows.iter().filter_map(|x| x.pqz_pool.as_ref());
    let groups: BTreeSet<&str> = own.map(|p| p.group.as_str()).collect();
    let mut tries: Option<(u8, Tries)> = None;
    for g in groups {
        let t = Tries::read(sdk, g).await?;
        let first = |e| (Tx::First, e);
        let has =
            |f: &dyn Fn(&(Tx, End)) -> bool| t.all.iter().any(|a| f(&(a.tried.tx, a.tried.end)));
        // an operation on the same note that ended without a spend owes nothing
        let rank = match () {
            () if has(&|a| *a == first(End::Landed)) => 3,
            () if has(&|a| *a == first(End::Live)) => 2,
            () if has(&|a| a.0 != Tx::First) => 1,
            () => continue,
        };
        if tries.as_ref().is_none_or(|(r, _)| rank > *r) {
            tries = Some((rank, t));
        }
    }
    Ok(tries.map(|(_, t)| t))
}

/// The second auditor and the reference that the first spend of `tries` still out was built with, as it is kept with that attempt.
async fn chosen(sdk: &Arc<Sdk>, tries: Option<&Tries>) -> Result<Option<(W, W)>, SdkError> {
    let Some(a) = tries.and_then(out_of) else {
        return Ok(None);
    };
    let second = kept(sdk, &a.row).await?.and_then(|c| c.ask.second_auditor);
    let named = second.map(|s| s.named(true)).transpose()?;
    Ok(named.map(|n| (n.ua, n.pay_id)))
}

/// The last first spend of `t` that may be on the chain.
fn out_of(t: &Tries) -> Option<&super::tries::Attempt> {
    let mut all = t.all.iter().rev().filter(|a| a.tried.tx == Tx::First);
    all.find(|a| !matches!(a.tried.end, End::Expired | End::Consumed(_)))
}

/// Who sends the continuation `tx` of the fixed `fee`, and whether a gateway does; the fee no relayer takes ends the call by its exits.
pub(super) fn sender(
    by: &PqzAnonOwedBy,
    (gateways, offchain): (&[super::relay::Announced], bool),
    (tx, fee): (Tx, u64),
    tried: &[super::relay::Tried],
) -> Result<Result<(Offer, bool), PqzAnonOwed>, SdkError> {
    let priced = match tx {
        Tx::Link => Priced::Link,
        _ => Priced::StepB,
    };
    let own = |a: [u8; 20], to: &Option<String>| -> Result<Offer, SdkError> {
        let to = to.as_ref().map(|t| word(t)).transpose()?;
        let to = to.unwrap_or_default();
        // the contract pays the fixed fee to the recipient the proof names, and takes none without one
        if fee > 0 && to == [0; 32] {
            return Err(SdkError::Argument);
        }
        Ok(Offer {
            door: String::new(),
            relayer: a,
            fee_recipient: to,
            fees: super::relay::Fees::default(),
            margin: 0,
        })
    };
    Ok(Ok(match by {
        PqzAnonOwedBy::Relayer => match continues(gateways, priced, fee, offchain)? {
            Continues::FeeBelowEveryQuote(e) => {
                return Ok(Err(PqzAnonOwed::FeeBelowEveryQuote {
                    exits: e.iter().map(|e| exit(*e)).collect(),
                }))
            }
            Continues::By(list) => match next(tx, tried, &list, Ask::NextRelayer)? {
                Next::Relayer(o) => (o.clone(), true),
                Next::Own => return Err(SdkError::Internal),
            },
        },
        PqzAnonOwedBy::Anyone {
            linked,
            fee_recipient,
        } => {
            next(tx, tried, &[], Ask::Own { linked: *linked })?;
            (own([0; 20], fee_recipient)?, false)
        }
        PqzAnonOwedBy::Own {
            account,
            linked,
            fee_recipient,
        } => {
            next(tx, tried, &[], Ask::Own { linked: *linked })?;
            let account = addr20(&account.to_ascii_lowercase())?;
            (own(account, fee_recipient)?, false)
        }
    }))
}

/// `ConfirmationMissing` for an account of the person's own without the display.
pub(super) fn displayed(by: &PqzAnonOwedBy) -> Result<(), SdkError> {
    match by {
        PqzAnonOwedBy::Anyone { linked: false, .. } | PqzAnonOwedBy::Own { linked: false, .. } => {
            Err(SdkError::ConfirmationMissing)
        }
        _ => Ok(()),
    }
}

pub(super) async fn owed(
    sdk: &Arc<Sdk>,
    r: PqzAnonScanRequest,
    nullifier: String,
    by: PqzAnonOwedBy,
    valid_blocks: u64,
    finish_by: Finish<'_>,
) -> Result<PqzAnonOwed, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let nf = nullifier.to_ascii_lowercase();
    let key = nullifier_key(&unhex(&nf)?);
    displayed(&by)?;
    if valid_blocks == 0 {
        return Err(SdkError::Argument);
    }
    let h = spend_handle(sdk, &r)?;
    let on = On::of(sdk, &r, &h, Tier::Spend)?;
    let (chain_profile, _, pool) = evm(sdk, &r.chain)?;
    // one answer the list and the policy would not take now: nothing kept is used, and nothing is sealed under it (PKR-0003)
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let Some(seen) = pages.seen.clone() else {
        return Ok(PqzAnonOwed::Waits);
    };
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let reader_ = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let tip = reader_.tip(st.held.leaves.len(), false).await?;
    let fit = Fit::read(sdk, &r.chain, at.token, None).await?;
    let gateways = match by {
        PqzAnonOwedBy::Relayer => said(sdk, &r.chain, &at.token).await?,
        _ => vec![],
    };
    // nobody signs a continuation: what is read names no account of it
    let unsigned = KeyRef::Signed {
        signer: r.ua.clone(),
    };
    let reads = Op::reads(sdk, &r.chain, "pqz", &unsigned, None)
        .await?
        .with_quote(sdk, &r.chain, &unsigned, at.token)
        .await?
        .checked(fit.check((sdk, &chain_profile))?)?;
    // the fee recipient the person names by its registry record, whatever the fee (PQP-0116); a relayer's is its gateway's own
    if let PqzAnonOwedBy::Anyone {
        fee_recipient: Some(to),
        ..
    }
    | PqzAnonOwedBy::Own {
        fee_recipient: Some(to),
        ..
    } = &by
    {
        receiver_accepted(sdk, &r.chain, at.token, &word(to)?, Receiver::Payee).await?;
    }
    // the operation it belongs to, where this install made its first spend
    let tries = tries_of(sdk, (&r.chain, &at.token), key).await?;
    let token = token_json(&reader_, &seen.facts);
    let w = Words::new(&on.who, (&pages, &st.held, &seen.facts), token.clone());
    // whom its step A named: by its public record, which is this install's own choice where it made that step, or by that choice before
    // a scan has the record
    let recorded = st.held.second.get(&B256::from(key));
    let recorded = recorded.map(|s| (s.secondAuditorUA.0, s.payId.0));
    let named = match w.spend(&nf)? {
        Some(s) => {
            as_chosen(sdk, (&r.chain, &at.token), (key, s), recorded).await?;
            recorded
        }
        None => chosen(sdk, tries.as_ref()).await?,
    };
    let second_key = match named {
        Some((ua, _)) => reader_.second_key(ua).await?.0,
        None => None,
    };

    // --- no request from here (CLI-SDK-0010): a note or a memo that does not open asks what one that opens does ---
    let auditors = &seen.facts.auditors;
    // this wallet's own row of a first spend that no committed scan has
    let mut out = None;
    let mut parent = match w.spend(&nf)? {
        // the pages hold whom such a step A named, with its record
        Some(s) if s.nullifier.kind == KIND_SECOND_STEP_A && named.is_none() => {
            return Err(node_fault())
        }
        Some(s) => Parent::of(s, &nf, auditors),
        None => {
            let t = tries.as_ref().ok_or(SdkError::Argument)?;
            let row = &out_of(t).ok_or(SdkError::Argument)?.row;
            let until = row.pqz_pool.as_ref().and_then(|p| p.until);
            let active = tip.reader.as_ref().map(|a| a.0);
            out = Some(row);
            Parent::sent(&row.message, &nf, active, until)?
        }
    };
    // the link first: a step B of the same record waits for it
    let owes = match (&parent.link, &parent.pays) {
        (Some((_, fee)), _) => Some((Tx::Link, *fee)),
        (None, Some((.., fee))) => Some((Tx::StepB, *fee)),
        // "landed" is a committed scan's word: a first spend that is out may still expire
        (None, None) if parent.sent => return Ok(PqzAnonOwed::Waits),
        (None, None) => None,
    };
    // a step B names the second auditor of its step A, a link none
    let named = named.filter(|_| matches!(owes, Some((Tx::StepB, _))));
    let modes = match named.is_some() {
        true => second::modes(modes_of(&t))?,
        false => modes_of(&t),
    };
    if let Some((tx, fee)) = owes {
        if matches!((&finish_by, tx), (Finish::Taxed(_), Tx::StepB)) {
            return Ok(PqzAnonOwed::Waits);
        }
        // it is owed until a verdict can be asked and the chain takes it: nothing of it is built, and no note is opened, before
        super::ask::listed(
            sdk,
            &r.chain,
            fit.side.as_ref(),
            &[super::price::SIG_MAX_FLOOR],
        )?;
        let (entry, later) = parent.later(tx, fee, fit.copies(&modes));
        fit.takes((sdk, &chain_profile), &modes, entry, fresh_slots(later))?;
    }
    // --- the wallet's notes from here ---
    parent.deposit_no = match out {
        // the spend of a note of this wallet's own: another's is not its to prove
        None => spent(&w, &nf).await?,
        Some(row) => {
            let c = kept(sdk, row).await?.ok_or(SdkError::Argument)?;
            // a taxed payment's payee is its kept read's
            if let (PqzAnonPayout::Hidden { request }, false) = (&c.ask.payout, c.taxed) {
                parent.request =
                    serde_json::from_str(request).map_err(|_| SdkError::VaultFormat)?;
            }
            live(&w, &c.ask.note).await?.deposit_no
        }
    };
    let Some((tx, fee)) = owes else {
        return Ok(PqzAnonOwed::Landed);
    };
    if let (
        Finish::Untaxed {
            balance_open: true, ..
        },
        Tx::StepB,
    ) = (&finish_by, tx)
    {
        return Err(SdkError::LaneCommitted);
    }
    // nothing lets the amount go to the seller untaxed but the person's own word (PPX-0060)
    let mut unknown = false;
    if let (Finish::Plain, Tx::StepB) = (&finish_by, tx) {
        unknown = true;
        for a in tries.iter().flat_map(|t| &t.all) {
            if a.tried.tx != Tx::First {
                continue;
            }
            let Some(c) = kept(sdk, &a.row).await? else {
                continue;
            };
            if c.taxed {
                return Err(SdkError::ConfirmationMissing);
            }
            // of this record alone: another attempt on the note says nothing of it
            if field(&a.row.message, "salt")? == unhex(parent.salt.as_str().unwrap_or_default())? {
                unknown = false;
            }
        }
    }
    let tried = tries.as_ref().map(Tries::tried).unwrap_or_default();
    let (o, door) = match sender(&by, (&gateways, t.offchain), (tx, fee), &tried)? {
        Ok(o) => o,
        Err(e) => return Ok(e),
    };
    let until = tip.head.number.checked_add(valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    if let Some(p) = parent.until {
        child_bound(p, until, o.margin)?;
    }
    let space = &seen.facts.space;
    let auditor = match (tip.auditor || tx == Tx::Link, &parent.auditor) {
        (false, _) => None,
        // a link waits for the key alone, never for an opening key
        (true, Some(ua)) => match held(&st.keys, space, ua, tip.opening && tx == Tx::StepB) {
            Some(k) => {
                if let Finish::Taxed(read) = &finish_by {
                    // nothing is encrypted to an auditor or a key of it the person was not shown (PPX-0030)
                    if read.auditor_key() != Some((*ua, k.version)) {
                        return Err(SdkError::TaxReadUnconfirmed);
                    }
                }
                Some((*ua, k))
            }
            None => return Ok(PqzAnonOwed::Waits),
        },
        (true, None) => return Ok(PqzAnonOwed::Waits),
    };
    let mut body = json!({
        "token": token,
        "domain": {"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)},
        "rules": tip.rules(),
        "record": {"nullifier": parent.nullifier, "salt": parent.salt},
        "sender": {"relayer": hex(&o.relayer), "feeRecipient": hex(&o.fee_recipient), "validUntilBlock": until},
    });
    if let Some((ua, k)) = &auditor {
        set(&mut body, "auditor", reader(ua, k)?)?;
    }
    let mut payee = None;
    let record = body.get_mut("record").ok_or(SdkError::Internal)?;
    let (call, name) = match tx {
        Tx::Link => {
            let (commit, _) = parent.link.clone().ok_or(SdkError::Internal)?;
            set(record, "linkCommit", commit)?;
            set(&mut body, "depositNo", parent.deposit_no.into())?;
            ("poolLink", "PqzPoolLinkOpen")
        }
        _ => {
            let (cw, memo, to, _) = parent.pays.clone().ok_or(SdkError::Internal)?;
            for (k, v) in [("cw", cw), ("wMemo", memo), ("recipient", hex(&to).into())] {
                set(record, k, v)?;
            }
            // the amount is the record's own memo's, which `scaas-ua` holds to its commitment
            let to = match &parent.request {
                Some(q) => Ok(pay_to(&w, &t.token, &tip, q).await?.0),
                None => match held(&st.keys, space, &to, tip.opening) {
                    Some(k) => Err((to, k)),
                    None => return Ok(PqzAnonOwed::Waits),
                },
            };
            let of = match &to {
                Ok(q) => json!({ "request": q }),
                Err((ua, k)) => json!({"registered": reader(ua, k)?}),
            };
            set(&mut body, "to", of)?;
            payee = Some(to);
            ("poolWithdrawStepB", "PqzPoolWithdrawStepB")
        }
    };
    let recipient = match &parent.pays {
        Some((_, _, to, _)) => hex(to),
        None => hex(&on.who.ua),
    };
    let to = match parent.to {
        Some(to) => to,
        None if t.offchain => return Err(node_fault()),
        None => W::default(),
    };
    let signer = KeyRef::Signed { signer: recipient };
    let n = tries.as_ref().map_or(0, |t| t.count(tx));
    let group = tries.map(|t| t.id);
    drop(w);
    let paid = named.map(|n| Paid::of(&tip, n, second_key)).transpose()?;
    if let Some(c) = &paid {
        let to = parent.to.ok_or_else(node_fault)?;
        second::apart(&c.ua, &to, auditor.as_ref().map(|a| &a.0))?;
    }
    drop((pages, st));
    super::public::room(sdk, 1).await?;
    let told = paid.as_ref().map(|c| c.told(&tip, false)).transpose()?;
    let built = match paid {
        None => prove(sdk, h, call, body).await?,
        Some(c) => {
            let step = StepB {
                token: PqzPoolToken::read(&token)?,
                domain: PqzPoolDomain {
                    contract: at.token,
                    chain_id: at.chain_id,
                    chain_uid: at.chain_uid,
                },
                rules: second::rules(&tip),
                record: second::landed(body.get("record").ok_or(SdkError::Internal)?)?,
                to: payee.ok_or(SdkError::Internal)?,
                auditor,
                sender: PqzPoolSender {
                    relayer: o.relayer,
                    fee_recipient: o.fee_recipient,
                    valid_until_block: until,
                },
            };
            second::step_b(sdk, h, step, c).await?
        }
    };
    let of = |k: &str| built.get(k).cloned().ok_or(SdkError::Internal);
    let op = of("op")?;
    let args = match tx {
        Tx::Link => json!({"l": op.clone(), "link": {"u": of("u")?, "v": of("v")?},
            "proof": of("proof")?, "pqzVerdict": no_verdict()}),
        _ => {
            let mut args = json!({"b": op.clone(), "out": of("out")?, "proof": of("proof")?, "pqzVerdict": no_verdict()});
            if told.is_some() {
                set(&mut args, "a", of("a")?)?;
            }
            args
        }
    };
    let name = match told.is_some() {
        true => "PqzPoolWithdrawStepBSecondAuditor",
        false => name,
    };
    let entry = match tx {
        Tx::Link => Entry::Link,
        _ => Entry::StepB,
    };
    let mut review = vec![
        line("spend", &nf),
        line("fee", &fee.to_string()),
        line("feeRecipient", &hex(&o.fee_recipient)),
        line("relayer", &hex(&o.relayer)),
        line(
            "reveals",
            match tx {
                Tx::Link => "that the spend's auditor evidence is given, never what it says",
                _ => "that the payout's recipient is paid now, never the amount",
            },
        ),
    ];
    // who it is for is shown again; what the pool costs was confirmed before its step A
    let past = ["secondAuditor.cost", "secondAuditor.private"];
    let of_second = told.iter().flatten();
    review.extend(of_second.filter(|f| !past.contains(&&*f.name)).cloned());
    if unknown {
        review.push(line("warning.origin_unknown", ORIGIN_UNKNOWN));
    }
    if let (Finish::Untaxed { twice, .. }, Tx::StepB) = (finish_by, tx) {
        review.extend(twice);
    }
    if !door && o.relayer != [0; 20] {
        review.extend(Way::Own(Address::from(o.relayer)).lines(
            "this account sends it: the chain shows it beside the withdrawal's record, whose recipient is public, for good",
        ));
    }
    let (subject, by) = party(!door, &o.relayer, &to, &r)?;
    let of_entry = (entry.called(&modes), &args);
    let verdict = verdict((&at, &t), of_entry, &built, (&subject, Some(by)), Some(&to))?;
    let prepared = finish(Built {
        at: &at,
        name,
        class: Class::Continuation,
        message: second::message(op, &args)?,
        args,
        signer,
        kind: NATIVE_EVM,
        reads,
        hash_carry: t.hash_carry,
        review,
        ends: Ends::Continuation {
            key,
            event: match tx {
                Tx::Link => 4,
                _ if modes.second => 8,
                _ => 5,
            },
        },
        until,
        from,
        entry,
        modes,
        place: Place {
            group,
            n,
            relayer: (o.relayer != [0; 20]).then_some(o.relayer),
            fee,
            door: door.then_some(o.door),
        },
        verdict,
    })?;
    let prepared = reviewed(sdk, prepared).await?;
    Ok(PqzAnonOwed::Ready { prepared })
}

fn exit(e: Exit) -> PqzAnonOwedExit {
    match e {
        Exit::RecipientsAccount => PqzAnonOwedExit::RecipientsAccount,
        Exit::NamedAccount => PqzAnonOwedExit::NamedAccount,
        Exit::NamedRelayer => PqzAnonOwedExit::NamedRelayer,
        Exit::Wait => PqzAnonOwedExit::Wait,
    }
}

impl Confidential {
    /// Prepares what the own spend under `nullifier` (a scan's, or a sent withdraw's) still owes: its auditor link, then its step B, one a
    /// call, until the answer is `Landed` (PQP-0092). A wallet restored from its seed needs nothing but a scan before it. A continuation
    /// is an obligation: a job that read `dead`, an expired attempt or a rotated key only makes the next call prove it again.
    /// `Argument`: no such spend of this wallet, or a last block below the first spend's by less than its relayer's margin;
    /// `SignerPathUnconfigured`: an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for;
    /// `NoFittingPath`: those it reaches are below the threshold, or the chain takes no verdict of theirs; `GasAboveTxCap`: its
    /// transaction is above a cap of the chain; it stays owed by either, told before a note is read; `NoFreeRelayer`; `ConfirmationMissing`: an account of the person's own without the display, or the plain step B of a taxed payment
    /// ([`Confidential::pqz_anon_tax_continue`] finishes one).
    pub async fn pqz_anon_withdraw_owed(
        &self,
        req: PqzAnonScanRequest,
        nullifier: String,
        by: PqzAnonOwedBy,
        valid_blocks: u64,
    ) -> Result<PqzAnonOwed, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { owed(&sdk, req, nullifier, by, valid_blocks, Finish::Plain).await })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "owed_tests.rs"]
mod tests;
