// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Relayers (PQZ anonymity L4 Task 31; PQP-0093, PQP-0092 "A job read `dead`", PQP-0116's Change of 2026-12-09, PQP-0128): what a
//! withdraw binds of a gateway's announce, which relayer its next attempt is built for, when there is none, what a committed fee
//! below every quote leaves, the amounts kept with the operation. Everything is read before the facade proves. An announce is
//! authenticated by nothing beyond its transport: a wrong one costs a refused job, since the proof binds what the user confirmed.
//! UNAUDITED.
use super::door::W;
use super::ops::{End, Tx};
use crate::SdkError;
use scaas_rpc::node::{PqzPoolFeeMin, PqzPoolToken};
use serde::{Deserialize, Serialize};

/// A priced entry, each by its own minimum (controller call 302).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Priced {
    Withdraw,
    WithdrawHidden,
    StepA,
    StepB,
    Link,
}

impl Priced {
    /// The priced entry of the contract function `entry`.
    pub(crate) fn of(entry: &str) -> Option<Priced> {
        Some(match entry {
            "mtxPoolWithdraw" => Priced::Withdraw,
            // a payout with a second auditor is its twin's in every rule (docs/node/job-api.md)
            "mtxPoolWithdrawHidden" | "mtxPoolWithdrawHiddenSecondAuditor" => {
                Priced::WithdrawHidden
            }
            "mtxPoolWithdrawStepA" | "mtxPoolWithdrawStepASecondAuditor" => Priced::StepA,
            "mtxPoolWithdrawStepB"
            | "mtxPoolPayWithTax"
            | "mtxPoolWithdrawStepBSecondAuditor"
            | "mtxPoolPayWithTaxSecondAuditor" => Priced::StepB,
            "mtxPoolLink" => Priced::Link,
            _ => return None,
        })
    }

    pub(crate) fn least(self, m: &PqzPoolFeeMin) -> Option<u64> {
        match self {
            Priced::Withdraw => m.fee,
            Priced::WithdrawHidden => m.fee_hidden,
            Priced::StepA => m.fee_a,
            Priced::StepB => m.fee_b,
            Priced::Link => m.fee_l,
        }
    }
}

/// The fees a first spend fixes: its own, and those of the continuations it owes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fees {
    pub fee: u64,
    pub fee_b: Option<u64>,
    pub fee_l: Option<u64>,
}

/// What one gateway takes a withdraw for, to be shown and confirmed before anything is proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    /// the gateway's source id: the one place the entry's bytes go
    pub door: String,
    /// one of the gateway's lanes
    pub relayer: [u8; 20],
    pub fee_recipient: W,
    pub fees: Fees,
    /// the blocks a dependent child's bound lies past its parent's at least
    pub margin: u64,
}

/// A gateway's announce of the token: its source id, the chain's `fee_recipient` (zero: unset), its object.
pub(crate) type Announced = (String, W, PqzPoolToken);

/// What the gateways of the SDK's list announce of `token` now; one that lists no such token, or a malformed one, is passed over.
pub(crate) async fn said(
    sdk: &crate::Sdk,
    chain: &str,
    token: &[u8; 20],
) -> Result<Vec<Announced>, SdkError> {
    let list = sdk.chain(chain)?.gateways.clone();
    let list = list.ok_or(SdkError::SubmitPathNone)?;
    let all = crate::wallet::families::announces(sdk, chain, None).await?;
    let of = |(i, c): (u32, serde_json::Value)| {
        let t = scaas_rpc::node::pqz_pool_token(&c, token).ok()??;
        let door = list.endpoints().get(i as usize)?.source_id();
        let to = c.get("fee_recipient").and_then(|v| v.as_str());
        let to = to.and_then(|a| crate::op::addr20(&a.to_ascii_lowercase()).ok());
        let mut word = [0; 32];
        word[12..].copy_from_slice(&to.unwrap_or_default());
        Some((door, word, t))
    };
    Ok(all.into_iter().filter_map(of).collect())
}

/// What each gateway of `said`, in the list's order, takes the entry `first` for with its `owed` continuations. One that names no
/// lane or no minimum for one of them, or a fee with no recipient, is no path. `SubmitPathNone`: none is left.
pub(crate) fn offers(
    said: &[Announced],
    first: Priced,
    owed: &[Priced],
) -> Result<Vec<Offer>, SdkError> {
    let of = |(door, to, t): &Announced| {
        let least = |e: Priced| e.least(&t.fee_min);
        let child = |e| match owed.contains(&e) {
            true => least(e).map(Some),
            false => Some(None),
        };
        let fees = Fees {
            fee: least(first)?,
            fee_b: child(Priced::StepB)?,
            fee_l: child(Priced::Link)?,
        };
        let paid = fees != Fees::default() && fees.total()? > 0;
        (!paid || *to != [0; 32]).then_some(())?;
        Some(Offer {
            door: door.clone(),
            relayer: *t.relayers.first()?,
            fee_recipient: *to,
            fees,
            margin: t.release_margin_blocks,
        })
    };
    let out: Vec<Offer> = said.iter().filter_map(of).collect();
    if out.is_empty() {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(out)
}

impl Fees {
    fn total(&self) -> Option<u64> {
        let b = self.fee.checked_add(self.fee_b.unwrap_or(0))?;
        b.checked_add(self.fee_l.unwrap_or(0))
    }
}

/// The caller's own inputs in place of the announced ones: the proof binds these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Override {
    pub relayer: Option<[u8; 20]>,
    pub fees: Option<Fees>,
}

/// `o` as the caller changed it: with another relayer, the offer of that lane's gateway in `list`, its own fees and margin with it.
/// `SubmitPathNone`: a relayer that is a lane of no gateway that takes the entry, so no place takes the bytes.
/// `Argument`: fees that leave out a continuation's or name one that is not owed.
pub(crate) fn chosen(
    o: &Offer,
    by: &Override,
    list: &[Offer],
    said: &[Announced],
) -> Result<Offer, SdkError> {
    let mut out = o.clone();
    if let Some(r) = by.relayer {
        let lane = |door: &str| {
            let mut of = said.iter().filter(|(d, _, _)| d == door);
            of.any(|(_, _, t)| t.relayers.contains(&r))
        };
        let at = list.iter().find(|x| lane(&x.door));
        out = at.cloned().ok_or(SdkError::SubmitPathNone)?;
        out.relayer = r;
    }
    if let Some(f) = by.fees {
        let same = (f.fee_b.is_some(), f.fee_l.is_some())
            == (o.fees.fee_b.is_some(), o.fees.fee_l.is_some());
        if !same || (f.total().is_none_or(|t| t > 0) && out.fee_recipient == [0; 32]) {
            return Err(SdkError::Argument);
        }
        out.fees = f;
    }
    Ok(out)
}

/// The least `validUntilBlock` of a link or a step B whose parent is bound at `parent`, for the relayer it is built for; never the
/// parent's own bound, whatever margin is announced.
pub(crate) fn child_least(parent: u64, margin: u64) -> Result<u64, SdkError> {
    parent.checked_add(margin.max(1)).ok_or(SdkError::Argument)
}

/// Before a child is proved: `Argument` for a bound below [`child_least`].
pub(crate) fn child_bound(parent: u64, child: u64, margin: u64) -> Result<(), SdkError> {
    (child >= child_least(parent, margin)?)
        .then_some(())
        .ok_or(SdkError::Argument)
}

/// The amounts of a withdraw as the user confirmed them, kept sealed with the operation and never in its public row.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Amounts {
    /// the note's value
    pub v: u64,
    /// the payout
    pub w: u64,
    /// the change the payer chose for a passed one; `None`: whatever is left
    pub q: Option<u64>,
}

crate::text::name_only!(Amounts);

impl Amounts {
    /// The change value handed to the proving call under `f`: the chosen one, never what the fees leave in its place. `Argument`,
    /// before any proof: the note does not cover the spend, or the chosen change is not what is left.
    pub(crate) fn change(&self, f: &Fees) -> Result<u64, SdkError> {
        let left = f
            .total()
            .and_then(|t| self.v.checked_sub(self.w)?.checked_sub(t))
            .ok_or(SdkError::Argument)?;
        match self.q {
            Some(q) if q != left => Err(SdkError::Argument),
            _ => Ok(left),
        }
    }

    /// `Op::revise`'s amounts: another change, another payout or both, of a withdraw that carries a chosen change. The caller
    /// keeps them only at the submit that confirmed them.
    pub(crate) fn revised(&self, q: Option<u64>, w: Option<u64>) -> Result<Amounts, SdkError> {
        if self.q.is_none() || (q.is_none() && w.is_none()) {
            return Err(SdkError::Argument);
        }
        Ok(Amounts {
            v: self.v,
            w: w.unwrap_or(self.w),
            q: q.or(self.q),
        })
    }
}

/// What a gateway answered of an attempt's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    /// refused at its post: the gateway's word, it was given the whole entry
    Refused,
    /// held there, or not known otherwise: a timeout too
    Held,
    /// read `dead` once, whatever its error: a hint, it frees no relayer
    Dead,
}

/// One attempt of the operation as its group's rows and its gateway show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tried {
    pub tx: Tx,
    /// `None`: sent by the user's own account
    pub door: Option<String>,
    pub job: Job,
    pub end: End,
    /// the last block it may land in
    pub until: Option<u64>,
}

/// For whom the next attempt is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    NextRelayer,
    /// the user's own account at fee 0; `linked`: the display named what it links and the user chose it
    Own {
        linked: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next<'a> {
    Relayer(&'a Offer),
    Own,
}

/// The gates of the next attempt of `tx` (S3 §5), before anything is read of the note or proved. `Argument`: the transaction ended
/// on the chain, or a first spend one of whose operation's jobs read `dead` (a continuation is an obligation and goes on).
/// `ConfirmationMissing`: the user's own account without the display. `NoFreeRelayer`: every relayer of `list` was sent an attempt
/// of this operation that can still land, whatever it answered (PQP-0093, one rule with ZAP-0060), with the first block at which one
/// is free again; the user's own address is none of the list.
pub(crate) fn next<'a>(
    tx: Tx,
    tried: &[Tried],
    list: &'a [Offer],
    ask: Ask,
) -> Result<Next<'a>, SdkError> {
    let mut own = tried.iter().filter(|t| t.tx == tx);
    let ended = own.any(|t| !matches!(t.end, End::Live | End::Expired));
    let dead = tx == Tx::First && tried.iter().any(|t| t.job == Job::Dead);
    if ended || dead {
        return Err(SdkError::Argument);
    }
    match ask {
        Ask::Own { linked: false } => return Err(SdkError::ConfirmationMissing),
        Ask::Own { linked: true } => return Ok(Next::Own),
        Ask::NextRelayer => {}
    }
    // the first block at which the relayer holds nothing; `None`: it holds nothing now. A first spend is built again with everything
    // it owes: any attempt of the operation holds the relayer
    let held = |o: &Offer| {
        let of = tried.iter().filter(|t| t.door.as_ref() == Some(&o.door));
        let of = of.filter(|t| t.end == End::Live && (t.tx == tx || tx == Tx::First));
        of.map(|t| t.until.map_or(u64::MAX, |u| u.saturating_add(1)))
            .max()
    };
    // from the one after the last tried, once round the list
    let last = tried.iter().rev().filter(|t| t.tx == tx);
    let at = last
        .filter_map(|t| t.door.as_ref())
        .find_map(|d| list.iter().position(|o| o.door == *d));
    let (before, after) = list
        .split_at_checked(at.map_or(0, |i| i.saturating_add(1)))
        .ok_or(SdkError::Internal)?;
    let mut order = after.iter().chain(before);
    let free = order.find(|o| held(o).is_none());
    free.map(Next::Relayer).ok_or_else(|| {
        let at = list.iter().filter_map(held).min();
        SdkError::NoFreeRelayer(at.filter(|b| *b < u64::MAX))
    })
}

/// Whether the fees of `o` are shown and confirmed again: they are, unless the first confirmation covered the whole list at one
/// schedule and this is it.
// no caller now: its tests alone read it
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn asks_again(confirmed: &Fees, whole_list: bool, o: &Offer) -> bool {
    !(whole_list && *confirmed == o.fees)
}

/// A way out of a committed fee below every quote, each only on the user's word after its display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    /// `relayer = 0`, sent from the recipient's own account; on an `OFFCHAIN` token its wallet signs the verdict request
    RecipientsAccount,
    /// `relayer = 0`, sent from an account the user names
    NamedAccount,
    /// `OFFCHAIN`: an account the user names, bound as the entry's own `relayer`, which signs the verdict request
    NamedRelayer,
    /// a later quote
    Wait,
}

/// The offers that take a continuation whose fee was fixed at the first spend, or the state by name: no quote takes it, and the
/// exits. Nothing is sent of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Continues {
    By(Vec<Offer>),
    FeeBelowEveryQuote(&'static [Exit]),
}

pub(crate) fn continues(
    said: &[Announced],
    e: Priced,
    committed: u64,
    offchain: bool,
) -> Result<Continues, SdkError> {
    let list = match offers(said, e, &[]) {
        Err(SdkError::SubmitPathNone) => vec![],
        l => l?,
    };
    let by: Vec<Offer> = list
        .into_iter()
        .filter(|o| o.fees.fee <= committed)
        .map(|mut o| {
            o.fees.fee = committed;
            o
        })
        .collect();
    if !by.is_empty() {
        return Ok(Continues::By(by));
    }
    use Exit::*;
    Ok(Continues::FeeBelowEveryQuote(match offchain {
        false => &[RecipientsAccount, NamedAccount, Wait],
        true => &[RecipientsAccount, NamedRelayer, Wait],
    }))
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
