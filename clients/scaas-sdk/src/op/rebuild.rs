// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payment built again after a refusal (ABS-0007, ABS-0012). A refusal of the auditor's checks spends no nonce, so the bytes
//! signed first may still land: the payment is built again on their nonce and no other. That nonce spent, the payment is
//! reported as landed (`PaymentLanded`) where the chain shows one of its attempts, else as `PaymentNonceSpent`, and nothing is built, across a
//! restart too: the attempts are read from their rows in `sdk.state`. One code for every family whose payment names an auditor.
//!
//! OPL-0005 holds a signed operation's nonce until a chain fact ends it. A rebuild is another attempt of that same payment and not
//! another operation, so its own hold does not bar it (controller call 2026-12-25), where all of this is so ([`opens`]):
//! - it owes the same payees the same, under the same payment id, by a keyed tag on both rows ([`Attempt`]); the auditor, the
//!   tax and its account, the fee, the relayer and the deadlines may change, and what changed is shown like a first build's;
//! - every attempt before it was refused by name, for a reason that spends nothing, and not sent since: one in flight, lost or
//!   refused for anything else is not opened, so one rebuild is open at a time, at the prepare and again at the submit.
//!
//! The attempts of a payment with decoys have the same legs in the same order ([`Earlier::kept`], [`slots`]): who saw two of them would
//! else read its payees as the legs both have. The earlier legs are read from the message that attempt signed.
//!
//! At most one attempt lands because all carry one nonce of the contract. The earlier attempt stays an operation of its own,
//! followed until its `validUntil` or its nonce ends it. UNAUDITED.
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::hex;
use super::row::Attempt;
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::row::{names, refused, REJECTED};
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::state;
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::{unhex, Prepared, Reads};
#[cfg(any(feature = "zether", feature = "pqz"))]
use crate::{Sdk, SdkError};
#[cfg(any(feature = "zether", feature = "pqz"))]
use alloy::primitives::U256;
#[cfg(any(feature = "zether", feature = "pqz"))]
use std::sync::Arc;

/// The payment a request builds again.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) struct Earlier {
    /// the operation it was named by
    row: state::Row,
    nonce: U256,
    /// the attempts it is one of
    group: String,
    /// the auditor its signed message names (`0x` hex)
    pub auditor_ua: Option<String>,
}

/// The operation `op` as the payment that `from` builds again on `contract`'s lane `batch` of `chain`. `Argument`: no such
/// operation, or one of another chain, contract, sender, lane or struct than `names`; one that ended with its nonce spent:
/// [`ended`]'s.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) async fn earlier(
    sdk: &Arc<Sdk>,
    op: &str,
    chain: &str,
    contract: &[u8; 20],
    from: &[u8],
    batch: U256,
    names: &[&str],
) -> Result<Earlier, SdkError> {
    use super::dec;
    let row = state::row(sdk, op).await?;
    if row.chain != chain
        || !row.contract.eq_ignore_ascii_case(&hex(contract))
        || !row.from.eq_ignore_ascii_case(&hex(from))
        || dec(&row.batch.clone().into())? != batch
        || !names.contains(&row.name.as_str())
    {
        return Err(SdkError::Argument);
    }
    let group = row.attempt.as_ref().map_or(&row.op, |a| &a.group).clone();
    if matches!(row.state.as_str(), "landed" | "consumed") {
        return Err(ended(sdk, &group).await?);
    }
    Ok(Earlier {
        nonce: dec(&row.nonce.clone().into())?,
        group,
        auditor_ua: row
            .message
            .get("auditorUA")
            .and_then(serde_json::Value::as_str)
            .map(str::to_ascii_lowercase),
        row,
    })
}

/// The legs of a payment in their order, `None` a decoy to draw. A first build: the payees `real`, then `decoys`, their order still
/// to be drawn. A payment built again: its earlier legs `kept` as they stand, a decoy the token would refuse now (not `usable`) drawn alone,
/// which tells of that leg only that it was a decoy.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn slots(
    kept: Option<&[[u8; 32]]>,
    real: &[[u8; 32]],
    decoys: u32,
    usable: impl Fn(&[u8; 32]) -> bool,
) -> Vec<Option<[u8; 32]>> {
    match kept {
        Some(k) => k
            .iter()
            .map(|u| (real.contains(u) || usable(u)).then_some(*u))
            .collect(),
        None => real
            .iter()
            .map(|u| Some(*u))
            .chain((0..decoys).map(|_| None))
            .collect(),
    }
}

/// What became of the payment of the attempts `group` whose nonce is spent, each read from the chain: `PaymentLanded`: one of
/// them landed; `PaymentNonceSpent`: none did (a cancel took the nonce); `PreparedStale`: not final yet.
#[cfg(any(feature = "zether", feature = "pqz"))]
async fn ended(sdk: &Arc<Sdk>, group: &str) -> Result<SdkError, SdkError> {
    use crate::events::OpState;
    let rows = state::rows(sdk).await?;
    let ours = |r: &&state::Row| r.op == group || r.group() == Some(group);
    if rows.iter().filter(ours).any(|r| r.state == "landed") {
        return Ok(SdkError::PaymentLanded);
    }
    let mut open = false;
    let live = rows.iter().filter(ours).filter(|r| r.holds_nonce());
    for (_, now, _) in super::follow::attempts(sdk, live, false).await? {
        match now {
            OpState::Landed { .. } => return Ok(SdkError::PaymentLanded),
            // a taxed payment's reverted attempt is one the chain has not decided (OPL-0010)
            OpState::InFlight { .. } | OpState::Reverted { .. } => open = true,
            _ => {}
        }
    }
    Ok(match open {
        true => SdkError::PreparedStale,
        false => SdkError::PaymentNonceSpent,
    })
}

/// The attempt a prepared payment is, and the refused ones it was opened beside: what `submit` finds on the nonce is these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    pub attempt: Attempt,
    /// `None`: the payment's first attempt
    pub beside: Option<Vec<String>>,
}

#[cfg(any(feature = "zether", feature = "pqz"))]
impl Earlier {
    /// The UAs of the legs its signed message pays, in that order: a PQZ leg names its own, a Zether leg the key it is of.
    fn legs(&self) -> Option<Vec<[u8; 32]>> {
        let args = self.row.message.get("args")?;
        let one = |leg: &serde_json::Value| match leg.get("yTo") {
            Some(y) => {
                let word = |k: &str| unhex(y.get(k)?.as_str()?).ok();
                let all = ["x0", "x1", "y0", "y1"].into_iter().map(word);
                let key: Option<Vec<Vec<u8>>> = all.collect();
                scaas_ua::derive_ua(0x0141, &key?.concat(), false).ok()
            }
            None => {
                let ua = leg.get("ua").or_else(|| leg.get("toUA"))?;
                unhex(ua.as_str()?).ok()?.try_into().ok()
            }
        };
        match args.get("legs").and_then(serde_json::Value::as_array) {
            Some(l) => l.iter().map(one).collect(),
            None => Some(vec![one(args)?]),
        }
    }

    /// The legs a build of the same payment to `real` with `decoys` decoys takes over, in their order. Other payees or another count
    /// is another payment: `LaneCommitted` while this one holds its nonce, `Argument` after.
    pub(crate) fn kept(&self, real: &[[u8; 32]], decoys: u32) -> Result<Vec<[u8; 32]>, SdkError> {
        let count = u64::from(decoys).checked_add(real.len() as u64);
        self.legs()
            .filter(|l| Some(l.len() as u64) == count && real.iter().all(|u| l.contains(u)))
            .ok_or(match self.row.holds_nonce() {
                true => SdkError::LaneCommitted,
                false => SdkError::Argument,
            })
    }

    /// The lane's nonce `now` is still the earlier payment's. Spent: [`ended`]'s; `PreparedStale`: an endpoint behind the
    /// block the earlier payment was built on.
    pub(crate) async fn unspent(&self, sdk: &Arc<Sdk>, now: U256) -> Result<(), SdkError> {
        match now.cmp(&self.nonce) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Greater => Err(ended(sdk, &self.group).await?),
            std::cmp::Ordering::Less => Err(SdkError::PreparedStale),
        }
    }

    /// The ids of `held`, the live operations of the lane's nonce, where each is a refused attempt of this payment: `same` by
    /// its tag, and `holds` where a proof was refused. Else `None`: the nonce stays held. `Argument`: nothing holds it, and the
    /// operation named is another payment than this one, which is no attempt of it.
    pub(crate) fn opens(
        &self,
        held: &[state::Row],
        same: impl Fn(&str) -> Result<bool, SdkError>,
        holds: impl Fn(&state::Row) -> bool,
    ) -> Result<Option<Vec<String>>, SdkError> {
        let named = self.row.attempt.as_ref();
        if !named.map_or(Ok(false), |a| same(&a.tag))? {
            return match held.is_empty() {
                true => Err(SdkError::Argument),
                false => Ok(None),
            };
        }
        for r in held {
            let of = match &r.attempt {
                Some(a) => a.group == self.group && same(&a.tag)?,
                None => false,
            };
            let proof = |w: &str| names(w, REJECTED);
            if !of || !refused(r) || (r.refusal.as_deref().is_some_and(proof) && !holds(r)) {
                return Ok(None);
            }
        }
        Ok(Some(held.iter().map(|r| r.op.clone()).collect()))
    }

    /// Whether nothing but `beside` holds the payment's nonce, as `submit` will ask it: a cancel, which is no payment, holds it too.
    pub(crate) async fn alone(&self, sdk: &Sdk, beside: &[String]) -> Result<bool, SdkError> {
        Ok(state::alone(
            &state::rows(sdk).await?,
            &self.row,
            "",
            beside,
        ))
    }

    /// The payment's next attempt of the tag `tag`, opened beside `beside`.
    pub(crate) fn next(&self, tag: String, beside: Vec<String>) -> Opened {
        let group = self.group.clone();
        Opened {
            attempt: Attempt { group, tag },
            beside: Some(beside),
        }
    }
}

/// A payee and what it is owed, before any tax and fee (decimal).
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) type Owed = ([u8; 32], String);

/// What makes a payment this one ([`Attempt`]'s tag is over it): it owes each of `owed` its amount under the payment id `id` on
/// one lane and nonce: the chain UID, the token, the sender, the batch and the nonce.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn payment_words(
    (chain_uid, token, from, batch, nonce): (&str, &[u8; 20], &[u8; 32], U256, U256),
    mut owed: Vec<Owed>,
    id: serde_json::Value,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    owed.sort_unstable();
    let owed: Vec<_> = owed.iter().map(|(u, a)| (hex(u), a)).collect();
    let all = (
        chain_uid.to_ascii_lowercase(),
        hex(token),
        hex(from),
        batch.to_string(),
        nonce.to_string(),
        owed,
        id,
    );
    crate::confidential::json_bytes(&all)
}

/// `reads` with the nonce that the refused attempts of the payment hold taken as its own, and their ids; as they were where
/// anything else holds it. `LaneCommitted`: another operation holds it beside them. `same`: whether a tag is the holder's of this payment. `holds`: the wallet's own verifier accepts the
/// proof of a row the token refused for it.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) async fn reopened(
    sdk: &Arc<Sdk>,
    e: &Earlier,
    reads: Reads,
    same: impl Fn(&[u8]) -> Result<bool, SdkError>,
    holds: impl Fn(&state::Row) -> bool,
) -> Result<(Reads, Vec<String>), SdkError> {
    e.unspent(sdk, reads.nonce().ok_or(SdkError::Internal)?)
        .await?;
    Ok(
        match e.opens(reads.held(), |tag| same(&unhex(tag)?), holds)? {
            Some(beside) if !e.alone(sdk, &beside).await? => return Err(SdkError::LaneCommitted),
            Some(beside) => (reads.opened(), beside),
            None => (reads, vec![]),
        },
    )
}

/// The attempt that `prepared` is of the payment of `tag`: the next of `e`'s, or a first one.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn attempt(
    e: Option<&Earlier>,
    prepared: &Prepared,
    tag: String,
    beside: Vec<String>,
) -> Opened {
    match e {
        Some(e) => e.next(tag, beside),
        None => Opened {
            attempt: Attempt {
                group: prepared.id(),
                tag,
            },
            beside: None,
        },
    }
}
