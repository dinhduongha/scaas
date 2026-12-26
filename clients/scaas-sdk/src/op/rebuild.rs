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
//! At most one attempt lands because all carry one nonce of the contract. The earlier attempt stays an operation of its own,
//! followed until its `validUntil` or its nonce ends it. UNAUDITED.
use super::{hex, state};
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::{unhex, Prepared, Reads};
#[cfg(any(feature = "zether", feature = "pqz"))]
use crate::{Sdk, SdkError};
#[cfg(any(feature = "zether", feature = "pqz"))]
use alloy::primitives::U256;
use serde::{Deserialize, Serialize};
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
    for r in rows.iter().filter(ours).filter(|r| r.holds_nonce()) {
        match super::follow::look(sdk, &r.op).await? {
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

/// The token's refusals that name a value the payment was built from as no longer the token's (ZTX-0005, ABS-0007).
pub(crate) const CHANGED: [&str; 11] = [
    "TaxAccountMismatch(bytes32,bytes32)",
    "TaxTermsMismatch()",
    "FeeFloorMismatch()",
    "ConfTaxClassRetired(uint8)",
    "ConfTaxClassUnknown(uint8)",
    // the last live class retired
    "ConfTaxNotConfigured()",
    "PayEnvelopeNoKey(bytes32,uint64)",
    "AccountNotRegistered(bytes32)",
    "AuditorKeyAsParty()",
    "AuditorNotListed(bytes32)",
    "AuditorNotAssigned(bytes32,bytes32)",
];
/// Those of the sender's own counters and bound, whose nonce is read before anything is proven again (ZTX-0022).
const MOVED: [&str; 3] = [
    "StaleAccSeq(uint256,uint256)",
    "StaleSendCounter(uint256,uint256)",
    "TransferExpired(uint256)",
];
/// The token's of a proof: it opens a rebuild where the wallet's own verifier accepts that proof (ZTX-0005).
pub(crate) const REJECTED: &str = "ProofRejected()";
/// The node's, of a payment that no longer fits the chain's limits (ZTX-0030): it sends nothing.
pub(crate) const LIMIT: &str = "TX_EXCEEDS_CHAIN_LIMIT";

/// The whole words of the refusal `why`, those of an error's arguments left out.
fn said(why: &str) -> Vec<&str> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let (mut out, mut depth) = (vec![], 0usize);
    for piece in why.split_inclusive(|c| !word(c)) {
        let w = piece.trim_end_matches(|c| !word(c));
        if depth == 0 && !w.is_empty() {
            out.push(w);
        }
        // a parenthesis after a word opens its arguments; one of the text around does not
        if piece.ends_with('(') && (depth > 0 || !w.is_empty()) {
            depth += 1;
        } else if piece.ends_with(')') {
            depth = depth.saturating_sub(1);
        }
    }
    out
}

/// Whether the refusal `why` is `error`, by its whole name as the endpoint decoded it or by the selector its data begins with.
pub(crate) fn names(why: &str, error: &str) -> bool {
    let name = error.split('(').next().unwrap_or(error);
    let id = scaas_ua::keccak256(error.as_bytes());
    let id = hex(id.get(..4).unwrap_or_default());
    let selector = |w: &str| w.get(..10).is_some_and(|h| h.eq_ignore_ascii_case(&id));
    said(why).into_iter().any(|w| w == name || selector(w))
}

/// What a payment's row keeps to be known again by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attempt {
    /// the prepared id of the payment's first attempt, the same on each of its rows
    pub group: String,
    /// the holder's keyed tag of the payment (`0x` hex): random to all others, so the row stays public data
    pub tag: String,
}

/// The attempt a prepared payment is, and the refused ones it was opened beside: what `submit` finds on the nonce is these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    pub attempt: Attempt,
    /// `None`: the payment's first attempt
    pub beside: Option<Vec<String>>,
}

/// Whether the last send of `r` was refused by a name of [`CHANGED`], [`MOVED`], [`REJECTED`] or [`LIMIT`].
pub(crate) fn refused(r: &state::Row) -> bool {
    r.refusal.as_deref().is_some_and(|why| {
        let known = CHANGED.iter().chain(&MOVED).chain([&REJECTED, &LIMIT]);
        known.into_iter().any(|e| names(why, e))
    })
}

#[cfg(any(feature = "zether", feature = "pqz"))]
impl Earlier {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal is recognised by the whole name of its error or by its selector, never by a longer name, an argument's bytes or
    /// the node's limit inside another word.
    #[test]
    fn a_refusal_is_recognised_whole() {
        let error = "AuditorNotListed(bytes32)";
        let id = hex(&scaas_ua::keccak256(error.as_bytes())[..4]);
        let word = format!("{id}{}", "ab".repeat(28));
        for why in [
            "AuditorNotListed".into(),
            format!("AuditorNotListed({word})"),
            format!("execution reverted: AuditorNotListed({word})"),
            format!("simulation: AuditorNotListed({word}): execution reverted"),
            format!("refused (AuditorNotListed({word}))"),
            format!("{id}{}", "00".repeat(32)),
            format!("execution reverted: 0x{}", id[2..].to_uppercase()),
        ] {
            assert!(names(&why, error), "{why}");
        }
        for why in [
            "AuditorNotListedYet()".into(),
            "NotAuditorNotListed()".into(),
            format!("TaxAccountMismatch({word},{word})"),
            "Wrapped(AuditorNotListed)".into(),
            format!("Wrapped(uint8(1), {word})"),
            format!("0xab{}", &id[2..]),
            id[..8].into(),
            String::new(),
        ] {
            assert!(!names(&why, error), "{why}");
        }
        assert!(names("TX_EXCEEDS_CHAIN_LIMIT: gas 31200000", LIMIT));
        assert!(!names("NOT_TX_EXCEEDS_CHAIN_LIMIT", LIMIT));
    }
}
