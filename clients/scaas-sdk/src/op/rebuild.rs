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
#[cfg(feature = "zether")]
use super::hex;
use super::row::Attempt;
#[cfg(feature = "zether")]
use super::row::{names, refused, REJECTED};
#[cfg(feature = "zether")]
use super::state;
#[cfg(feature = "zether")]
use crate::{Sdk, SdkError};
#[cfg(feature = "zether")]
use alloy::primitives::U256;
#[cfg(feature = "zether")]
use std::sync::Arc;

/// The payment a request builds again.
#[cfg(feature = "zether")]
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
#[cfg(feature = "zether")]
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
#[cfg(feature = "zether")]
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

#[cfg(feature = "zether")]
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
