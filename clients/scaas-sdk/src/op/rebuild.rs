// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payment built again after a refusal (ABS-0007, ABS-0012). A refusal of the auditor's checks spends no nonce, so the bytes
//! signed first may still land: the payment is built again on their nonce and no other. That nonce spent, the payment is
//! reported as landed (`PaymentLanded`) and nothing is built, across a restart too: the earlier operation is read from its row
//! in `sdk.state`. One code for every family whose payment names an auditor. UNAUDITED.
use super::{dec, hex, state};
use crate::{Sdk, SdkError};
use alloy::primitives::U256;
use serde_json::Value;

/// The payment a request builds again.
pub(crate) struct Earlier {
    nonce: U256,
    /// the auditor its signed message names (`0x` hex)
    pub auditor_ua: Option<String>,
}

/// The operation `op` as the payment that `from` builds again on `contract`'s lane `batch` of `chain`. Asks no endpoint.
/// `Argument`: no such operation, or one of another chain, contract, sender, lane or struct than `names`; `PaymentLanded`: its
/// row already ended with its nonce spent.
pub(crate) async fn earlier(
    sdk: &Sdk,
    op: &str,
    chain: &str,
    contract: &[u8; 20],
    from: &[u8],
    batch: U256,
    names: &[&str],
) -> Result<Earlier, SdkError> {
    let row = state::row(sdk, op).await?;
    if row.chain != chain
        || !row.contract.eq_ignore_ascii_case(&hex(contract))
        || !row.from.eq_ignore_ascii_case(&hex(from))
        || dec(&row.batch.clone().into())? != batch
        || !names.contains(&row.name.as_str())
    {
        return Err(SdkError::Argument);
    }
    if matches!(row.state.as_str(), "landed" | "consumed") {
        return Err(SdkError::PaymentLanded);
    }
    Ok(Earlier {
        nonce: dec(&row.nonce.clone().into())?,
        auditor_ua: row
            .message
            .get("auditorUA")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase),
    })
}

impl Earlier {
    /// The lane's nonce `now` is still the earlier payment's. `PaymentLanded`: it is spent; `PreparedStale`: an endpoint
    /// behind the block the earlier payment was built on.
    pub(crate) fn unspent(&self, now: U256) -> Result<(), SdkError> {
        match now.cmp(&self.nonce) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Greater => Err(SdkError::PaymentLanded),
            std::cmp::Ordering::Less => Err(SdkError::PreparedStale),
        }
    }
}
