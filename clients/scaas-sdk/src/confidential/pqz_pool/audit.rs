// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The auditor's read of a linked withdraw (PQZ anonymity L4 Task 33; PQP-0036, PQP-0116's auditor row): on an `OFFCHAIN` token the
//! key is used only after `scaas-ua` verified the link's own proof over words of the current state; a link that is not read says
//! why, never a zero and never an amount. The auditor's own key alone comes here, no pool handle. UNAUDITED.
use super::door::{free, W};
use crate::SdkError;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Where the link landed: attribution alone, no input of the read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Locator {
    pub chain_uid: W,
    pub block: u64,
    pub block_hash: W,
    pub tx: W,
    /// the call's position in the transaction
    pub call: u32,
    pub nullifier_key: W,
}

/// What a link was verified with, kept sealed and exported whole: the proof and the `PqzPoolLinkOpen` it was made over. An import
/// is verified again over current state before it is used, with no history read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Evidence {
    pub at: Locator,
    pub op: Value,
    /// `0x` hex
    pub proof: String,
}

/// Why a link is unread. The key was not used in any of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    /// no node read serves the link's transaction: no misconduct, another node may
    HistoryUnavailable,
    /// a proof of another transaction than the one that landed the link: discarded, no misconduct, another source may
    Mismatched,
    /// the landed transaction's own proof was refused over current state. A report of misconduct needs more: the landed verdict's
    /// statement and proof hashes
    LandedProofRefused,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    /// the deposit number the withdraw spent from
    Read(u32),
    Unread(Unread),
}

crate::text::name_only!(Link);

/// The read of the link whose record's `words` (`poolLinkRead`'s) were taken for the auditor `ua`. `landed`: the canonical block's
/// own link transaction for the record, as read; `None`: no node serves it, and an exported `evidence` serves without it. An error
/// is this device's fault (`InternalFault`, `KeyRevoked`): the link stays unread and no one is blamed.
pub(crate) fn read(
    keys: &PqzPoolHandles<'_>,
    ua: &W,
    words: &Value,
    chain_id: u64,
    evidence: Option<&Evidence>,
    landed: Option<&Locator>,
) -> Result<Link, SdkError> {
    let unread = |u| Ok(Link::Unread(u));
    let Some(e) = evidence else {
        return unread(Unread::HistoryUnavailable);
    };
    let key = words.get("nullifierKey").and_then(Value::as_str);
    let of_record = key == Some(crate::text::hex(&e.at.nullifier_key).as_str());
    if !of_record || landed.is_some_and(|l| *l != e.at) {
        return unread(Unread::Mismatched);
    }
    let token = |k: &str| {
        let v = words.get("token").and_then(|t| t.get(k));
        v.cloned().ok_or(SdkError::Argument)
    };
    let domain =
        json!({"contract": token("token")?, "chainId": chain_id, "chainUid": token("chainUid")?});
    let body = json!({"ua": crate::text::hex(ua), "words": words, "domain": domain, "op": e.op,
        "proof": e.proof});
    match free("poolLinkRead", &body, keys) {
        Ok(v) => {
            let n = v.get("depositNo").ok_or(SdkError::Internal)?;
            let n = crate::op::dec(n).map_err(|_| SdkError::Internal)?;
            Ok(Link::Read(n.try_into().map_err(|_| SdkError::Internal)?))
        }
        // what was not shown to be the landed transaction blames nobody
        Err(e) if e.code() == "Argument" => unread(match landed {
            Some(_) => Unread::LandedProofRefused,
            None => Unread::Mismatched,
        }),
        Err(e) => Err(e),
    }
}

/// The version of an export.
const V: u8 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exported {
    v: u8,
    links: Vec<Evidence>,
}

/// `pqz_anon_audit_export`: the kept evidence, public data.
pub(crate) fn export(links: &[Evidence]) -> Result<Vec<u8>, SdkError> {
    let all = Exported {
        v: V,
        links: links.to_vec(),
    };
    serde_json::to_vec(&all).map_err(|_| SdkError::Internal)
}

/// `pqz_anon_audit_import`: the evidence of `bytes`, none of it trusted: each is verified by [`read`] before it is kept.
/// `Argument`: another version, two of one link, a form this build does not read.
pub(crate) fn import(bytes: &[u8]) -> Result<Vec<Evidence>, SdkError> {
    let x: Exported = serde_json::from_slice(bytes).map_err(|_| SdkError::Argument)?;
    let keys: std::collections::BTreeSet<W> = x.links.iter().map(|l| l.at.nullifier_key).collect();
    (x.v == V && keys.len() == x.links.len())
        .then_some(x.links)
        .ok_or(SdkError::Argument)
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
