// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The ragequit and the cooperative exit (PQZ anonymity L4 Task 32; PQP-0116's ragequit row, PQP-0030): what ends a ragequit, and
//! what the depositor's wallet holds the owner's handoff to before it signs. The two wallets share no private state: everything is
//! judged by the handoff, the token's state at one block and the two terms the depositor confirmed. The proof's own check (the
//! statement rebuilt from the operation and the stored leaf, then verified as the token verifies it) has no call of `scaas-ua` yet;
//! until it does nothing here signs. UNAUDITED.
use super::door::{Pool, W};
use super::ops::Ends;
use crate::SdkError;
use serde_json::Value;

/// The handoff: the complete `PqzPoolRagequit` the owner proved over, and the proof.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Handoff {
    pub op: Value,
    /// `0x` hex
    pub proof: String,
}

/// What the depositor's wallet knows and reads itself, at one final block.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Judge {
    pub pool: Pool,
    /// the UA that signs
    pub signer: W,
    /// the value the depositor confirmed
    pub value: u64,
    /// the record under the handoff's `depositNo`: its depositor and `status`; `None`: no such deposit
    pub record: Option<(W, u8)>,
    pub next_index: u64,
    /// whether the handoff's nullifier has a record
    pub spent: bool,
    pub block: u64,
    /// the most bytes a proof of op 12's relation at the token's set takes
    pub proof_max: usize,
}

crate::text::name_only!(Judge);

/// The fields a `PqzPoolRagequit` has.
const FIELDS: [&str; 12] = [
    "chainUid",
    "token",
    "depositor",
    "depositNo",
    "leafIndex",
    "nullifier",
    "payout",
    "amount",
    "keyVersion",
    "salt",
    "openingsHash",
    "validUntilBlock",
];

impl Handoff {
    fn word(&self, k: &str) -> Result<Vec<u8>, SdkError> {
        let s = self.op.get(k).and_then(Value::as_str);
        crate::text::unhex(s.ok_or(SdkError::HandoffMismatch)?)
            .map_err(|_| SdkError::HandoffMismatch)
    }

    fn number(&self, k: &str) -> Result<u64, SdkError> {
        let v = self.op.get(k).ok_or(SdkError::HandoffMismatch)?;
        let n = crate::op::dec(v).map_err(|_| SdkError::HandoffMismatch)?;
        n.try_into().map_err(|_| SdkError::HandoffMismatch)
    }

    /// `HandoffMismatch`, before any signature: another chain, token or depositor than the pool's and the signer's; a deposit of
    /// another depositor, or not in the tree; a leaf the tree does not have; a spent note; a payout that is not the public
    /// one; another amount than the confirmed one; a block that has passed; a proof of no byte or above the bound; a field missing,
    /// unknown or out of form.
    pub(crate) fn check(&self, j: &Judge) -> Result<(), SdkError> {
        let o = self.op.as_object().ok_or(SdkError::HandoffMismatch)?;
        let named = o.len() == FIELDS.len() && FIELDS.iter().all(|k| o.contains_key(*k));
        let proof = crate::text::unhex(&self.proof).map_err(|_| SdkError::HandoffMismatch)?;
        let ok = named
            && self.word("chainUid")? == j.pool.0
            && self.word("token")? == j.pool.1
            && self.word("depositor")? == j.signer
            && j.record == Some((j.signer, 2))
            && self.number("leafIndex")? < j.next_index
            && !j.spent
            && self.number("payout")? == 1
            && self.number("amount")? == j.value
            && self.number("validUntilBlock")? >= j.block
            && (1..=j.proof_max).contains(&proof.len());
        ok.then_some(()).ok_or(SdkError::HandoffMismatch)
    }
}

/// What ends the ragequit built as `op`.
pub(crate) fn ends(op: &Value) -> Result<Ends, SdkError> {
    let of = |v: Option<&Value>| {
        let s = v.and_then(Value::as_str).ok_or(SdkError::Internal)?;
        crate::text::unhex(s)
    };
    let nf = op.get("nullifier").ok_or(SdkError::Internal)?;
    let nf = [of(nf.get("w0"))?, of(nf.get("w1"))?].concat();
    let salt = of(op.get("salt"))?;
    Ok(Ends::Ragequit {
        key: super::withdraw::nullifier_key(&nf),
        salt: salt.try_into().map_err(|_| SdkError::Internal)?,
    })
}

#[cfg(test)]
#[path = "ragequit_tests.rs"]
mod tests;
