// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's withdraws as named entries (ZAP-0020, ZAP-0062, ZPX-0010, ZAP-0084; scaas-sdk zether-pool L4 Tasks 22, 23): unsigned
//! and permissionless, the proof of the spend secret their authority, so no typed row holds them. A copy of the `zether` rows of
//! `scaas-node/src/typed.rs` `PLAIN`, held equal by `tests/entries.rs`; the calldata and the job `op` `{entry, contract, token,
//! args}` built from one strict parse of the named arguments. UNAUDITED.
use super::super::eip712::to_hex;
use super::{abi_type, fields_of, seq, take, to_json, Built, Error, Result};
use crate::keccak256;
use serde_json::{json, Map, Value};

/// The domain kind of each.
const KIND: &str = "zether";

/// `(statement struct, entry, arguments)`; the statement's digest is the job's id (ZAP-0090).
const ROWS: &[(&str, &str, &str)] = &[
    ("ZetherPoolWithdrawCtx", "mtxPoolWithdraw", "ZetherPoolWithdraw w,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    ("ZetherPoolWithdrawHiddenCtx", "mtxPoolWithdrawHidden", "ZetherPoolWithdrawHidden w,ZetherPoolCredit credit,ZetherPoolCreditSigma sigma,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // ZPX-0010: the taxed payment, which kinds 10 and 11 alone declare
    ("ZetherPoolPayWithTaxCtx", "mtxPoolPayWithTax", "ZetherPoolPayWithTax p,ZetherPoolTaxCredit credit,ZetherPoolTaxSigma sigma,bytes rangeProofs,bytes envelopePayee,bytes envelopeTax,bytes splitMemo,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
];

/// One unsigned entry as the tests and the SDK read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsignedRow {
    /// the statement struct its proof is bound to
    pub name: &'static str,
    pub entry: &'static str,
    /// `type name` pairs, comma-joined, as the node's row
    pub fields: &'static str,
}

impl UnsignedRow {
    /// The ABI signature (struct names as tuples): its keccak's first four bytes are the selector.
    pub fn signature(&self) -> Result<String> {
        let types = fields_of(self.fields)?;
        let abi: Vec<String> = types
            .iter()
            .map(|(t, _)| abi_type(t))
            .collect::<Result<_>>()?;
        Ok(format!("{}({})", self.entry, abi.join(",")))
    }
}

/// Every unsigned entry, each on the `zether` domain kind alone.
pub fn unsigned_rows() -> Vec<UnsignedRow> {
    ROWS.iter()
        .map(|(name, entry, fields)| UnsignedRow {
            name,
            entry,
            fields,
        })
        .collect()
}

/// The unsigned entry of the statement struct `name` on the token `contract` from its arguments by name. `Built::message` is
/// the canonical `args`. `Argument`: no such row, an argument missing or unknown, a value its type refuses.
pub fn unsigned_entry(name: &str, contract: &[u8; 20], args: &Value) -> Result<Built> {
    let r = unsigned_rows()
        .into_iter()
        .find(|r| r.name == name)
        .ok_or(Error::Argument)?;
    let fields = fields_of(r.fields)?;
    let vals = take(&fields, args.as_object().ok_or(Error::Argument)?)?;
    let types: Vec<String> = fields.iter().map(|(t, _)| t.clone()).collect();
    let mut calldata = keccak256(r.signature()?.as_bytes())
        .get(..4)
        .ok_or(Error::Argument)?
        .to_vec();
    calldata.extend(seq(&types, &vals)?);
    let args: Map<String, Value> = fields
        .iter()
        .zip(&vals)
        .map(|((ty, n), v)| Ok((n.clone(), to_json(ty, v)?)))
        .collect::<Result<_>>()?;
    let args = Value::Object(args);
    Ok(Built {
        calldata,
        op: Some(
            json!({"entry": r.entry, "contract": KIND, "token": to_hex(contract), "args": args}),
        ),
        message: args,
    })
}
