// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool entries that no typed row holds, as named entries: the Zether pool's withdraws (ZAP-0020, ZAP-0062, ZPX-0010,
//! ZAP-0084) and the PQZ pool's direct entries (PQP-0021 to PQP-0030, PQP-0038, PPX-0040, PQP-0124). Most are unsigned and
//! permissionless, the proof their authority; a PQZ pool's public deposit, ragequit and ASP root carry their signature in the
//! arguments (`poolAuth`, `auth`). A copy of the `zether` and `pqz` rows of `scaas-node/src/typed.rs` `PLAIN`, held equal by
//! `tests/entries.rs`; the calldata and the job `op` `{entry, contract, token, args}` built from one strict parse of the named
//! arguments. UNAUDITED.
use super::super::eip712::to_hex;
use super::{abi_type, fields_of, seq, take, to_json, Built, Error, Result};
use crate::keccak256;
use serde_json::{json, Map, Value};

/// `(statement struct, entry, arguments)` on the `zether` kind; the statement's digest is the job's id (ZAP-0090).
const ZETHER: &[(&str, &str, &str)] = &[
    ("ZetherPoolWithdrawCtx", "mtxPoolWithdraw", "ZetherPoolWithdraw w,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    ("ZetherPoolWithdrawHiddenCtx", "mtxPoolWithdrawHidden", "ZetherPoolWithdrawHidden w,ZetherPoolCredit credit,ZetherPoolCreditSigma sigma,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // ZPX-0010: the taxed payment, which kinds 10 and 11 alone declare
    ("ZetherPoolPayWithTaxCtx", "mtxPoolPayWithTax", "ZetherPoolPayWithTax p,ZetherPoolTaxCredit credit,ZetherPoolTaxSigma sigma,bytes rangeProofs,bytes envelopePayee,bytes envelopeTax,bytes splitMemo,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
];

/// SAU-0030: the same with a second auditor, apart from [`ZETHER`] until the node has their rows (SAU-0072).
const SECOND_AUDITOR: &[(&str, &str, &str)] = &[
    ("ZetherPoolWithdrawHiddenSecondAuditorCtx", "mtxPoolWithdrawHiddenSecondAuditor", "ZetherPoolWithdrawHidden w,ZetherPoolCredit credit,ZetherPoolWithdrawHiddenSecondAuditorArgs a,ZetherPoolCreditSigma sigma,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    ("ZetherPoolPayWithTaxSecondAuditorCtx", "mtxPoolPayWithTaxSecondAuditor", "ZetherPoolPayWithTax p,ZetherPoolTaxCredit credit,ZetherPoolPayWithTaxSecondAuditorArgs a,ZetherPoolTaxSigma sigma,bytes rangeProofs,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
];

/// SAU-0030, SAU-0039: the PQZ pool's four with a second auditor, apart from [`PQZ`] as [`SECOND_AUDITOR`] from [`ZETHER`]. The struct is
/// the one the proof is bound to; the call takes its twin's and C's words beside it, but for the taxed one, which has its own.
const PQZ_SECOND_AUDITOR: &[(&str, &str, &str)] = &[
    ("PqzPoolWithdrawHiddenSecondAuditor", "mtxPoolWithdrawHiddenSecondAuditor", "PqzPoolWithdrawHidden w,PqzPoolOutput out,PqzPoolWithdrawHiddenSecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolWithdrawStepASecondAuditor", "mtxPoolWithdrawStepASecondAuditor", "PqzPoolWithdrawStepA w,PqzPoolWithdrawStepASecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolWithdrawStepBSecondAuditor", "mtxPoolWithdrawStepBSecondAuditor", "PqzPoolWithdrawStepB b,PqzPoolOutput out,PqzPoolWithdrawStepBSecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolPayWithTaxSecondAuditor", "mtxPoolPayWithTaxSecondAuditor", "PqzPoolPayWithTaxSecondAuditor b,PqzPoolTaxSecondAuditorOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
];

/// The same on the `pqz` kind, the verdict last wherever a proof is (the empty one on a `PRECOMPILE` token); the job's id is
/// of the calldata (PQP-0129).
const PQZ: &[(&str, &str, &str)] = &[
    ("PqzPoolNoteIn", "mtxPoolDepositComplete", "PqzPoolNoteIn n,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolPublicDeposit", "mtxPoolDepositPublic", "PqzPoolPublicDeposit d,UASig poolAuth"),
    ("PqzPoolWithdraw", "mtxPoolWithdraw", "PqzPoolWithdraw w,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolWithdrawHidden", "mtxPoolWithdrawHidden", "PqzPoolWithdrawHidden w,PqzPoolOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolWithdrawStepA", "mtxPoolWithdrawStepA", "PqzPoolWithdrawStepA w,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolWithdrawStepB", "mtxPoolWithdrawStepB", "PqzPoolWithdrawStepB b,PqzPoolOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PPX-0040: the taxed step B, which kinds 12 and 13 alone declare
    ("PqzPoolPayWithTax", "mtxPoolPayWithTax", "PqzPoolPayWithTax b,PqzPoolTaxOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolLinkOpen", "mtxPoolLink", "PqzPoolLinkOpen l,PqzPoolLink link,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolRagequit", "mtxPoolRagequit", "PqzPoolRagequit r,PqzPoolOutput out,bytes proof,UASig poolAuth,PqzSignedVerdict pqzVerdict"),
    ("PqzPoolAspRoot", "mtxPoolPostAspRoot", "PqzPoolAspRoot a,UASig auth"),
];

/// One such entry as the tests and the SDK read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsignedRow {
    /// the statement struct its proof is bound to
    pub name: &'static str,
    pub entry: &'static str,
    /// the domain kind of the contracts that declare it
    pub kind: &'static str,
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

/// Every such entry.
pub fn unsigned_rows() -> Vec<UnsignedRow> {
    [("zether", ZETHER), ("pqz", PQZ)]
        .into_iter()
        .flat_map(|(kind, l)| rows_of(kind, l))
        .collect()
}

/// The pool payments with a second auditor, two on a Zether token and four on a PQZ one: no node row yet, so not in [`unsigned_rows`] and without a job `op`.
pub fn unsigned_second_auditor_rows() -> Vec<UnsignedRow> {
    rows_of("zether", SECOND_AUDITOR)
        .chain(rows_of("pqz", PQZ_SECOND_AUDITOR))
        .collect()
}

fn rows_of(
    kind: &'static str,
    l: &'static [(&'static str, &'static str, &'static str)],
) -> impl Iterator<Item = UnsignedRow> {
    l.iter().map(move |(name, entry, fields)| UnsignedRow {
        name,
        entry,
        kind,
        fields,
    })
}

/// The entry of the statement struct `name` on the token `contract` from its arguments by name. `Built::message` is the
/// canonical `args`. `Argument`: no such row (a PQZ pool's in a build without `pqz`), an argument missing or unknown, a value
/// its type refuses.
pub fn unsigned_entry(name: &str, contract: &[u8; 20], args: &Value) -> Result<Built> {
    let node = unsigned_rows().into_iter().map(|r| (r, true));
    let second = unsigned_second_auditor_rows().into_iter();
    let (r, node) = node
        .chain(second.map(|r| (r, false)))
        .find(|(r, _)| r.name == name)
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
        op: node.then(|| {
            json!({"entry": r.entry, "contract": r.kind, "token": to_hex(contract), "args": args})
        }),
        message: args,
    })
}

/// The job's id of a PQZ pool entry nobody signs (PQP-0129): `keccak256(abi.encode(chainUid, token, keccak256(calldata)))` over its
/// call with the verdict zero-valued, so it is known before a post and a renewed verdict keeps it. `Argument`: as
/// [`unsigned_entry`], a verdict not given, or an entry that carries its signature, whose job's id is its struct's typed digest.
pub fn unsigned_id(
    name: &str,
    contract: &[u8; 20],
    chain_uid: &[u8; 32],
    args: &Value,
) -> Result<[u8; 32]> {
    let mut rows = PQZ.iter().chain(PQZ_SECOND_AUDITOR);
    let known = rows.find(|r| r.0 == name).ok_or(Error::Argument)?;
    if known.2.contains("UASig ") {
        return Err(Error::Argument);
    }
    let mut args = args.clone();
    *args.get_mut("pqzVerdict").ok_or(Error::Argument)? = no_verdict();
    let call = keccak256(&unsigned_entry(name, contract, &args)?.calldata);
    let token = [&[0u8; 12][..], contract].concat();
    Ok(keccak256(&[&chain_uid[..], &token, &call].concat()))
}

/// A `PqzSignedVerdict` of zeros.
fn no_verdict() -> Value {
    let z = to_hex(&[0; 32]);
    json!({"pqzVerdict": {"token": to_hex(&[0; 20]), "chainId": "0", "proofSystemId": z, "statementHash": z, "proofHash": z,
        "pqzVerifierEpoch": "0", "validUntil": "0"}, "sig": {"keyData": "0x", "signature": "0x", "members": []}})
}
