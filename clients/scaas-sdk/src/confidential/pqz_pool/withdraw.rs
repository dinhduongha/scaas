// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraw's forms and obligations (PQZ anonymity L4 Task 30; PQP-0116's withdraw row, PQP-0092 "A destination", "A stale
//! bundle", PQP-0091 "Two traversals"): the transactions a payout takes, whom a hidden one may pay, what a landed spend still
//! owes, what ends a first spend. The proofs are `scaas-ua`'s; the price of what is owed ([`super::price`]) comes before the first of
//! them. UNAUDITED.
use super::door::{free, Token, W};
use super::ops::{Digest, Ends, Final, Tx};
use super::relay::Priced;
use crate::text::unhex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde_json::{json, Value};

/// How a payout leaves the note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    Public,
    /// a hidden payout in one transaction
    Merged,
    /// a hidden payout by step A, then step B
    TwoStep,
}

impl Form {
    /// `form`: the token's `poolWithdrawForm()`.
    pub(crate) fn of(hidden: bool, form: u8) -> Result<Form, SdkError> {
        match (hidden, form) {
            (false, 1 | 2) => Ok(Form::Public),
            (true, 1) => Ok(Form::Merged),
            (true, 2) => Ok(Form::TwoStep),
            // no pool, or a form of a later release
            _ => Err(SdkError::Argument),
        }
    }

    /// The first spend, by its price.
    pub(crate) fn first(self) -> Priced {
        match self {
            Form::Public => Priced::Withdraw,
            Form::Merged => Priced::WithdrawHidden,
            Form::TwoStep => Priced::StepA,
        }
    }

    /// The continuations the first spend commits to, each priced before it; `link`: the token's auditor link. The merged form pays
    /// its fee at once and has none.
    pub(crate) fn owed(self, link: bool) -> Vec<(Tx, Priced)> {
        let l = [
            (self == Form::TwoStep, (Tx::StepB, Priced::StepB)),
            (link && self != Form::Merged, (Tx::Link, Priced::Link)),
        ];
        l.into_iter().filter(|x| x.0).map(|x| x.1).collect()
    }

    /// Whether its proof takes an association path; the merged one has no association root, so nothing is read for it.
    pub(crate) fn reads_association(self, association: bool) -> bool {
        association && self != Form::Merged
    }

    /// The spend log's event of its first spend; `second`: one that names a second auditor (SAU-0033).
    fn event(self, second: bool) -> u8 {
        match (self, second) {
            (Form::TwoStep, false) => 3,
            (Form::TwoStep, true) => 7,
            (Form::Merged, true) => 9,
            (Form::Public | Form::Merged, _) => 1,
        }
    }
}

/// The account a hidden payout goes to, as the token reads it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Account<'a> {
    /// the token's key scope
    pub scope: u8,
    pub opening: bool,
    /// the PQZ key the wallet holds from the pages for the bundle's UA and version
    pub held: Option<&'a [u8]>,
}

/// The payee's request of a hidden payout, checked before anything is proved and with no read keyed by the payee.
/// `PayoutBundleRequired`: a note-only request; `PayoutBundleMismatch`: its bundle's key is not the one held for that UA and version;
/// `AnonRequestForeign`; `KemHashMismatch`; `Argument`: a bundle of another scope, or whose own hashes do not hold.
pub(crate) fn hidden_payee(t: &Token, request: &Value, a: &Account<'_>) -> Result<Value, SdkError> {
    let ask = |payout: Value| {
        let body =
            json!({"token": t.json(), "request": request, "origin": "offchain", "payout": payout});
        free("poolPayerCheck", &body, &PqzPoolHandles::default())
    };
    let bundle = request.get("bundle").filter(|b| !b.is_null());
    if bundle.is_none() {
        // another token's request is told as such first
        ask("note".into())?;
        return Err(SdkError::PayoutBundleRequired);
    }
    let account = json!({"scope": a.scope, "opening": a.opening});
    let shown = ask(json!({"hiddenAccount": account}))?;
    let key = bundle
        .and_then(|b| b.get("pqzKey"))
        .and_then(Value::as_str)
        .ok_or(SdkError::Argument)?;
    let key = unhex(key)?;
    if a.held.is_some_and(|h| h != key) {
        return Err(SdkError::PayoutBundleMismatch);
    }
    Ok(shown)
}

/// The key the spend log and the records go by: `keccak256(abi.encode(nf))`.
pub(crate) fn nullifier_key(nf: &[u8]) -> W {
    scaas_ua::keccak256(nf)
}

/// A field of a built struct as its bytes; a pool element `{w0, w1}` as its 64: its words are `0x` hex as built and decimal in a
/// message, which is canonical.
pub(crate) fn field(op: &Value, k: &str) -> Result<Vec<u8>, SdkError> {
    let v = op.get(k).ok_or(SdkError::Internal)?;
    let one = |v: &Value| unhex(v.as_str().ok_or(SdkError::Internal)?);
    match v {
        Value::Object(o) => {
            let w = |k: &str| {
                let v = o.get(k).ok_or(SdkError::Internal)?;
                match v.as_str().is_some_and(|s| s.starts_with("0x")) {
                    true => one(v),
                    false => Ok(crate::op::dec(v)?.to_be_bytes::<32>().to_vec()),
                }
            };
            Ok([w("w0")?, w("w1")?].concat())
        }
        v => one(v),
    }
}

pub(crate) fn units(op: &Value, k: &str) -> Result<u64, SdkError> {
    let v = op.get(k).ok_or(SdkError::Internal)?;
    let n = crate::op::dec(v).map_err(|_| SdkError::Internal)?;
    n.try_into().map_err(|_| SdkError::Internal)
}

/// What ends the first spend built as `op`, the struct its proof binds. A hidden payout's record holds no amount.
pub(crate) fn ends((form, second): (Form, bool), op: &Value) -> Result<Ends, SdkError> {
    let fixed =
        |e: Vec<u8>| -> Result<W, SdkError> { e.try_into().map_err(|_| SdkError::Internal) };
    let salt = field(op, "salt")?;
    let change: Digest = field(op, "changeLeaf")?;
    Ok(Ends::FirstSpend {
        key: nullifier_key(&field(op, "nullifier")?),
        event: form.event(second),
        salt: salt.try_into().map_err(|_| SdkError::Internal)?,
        w: match form {
            Form::Public => units(op, "amount")?,
            Form::Merged | Form::TwoStep => 0,
        },
        fee: units(op, "fee")?,
        recipient: fixed(field(op, "recipient")?)?,
        change,
    })
}

/// The transactions the spend under `key` still owes by the final read `f`, whatever became of their jobs: `link`, the token's
/// auditor link. A zero change changes nothing here. The spending wallet alone proves them again; a view key shows them.
// no caller now: its tests alone read it
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn obligations(f: &Final, key: &W, link: bool) -> Vec<Tx> {
    let of = |e: &[u8]| {
        let mut l = f.spends.iter().filter(|s| s.key == *key);
        l.any(|s| e.contains(&s.event))
    };
    // a ragequit owes nothing; a merged payout is of a token without the link (PQP-0003)
    let l = [
        (of(&[3, 7]) && !of(&[5, 6, 8, 10]), Tx::StepB),
        (link && of(&[1, 3, 7]) && !of(&[4]), Tx::Link),
    ];
    l.into_iter().filter(|x| x.0).map(|x| x.1).collect()
}

/// The first spend's relayer on an `OFFCHAIN` token: one is always bound, the user's own address for a self-relay, since it signs the
/// verdict's request. `Argument`: none.
pub(crate) fn bound_relayer(offchain: bool, relayer: &[u8; 20]) -> Result<(), SdkError> {
    (!offchain || *relayer != [0; 20])
        .then_some(())
        .ok_or(SdkError::Argument)
}

#[cfg(test)]
#[path = "withdraw_tests.rs"]
mod tests;
