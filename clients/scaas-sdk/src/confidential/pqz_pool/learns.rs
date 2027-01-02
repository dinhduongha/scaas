// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What an `OFFCHAIN` token's verifier learns of an operation whose verdict is asked of it (PQP-0114, "The verifier request's row,
//! class by class"): the review field [`FIELD`], the one place of its words. [`crate::op::Op::build`] adds it to every review that comes
//! with a verdict request and to no other, so the operations with the line are those whose request this SDK makes. Beside it [`ROW`]:
//! VS-0062's row of the operation as data, of the request itself.
use crate::confidential::words::W;
use crate::op::unhex;
use crate::SdkError;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(crate) const FIELD: &str = "verifier.learns";
/// The review field of [`row`].
pub(crate) const ROW: &str = "verifier.row";

/// The fields of a request's `op` the verifier reads as they are: words the landed call shows to everyone, commitments and hashes among
/// them.
const NAMED: &[&str] = &[
    "amount",
    "aspRoot",
    "auditorCheck",
    "auditorKeyVersion",
    "auditorUA",
    "beneficiaryUA",
    "binding",
    "chainUid",
    "changeLeaf",
    "commitment",
    "cw",
    "decoyFee",
    "depositNo",
    "depositor",
    "entryRef",
    "fee",
    "feeB",
    "feeFloor",
    "feeKeyVersion",
    "feeL",
    "feePayee",
    "feeRateLo",
    "feeRecipient",
    "fromUA",
    "kemScheme",
    "kemVersionPayee",
    "kemVersionTax",
    "envPayeeKemVersion",
    "envTaxKemVersion",
    "keyVersion",
    "kind",
    "leaf",
    "leafIndex",
    "leg",
    "linkCommit",
    "linkHash",
    "minAmt",
    "minOut",
    "nullifier",
    "openingsHash",
    "ownTag",
    "p",
    "payId",
    "payee",
    "payeeKeyVersion",
    "payout",
    "recipient",
    "recipientKeyVersion",
    "recordMode",
    "relayer",
    "root",
    "salt",
    "secondAuditorKeyVersion",
    "secondAuditorUA",
    "senderCounter",
    "shieldIn",
    "subjectRole",
    "taxAccount",
    "taxCap",
    "taxClass",
    "taxFloor",
    "taxKeyVersion",
    "taxRateHi",
    "taxRateLo",
    "toUA",
    "token",
    "ua",
    "underlying",
    "validUntilBlock",
    "vMemo",
    "wMemo",
];
/// Those it reads as ciphertexts alone.
const CIPHERTEXTS: &[&str] = &[
    "creatorMemo",
    "envPayee",
    "envTax",
    "envelopePayee",
    "envelopeTax",
    "kemCt",
    "mlkemCt",
    "sealedMemo",
    "sealedNote",
    "sealedRef",
    "sealedSeed",
    "u",
    "uFee",
    "uFrom",
    "uPay",
    "uTax",
    "v",
    "vAuditor",
    "vFee",
    "vFeeAuditor",
    "vFrom",
    "vNet",
    "vNetAuditor",
    "vNetSecondAuditor",
    "vRecipient",
    "vSecondAuditor",
    "vTax",
    "vTaxAuditor",
    "vTo",
    "x25519Eph",
];

/// Of every request.
const COMMON: &str = "The verifier asked, its RPC nodes, whoever ends its TLS connection and every store the request is put on see the \
    whole request (statement, proof, arguments, signature) before the chain does, and keep seeing it if it never lands. They see who \
    asked, by the request's subject and by the network address it came from.";
/// They hold no key: of a token whose requests carry the sealed opening.
const SEALED: &str = "They hold no key and learn no amount or opening the call data does not show.";
/// CTR-PQZ-0037: of a token with its own key and no opening.
const EXPOSED: &str = "They hold no key, but the amounts stay hidden from the verifier only while it has not recovered the holder's key \
    of this token, which a dishonest verifier can do from what the holder publicly does after its answers.";

const DEBIT: &str = "The request names your own UA and holds this payment or withdrawal whole: the verifier learns before it is on the \
    chain that this UA makes it, and learns it also if it is then never sent.";
const STEP_ONE: &str = "The request names your own UA and holds this deposit into the pool by its commitment and sealed delivery: the \
    verifier learns before it is on the chain that this UA makes it, and learns it also if it is then never sent.";
const STEP_TWO: &str = "The request names the depositor, which the deposit's record on the chain names already, with the deposit and its \
    leaf: the verifier learns that step 2 is about to be sent, and from which address.";
const RAGEQUIT: &str = "The request names the depositor and holds the deposit number and the note, which the ragequit publishes when it \
    lands. Before that, and if it never lands, the verifier and those beside it are the only ones that know this exit was begun.";
const BY_RELAYER: &str = "The request names the relayer and never the note's owner. It holds the spend's call data whole (the nullifier, \
    the recipient where the form shows one, the fees), so the verifier can tie that nullifier to that relayer and to the time before it is \
    on the chain. It sees the network address of whoever sends it the request.";
const BY_RECIPIENT: &str =
    "The request is signed by the recipient: it links the recipient to the withdraw before it lands.";
/// PQP-0172: of a request this wallet signs for an operation another party holds.
const HANDED: &str = "Whoever handed you this request sends it to the verifier, from its own network address; this wallet sends nothing.";
const DISCLOSE: &str = "The request carries the disclosed amount in clear to the verifier asked, its RPC nodes and whoever ends its TLS \
    connection, and goes on no store.";

/// An operation's class: PQP-0114's words, the party VS-0003 has the request name, and what VS-0062 says stays hidden from the verifier.
/// `Internal`: an entry without them.
fn class(
    entry: &str,
    message: &Value,
    request: &Value,
) -> Result<(&'static str, &'static str, &'static [&'static str]), SdkError> {
    let spend = |hides: &'static [&'static str]| match by_relayer(message, request) {
        true => (BY_RELAYER, "relayer", hides),
        false => (BY_RECIPIENT, "recipient", hides),
    };
    Ok(match entry {
        "mtxConfidentialTransferSingle"
        | "mtxConfidentialTransferSingleCompact"
        | "mtxConfidentialTransfer"
        | "mtxConfidentialTransferCompact"
        | "mtxConfidentialPayWithTax"
        | "mtxConfidentialTransferSecondAuditor"
        | "mtxConfidentialPayWithTaxSecondAuditor" => (DEBIT, "sender", &["amounts"]),
        "mtxUnshield" | "mtxUnshieldUnwrap" => (DEBIT, "sender", &["remaining-balance"]),
        "mtxPoolDepositHidden" => (STEP_ONE, "depositor", &["amount", "note"]),
        "mtxPoolDepositComplete" => (STEP_TWO, "depositor", &["amount", "note"]),
        "mtxPoolRagequit" => (RAGEQUIT, "depositor", &["hidden-payout-value"]),
        "mtxPoolWithdraw" => spend(&["source-deposit", "change"]),
        "mtxPoolWithdrawStepA"
        | "mtxPoolWithdrawHidden"
        | "mtxPoolWithdrawStepASecondAuditor"
        | "mtxPoolWithdrawHiddenSecondAuditor" => spend(&["amount", "source-deposit", "change"]),
        "mtxPoolWithdrawStepB" | "mtxPoolWithdrawStepBSecondAuditor" => spend(&["amount"]),
        "mtxPoolPayWithTax" | "mtxPoolPayWithTaxSecondAuditor" => spend(&["amounts"]),
        "mtxPoolLink" => spend(&["auditor-ciphertext-content"]),
        "verifyTransferAmount" | "verifyTransferAmountSecondAuditor" => {
            (DISCLOSE, "disclosing-party", &[])
        }
        _ => return Err(SdkError::Internal),
    })
}

/// The operation's row as JSON (VS-0062): `asks`, the party the request names; `named` and `ciphertexts`, every field of `request`'s `op`
/// by its path; `hidden`, what stays hidden from the verifier, and `hidden_while` where that holds on a condition alone (a token of its
/// own key without the opening); `address`, whose network address the verifier sees ([`address`]). `Internal`: a field of no place here.
pub(crate) fn row(
    entry: &str,
    message: &Value,
    request: &Value,
    sealed: bool,
    address: &[&str],
) -> Result<String, SdkError> {
    let (_, asks, hidden) = class(entry, message, request)?;
    let (mut named, mut ciphertexts) = (BTreeSet::new(), BTreeSet::new());
    let op = request.get("op").and_then(Value::as_object);
    let op = op.ok_or(SdkError::Internal)?;
    let mut todo: Vec<(String, &Value)> = op
        .iter()
        .filter(|(k, _)| *k != "entry")
        .map(|(k, v)| (k.clone(), v))
        .collect();
    while let Some((path, v)) = todo.pop() {
        let leaf = path.rsplit('.').next().unwrap_or_default();
        if NAMED.contains(&leaf) {
            named.insert(path);
        } else if CIPHERTEXTS.contains(&leaf) {
            ciphertexts.insert(path);
        } else if let Some(o) = v.as_object() {
            todo.extend(o.iter().map(|(k, v)| (format!("{path}.{k}"), v)));
        } else if let Some(a) = v.as_array() {
            todo.extend(a.iter().map(|v| (path.clone(), v)));
        } else {
            return Err(SdkError::Internal);
        }
    }
    let mut out = json!({"asks": asks, "named": named, "ciphertexts": ciphertexts, "hidden": hidden, "address": address});
    if !sealed {
        super::door::set(&mut out, "hidden_while", "holder-key-not-recovered".into())?;
    }
    Ok(out.to_string())
}

/// Whose network address a request's verifier can see (VS-0062's address paragraph) by the chain's signers with their `endpoints` and
/// `stores`: `own-device` where one is asked at an endpoint, `store` where a request is put on one, whose operator sees the address
/// instead. This SDK sends its requests itself: a relayer that asks in the user's place runs its own.
pub(crate) fn address(endpoints: bool, stores: bool) -> &'static [&'static str] {
    match (endpoints, stores) {
        (true, true) => &["own-device", "store"],
        (false, true) => &["store"],
        (_, false) => &["own-device"],
    }
}

/// The line of the operation `entry`, its struct `message`, whose verdict request is `request`. `sealed`: the token's requests carry
/// the sealed opening; not known is not sealed. `Internal`: an entry PQP-0114 has no sentence for; nothing is asked for one.
pub(crate) fn line(
    entry: &str,
    message: &Value,
    request: &Value,
    sealed: bool,
) -> Result<String, SdkError> {
    let (of, ..) = class(entry, message, request)?;
    let amounts = if sealed { SEALED } else { EXPOSED };
    Ok(format!("{COMMON} {amounts} {of}"))
}

/// [`line`] of a request signed for the party that handed it.
pub(crate) fn handed(
    entry: &str,
    message: &Value,
    request: &Value,
    sealed: bool,
) -> Result<String, SdkError> {
    Ok(format!(
        "{} {HANDED}",
        line(entry, message, request, sealed)?
    ))
}

/// Whether the struct's relayer signs the request, and is not also whom the struct, or the record before it, pays (VS-0003): anything
/// else is the recipient's.
fn by_relayer(message: &Value, request: &Value) -> bool {
    let id = |v: Option<&Value>| -> Option<W> {
        let b = unhex(v?.as_str()?).ok()?;
        let mut w = [0; 32];
        w.get_mut(32usize.checked_sub(b.len())?..)?
            .copy_from_slice(&b);
        Some(w)
    };
    let subject = id(request.get("subject"));
    subject.is_some_and(|s| s != [0; 32])
        && subject == id(message.get("relayer"))
        && subject != id(message.get("recipient").or(request.get("recipient")))
}

/// The review of `p` holds the common line once with its class's own words, and VS-0062's row of the same request: the party `asks`, `field`
/// in it, `hides` hidden, on a token of its own key on its condition alone.
#[cfg(test)]
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
pub(crate) fn said(p: &crate::op::Prepared, asks: &str, field: &str, hides: &str) {
    let of = |name: &str| {
        let mut l = p.review().into_iter().filter(|f| f.name == name);
        let f = l
            .next()
            .unwrap_or_else(|| panic!("{name}: not in the review"));
        assert!(l.next().is_none(), "{name}: once");
        f.value
    };
    let row: Value = serde_json::from_str(&of(ROW)).unwrap();
    let words = match (asks, p.entry().as_str()) {
        ("depositor", "mtxPoolDepositComplete") => STEP_TWO,
        ("depositor", "mtxPoolDepositHidden") => STEP_ONE,
        ("depositor", _) => RAGEQUIT,
        ("relayer", _) => BY_RELAYER,
        ("recipient", _) => BY_RECIPIENT,
        _ => DEBIT,
    };
    let line = of(FIELD);
    assert!(
        line.starts_with(COMMON) && line.contains(EXPOSED) && line.ends_with(words),
        "{asks}: {line}"
    );
    let has = |k: &str, x: &str| row[k].as_array().unwrap().iter().any(|v| v == x);
    assert_eq!(row["asks"], asks, "{row}");
    assert!(has("named", field) && has("hidden", hides), "{row}");
    assert_eq!(row["hidden_while"], "holder-key-not-recovered", "{row}");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::json;

    const RELAYER: &str = "0x2222222222222222222222222222222222222222";

    fn word(a: &str) -> String {
        format!("0x{}{}", "0".repeat(24), &a[2..])
    }

    /// Each class of the table has its own words beside the common ones, and an entry without a sentence no request.
    #[test]
    fn every_class_says_its_own_words() {
        let none = json!({});
        let of = |e: &str| line(e, &none, &none, true).unwrap();
        for (entry, words) in [
            ("mtxConfidentialTransferSingle", DEBIT),
            ("mtxUnshieldUnwrap", DEBIT),
            ("mtxPoolDepositHidden", STEP_ONE),
            ("mtxPoolDepositComplete", STEP_TWO),
            ("mtxPoolRagequit", RAGEQUIT),
            ("verifyTransferAmount", DISCLOSE),
            ("mtxConfidentialTransferSecondAuditor", DEBIT),
            ("verifyTransferAmountSecondAuditor", DISCLOSE),
        ] {
            let l = of(entry);
            assert!(l.starts_with(COMMON) && l.ends_with(words), "{entry}");
        }
        for e in ["mtxPoolDepositPublic", ""] {
            assert_eq!(
                line(e, &none, &none, true).unwrap_err().code(),
                "Internal",
                "{e}"
            );
        }
    }

    /// Every entry that can carry a verdict request (VS-0003's map in `ua-rs`) has its sentence: one that joins the map without one is
    /// caught here, before an operation of it is refused.
    #[test]
    fn every_entry_with_a_request_has_a_sentence() {
        let none = json!({});
        let mut n = 0;
        for e in scaas_ua::facade::pqz_pool::pqz_request_entries() {
            assert!(line(e, &none, &none, false).is_ok(), "{e}: no sentence");
            n += 1;
        }
        assert!(n > 15, "the control: {n} entries");
    }

    /// A relayer's request never holds the recipient's line and the reverse; a signer not told apart is the recipient.
    #[test]
    fn a_relayers_request_is_not_the_recipients() {
        let payee = format!("0x{}", "33".repeat(32));
        let m = json!({"relayer": RELAYER, "recipient": payee});
        let of =
            |m: &Value, s: Value| line("mtxPoolWithdraw", m, &json!({"subject": s}), true).unwrap();
        let by = of(&m, json!(word(RELAYER)));
        assert!(by.contains(BY_RELAYER) && !by.contains(BY_RECIPIENT));
        let own = json!({"relayer": RELAYER, "recipient": word(RELAYER)});
        let zero = json!({"relayer": format!("0x{}", "0".repeat(40)), "recipient": payee});
        for l in [
            of(&m, json!(payee)),
            of(&m, Value::Null),
            of(&own, json!(word(RELAYER))),
            of(&zero, json!(word(&format!("0x{}", "0".repeat(40))))),
        ] {
            assert!(l.contains(BY_RECIPIENT) && !l.contains(BY_RELAYER));
        }
    }

    /// VS-0062's row holds every field a request of its entry can have, by the ABI it is hashed in, in one place each, and no other: a
    /// field that joins a struct without a place is caught here, before an operation of it is refused.
    #[cfg(feature = "vectors")]
    #[test]
    fn every_field_of_a_request_has_a_place() {
        let mut seen = BTreeSet::new();
        let all = scaas_ua::facade::pqz_pool::vectors_pqz_request_fields();
        assert!(all.len() > 15, "the control: {} entries", all.len());
        for (entry, fields) in all {
            for f in fields {
                let n = [NAMED, CIPHERTEXTS].map(|l| l.iter().filter(|x| **x == f).count());
                assert_eq!(n[0] + n[1], 1, "{entry}: `{f}` without its one place");
                seen.insert(f);
            }
        }
        for f in NAMED.iter().chain(CIPHERTEXTS) {
            assert!(seen.contains(*f), "`{f}` is in no request");
        }
    }

    /// The row is the request's own: its party, its fields by their paths, what its entry hides, and the condition of a token of its own
    /// key; a field of no place gives no row.
    #[test]
    fn the_row_is_of_the_request() {
        let digest = json!({"w0": "0x01", "w1": "0x02"});
        let m = json!({"relayer": RELAYER, "recipient": format!("0x{}", "33".repeat(32))});
        let mut r = json!({"subject": word(RELAYER), "op": {"entry": "mtxPoolWithdrawStepB",
            "args": {"b": {"nullifier": digest, "relayer": RELAYER}, "out": {"u": "0x", "openingTo": {"mlkemCt": "0x"}}}}});
        let of = |r: &Value, sealed| {
            let s = row("mtxPoolWithdrawStepB", &m, r, sealed, address(true, false))?;
            Ok::<Value, SdkError>(serde_json::from_str(&s).unwrap())
        };
        let want = json!({"asks": "relayer", "named": ["args.b.nullifier", "args.b.relayer"],
            "ciphertexts": ["args.out.openingTo.mlkemCt", "args.out.u"], "hidden": ["amount"], "address": ["own-device"]});
        assert_eq!(of(&r, true).unwrap(), want);
        let open = of(&r, false).unwrap();
        assert_eq!(open["hidden_while"], "holder-key-not-recovered");
        r["op"]["args"]["b"]["new"] = json!("7");
        assert_eq!(of(&r, true).unwrap_err().code(), "Internal");
        assert_eq!(address(true, true), ["own-device", "store"]);
        assert_eq!(address(false, true), ["store"]);
        assert_eq!(address(false, false), ["own-device"]);
    }

    /// The amounts are said hidden without a condition only where the token's requests carry the opening.
    #[test]
    fn an_exposed_key_is_said() {
        let none = json!({});
        let l = |sealed| line("mtxUnshield", &none, &none, sealed).unwrap();
        assert!(l(true).contains(SEALED) && !l(true).contains(EXPOSED));
        assert!(l(false).contains(EXPOSED) && !l(false).contains(SEALED));
    }
}
