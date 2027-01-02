// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! VWF-0006, VWF-0007: the SDK's verdict request and its answer reader against `smartcontracts/vectors/pqz/verdict_wire.json`,
//! which the verifier service writes from its own code. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::pqz_debit::requested;
use super::super::pqz_pool::ask::Commitment;
use super::*;
use serde_json::Map;

const FILE: &str = include_str!("../../../../smartcontracts/vectors/pqz/verdict_wire.json");
/// The entries `pqz_debit` builds a verdict request for.
const BUILT: [&str; 7] = [
    "mtxConfidentialPayWithTax",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
];

fn rows(section: &str) -> Vec<Value> {
    let f: Value = serde_json::from_str(FILE).unwrap();
    f[section].as_array().unwrap().clone()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn built(r: &Value) -> bool {
    let named = r["values"]["entry"].as_str();
    named.is_some_and(|e| BUILT.contains(&e))
        && r["name"] != "mtxConfidentialTransferSingle/binding-absent"
}

/// The SDK's body from a row's typed values, every number in them a decimal string, through the code `prepare` and `submit` use.
fn sdk_body(v: &Value) -> Value {
    let named = [
        "amount",
        "recipient",
        "unwrap",
        "auditorUA",
        "auditorKeyVersion",
        "auditorCheck",
    ];
    let rest: Map<_, _> = named
        .iter()
        .filter_map(|k| Some((k.to_string(), v.get(*k)?.clone())))
        .collect();
    let args = v["args"].as_object().unwrap().clone();
    let binding = unhex(&s(&v["binding"])).unwrap().try_into().unwrap();
    let r = requested(
        Commitment::Send,
        ("local", &s(&v["token"])),
        (&s(&v["entry"]), &binding, args, rest),
        (&unhex(&s(&v["statement"])).unwrap(), &s(&v["proof"])),
        &[0; 32],
        &mut vec![],
    );
    let r: PqzVerdictRequest = serde_json::from_value(r.unwrap()).unwrap();
    let n = |k: &str| s(&v[k]).parse::<u64>().unwrap();
    body(
        &addr20(&s(&v["token"])).unwrap(),
        n("chainId"),
        &r,
        n("pqzVerifierEpoch"),
    )
}

#[test]
fn sdk_request_equals_a_request_row() {
    let rows: Vec<_> = rows("requests").into_iter().filter(built).collect();
    assert_eq!(rows.len(), 14, "seven entries, direct and signed");
    for r in rows {
        assert!(r["body"]["op"]["args"]["p"].is_u64(), "core L0 G-3");
        assert_eq!(sdk_body(&r["values"]), r["body"], "{}", r["name"]);
    }
}

/// A row the SDK does not build is named here, never passed over (VWF-0006): the disclosure has no
/// verdict request in the SDK, it always states `binding`, and the probe is the issuer's.
#[test]
fn entries_not_built_are_named() {
    let names: Vec<_> = rows("requests")
        .iter()
        .filter(|r| !built(r))
        .map(|r| s(&r["name"]))
        .collect();
    assert_eq!(
        names,
        [
            "verifyTransferAmount/direct",
            "mtxConfidentialTransferSingle/binding-absent",
            "probe",
            "probe/proposal"
        ]
    );
}

#[test]
fn answer_rows_read_to_their_values() {
    let rows = rows("answers");
    // the last two say whether the proof is kept (VS-0081), which nothing here reads
    assert_eq!(rows.len(), 5);
    for r in rows {
        let text: Value = serde_json::from_str(&s(&r["text"])).unwrap();
        assert!(
            s(&text["pqzVerdict"]["chainId"]).starts_with("0x"),
            "core L0 G-3"
        );
        let (a, v) = (Answer::of(&text).unwrap(), &r["values"]);
        let n = |k: &str| s(&v[k]).parse::<u64>().unwrap();
        let want = Answer {
            token: s(&v["token"]),
            chain_id: n("chainId"),
            psid: s(&v["proofSystemId"]),
            statement_hash: s(&v["statementHash"]),
            proof_hash: s(&v["proofHash"]),
            epoch: n("pqzVerifierEpoch"),
            valid_until: n("validUntil"),
            key_data: unhex(&s(&v["keyData"])).unwrap(),
            signature: unhex(&s(&v["signature"])).unwrap(),
        };
        assert_eq!((a, &v["members"]), (want, &json!([])), "{}", r["name"]);
    }
}
