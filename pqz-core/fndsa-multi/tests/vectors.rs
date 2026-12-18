// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 8 (CTR-PQZ-0054): the crate reads smartcontracts/vectors/fndsa-multi/vectors.json (or the file in
//! `FNDSA_MULTI_VECTORS_DIR`, for the generator's mutants). Each known answer's input is its fields and verifies; each
//! negative names its control and gives its named refusal; with the feature `prove`, the prover-side rows give
//! `prove`'s verdict, refusing the named index.
use std::collections::BTreeSet;
use std::path::PathBuf;

use fndsa_multi::{verify, Refusal, OP_VERIFY_512};
use serde_json::Value;

fn file() -> Value {
    let dir = std::env::var_os("FNDSA_MULTI_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors")
        });
    let path = dir.join("fndsa-multi/vectors.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn rows<'a>(v: &'a Value, section: &str) -> &'a [Value] {
    v[section]
        .as_array()
        .unwrap_or_else(|| panic!("no section {section}"))
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap().strip_prefix("0x").unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hexes(v: &Value) -> Vec<Vec<u8>> {
    v.as_array().unwrap().iter().map(hex).collect()
}

fn id(row: &Value) -> &str {
    row["id"].as_str().unwrap()
}

/// The refusal a row names (CTR-PQZ-0051's names).
fn named(row: &Value) -> Refusal {
    match row["refusal"].as_str().unwrap() {
        "BAD_OP" => Refusal::BadOp,
        "BAD_LENGTH" => Refusal::BadLength,
        "BAD_COUNT" => Refusal::BadCount,
        "BAD_KEY" => Refusal::BadKey {
            index: row["keyIndex"].as_u64().unwrap() as usize,
        },
        "BAD_FRAME" => Refusal::BadFrame,
        "PROOF_TOO_LONG" => Refusal::ProofTooLong,
        "REJECTED" => Refusal::Rejected,
        other => panic!("{}: unknown refusal {other}", id(row)),
    }
}

/// backends.sh (Task 9): the back-end the environment asks for is the one Aerie runs.
#[cfg(feature = "backend-override")]
#[test]
fn the_requested_back_end_runs() {
    let want = std::env::var("AERIE_SIMD_BACKEND").unwrap_or_else(|_| "auto".into());
    if want != "auto" {
        assert_eq!(aerie_simd::Backend::selected().name(), want);
    }
}

#[test]
fn known_answers_are_their_fields_and_verify() {
    let v = file();
    let mut ids = Vec::new();
    for row in rows(&v, "kat") {
        let count = row["count"].as_u64().unwrap() as usize;
        let (keys, message, proof) = (
            hexes(&row["keys"]),
            hex(&row["message"]),
            hex(&row["proof"]),
        );
        assert_eq!(
            (keys.len(), hexes(&row["signatures"]).len()),
            (count, count),
            "{}",
            id(row)
        );
        let mut input = vec![OP_VERIFY_512];
        input.extend_from_slice(&(count as u16).to_be_bytes());
        input.extend_from_slice(&message);
        keys.iter().for_each(|k| input.extend_from_slice(k));
        input.extend_from_slice(&proof);
        assert!(
            input == hex(&row["input"]),
            "{}: the input is not op ‖ count ‖ message ‖ keys ‖ proof",
            id(row)
        );
        assert_eq!(row["expect"], 1, "{}", id(row));
        assert_eq!(verify(&input), Ok(()), "{}", id(row));
        ids.push(id(row).to_owned());
    }
    assert_eq!(ids, ["kat-1", "kat-8", "kat-9", "kat-64", "kat-513"]);
}

/// The spec's negatives table, one row per change, each beside its control.
const NEGATIVES: [&str; 16] = [
    "neg-message-bit",
    "neg-salt-bit",
    "neg-key-replaced",
    "neg-records-swapped",
    "neg-count-less",
    "neg-key-coefficient-q",
    "neg-key-header-0a",
    "neg-magic-v1p",
    "neg-common-salt",
    "neg-degree-10",
    "neg-trailing-byte",
    "neg-body-cut",
    "neg-count-0",
    "neg-count-1025",
    "neg-unpatched-pin",
    "neg-unpatched-pin-our-magic",
];

#[test]
fn negatives_give_their_named_refusal() {
    let v = file();
    let controls: BTreeSet<&str> = rows(&v, "kat").iter().map(id).collect();
    let mut ids = BTreeSet::new();
    for row in rows(&v, "negative") {
        assert!(
            controls.contains(row["control"].as_str().unwrap()),
            "{}: no control",
            id(row)
        );
        assert_eq!(row["expect"], 0, "{}", id(row));
        assert_eq!(verify(&hex(&row["input"])), Err(named(row)), "{}", id(row));
        assert!(ids.insert(id(row)), "{}: twice", id(row));
    }
    assert_eq!(ids, NEGATIVES.into_iter().collect::<BTreeSet<_>>());
}

#[cfg(feature = "prove")]
#[test]
fn prover_side_rows_give_proves_verdict() {
    use fndsa_multi::{prove, ProveRefusal};
    let v = file();
    let mut ids = BTreeSet::new();
    for row in rows(&v, "prove") {
        let (keys, signatures, message) = (
            hexes(&row["keys"]),
            hexes(&row["signatures"]),
            hex(&row["message"]),
        );
        let keys: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        let signatures: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
        let got = prove(&message, &keys, &signatures).map(|_| ());
        match row.get("badIndex") {
            Some(index) => assert_eq!(
                got,
                Err(ProveRefusal::BadSignature {
                    index: index.as_u64().unwrap() as usize
                }),
                "{}",
                id(row)
            ),
            None => assert_eq!(got, Ok(()), "{}", id(row)),
        }
        ids.insert(id(row).to_owned());
    }
    let want = [
        "prove-control",
        "prove-fn-dsa-framing",
        "prove-minus-zero",
        "prove-coefficient-2048",
        "prove-nonzero-tail",
    ];
    assert_eq!(ids, want.into_iter().map(str::to_owned).collect());
}
