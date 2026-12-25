// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! VWF-0008: the SDK tests' verifier double takes and answers only what `verdict_wire.json` holds. The SDK's own request builder
//! and answer reader over the file: `src/confidential/verdict_wire_tests.rs`; the network client: `clients/scaas-rpc/tests/verdict_wire.rs`.
//! UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[path = "common/fake_verifier.rs"]
mod fake_verifier;

use fake_verifier::{refusal, rows, same_form};
use serde_json::json;

#[test]
fn section_counts_asserted() {
    for (s, n) in [
        ("requests", 18),
        ("requestRefusals", 9),
        ("answers", 3),
        ("errorBodies", 34),
    ] {
        assert_eq!(rows(s).len(), n, "{s}");
    }
}

/// Each refusal row beside the accepted request it differs from: the double refuses with the row's code and status, by the row
/// itself and, for the same form with other values, by the form.
#[test]
fn fake_verifier_refuses_a_refusal_rows_body_with_its_code() {
    let all = rows("requests");
    for r in &all {
        assert_eq!(
            refusal(r["route"].as_str().unwrap(), &r["body"]),
            None,
            "{}",
            r["name"]
        );
    }
    for r in rows("requestRefusals") {
        let (name, route) = (&r["name"], r["route"].as_str().unwrap());
        let twin = all.iter().find(|q| q["name"] == r["of"]).unwrap();
        assert_eq!(
            refusal(route, &twin["body"]),
            None,
            "{name}: its accepted twin"
        );
        let (status, b) = refusal(route, &r["body"]).unwrap_or_else(|| panic!("{name} accepted"));
        assert_eq!(
            (json!(status), &b["error"]),
            (r["status"].clone(), &r["error"]),
            "{name}"
        );
        assert!(
            !same_form(&r["body"], &twin["body"]) || r["error"] == "UNKNOWN_ENTRY",
            "{name}"
        );
        let mut other = r["body"].clone();
        other["token"] = format!("0x{}", "ab".repeat(20)).into();
        assert!(
            refusal(route, &other).is_some(),
            "{name} with another token accepted"
        );
    }
}

/// The double takes an address, a word and a `bytes16` at their width alone, as the service decodes them; a `bytes` at any.
#[test]
fn fake_verifier_refuses_another_width() {
    let r = rows("requests").remove(0);
    let route = r["route"].as_str().unwrap();
    let with = |path: &str, v: &str| {
        let mut b = r["body"].clone();
        *b.pointer_mut(path).unwrap() = json!(v);
        refusal(route, &b)
    };
    let word = format!("0x{}", "01".repeat(32));
    assert_eq!(with("/op/args/fromUA", &word), None);
    assert_eq!(with("/statement", "0x0102"), None);
    for (path, v) in [
        ("/token", "0x01"),
        ("/token", &word),
        ("/op/args/fromUA", "0x01"),
        ("/op/args/salt", "0x01"),
    ] {
        let (_, b) = with(path, v).unwrap_or_else(|| panic!("{path} {v} accepted"));
        assert_eq!(b["error"], "BAD_REQUEST");
    }
}

/// No test of the SDK or of `scaas-rpc` writes a verifier's answer by hand (VWF-0008).
#[test]
fn no_hand_written_answer_in_tests() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let literal = concat!("\"pqzVerdictSig", "\":");
    let (mut dirs, mut read) = (vec![here.join("tests"), here.join("../scaas-rpc/tests")], 0);
    while let Some(d) = dirs.pop() {
        for f in std::fs::read_dir(d).unwrap().map(|f| f.unwrap().path()) {
            if f.is_dir() {
                dirs.push(f);
            } else if f.extension().is_some_and(|x| x == "rs") {
                read += 1;
                let s = std::fs::read_to_string(&f).unwrap();
                assert!(
                    !s.contains(literal),
                    "{}: an answer written by hand",
                    f.display()
                );
            }
        }
    }
    assert!(read > 40, "{read} files read");
}
