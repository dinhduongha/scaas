// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 2 (VS-0005): a body's byte limit and nesting before anything is parsed, and the `UASig`'s maxima.

mod common;

use alloy::sol_types::SolValue;
use common::*;
use scaas_pqz_verifier::lean::{body_limit, read, read_row, row_limit, sig_payload, Encoding};
use serde_json::{json as j, Value};

const NOTE_IN: &str = "mtxPoolDepositComplete/msig";
const SIZE: Option<&str> = Some("BODY_TOO_LARGE");

fn x(b: &str, n: usize) -> Value {
    format!("0x{}", b.repeat(n)).into()
}

/// The request with an `msig`'s `requestSig` of 16 × 16 leaves of `leaf` bytes, `key` bytes of `keyData`.
fn largest(key: usize, leaf: usize) -> Value {
    let inner: Vec<Value> = (0..16)
        .map(|i| j!({"index": i, "sig": x("5a", leaf)}))
        .collect();
    let members: Vec<Value> = (0..16)
        .map(|i| j!({"index": i, "members": inner, "sig": x("01", 8)}))
        .collect();
    let mut q = request(NOTE_IN);
    q["requestSig"] = j!({"keyData": x("4b", key), "signature": x("01", 8), "members": members});
    q
}

#[test]
fn json_depth_5_accepted_6_refused_before_materialising() {
    let q = request(NOTE_IN);
    let t = q.to_string();
    assert!(
        text(&t).is_ok(),
        "an msig of msigs: 5 below the request object"
    );
    // an inner slot with a field of one more level; the text's end cut off, so a parser would say BAD_REQUEST
    let slot = r#""index":"#;
    let deep = t.replacen("0x", "0y", 0).replacen(
        &format!(r#"[{{{slot}"#),
        &format!(r#"[{{"members":[{{"members":[{{"x":[1],{slot}"#),
        1,
    );
    let deep = &deep[..deep.len() - 1];
    assert_eq!(text(deep).err(), Some("JSON_TOO_DEEP"));
    let row = |q: &str| {
        let v: Value = serde_json::from_str(&t).unwrap();
        format!(
            r#"{{"v":1,"verifier":{},"expiresAt":{},"request":{q}}}"#,
            v["verifier"], v["expiresAt"]
        )
    };
    let read = |s: &str| read_row(s.as_bytes(), Encoding::Json, SIG_MAX).is_some();
    assert!(read(&row(&t)), "a row: 6");
    let mut seven = q.clone();
    seven["requestSig"]["members"][1]["members"][0]["members"] = j!([]);
    assert!(!read(&row(&seven.to_string())), "a row: 7");
}

/// A body of many small values is refused by their number, before a tree many times its size is built of it.
#[test]
fn too_many_values_refused_before_materialising() {
    let of = |n: usize| {
        let mut t = largest(256, 100).to_string();
        t.truncate(t.len() - 1);
        let own = t.bytes().filter(|b| *b == b',').count();
        // unknown fields and no end: whatever parses it says something else
        t + &",\"x\":0".repeat(n - own)
    };
    let detail = |t: &str| {
        read(t.as_bytes(), Encoding::Json, SIG_MAX)
            .unwrap_err()
            .detail
    };
    assert!(!detail(&of(4_096)).contains("values"));
    assert_eq!(detail(&of(4_097)), "over 4096 values");
    // a comma in a string separates nothing
    let text = format!("{{\"v\":\"{}\"", ",".repeat(5_000));
    assert!(!detail(&text).contains("values"));
}

/// The largest requests there are pass every bound, in both encodings and in a store's row: a payment of eight legs and both taxed
/// payments, by an `msig` of 16 members of 16, the statement, the proof and each signature of the most bytes.
#[test]
fn largest_requests_are_within_every_bound() {
    use pqz_ffi::stmt;
    let auth = largest(256, SIG_MAX)["requestSig"].take();
    let form = &vectors("pqz-pool/n2304-kmax4096/typed-signer.json")["verifyStoreRows"][0];
    let mut form = form["row"]["signedForm"].clone();
    form["auth"] = auth.clone();
    for (entry, field) in [
        ("mtxConfidentialTransfer", "pqzAuth"),
        ("mtxConfidentialPayWithTax", "pqzAuth"),
        ("mtxPoolPayWithTax", "requestSig"),
    ] {
        let mut q = request(entry);
        if entry == "mtxConfidentialTransfer" {
            let args = &mut q["op"]["args"];
            let (leg, u) = (args["legs"][0].take(), args["u"][0].take());
            args["legs"] = vec![leg; 8].into();
            args["u"] = vec![u; 8].into();
        }
        q["statement"] = x("5a", stmt::multi_len(8, true));
        q["proof"] = x("5a", stmt::MAX_PROOF_PQZL.max(stmt::MAX_PROOF_PQZH));
        q[field] = auth.clone();
        let r = json(&q).expect(entry);
        assert_eq!(abi(&r.abi()).expect(entry).id, r.id);
        let mut row =
            j!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q});
        // only a debit has a signed form
        if field == "pqzAuth" {
            row["signedForm"] = form.clone();
        }
        let row = row.to_string();
        let commas = row.bytes().filter(|b| *b == b',').count();
        assert!((600..2_000).contains(&commas), "{entry}: {commas}");
        let read = read_row(row.as_bytes(), Encoding::Json, SIG_MAX);
        assert_eq!(read.expect(entry).id, r.id);
    }
}

#[test]
fn body_one_byte_over_limit_refused_before_parsing() {
    let t = request(NOTE_IN).to_string();
    let limit = body_limit(Encoding::Json, SIG_MAX);
    let pad = |n: usize| t.clone() + &" ".repeat(n - t.len());
    assert!(text(&pad(limit)).is_ok());
    assert_eq!(text(&pad(limit + 1)).err(), SIZE);
    // no JSON, no ABI: the size is what refuses it
    assert_eq!(text(&"x".repeat(limit + 1)).err(), SIZE);
    assert_eq!(text(&"x".repeat(limit)).err(), Some("BAD_REQUEST"));
    let limit = body_limit(Encoding::Abi, SIG_MAX);
    assert_eq!(abi(&vec![1; limit + 1]).err(), SIZE);
    assert_eq!(abi(&vec![1; limit]).err(), Some("BAD_REQUEST"));
}

/// VS-0005's formula, from this build's largest statement and proof.
#[test]
fn limits_are_vs_0005s() {
    use pqz_ffi::stmt;
    // eight payees, both auditors (SAU-0073)
    let second = stmt::aud2::AUD2_FORMS.iter().map(|f| f.stmt).max().unwrap();
    assert!(second > stmt::multi_len(8, true));
    let s = second;
    let p = stmt::MAX_PROOF_PQZL.max(stmt::MAX_PROOF_PQZH);
    assert!(p >= stmt::aud2::MAX_PROOF_AUD2);
    let g = sig_payload(SIG_MAX);
    let a = 2 * s + p + g + 4_096;
    assert_eq!(body_limit(Encoding::Abi, SIG_MAX), a);
    assert_eq!(body_limit(Encoding::Json, SIG_MAX), 2 * a + 8_192);
    assert_eq!(row_limit(Encoding::Abi, SIG_MAX), a + 1_024 + 256 + g);
    let j = 2 * a + 8_192 + 1_024 + 2 * (256 + g);
    assert_eq!(row_limit(Encoding::Json, SIG_MAX), j);
}

#[test]
fn row_with_small_request_and_oversized_outer_body_refused() {
    let q = request(NOTE_IN);
    let row = j!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q})
        .to_string();
    let limit = row_limit(Encoding::Json, SIG_MAX);
    let pad = |n: usize| row.clone() + &" ".repeat(n - row.len());
    let read = |s: String| read_row(s.as_bytes(), Encoding::Json, SIG_MAX).is_some();
    assert!(read(pad(limit)));
    assert!(!read(pad(limit + 1)));
}

#[test]
fn largest_uasig_accepted_one_byte_over_refused() {
    let good = json(&largest(256, SIG_MAX)).unwrap();
    assert!(abi(&good.abi()).is_ok(), "in ABI");
    let refused = |what: &str, change: &dyn Fn(&mut Value)| {
        let mut q = largest(256, 100);
        assert!(json(&q).is_ok());
        change(&mut q["requestSig"]);
        assert_eq!(json(&q).err(), Some("BAD_REQUEST"), "{what}");
    };
    refused("a leaf", &|s| {
        s["members"][15]["members"][15]["sig"] = x("5a", SIG_MAX + 1)
    });
    refused("keyData", &|s| s["keyData"] = x("4b", 257));
    refused("a version tag", &|s| s["signature"] = x("01", 9));
    refused("a member's version tag", &|s| {
        s["members"][3]["sig"] = x("01", 9)
    });
    refused("17 members", &|s| {
        let m = s["members"][0].clone();
        s["members"].as_array_mut().unwrap().push(m);
    });
    refused("17 inner slots", &|s| {
        let m = s["members"][0]["members"][0].clone();
        s["members"][0]["members"].as_array_mut().unwrap().push(m);
    });
    // a leaf where a member stands is bounded as a leaf
    let mut q = request(NOTE_IN);
    q["requestSig"] = j!({"keyData": "0x", "signature": x("5a", SIG_MAX), "members": []});
    assert!(json(&q).is_ok());
    q["requestSig"]["signature"] = x("5a", SIG_MAX + 1);
    assert_eq!(json(&q).err(), Some("BAD_REQUEST"));
}

/// R25: `sig_max` that is no multiple of a word.
#[test]
fn g_pinned_at_sig_max_7857() {
    const MAX: usize = 7_857;
    let at = |leaf: usize| {
        read(
            largest(256, leaf).to_string().as_bytes(),
            Encoding::Json,
            MAX,
        )
    };
    let r = at(MAX).unwrap();
    assert_eq!(sig_payload(MAX), 4_064 + 256 * (128 + 7_872));
    // a standalone encoding adds its 32 B offset
    assert_eq!(r.auth.abi_encode().len(), 32 + sig_payload(MAX));
    assert!(read(&r.abi(), Encoding::Abi, MAX).is_ok());
    assert_eq!(at(MAX + 1).unwrap_err().error, "BAD_REQUEST");
}

/// A public withdraw signed by a `bls12381-minsig` recipient.
#[test]
fn bls_recipient_key_data_256_accepted() {
    let mut q = request("mtxPoolWithdraw");
    q["requestSig"] = j!({"keyData": x("4b", 256), "signature": x("5a", 48), "members": []});
    assert!(json(&q).is_ok());
    q["requestSig"]["keyData"] = x("4b", 257);
    assert_eq!(json(&q).err(), Some("BAD_REQUEST"));
}
