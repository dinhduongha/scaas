// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 11, first commit (ZAP-0076 "Wire forms", ZAP-0055's payer refusal): a payment request and a
//! resend as named fields of fixed length, refused by length before any decode (`Argument`); the payer's checks (family
//! 1, `a_k < r`, `kemPk` against `kemPkHash`, the request's chain word and token those of the pool paid). Every row of
//! `delivery.json`'s `sealing.requests` / `sealing.resends` (Task 6, clientkeys) with its outcome, and its control's
//! seed-derived request. UNAUDITED.
use scaas_ua::facade::zether_pool::wire::{request_check, resend_check};
use serde_json::Value;

fn sealing() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/delivery.json"
    );
    let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    v["sealing"].clone()
}

fn w<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// The fields decoded on this thread (feature `vectors`), else nothing to count.
fn decodes() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::zether_pool::wire::vectors_decodes();
    #[cfg(not(feature = "vectors"))]
    0
}

fn outcome<T>(r: scaas_ua::wallet::Result<T>) -> (String, Option<T>) {
    match r {
        Ok(t) => ("accept".into(), Some(t)),
        Err(e) => (e.code().into(), None),
    }
}

#[test]
fn request_rows() {
    let rows = sealing()["requests"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 30);
    for r in &rows {
        let name = r["name"].as_str().unwrap();
        let before = decodes();
        let (got, req) = outcome(request_check(
            &r["fields"],
            &w(&r["paying"]["chainUid"]),
            &w(&r["paying"]["token"]),
        ));
        assert_eq!(got, r["outcome"].as_str().unwrap(), "{name}");
        if name.ends_with("/short") || name.ends_with("/long") {
            assert_eq!(
                decodes(),
                before,
                "{name}: a field decoded before its length"
            );
        }
        if let Some(q) = req {
            assert_eq!(
                q.kem_version().to_string(),
                r["kemVersion"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(u64::from(q.k()), r["k"].as_u64().unwrap(), "{name}");
            assert_eq!(hx(&q.a_k()), r["aK"].as_str().unwrap(), "{name}");
        }
    }
}

#[test]
fn resend_rows() {
    let rows = sealing()["resends"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 14);
    for r in &rows {
        let name = r["name"].as_str().unwrap();
        let before = decodes();
        let (got, s) = outcome(resend_check(&r["fields"]));
        assert_eq!(got, r["outcome"].as_str().unwrap(), "{name}");
        if name.ends_with("/short") || name.ends_with("/long") {
            assert_eq!(
                decodes(),
                before,
                "{name}: a field decoded before its length"
            );
        }
        if let Some(s) = s {
            assert_eq!(
                s.leaf_index().to_string(),
                r["leafIndex"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                s.kem_version().to_string(),
                r["kemVersion"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}

/// A field missing or one more: `Argument` (every named field, no other); the genuine row is the control.
#[test]
fn request_fields_exact() {
    let s = sealing();
    let r = &s["requests"][0];
    let (c, t) = (w(&r["paying"]["chainUid"]), w(&r["paying"]["token"]));
    assert!(request_check(&r["fields"], &c, &t).is_ok());
    let mut more = r["fields"].clone();
    more["extra"] = "0x00".into();
    assert_eq!(request_check(&more, &c, &t).unwrap_err().code(), "Argument");
    let mut less = r["fields"].clone();
    less.as_object_mut().unwrap().remove("k");
    assert_eq!(request_check(&less, &c, &t).unwrap_err().code(), "Argument");
    // Codex P3-10: hex digits only, as every reader (`u8::from_str_radix` took "+1" as 1)
    let mut signed = r["fields"].clone();
    signed["family"] = "0x+1".into();
    let e = request_check(&signed, &c, &t).err().map(|e| e.code());
    assert_eq!(e, Some("Argument"), "a sign");
}

/// Task 6's control: the request issued from `derivations.json`'s seed (family 1, version 1, `k` = 1) passes the
/// payer's checks for its own pool.
#[test]
fn control_request_accepted() {
    let s = sealing();
    let q = &s["control"]["request"];
    let req = request_check(q, &w(&q["chainUid"]), &w(&q["token"])).unwrap();
    assert_eq!(req.kem_version(), 1);
    assert_eq!(req.k(), 1);
}
