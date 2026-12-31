// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verifier double of the SDK's and `scaas-rpc`'s tests (VWF-0008): it takes and answers only what
//! `smartcontracts/vectors/pqz/verdict_wire.json`, the verifier service's own output, holds. A test varies values, never a shape.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use serde_json::{json, Value};

const FILE: &str = include_str!("../../../../smartcontracts/vectors/pqz/verdict_wire.json");
pub const VERDICT: &str = "/v1/pqz-verdict";

/// The file's rows of `section`.
pub fn rows(section: &str) -> Vec<Value> {
    let f: Value = serde_json::from_str(FILE).unwrap();
    f[section].as_array().unwrap().clone()
}

/// The routes VS-0020 specifies and the service does not serve yet (VWF-0012).
pub fn lean() -> Value {
    let f: Value = serde_json::from_str(FILE).unwrap();
    f["lean"].clone()
}

/// The request row `name`'s body.
pub fn request(name: &str) -> Value {
    let r = rows("requests").into_iter().find(|r| r["name"] == name);
    r.expect(name)["body"].clone()
}

/// The same keys at every level and each value of the same JSON type and form (`0x` hex or digits), an array's elements as the
/// row's first: VWF-0006's comparison with the values a test varies left open. A `0x` value of 16, 20 or 32 bytes is a `bytes16`, an
/// address or a word, which the service decodes at that width alone; the one `bytes` field of the file with such a length is a debit's
/// `vFrom`. A decimal is the canonical one, the only one the service takes.
pub fn same_form(a: &Value, row: &Value) -> bool {
    match (a, row) {
        (Value::Object(a), Value::Object(r)) => {
            a.len() == r.len()
                && r.iter().all(|(k, r)| {
                    let bytes = json!("0x");
                    let r = if k == "vFrom" { &bytes } else { r };
                    a.get(k).is_some_and(|a| same_form(a, r))
                })
        }
        (Value::Array(a), Value::Array(r)) => {
            r.first().is_none_or(|r| a.iter().all(|a| same_form(a, r)))
        }
        (Value::String(a), Value::String(r)) => match r.strip_prefix("0x") {
            Some(r) => a.strip_prefix("0x").is_some_and(|h| {
                let fixed = matches!(r.len(), 32 | 40 | 64);
                h.bytes().all(|b| b.is_ascii_hexdigit()) && (!fixed || h.len() == r.len())
            }),
            None if decimal(r) => decimal(a),
            None => a == r,
        },
        (Value::Number(a), Value::Number(r)) => a.is_u64() == r.is_u64(),
        (a, r) => a == r,
    }
}

fn decimal(s: &str) -> bool {
    s == "0" || !s.starts_with('0') && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `code`'s error body and status, `detail` a test's own text.
pub fn error(code: &str) -> (u16, Value) {
    let rows = rows("errorBodies");
    let r = rows.iter().find(|r| r["error"] == code).expect(code);
    assert_eq!(r["keys"], json!(["detail", "error"]));
    let status = r["status"].as_u64().unwrap() as u16;
    (status, json!({"error": code, "detail": "why"}))
}

/// [`error`] of the lean route, whose body has the code under both names: a client takes no other for a refusal.
pub fn lean_error(code: &str) -> (u16, Value) {
    let rows = lean()["errorBodies"].as_array().unwrap().clone();
    let r = rows.iter().find(|r| r["error"] == code).expect(code);
    assert_eq!(r["keys"], json!(["error", "code", "detail"]));
    let status = r["status"].as_u64().unwrap() as u16;
    (
        status,
        json!({"error": code, "code": code, "detail": "why"}),
    )
}

/// What the service refuses `body` with on `route`; `None`: it is a request row's form. A refusal row's body gets that row's
/// code, an entry no row names `UNKNOWN_ENTRY`, any other form `BAD_REQUEST`.
pub fn refusal(route: &str, body: &Value) -> Option<(u16, Value)> {
    let on = |r: &&Value| r["route"] == route;
    if let Some(r) = rows("requestRefusals")
        .iter()
        .filter(on)
        .find(|r| r["body"] == *body)
    {
        let (status, b) = error(r["error"].as_str().unwrap());
        assert_eq!(r["status"], status);
        return Some((status, b));
    }
    of_a_row(rows("requests").iter().filter(on), body).map(error)
}

/// [`refusal`] of the lean route, whose rows are the file's `lean` part; a store's reader skips the same bodies without a word (VS-0032).
pub fn lean_refusal(body: &Value) -> Option<(u16, Value)> {
    of_a_row(lean()["requests"].as_array().unwrap().iter(), body).map(lean_error)
}

fn of_a_row<'a>(all: impl Iterator<Item = &'a Value>, body: &Value) -> Option<&'static str> {
    let of: Vec<_> = all
        .filter(|r| r["body"]["op"]["entry"] == body["op"]["entry"])
        .collect();
    if of.is_empty() {
        return Some("UNKNOWN_ENTRY");
    }
    (!of.iter().any(|r| same_form(body, &r["body"]))).then_some("BAD_REQUEST")
}

/// An answer row's text with the verdict `m`'s values and the signature; `m` holds every field of the row and no other.
pub fn answer(m: &Value, key_data: &str, signature: &str) -> Value {
    let mut a: Value = serde_json::from_str(rows("answers")[0]["text"].as_str().unwrap()).unwrap();
    let v = a["pqzVerdict"].as_object_mut().unwrap();
    assert_eq!(v.len(), m.as_object().unwrap().len(), "{m}");
    for (k, old) in v.iter_mut() {
        let new = match (&*old, m[k].as_u64()) {
            (Value::String(_), Some(n)) => format!("{n:#x}").into(),
            _ => m[k].clone(),
        };
        assert!(same_form(&new, old), "{k}: {new}, the row has {old}");
        *old = new;
    }
    for (k, x) in [("keyData", key_data), ("signature", signature)] {
        a["pqzVerdictSig"][k] = x.into();
    }
    a
}
