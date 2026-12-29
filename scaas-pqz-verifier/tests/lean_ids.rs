// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 3 (VS-0002): `requestId`, recomputed in both encodings, and the reader of `pqz/verify_request.json`. The digests over it
//! are the unit tests of `src/auth.rs`.

mod common;

use alloy::primitives::{Bytes, B256};
use common::*;
use scaas_pqz_verifier::lean::Request;
use serde_json::{json as j, Value};

/// A row of `verify_request.json`, refused unless its request gives the row's own id and bytes in JSON and in ABI.
fn read_row(row: &Value) -> Result<Request, String> {
    let r = json(&row["request"])?;
    let abi_bytes: Bytes = row["abi"]
        .as_str()
        .ok_or("abi")?
        .parse()
        .map_err(|_| "abi")?;
    let again = abi(&abi_bytes)?;
    if j!(r.id) != row["requestId"] || again.id != r.id || r.abi() != abi_bytes {
        return Err(format!("op {}: another requestId", row["op"]));
    }
    Ok(r)
}

fn payments() -> Vec<Value> {
    let f = vectors("pqz/verify_request.json");
    f["payments"].as_array().unwrap().clone()
}

#[test]
fn payment_request_rows_agree() {
    let rows = payments();
    assert_eq!(rows.len(), 3);
    for (row, op) in rows.iter().zip([1, 7, 16]) {
        assert_eq!(row["op"], op);
        read_row(row).unwrap();
        let mut other = row.clone();
        other["requestId"] = j!(B256::ZERO);
        assert!(read_row(&other).is_err(), "op {op}: another id");
        let mut other = row.clone();
        other["request"]["op"]["auditorCheck"] = 0.into();
        assert!(read_row(&other).is_err(), "op {op}: another request");
    }
}

#[test]
fn request_id_equal_in_json_and_abi() {
    for row in wire_rows() {
        let r = json(&request(row["name"].as_str().unwrap())).unwrap();
        assert_eq!(abi(&r.abi()).unwrap().id, r.id, "{}", row["name"]);
    }
}

#[test]
fn request_id_ignores_the_authentication_field() {
    for row in wire_rows() {
        let q = request(row["name"].as_str().unwrap());
        let mut x = q.clone();
        x[row["auth"].as_str().unwrap()] =
            j!({"keyData": "0x01", "signature": "0x02", "members": []});
        assert_eq!(
            json(&x).unwrap().id,
            json(&q).unwrap().id,
            "{}",
            row["name"]
        );
    }
}

fn moves(at: &str, v: Value) {
    let q = request("mtxConfidentialTransferSingle");
    let mut x = q.clone();
    let field = x.pointer_mut(at).unwrap();
    assert_ne!(*field, v);
    *field = v;
    let (a, b) = (json(&q).unwrap(), json(&x).unwrap());
    assert_ne!(a.id, b.id, "{at}");
    assert_ne!(a.id, abi(&b.abi()).unwrap().id, "{at} in ABI");
}

#[test]
fn request_id_moves_with_expires_at() {
    moves("/expiresAt", "1800000300".into());
}

#[test]
fn request_id_moves_with_verdict_valid_until() {
    moves("/verdictValidUntil", "1800000421".into());
}

#[test]
fn request_id_moves_with_pqz_verifier_epoch() {
    moves("/pqzVerifierEpoch", 77.into());
}

#[test]
fn request_id_moves_with_verifier() {
    moves("/verifier", j!(B256::repeat_byte(9)));
}

#[test]
fn request_id_moves_with_a_field_of_op() {
    moves("/op/args/shieldIn", "77".into());
}
