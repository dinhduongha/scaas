// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the tests of the lean routes share: clientkeys' requests of all 17 entries as the base of every case.
#![allow(dead_code)] // each test file takes its part

use scaas_pqz_verifier::lean::{read, Encoding, Request, SIG_MAX_LEAST};
use serde_json::Value;

pub const SIG_MAX: usize = SIG_MAX_LEAST;

pub fn vectors(file: &str) -> Value {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/vectors/");
    serde_json::from_slice(&std::fs::read(format!("{dir}{file}")).unwrap()).unwrap()
}

/// `verifyWire` of `typed-signer.json` (the same bytes at every set but for the lengths of a key, which nothing here reads).
pub fn wire_rows() -> Vec<Value> {
    let f = vectors("pqz-pool/n2304-kmax4096/typed-signer.json");
    f["verifyWire"].as_array().unwrap().clone()
}

/// The request of the row `name`. The rows' filler puts more than VS-0005's 8 B where an `msig`'s version tag stands
/// (the ids and bytes of the rows as written: `request_ids_of_verify_wire_rows`): cut here, so the service reads them.
pub fn request(name: &str) -> Value {
    fn cut(tag: &mut Value) {
        let t = tag.as_str().unwrap();
        *tag = t[..t.len().min(18)].into();
    }
    let mut rows = wire_rows().into_iter();
    let row = rows.find(|r| r["name"] == name).unwrap();
    let mut q = row["request"].clone();
    let auth = &mut q[row["auth"].as_str().unwrap()];
    let slots = auth["members"].as_array_mut().unwrap();
    let inner = |s: &Value| !s["members"].as_array().unwrap().is_empty();
    slots
        .iter_mut()
        .filter(|s| inner(s))
        .for_each(|s| cut(&mut s["sig"]));
    if !slots.is_empty() {
        cut(&mut auth["signature"]);
    }
    q
}

pub fn json(v: &Value) -> Result<Request, &'static str> {
    text(&v.to_string())
}

pub fn text(s: &str) -> Result<Request, &'static str> {
    read(s.as_bytes(), Encoding::Json, SIG_MAX).map_err(|e| e.error)
}

pub fn abi(b: &[u8]) -> Result<Request, &'static str> {
    read(b, Encoding::Abi, SIG_MAX).map_err(|e| e.error)
}
