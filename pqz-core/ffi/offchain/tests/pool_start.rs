// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `verify_offchain`'s start-up contract (the pool circuit cache, owner 2026-12-07; the default mode preload): a pool input
//! before the start-up call `pool_selftest_digest` is a node fault from both paths, never a verdict; after it the same
//! input is valid. A process of its own (the cached circuits are per process). UNAUDITED.
// a test-hooks build makes the circuits on first use (pqz-ffi's `init_on_first_use`): no start-up contract to test
#![cfg(not(feature = "test-hooks"))]
use pqz_ffi::stmt as st;
use pqz_ffi::stmt::pool::HAS_POOL;
use pqz_ffi::{precompile, Error, NodeFault, VALID};
use pqz_offchain::{pool_selftest_digest, verify_offchain};
use serde_json::Value;

fn json(file: &str) -> Value {
    let p = format!(
        "{}/../../../smartcontracts/vectors/pqz-pool/{}/{file}",
        env!("CARGO_MANIFEST_DIR"),
        st::SET
    );
    let t = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    serde_json::from_str(&t).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn pool_input_before_start_up_is_a_node_fault() {
    if !HAS_POOL {
        return;
    }
    let rows = json("stmts.json");
    let r = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["proofFile"].is_string())
        .expect("a stored positive");
    let pf = unhex(&json(r["proofFile"].as_str().unwrap())["proof"]);
    let x = st::input(r["op"].as_u64().unwrap() as u8, &unhex(&r["stmt"]), &pf);
    assert_eq!(verify_offchain(&x), Err(NodeFault), "before the start-up");
    assert_eq!(precompile(&x), Err(Error::NodeFault), "before the start-up");
    pool_selftest_digest().expect("the start-up");
    assert_eq!(verify_offchain(&x), Ok(true), "the same input after it");
    assert_eq!(precompile(&x), Ok(VALID), "the same input after it");
}
