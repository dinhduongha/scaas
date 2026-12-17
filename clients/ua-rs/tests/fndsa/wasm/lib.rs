// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! CLI-UAL-0066: tests/fndsa/rows.rs (every FN-DSA row, `pq::verify_raw`) and tests/fndsa/sign.rs (the wallet's Falcon keys and
//! fixed-randomness signatures, their digest against PQClean's) in wasm32, where ua-rs runs falcon-rs. The vector files are
//! compiled in; and the key pairs of tests/fndsa/sign.rs `keys_digest` (1,000 seeds per degree, Fable audit FR-5) against
//! PQClean's digest. `run` returns `ok …` or `FAIL …`; run.cjs prints it and exits non-zero on `FAIL`. `timing` is
//! tests/fndsa/timing.rs in wasm32 (a measurement, not a gate; timing.cjs). UNAUDITED.
#[path = "../rows.rs"]
mod rows;
#[path = "../sign.rs"]
mod sign;
#[allow(dead_code)] // verify
#[path = "../../../src/falcon/soft.rs"]
mod soft;
#[path = "../timing.rs"]
mod timing;
// zether-pool L3 Task 24 (ZAP-0076): the pool's derivation and delivery readers, their row functions called by `pool`.
#[allow(dead_code, unused_imports)]
#[path = "../../zether_pool_delivery.rs"]
mod pool_delivery;
#[allow(dead_code, unused_imports)]
#[path = "../../zether_pool_derive.rs"]
mod pool_derive;

use scaas_ua::pq;
use serde_json::Value;
use wasm_bindgen::prelude::wasm_bindgen;

fn load(name: &str) -> Value {
    macro_rules! file {
        ($f:literal) => {
            include_str!(concat!("../../../../../smartcontracts/vectors/ua/", $f))
        };
    }
    let text = match name {
        "pq_kat.json" => file!("pq_kat.json"),
        "pq_external.json" => file!("pq_external.json"),
        "pq_signatures.json" => file!("pq_signatures.json"),
        "rs_signatures.json" => file!("rs_signatures.json"),
        "sign.json" => file!("sign.json"),
        "keys.json" => file!("keys.json"),
        other => panic!("{other}"),
    };
    serde_json::from_str(text).unwrap()
}

#[wasm_bindgen]
pub fn run() -> String {
    const { assert!(scaas_ua::build::FALCON) };
    let rows = rows::rows(load);
    let (mut acc, mut rej, mut differs) = (0, 0, 0);
    for r in &rows {
        if r.valid {
            acc += 1
        } else {
            rej += 1
        }
        differs += (pq::verify_raw(r.kind, &r.pk, &r.m, &r.sig) != r.valid) as usize;
    }
    let (n, digest) = sign::wallet_digest(load, |_, _, _, _, _, _, _| {});
    let (keys, keys_digest) = sign::keys_digest(|_, _, _, _| {});
    let ok = (acc, rej) == rows::COUNTS
        && differs == 0
        && n == sign::CASES
        && digest == sign::DIGEST
        && keys == 2 * sign::SEEDS as usize
        && keys_digest == sign::KEYS_DIGEST;
    format!(
        "{} {} rows: {acc} accept, {rej} refuse, {differs} differ; {n} wallet cases, digest {digest}; {keys} key pairs, digest {keys_digest}",
        if ok { "ok" } else { "FAIL" },
        rows.len()
    )
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance)]
    fn now() -> f64;
}

/// tests/fndsa/timing.rs under the engine (Node's `performance.now`, in ns); a measurement, not a gate.
#[wasm_bindgen]
pub fn timing(scale: usize) -> String {
    timing::run(&|| now() * 1e6, scale)
}

/// The vector files the pool readers' `load` takes in wasm32, compiled in.
pub(crate) fn vector(name: &str) -> &'static str {
    macro_rules! file {
        ($f:literal) => {
            include_str!(concat!("../../../../../smartcontracts/vectors/", $f))
        };
    }
    match name {
        "ua/keys.json" => file!("ua/keys.json"),
        "zether-pool/derivations.json" => file!("zether-pool/derivations.json"),
        "zether-pool/delivery.json" => file!("zether-pool/delivery.json"),
        other => panic!("{other}"),
    }
}

/// zether-pool L3 Task 24 (ZAP-0076's wasm32 sentence): tests/zether_pool_derive.rs's and tests/zether_pool_delivery.rs's
/// row readers in wasm32 (each asserts its rows and their count; a failed assertion traps, pool.cjs prints `FAIL`).
#[wasm_bindgen]
pub fn pool() -> String {
    pool_derive::address_rows();
    pool_derive::derivation_rows();
    pool_derive::derivation_words_are_canonical();
    pool_delivery::control_opened_by_its_seed();
    pool_delivery::rows::sealed_rows();
    pool_delivery::rows::opening_rows();
    pool_delivery::rows::control_sealed_byte_for_byte();
    pool_delivery::rows::box_key_and_aad_known_answers();
    pool_delivery::rows::record_key_and_aad_known_answers();
    "ok pool: 3 derivation readers, 6 delivery readers".into()
}
