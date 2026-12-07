// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The prove-cost harness's cases (src/bench.rs; ZAP-0034, ZAP-0035): proofs by the product entries from fresh randomness
//! (review E-5), verified there and again from their bytes under a key made separately, as the native check of a
//! wasm32 proof does. UNAUDITED.
#![cfg(feature = "test-hooks")]

use zether_pool::bench::{self, Case};

#[test]
fn fresh_proofs_verify_from_bytes() {
    for id in [17u8, 18] {
        let mut c = Case::new(id).unwrap();
        c.prove().unwrap();
        let a = c.verify().unwrap();
        c.prove().unwrap();
        let b = c.verify().unwrap();
        assert_ne!(
            a.proof, b.proof,
            "circuit {id}: two proofs from one blinding"
        );
        let (_, vk) = bench::keys(id).unwrap();
        bench::check_bytes(&vk, &a).unwrap();
        bench::check_bytes(&vk, &b).unwrap();
        // one evaluation bit changed, and one public input
        let mut bad = a.clone();
        bad.proof[13 * 128 + 31] ^= 1;
        assert!(
            bench::check_bytes(&vk, &bad).is_err(),
            "circuit {id}: evaluation"
        );
        let mut bad = a.clone();
        bad.public[31] ^= 1;
        assert!(
            bench::check_bytes(&vk, &bad).is_err(),
            "circuit {id}: public input"
        );
    }
}

#[test]
fn another_circuits_key_refuses() {
    let mut c = Case::new(17).unwrap();
    c.prove().unwrap();
    let m = c.verify().unwrap();
    let (_, vk16) = bench::keys(16).unwrap();
    assert!(bench::check_bytes(&vk16, &m).is_err());
}

#[test]
fn unbuilt_circuit_refused() {
    assert!(Case::new(19).is_err());
}
