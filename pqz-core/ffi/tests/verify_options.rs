// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Spike C's verify options in the shared `verify_circuit` (owner 2026-12-07: each opened point by one power, the own
//! rows over their nonzero entries, the column's factor `s` applied once), on the generic PQZH path (ops 1-7): every
//! honest proof of every form and op 7 shape, and every negative of each, verified with pqzh-ligero's cross-check on
//! (each opened column's point and linear-test value computed again as before the options, asserted equal field for
//! field), the honest proofs' verdicts also without it; then each honest proof against a combination edited after the linear sum (an own entry + 1, an own zero
//! entry set to 1, `beta[0]` + 1, `ones[0]` + 1): refused, with and without the options alike. UNAUDITED.
#![cfg(feature = "pqzh")]

mod common;

use std::sync::atomic::Ordering::Relaxed;

use pqz_ffi::pqzh::PARAMS;
use pqz_ffi::{decode, stmt::SET};
use pqzh_ligero::ligero::{hooks, verify_unwinding};

#[test]
fn verify_options_are_the_reference() {
    let hs: Vec<_> = common::prove_all()
        .into_iter()
        .filter(|h| !h.pqzl())
        .collect();
    assert!(!hs.is_empty(), "no PQZH proof at {SET}");
    // the verdicts alone first (the production path, no cross-check), then everything again with it
    for h in &hs {
        assert!(
            verify_unwinding(h.op(), &h.stmt, &h.proof, &PARAMS).unwrap(),
            "{}: the honest proof",
            h.name()
        );
    }
    hooks::CROSS.store(true, Relaxed);
    let (mut neg, mut edited) = (0, 0);
    for h in &hs {
        assert!(
            verify_unwinding(h.op(), &h.stmt, &h.proof, &PARAMS).unwrap(),
            "{}: the honest proof",
            h.name()
        );
        for (name, inp, why) in common::negatives(h) {
            if why.is_some() {
                continue; // refused by the decoder: no verify
            }
            let Ok(i) = decode(&inp) else { continue };
            assert!(
                !verify_unwinding(i.op, i.stmt_bytes, i.proof, &PARAMS).unwrap(),
                "{} {name}: a negative verified",
                h.name()
            );
            neg += 1;
        }
        for e in 1..=4 {
            hooks::EDIT.store(e, Relaxed);
            let ok = verify_unwinding(h.op(), &h.stmt, &h.proof, &PARAMS).unwrap();
            hooks::EDIT.store(0, Relaxed);
            assert!(!ok, "{}: edit {e} verified", h.name());
            edited += 1;
        }
    }
    eprintln!(
        "verify_options {SET}: {} honest, {neg} negatives, {edited} edited combinations, the options and the reference alike",
        hs.len()
    );
}
