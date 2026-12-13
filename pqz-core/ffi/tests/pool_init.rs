// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool circuit cache (owner 2026-12-07): the precompile verifies no pool input before the cached circuits are built (the node's
//! start, op 15): a node fault, never a verdict at the cost of a first build; after op 15 the same input is valid. A
//! process of its own (the cached circuits are per process). UNAUDITED.
#![cfg(feature = "pqzh")]

mod pool_common;

use std::sync::atomic::Ordering;

use pool_common::{field, num, stmt_rows_of, stored_proof_of, unhex};
use pqz_ffi::{precompile, Error, VALID};
use pqz_stmt::pool::HAS_POOL;
use pqz_stmt::SET;

#[test]
fn pool_input_before_init_is_a_node_fault() {
    if !HAS_POOL {
        return;
    }
    pqz_ffi::pool::NO_INIT_ON_FIRST_USE.store(true, Ordering::Relaxed);
    let r = stmt_rows_of(SET)
        .into_iter()
        .find(|r| r.contains("\"proofFile\":"))
        .expect("a stored positive");
    let (st, pf) = (unhex(field(&r, "stmt")), stored_proof_of(SET, &r).unwrap());
    let mut inp = vec![num(&r, "op") as u8];
    inp.extend((st.len() as u32).to_be_bytes());
    inp.extend(&st);
    inp.extend(&pf);
    assert!(!pqz_ffi::pool::ready(), "the control: nothing built yet");
    assert_eq!(
        precompile(&inp),
        Err(Error::NodeFault),
        "a pool input before op 15"
    );
    assert!(
        precompile(&[15, 0, 0, 0, 0]).is_ok(),
        "op 15 builds the cached circuits"
    );
    assert!(pqz_ffi::pool::ready());
    assert_eq!(precompile(&inp), Ok(VALID), "the same input after op 15");
}
