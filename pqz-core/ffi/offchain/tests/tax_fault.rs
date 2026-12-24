// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 16 through the off-chain entry under a fault of this process: `Err(NodeFault)` for both tax ids, never `Ok(false)`
//! (CTR-PQZ-0010, PTX-0021). A process of its own: the hook disturbs every other PQZL call. UNAUDITED.
use pqz_ffi::stmt::{input, tax::OP_TRANSFER_TAX as OP};
use pqz_ffi::{fixture::tax_case, pqzl::TEST_FAIL_WORKER, prove, NodeFault};
use pqz_offchain::verify_offchain;
use std::sync::atomic::Ordering::Relaxed;

#[test]
fn a_fault_is_no_verdict_on_a_taxed_payment() {
    for split in [false, true] {
        let c = tax_case((split, false, false)).expect("a case");
        let p = prove(OP, &c.stmt, &c.wit, &[7; 32]).expect("prove op 16");
        let x = input(OP, &c.stmt, &p);
        assert_eq!(verify_offchain(&x), Ok(true), "S = {split}: the control");
        TEST_FAIL_WORKER.store(true, Relaxed);
        let r = verify_offchain(&x);
        TEST_FAIL_WORKER.store(false, Relaxed);
        assert_eq!(r, Err(NodeFault), "S = {split}: never a verdict");
        assert_eq!(verify_offchain(&x), Ok(true), "S = {split}: again");
    }
}
