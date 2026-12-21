// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `OP_SELFTEST` of the fndsa512-multi export (spec CTR-PQZ-0052; plan 2026-12-13-fndsa-multi-l01 Task 12): exactly
//! the byte `0x02` answers `keccak256("scaas/fndsa-multi/selftest/v1" ‖ u8(valid) ‖ u8(invalid))` over the
//! compiled-in N = 1 vector (kat-1) and the same vector with the last message bit flipped, computed once per process;
//! every other input `…00`; either verdict flipped changes the digest; a forced failure is a node fault that is not
//! kept; after the self-test the N = 8 known answer verifies in the same process (the cold control is
//! tests/fndsa_multi.rs's `every_row_gives_its_word`, a process without the self-test). Mutants `FNDSA_MULTI_TASK=t12`.
//! UNAUDITED.

mod fndsa_common;

use std::fs;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Mutex;

use fndsa_common::{field, unhex, vectors};
use pqz_ffi::multi::{selftest_digest, OP_SELFTEST, SELFTEST_VERIFIES, TEST_FAULT};
use pqz_ffi::{pqz_fndsa_multi, PQZ_FFI_NODE_FAULT, PQZ_FFI_OK};
use sha3::{Digest, Keccak256};

/// the fault hook is process-wide: the tests that call the export run one at a time
static HOOKS: Mutex<()> = Mutex::new(());

fn call(input: &[u8]) -> (i32, [u8; 32]) {
    let mut out = [0xEE; 32];
    // SAFETY: `input` and `out` are valid for their lengths
    let s = unsafe { pqz_fndsa_multi(input.as_ptr(), input.len(), out.as_mut_ptr(), out.len()) };
    (s, out)
}

fn preimage(valid: u8, invalid: u8) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"scaas/fndsa-multi/selftest/v1");
    h.update([valid, invalid]);
    h.finalize().into()
}

/// one test, in order: the process's first self-test call is the forced failure (not kept), then the digest, once
#[test]
fn selftest_digest_once_per_process_and_the_n8_answer_after_it() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(OP_SELFTEST, 2);
    TEST_FAULT.store(true, Relaxed);
    let f = call(&[OP_SELFTEST]);
    TEST_FAULT.store(false, Relaxed);
    assert_eq!(
        f,
        (PQZ_FFI_NODE_FAULT, [0xEE; 32]),
        "a forced failure is a node fault"
    );
    let want = preimage(1, 0);
    let before = SELFTEST_VERIFIES.load(Relaxed);
    assert_eq!(
        call(&[OP_SELFTEST]),
        (PQZ_FFI_OK, want),
        "the spec's preimage, not the failure kept"
    );
    let runs = SELFTEST_VERIFIES.load(Relaxed);
    assert_eq!(
        runs - before,
        2,
        "the valid and the invalid vector, each verified once"
    );
    assert_eq!(call(&[OP_SELFTEST]), (PQZ_FFI_OK, want));
    assert_eq!(
        SELFTEST_VERIFIES.load(Relaxed),
        runs,
        "computed once per process"
    );
    // after the self-test (N = 1), the N = 8 known answer verifies in this process
    let text = fs::read_to_string(vectors().join("fndsa-multi/vectors.json")).unwrap();
    let kat8 = text
        .lines()
        .find(|l| l.starts_with("{\"id\":\"kat-8\""))
        .unwrap();
    let mut valid = [0; 32];
    valid[31] = 1;
    assert_eq!(call(&unhex(field(kat8, "input"))), (PQZ_FFI_OK, valid));
}

#[test]
fn either_verdict_flipped_changes_the_digest() {
    assert_eq!(selftest_digest(true, false), preimage(1, 0));
    for (v, i) in [(false, false), (true, true), (false, true)] {
        assert_ne!(
            selftest_digest(v, i),
            selftest_digest(true, false),
            "{v} {i}"
        );
        assert_eq!(selftest_digest(v, i), preimage(u8::from(v), u8::from(i)));
    }
}

#[test]
fn every_other_input_is_the_zero_word() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for inp in [&[2, 0][..], &[2, 2], &[0, 2], &[3], &[]] {
        assert_eq!(call(inp), (PQZ_FFI_OK, [0; 32]), "{inp:?}");
    }
}
