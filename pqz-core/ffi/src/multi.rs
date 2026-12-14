// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The fndsa512-multi precompile's verdict (spec CTR-PQZ-0051, 0052; plan 2026-12-13-fndsa-multi-l01 Task 11), feature
//! `fndsa-multi`: the crate `pqz-core/fndsa-multi`'s `verify` (no prover), behind the C ABI
//! [`crate::pqz_fndsa_multi`]. It reads no PQZ set constant: the four sets' libraries carry the same code. UNAUDITED.

#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

pub use fndsa_multi::{Refusal, MAX_INPUT, OP_VERIFY_512};

/// Test hook: the next calls panic inside the caught region (status 3).
#[cfg(feature = "test-hooks")]
pub static TEST_PANIC: AtomicBool = AtomicBool::new(false);
/// Test hook: the next calls are a node fault (status 4).
#[cfg(feature = "test-hooks")]
pub static TEST_FAULT: AtomicBool = AtomicBool::new(false);

/// The verdict on one input within [`MAX_INPUT`]: `Ok(())` is `…01`, a refusal `…00`, [`Refusal::Fault`] a fault of
/// this node.
pub fn verify(input: &[u8]) -> Result<(), Refusal> {
    #[cfg(feature = "test-hooks")]
    {
        assert!(!TEST_PANIC.load(Relaxed), "fndsa-multi test hook: panic");
        if TEST_FAULT.load(Relaxed) {
            return Err(Refusal::Fault);
        }
    }
    fndsa_multi::verify(input)
}
