// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The fndsa512-multi precompile's word (spec CTR-PQZ-0051, 0052; plan 2026-12-13-fndsa-multi-l01 Tasks 11, 12),
//! feature `fndsa-multi`: `OP_VERIFY_512` through the crate `pqz-core/fndsa-multi`'s `verify` (no prover), and
//! `OP_SELFTEST`, behind the C ABI [`crate::pqz_fndsa_multi`]. It reads no PQZ set constant: the four sets' libraries
//! carry the same code. UNAUDITED.

#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::OnceLock;

use fndsa_multi::PREFIX_BYTES;
pub use fndsa_multi::{Refusal, MAX_INPUT, OP_VERIFY_512};
use sha3::{Digest, Keccak256};

use crate::{Word, INVALID, VALID};

/// `op` of the self-test: the input is exactly this one byte (CTR-PQZ-0052).
pub const OP_SELFTEST: u8 = 2;
/// The self-test's N = 1 vector: kat-1 of smartcontracts/vectors/fndsa-multi/vectors.json (build.rs, read in place).
static SELFTEST_INPUT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fndsa_multi_selftest.bin"));

/// Test hook: the next calls panic inside the caught region (status 3).
#[cfg(feature = "test-hooks")]
pub static TEST_PANIC: AtomicBool = AtomicBool::new(false);
/// Test hook: the next calls are a node fault (status 4); a self-test computed under it fails and is not kept.
#[cfg(feature = "test-hooks")]
pub static TEST_FAULT: AtomicBool = AtomicBool::new(false);
/// Test hook: the self-test's verifications so far in this process.
#[cfg(feature = "test-hooks")]
pub static SELFTEST_VERIFIES: AtomicUsize = AtomicUsize::new(0);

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

/// The word of one input within [`MAX_INPUT`]: the self-test's digest for exactly `[OP_SELFTEST]`, otherwise `…01` or
/// `…00`; `Err` only for a fault of this node.
pub fn word(input: &[u8]) -> Result<Word, Refusal> {
    if input == [OP_SELFTEST] {
        return selftest();
    }
    match verify(input) {
        Ok(()) => Ok(VALID),
        Err(Refusal::Fault) => Err(Refusal::Fault),
        Err(_) => Ok(INVALID),
    }
}

/// `keccak256("scaas/fndsa-multi/selftest/v1" ‖ u8(valid) ‖ u8(invalid))`.
pub fn selftest_digest(valid: bool, invalid: bool) -> Word {
    let mut h = Keccak256::new();
    h.update(b"scaas/fndsa-multi/selftest/v1");
    h.update([u8::from(valid), u8::from(invalid)]);
    h.finalize().into()
}

static CACHE: OnceLock<Word> = OnceLock::new();

/// whether `input` verifies; a fault is not a verdict
fn verdict(input: &[u8]) -> Result<bool, Refusal> {
    #[cfg(feature = "test-hooks")]
    SELFTEST_VERIFIES.fetch_add(1, Relaxed);
    match verify(input) {
        Ok(()) => Ok(true),
        Err(Refusal::Fault) => Err(Refusal::Fault),
        Err(_) => Ok(false),
    }
}

/// The `OP_SELFTEST` digest over the compiled-in vector and the same vector with the last message bit flipped,
/// computed at the first call in the process and kept. A computation that fails (a fault or a panic: its inputs are
/// fixed, never the caller's) is a node fault, not kept, retried at the next call.
pub fn selftest() -> Result<Word, Refusal> {
    if let Some(w) = CACHE.get() {
        return Ok(*w);
    }
    let run = || -> Result<Word, Refusal> {
        let valid = verdict(SELFTEST_INPUT)?;
        let mut flipped = SELFTEST_INPUT.to_vec();
        flipped[PREFIX_BYTES - 1] ^= 1;
        let invalid = verdict(&flipped)?;
        Ok(selftest_digest(valid, invalid))
    };
    let w = std::panic::catch_unwind(run).unwrap_or(Err(Refusal::Fault))?;
    Ok(*CACHE.get_or_init(|| w))
}
