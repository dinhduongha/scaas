// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Falcon verify export (fndsa-precompile spec FP-3; the Merkle hash plan's Task 7b): the verdict of the Falcon
//! precompile (FP-2) for `fndsa512` and `fndsa1024`, beside the PQZ precompile entry and not an op of it (the spec's §6
//! item 4). The input is FP-2's raw `pk ‖ sig ‖ msg`, split at the fixed lengths (897 + 666 / 1,793 + 1,280 bytes, `msg`
//! every byte after, the empty message included).
//!
//! In order: an unknown degree argument is the fault status (a caller's bug, never a word; controller call 8); a frame
//! shorter than `PK + SIG`, `pk[0] ≠ logn` or `sig[0] ≠ 0x30 + logn` is verdict 0 with no library call; then falcon-rs
//! `round3`'s padded-signature verify `falcon_verify` (vendor/falcon-rs-0.3.1, the signer ua-rs's code), its return
//! mapped explicitly: `0` ⇒ verdict 1; `FALCON_ERR_FORMAT`, `FALCON_ERR_BADSIG` ⇒ verdict 0; `FALCON_ERR_SIZE`,
//! `FALCON_ERR_BADARG`, `FALCON_ERR_INTERNAL`, `FALCON_ERR_RANDOM` and any other value ⇒ the fault status (ua-rs's
//! `soft.rs`, which folds every non-zero code into `false`, is not the model). A panic is caught and is the fault
//! status. Integer-only and deterministic: the verify path of falcon-rs (`falcon.rs` `falcon_verify` /
//! `falcon_verify_finish`, `codec.rs` `modq_decode` / `comp_decode`, `common.rs` `hash_to_point_vartime` / `is_short`,
//! `vrfy.rs` `to_ntt_monty` / `verify_raw`, `shake.rs`) uses no floating point. Reads no state, writes nothing but its
//! status. UNAUDITED.
//!
//! Feature `test-hooks` only: [`hooks`], a per-thread count of library calls and a forced return code or panic in
//! place of the library (the counter pattern of `refusal_hashes_nothing`); a build without it has neither.
use std::panic::{catch_unwind, AssertUnwindSafe};

use falcon::round3::falcon as r3;

/// The C ABI statuses (controller call 8): verdict 0 (the word 0), verdict 1 (the word 1), and the fault (a fault of
/// this node or the caller, never a word); any other value is illegal
pub const PQZ_FNDSA_VERDICT_0: i32 = 0;
pub const PQZ_FNDSA_VERDICT_1: i32 = 1;
pub const PQZ_FNDSA_FAULT: i32 = 2;

/// (public key, padded signature) lengths of degree `2^logn`: FP-2's two parameter sets, `None` for any other
pub fn lengths(logn: u32) -> Option<(usize, usize)> {
    match logn {
        9 => Some((897, 666)),
        10 => Some((1793, 1280)),
        _ => None,
    }
}

/// falcon-rs's return code as a status: success and the two refusal codes are verdicts, every other code a fault
pub fn status_of(code: i32) -> i32 {
    match code {
        0 => PQZ_FNDSA_VERDICT_1,
        r3::FALCON_ERR_FORMAT | r3::FALCON_ERR_BADSIG => PQZ_FNDSA_VERDICT_0,
        _ => PQZ_FNDSA_FAULT,
    }
}

/// The status of `input` at degree `2^logn` (`logn` 9 or 10). Never panics outward: any unwind is the fault status.
pub fn verify(logn: u32, input: &[u8]) -> i32 {
    catch_unwind(AssertUnwindSafe(|| checked(logn, input))).unwrap_or(PQZ_FNDSA_FAULT)
}

fn checked(logn: u32, input: &[u8]) -> i32 {
    let Some((pkl, sigl)) = lengths(logn) else {
        return PQZ_FNDSA_FAULT;
    };
    if input.len() < pkl + sigl {
        return PQZ_FNDSA_VERDICT_0;
    }
    let (pk, rest) = input.split_at(pkl);
    let (sig, msg) = rest.split_at(sigl);
    if u32::from(pk[0]) != logn || u32::from(sig[0]) != 0x30 + logn {
        return PQZ_FNDSA_VERDICT_0;
    }
    status_of(library(logn, pk, sig, msg))
}

fn library(logn: u32, pk: &[u8], sig: &[u8], msg: &[u8]) -> i32 {
    #[cfg(feature = "test-hooks")]
    if let Some(code) = hooks::enter() {
        return code;
    }
    let mut tmp = vec![0u8; r3::falcon_tmpsize_verify(logn)];
    r3::falcon_verify(sig, r3::FALCON_SIG_PADDED, pk, msg, &mut tmp)
}

/// Feature `test-hooks` only: the library-call count and the forced return of this thread
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use std::cell::Cell;

    /// what the library call does instead of verifying
    #[derive(Clone, Copy, Debug)]
    pub enum Force {
        Code(i32),
        Panic,
    }

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
        static FORCE: Cell<Option<Force>> = const { Cell::new(None) };
    }

    /// this thread's library calls since the last reset
    pub fn calls() -> usize {
        CALLS.with(Cell::get)
    }

    pub fn reset() {
        CALLS.with(|c| c.set(0));
        FORCE.with(|f| f.set(None));
    }

    pub fn force(f: Option<Force>) {
        FORCE.with(|c| c.set(f));
    }

    /// counts the call; the forced code, a panic, or `None` (verify)
    pub(super) fn enter() -> Option<i32> {
        CALLS.with(|c| c.set(c.get() + 1));
        match FORCE.with(Cell::get) {
            None => None,
            Some(Force::Code(c)) => Some(c),
            Some(Force::Panic) => panic!("fndsa test hook: forced panic"),
        }
    }
}
