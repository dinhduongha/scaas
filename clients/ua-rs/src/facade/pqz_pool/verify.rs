// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool verifier inside the facade (pqz-pool L3 Task 19, P-7; PQP-0112, PQP-0051, CLI-UAL-0027): used before a secret is, never
//! exposed. The set's pool self-test runs before the process's first verification, and no verdict is taken before it passed:
//! `pqz-ffi` never prepares itself on a first call. A verifier that could not run is this process's fault (`InternalFault`),
//! never a refusal of the proof (`Argument`). UNAUDITED.
use crate::wallet::{Error, Result};
use pqz_ffi::stmt::PQZL_SPLIT_ID;
use std::sync::OnceLock;

/// `Ok` for a proof of `stmt` under relation `op`; `Argument` for any other; `InternalFault` when no verdict was reached.
pub(super) fn verified(op: u8, stmt: &[u8], proof: &[u8]) -> Result<()> {
    self_test()?;
    #[cfg(feature = "vectors")]
    fault(PqzPoolVerifierFault::Verify)?;
    match pqz_ffi::pool::verify(op, stmt, proof) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::Argument),
        Err(pqz_ffi::NodeFault) => Err(Error::InternalFault),
    }
}

/// [`verified`] for a disclosure's statement (ops 4, 5): the precompile's answer, and an opening token's split id, which only an
/// `OFFCHAIN` token has (`pqz-offchain`'s rule). The pool's self-test is not its: `pqzl` has no circuit to make.
pub(super) fn disclosed(op: u8, stmt: &[u8], proof: &[u8]) -> Result<()> {
    #[cfg(feature = "vectors")]
    fault(PqzPoolVerifierFault::Verify)?;
    let input = pqz_ffi::stmt::input(op, stmt, proof);
    let split = stmt.get(32..64) == Some(&PQZL_SPLIT_ID[..]);
    let run = || match pqz_ffi::decode(&input) {
        Err(_) => Ok(false),
        Ok(_) if split => pqz_ffi::pqzl::verify_fast(op, stmt, proof),
        Ok(_) => pqz_ffi::verify_input(&input),
    };
    match std::panic::catch_unwind(run) {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) | Err(_) => Err(Error::Argument),
        Ok(Err(pqz_ffi::NodeFault)) => Err(Error::InternalFault),
    }
}

/// PQP-0051's self-test, once per process when it passes: the circuits made, then per matrix its compiled proof accepted and the
/// same proof under a changed statement refused.
fn self_test() -> Result<()> {
    static PASSED: OnceLock<()> = OnceLock::new();
    #[cfg(feature = "vectors")]
    {
        fault(PqzPoolVerifierFault::NotReady)?;
        fault(PqzPoolVerifierFault::SelfTest)?;
    }
    if PASSED.get().is_some() {
        return Ok(());
    }
    pqz_ffi::pool::init().map_err(|_| Error::InternalFault)?;
    match pqz_ffi::selftest::pool_report() {
        Ok(Some(r)) if r.results == [true, false, true, false] => {
            PASSED.get_or_init(|| ());
            Ok(())
        }
        _ => Err(Error::InternalFault),
    }
}

/// Test-only (feature `vectors`): what this thread's pool verifier fails at.
#[cfg(feature = "vectors")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolVerifierFault {
    /// the circuits are not there
    NotReady,
    /// the self-test's results are not the pinned ones
    SelfTest,
    /// the verification itself could not run
    Verify,
}
#[cfg(feature = "vectors")]
std::thread_local! {
    static FAULT: std::cell::Cell<Option<PqzPoolVerifierFault>> = const { std::cell::Cell::new(None) };
}
/// Test-only (feature `vectors`): the fault this thread's next pool verifications meet; `None` ends it.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_verifier(f: Option<PqzPoolVerifierFault>) {
    FAULT.with(|x| x.set(f));
}
#[cfg(feature = "vectors")]
fn fault(at: PqzPoolVerifierFault) -> Result<()> {
    if FAULT.with(|x| x.get()) == Some(at) {
        return Err(Error::InternalFault);
    }
    Ok(())
}
