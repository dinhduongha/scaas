//! Zether client library (R34): R33 conf keys, lifted ElGamal + BSGS, Sigma + Bulletproofs
//! prover and a native verifier mirror, over bn254 and BLS12-381 G1.
//!
//! UNAUDITED.

// (statement, proof, witness) tuples are the API shape; a type alias per curve adds nothing.
#![allow(clippy::type_complexity)]

/// ARCH-POS-0013 (ua-rs-sign T15c2, Codex C3; spec no-decryption-oracle §4.7): a helper that decrypts or opens a ciphertext,
/// entry or memo the caller hands over is `pub` only under feature `hazmat`, `pub(crate)` otherwise (the crate's own code,
/// the dispatcher behind [`api::HAZMAT`] and the vector generator keep it), so no in-process caller bypasses the gate.
/// The payment-reference envelope (`tax_build::open_envelope`, `reopen_envelope`, and their readers in `tax_state`) is outside
/// the rule: an IND-CCA KEM and an AEAD whose every failure is the one answer `None`, so opening a chosen envelope tells its
/// caller nothing about any plaintext but its own (PTX-0011).
macro_rules! hazmat_pub {
    ($(#[$m:meta])* fn $($t:tt)*) => {
        #[cfg(feature = "hazmat")]
        $(#[$m])*
        pub fn $($t)*
        #[cfg(not(feature = "hazmat"))]
        #[allow(dead_code)]
        $(#[$m])*
        pub(crate) fn $($t)*
    };
}

pub mod abi;
pub mod api;
pub mod aud2;
#[cfg(feature = "test-hooks")]
pub mod aud2_fixtures;
pub mod aud2_state;
pub mod aud2_tax;
pub mod bulletproofs;
pub mod curve;
pub mod elgamal;
pub mod envelope;
pub mod keys;
pub mod nonce;
pub mod pool;
pub mod schnorr;
pub mod state;
pub mod tax;
pub mod tax_build;
#[cfg(feature = "test-hooks")]
pub mod tax_fixtures;
pub mod tax_pool;
pub mod tax_proof;
pub mod tax_state;
pub mod transcript;
pub mod typed;
pub mod vectors;
#[cfg(target_arch = "wasm32")]
pub mod wasm;
pub mod zether;

/// Fable F-3 / cx D-12 (ZP-CZT-4): `parts` concatenated into one buffer allocated at its final size before the first byte
/// is copied, wiped on drop: a secret never sits in a block that grows (a grown `Vec` frees its old block unwiped).
pub(crate) fn secret_cat(parts: &[&[u8]]) -> zeroize::Zeroizing<Vec<u8>> {
    let mut v = zeroize::Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
    parts.iter().for_each(|p| v.extend_from_slice(p));
    v
}

/// The fault of this device that `e` says, an error text of [`api`] or [`state`]; `None`: a refusal of the call's own values. A
/// caller that takes a refusal for an answer about a record must not take this one so.
pub fn device_fault(e: &str) -> Option<ZError> {
    [ZError::Rng, ZError::Memory(elgamal::NO_MEMORY)]
        .into_iter()
        .find(|x| x.to_string() == e)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZError {
    #[error("bad point: {0}")]
    BadPoint(&'static str),
    #[error("bad scalar (not canonical, zero, or wrong length)")]
    BadScalar,
    #[error("bad seed: {0}")]
    BadSeed(&'static str),
    #[error("plaintext outside [0, 2^bound_bits]: negative, or larger than this device's BSGS bound (use zether-read-balance)")]
    DecryptBound,
    #[error("bsgs: {0}")]
    Bsgs(&'static str),
    /// The device has not the memory a table needs now: a fault of the device, never of the words read with it.
    #[error("bsgs: {0}")]
    Memory(&'static str),
    #[error("the OS random number generator failed")]
    Rng,
    #[error("witness out of range")]
    OutOfRange,
    #[error("malformed proof: {0}")]
    BadProof(&'static str),
    #[error("bad statement: {0}")]
    BadStatement(&'static str),
    /// A builder's named refusal (PTX-0012), the message the name alone: `TAX_BELOW_FLOOR`, `EQUAL_KEYS`, …
    #[error("{0}")]
    Tax(&'static str),
    /// The caller's generator list is not the one the proof needs: a fault of the call, never a verdict on a statement or a
    /// proof (a wallet that classifies a refused proof must not read it as one).
    #[error("the caller's generators: {0}")]
    Generators(&'static str),
    #[error("verification failed: {0}")]
    Verify(&'static str),
    #[error("{what}, M = {m}: about {gas} gas (zether.md §19, measured; under Amsterdam the transfer's regular gas, state gas on top) is over the chain's per-transaction gas cap {cap} (EIP-7825) less the prover's {margin} margin; send at most {max_m} recipients in this form, or at M = {m} a cheaper form: {alternatives} (`bundle` needs a BUNDLE token, leaving the auditor out an OPTIONAL one)")]
    GasCap {
        what: String,
        m: usize,
        gas: u64,
        cap: u64,
        margin: u64,
        max_m: usize,
        alternatives: String,
    },
}
