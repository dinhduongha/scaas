// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The anonymity pool's one dispatch (pqz-pool L0 Task 16; PQP-52, review X-4): [`verify`] is the single pool verify
//! that the precompile's `verify_input` and `pqz-offchain`'s `verify_offchain` both call (L1 Tasks 22, 23), so the two
//! paths cannot diverge. The relation is the statement's opTag and the matrix its pool id, never its length;
//! `pqzh_ligero::pool::rel::try_verify` owns the one decode (`pqz_stmt::pool::decode_pool`) and checks
//! `1 <= len(proof) <= max_proof_len(relation, set, matrix)` before any circuit is built (the bound from the variant's
//! row count, recorded by its first build), then runs Q2's verifier over the one circuit built from the decoded
//! statement and the transcript of its bytes. Any
//! refusal is `Ok(false)`; a verifier buffer not reserved is `Err(NodeFault)`, never `false`. A panic inside unwinds to
//! the caller's catch (`precompile`, `verify_offchain`). Feature `prove`: Q1's prover, its randomness drawn from the OS
//! here (controller call 2026-12-06). A set without PQZH (`n2816-kmax65536`) has no pool: every verify is `Ok(false)`.
//! UNAUDITED.

use pqz_stmt::Word;

use crate::NodeFault;

/// one row of the pool's length table (PQP-51's schedule key): `(op, poolId, stmtLen)`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRow {
    pub op: u8,
    pub id: Word,
    pub stmt_len: usize,
}

/// this set's length table, `pqz_stmt::pool::rows()` (both pool ids, sorted; empty without a pool)
pub fn rows() -> Vec<PoolRow> {
    pqz_stmt::pool::rows()
        .into_iter()
        .map(|(op, id, stmt_len)| PoolRow { op, id, stmt_len })
        .collect()
}

#[cfg(feature = "pqzh")]
pub use pqzh_ligero::pool::rel::Wit;

/// The pool verify: `Ok(true)` only for a canonical pool statement of op `op` (8-12, 14) whose proof Q2's verifier
/// accepts within the relation's `max_proof_len`. The statement's `π` is not checked against its `chainUid` and `token`
/// (PQP-5's `pool_dom`): a caller that does not take `π` from the pool itself checks it (L0 review Fable C-3).
#[cfg(feature = "pqzh")]
pub fn verify(op: u8, stmt: &[u8], proof: &[u8]) -> Result<bool, NodeFault> {
    pqzh_ligero::pool::rel::try_verify(op, stmt, proof, &crate::pqzh::PARAMS).map_err(|_| NodeFault)
}

/// No pool in this build (a set without PQZH): every pool input is invalid
#[cfg(not(feature = "pqzh"))]
pub fn verify(_op: u8, _stmt: &[u8], _proof: &[u8]) -> Result<bool, NodeFault> {
    Ok(false)
}

/// `max_proof_len` of the relation named by `(op, opTag)` over the matrix of the pool id `psid` (Q4); `None` for a
/// pair that names no pool relation or an id that is not one of this set's pool ids
pub fn max_proof_len(op: u8, op_tag: &Word, psid: &Word) -> Option<usize> {
    bound(op, op_tag, psid)
}

#[cfg(feature = "pqzh")]
fn bound(op: u8, op_tag: &Word, psid: &Word) -> Option<usize> {
    let (n, f) = pqz_stmt::pool::from_op_tag(op, op_tag)?;
    let m = pqzh_ligero::pool::rel::matrix(psid)?;
    Some(pqzh_ligero::pool::max_proof_len(n, f, m))
}

#[cfg(not(feature = "pqzh"))]
fn bound(_op: u8, _op_tag: &Word, _psid: &Word) -> Option<usize> {
    None
}

/// Q1 (PQP-52): a proof of the pool statement `stmt` (op `op`) with the witness `wit`; the 32 bytes of randomness are
/// drawn from the OS here and hedged with the statement and the witness as PQZH's (CTR-PQZ-19); the caller passes none.
/// ARCH-POS-13: a proof whose success depends on a decryption goes to the key holder only. Panics are caught on native
/// builds (as [`crate::prove`]). Native targets only: a wasm32 build draws no OS randomness (the wallet module's loader
/// refuses imports; L0 review group 15, Fable V-2).
#[cfg(all(feature = "prove", feature = "pqzh", not(target_arch = "wasm32")))]
pub fn prove(op: u8, stmt: &[u8], wit: &Wit) -> Result<Vec<u8>, crate::ProveError> {
    let mut rnd = [0u8; 32];
    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh("OS randomness"))?;
    prove_rnd(op, stmt, wit, rnd)
}

/// Q3 (feature `test-hooks`, never in a production build): [`prove`] with the caller's `rnd` (deterministic)
#[cfg(all(feature = "prove", feature = "pqzh", feature = "test-hooks"))]
pub fn prove_seeded(
    op: u8,
    stmt: &[u8],
    wit: &Wit,
    rnd: [u8; 32],
) -> Result<Vec<u8>, crate::ProveError> {
    prove_rnd(op, stmt, wit, rnd)
}

#[cfg(all(
    feature = "prove",
    feature = "pqzh",
    any(not(target_arch = "wasm32"), feature = "test-hooks")
))]
fn prove_rnd(op: u8, stmt: &[u8], wit: &Wit, rnd: [u8; 32]) -> Result<Vec<u8>, crate::ProveError> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    // the decoder's own reject (L0 review group 8, Codex R-8); rel::prove decodes the same bytes again
    pqz_stmt::pool::decode_pool(op, stmt).map_err(crate::ProveError::Statement)?;
    catch_unwind(AssertUnwindSafe(|| {
        pqzh_ligero::pool::rel::prove(op, stmt, wit, rnd, &crate::pqzh::PARAMS)
            .map_err(crate::ProveError::Pqzh)
    }))
    .unwrap_or(Err(crate::ProveError::Panic))
}
