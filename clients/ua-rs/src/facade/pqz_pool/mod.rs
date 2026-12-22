// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ anonymity pool facade (feature `pqz`; plan 2026-12-09-pqz-anonymity-l3, spec 2026-11-30-pqz-anonymity-ua-rs):
//! `ua-rs` holds the keys and gives the ABI; the pool hash, the statements and the proofs stay in `pqz-core`
//! (`pqz_ffi::pool`). Task 1: the seed derivations and the key chain ([`derive`], PQP-0090). PQZ ≠ Zether. UNAUDITED.

mod derive;

#[cfg(feature = "vectors")]
pub use derive::vectors::{
    vectors_pqz_pool_at, vectors_pqz_pool_branch, vectors_pqz_pool_chain, vectors_pqz_pool_derive,
    vectors_pqz_pool_raw, vectors_pqz_pool_seed, vectors_pqz_pool_w_blocks, Out,
};
pub use derive::{Branch, Elem, Line, MemoId, Spent};
