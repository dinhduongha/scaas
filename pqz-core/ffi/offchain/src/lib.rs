// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz-offchain`: the off-chain verifier's entry (three-key spec K3-0004; UNAUDITED). See `Cargo.toml` for why it is a
//! crate of its own.

use std::panic::catch_unwind;

use pqz_ffi::stmt::aud2::{PQZL_AUD2_ID, PQZL_AUD2_SPLIT_ID};
use pqz_ffi::stmt::tax::{PQZL_TAX_ID, PQZL_TAX_SPLIT_ID};
use pqz_ffi::stmt::{Stmt, PQZL_SPLIT_ID};
use pqz_ffi::{decode, pqzh, pqzl, NodeFault, PQZH_ID, PQZL_ID};

/// op 15's answer (PQP-0051), for a caller's start-up compare with `PqzSet.POOL_SELFTEST` (PQP-0052): pqz-ffi's
/// `selftest::pool_digest`, the zero word at a set without a pool; a failing fixed computation is `Err(NodeFault)`
/// (L0 review group 6), never a panic. It is also the start-up call: it builds the pool circuit cache
/// (`pqz_ffi::pool::init`, owner 2026-12-07); a caller makes it once and checks its `Ok` before it serves a pool input
pub use pqz_ffi::selftest::pool_digest as pool_selftest_digest;

/// [`pqz_ffi::verify_input`] plus PQZL_SPLIT_ID, whose split transfers (R_TXS / R_TXS0, opening tokens) are OFFCHAIN
/// only and never served by the precompile. Same input `u8(op) ‖ be32(len(stmt)) ‖ stmt ‖ proof`, same decode
/// (`pqz_stmt::decode_input`, which ties the split forms to PQZL_SPLIT_ID and the others to their ids), same verifiers:
/// PQZL_ID, PQZL_SPLIT_ID, the taxed payment's two ids (op 16, PTX-0021) and the two with the second auditor (SAU-0025) to the specialised PQZL verifier, PQZH_ID to Ligero, a pool statement (ops 8-12, 14, 17, 20-22; the
/// precompile's answer but for op 22's opening-only tags, which it never serves, SAU-0028) to the one pool verify `pqz_ffi::pool::verify` after the
/// decoder's pre-checks (pqz-pool L1 Task 23, PQP-0050). `Ok(true)` only for a canonical input
/// whose proof verifies; anything undecodable, op 6 or an unknown id is `Ok(false)`; a fault of this node is
/// `Err(NodeFault)`, never an invalid input: so is a pool input before the start-up call [`pool_selftest_digest`] under
/// the cache modes preload (the default) and file (the cached circuits not built; never a verdict at the cost of a
/// first build). A panic in the decode / verify logic (input-caused) is caught: `Ok(false)`.
pub fn verify_offchain(input: &[u8]) -> Result<bool, NodeFault> {
    catch_unwind(|| {
        let Ok(inp) = decode(input) else {
            return Ok(false);
        };
        if matches!(inp.stmt, Stmt::Pool(_)) {
            return pqz_ffi::pool::verify(inp.op, inp.stmt_bytes, inp.proof);
        }
        match inp.stmt.proof_system_id() {
            Some(id)
                if [
                    PQZL_ID,
                    PQZL_SPLIT_ID,
                    PQZL_TAX_ID,
                    PQZL_TAX_SPLIT_ID,
                    PQZL_AUD2_ID,
                    PQZL_AUD2_SPLIT_ID,
                ]
                .contains(id) =>
            {
                pqzl::verify_fast(inp.op, inp.stmt_bytes, inp.proof)
            }
            Some(id) if *id == PQZH_ID => pqzh::verify(inp.op, inp.stmt_bytes, inp.proof),
            _ => Ok(false),
        }
    })
    .unwrap_or(Ok(false))
}
