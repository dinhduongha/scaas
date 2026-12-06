// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ anonymity pool's core (docs/superpowers/specs/2026-11-30-pqz-anonymity-core.md; controller call 2: a module
//! of `pqzh-ligero`): the pool hash (PQP-10, PQP-11), the note tree (PQP-7) and the
//! constraint builder, its gadgets and the relations (PQP-52). UNAUDITED.
// Task 20b: the fixtures (the relation tests' builders, cheats included) and the hooks are absent without `test-hooks`
// (these doc tests fail to compile in a production build; under `test-hooks` they are not doc tests)
#![cfg_attr(
    not(feature = "test-hooks"),
    doc = "```compile_fail\nuse pqzh_ligero::pool::fixture::cheats::cheats;\n```",
    doc = "```compile_fail\nuse pqzh_ligero::pool::fixture::withdraw::fixture;\n```",
    doc = "```compile_fail\nuse pqzh_ligero::pool::hooks::Cheat;\n```"
)]

/// whether test-hooks cheat `c` is in force (never in a production build)
macro_rules! cheat {
    ($c:ident) => {{
        #[cfg(feature = "test-hooks")]
        let on = $crate::pool::hooks::on($crate::pool::hooks::Cheat::$c);
        #[cfg(not(feature = "test-hooks"))]
        let on = false;
        on
    }};
}

pub mod cs;
// the honest fixtures also under `ctgrind` (L0+L1 review cx R-11 + Fable C-2: the cth binary is built without
// `test-hooks`, so it measures the shipped witness generation, every `cheat!` the constant false); the cheat
// builders and the hooks stay `test-hooks`
#[cfg(any(feature = "test-hooks", feature = "ctgrind"))]
pub mod fixture;
pub mod gadgets;
pub mod hash;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod rel;

pub use hash::*;

use pqz_stmt::pool::{decode_pool, from_op_tag, Flags, PoolName};

/// Q4 (PQP-52): the verifier's exact proof-length bound for the relation `n` with flags `f` over the matrix `m` at
/// this set's preset, `max_len_exact` of the relation's row count (the verifier's first check, `1 <= len <=` this,
/// beside the precompile's outer `MAX_PROOF_PQZH`)
pub fn max_proof_len(n: PoolName, f: Flags, m: PoolMatrix) -> usize {
    let p = crate::ligero::Params::proven();
    rel::rows(n, f, m, p.ell).map_or(0, |r| p.max_len_rows(r))
}

/// [`max_proof_len`] of a statement's relation, by its op, opTag and pool id (`None`: not a pool statement)
pub fn max_proof_len_of(op: u8, stmt: &[u8]) -> Option<usize> {
    let s = decode_pool(op, stmt).ok()?;
    let (n, f) = from_op_tag(op, &s.header.op_tag)?;
    Some(max_proof_len(n, f, rel::matrix(&s.header.psid)?))
}
