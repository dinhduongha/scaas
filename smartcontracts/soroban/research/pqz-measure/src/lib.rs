// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research harness (docs/research/2026-12-03-soroban-pqz-measure.md): the pqzl Rust verifier (`Ctx::verify_fast`, what
//! pqz-ffi's precompile runs; `Ctx::verify`, the generic one) inside a Soroban contract, so the host's cost model counts
//! its CPU instructions and memory; plus the Protocol 30 ML-DSA host verifies, for comparison. Not a token, not deployed
//! outside a local network.
#![no_std]
extern crate alloc;

use alloc::{boxed::Box, vec, vec::Vec};
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};

#[contract]
pub struct PqzMeasure;

fn v(b: &Bytes) -> Vec<u8> {
    let mut o = vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut o);
    o
}

fn run(op: u32, st: &[u8], pf: &[u8], fast: bool, reps: u32) -> bool {
    let mut ctx = Box::new(pqzl::Ctx::new());
    let mut ok = true;
    for _ in 0..reps {
        ok &= if fast {
            ctx.verify_fast(op as u8, st, pf)
        } else {
            generic(&mut ctx, op, st, pf)
        };
    }
    ok
}

/// The generic verifier only with feature `generic`: both verifiers together are over the 131,072 B contract size.
#[cfg(feature = "generic")]
fn generic(ctx: &mut pqzl::Ctx, op: u32, st: &[u8], pf: &[u8]) -> bool {
    ctx.verify(op as u8, st, pf)
}

#[cfg(not(feature = "generic"))]
fn generic(_: &mut pqzl::Ctx, _: u32, _: &[u8], _: &[u8]) -> bool {
    panic!("built without feature generic")
}

#[contractimpl]
impl PqzMeasure {
    /// The baseline: the inputs copied into linear memory, no verify.
    pub fn copy(_env: Env, stmt: Bytes, proof: Bytes) -> u32 {
        (v(&stmt).len() + v(&proof).len()) as u32
    }

    /// `reps` verifies of one input on one `Ctx` (the first builds the caches: A, the relation's keys, the specialised
    /// verifier's tables; the next ones reuse them).
    pub fn verify(_env: Env, op: u32, stmt: Bytes, proof: Bytes, fast: bool, reps: u32) -> bool {
        run(op, &v(&stmt), &v(&proof), fast, reps)
    }

    /// A statement part in contract state (entry `k`), for a network run where the statement does not fit the
    /// transaction (as a token keeps keys and balances in state).
    pub fn put(env: Env, k: u32, data: Bytes) {
        env.storage().persistent().set(&k, &data);
    }

    /// `verify` with the statement read from entries `0..n`.
    pub fn verify_st(env: Env, op: u32, n: u32, proof: Bytes, fast: bool) -> bool {
        let mut st = Vec::new();
        for k in 0..n {
            st.extend_from_slice(&v(&env
                .storage()
                .persistent()
                .get::<u32, Bytes>(&k)
                .unwrap()));
        }
        run(op, &st, &v(&proof), fast, 1)
    }

    /// The host's ML-DSA verifies (FIPS 204 pure, empty context); each panics on a bad signature.
    pub fn mldsa44(env: Env, pk: BytesN<1312>, msg: Bytes, sig: BytesN<2420>) {
        env.crypto()
            .ml_dsa_44_verify(&pk, &msg, &sig, &Bytes::new(&env));
    }

    pub fn mldsa65(env: Env, pk: BytesN<1952>, msg: Bytes, sig: BytesN<3309>) {
        env.crypto()
            .ml_dsa_65_verify(&pk, &msg, &sig, &Bytes::new(&env));
    }

    pub fn mldsa87(env: Env, pk: BytesN<2592>, msg: Bytes, sig: BytesN<4627>) {
        env.crypto()
            .ml_dsa_87_verify(&pk, &msg, &sig, &Bytes::new(&env));
    }
}

#[cfg(test)]
mod test;
