//! The PQZL backend in Rust (feature `pqzl-rust`, the default since owner 2026-10-18, CTR-PQZ-0009): the crate `pqzl`
//! (`pqz-core/pqzl/rust`), byte-for-byte equal to the C core (same proofs, verdicts, keys, Enc / Dec); no C, no unsafe
//! code in the core.
//!
//! One `pqzl::Ctx` for the process (A, each relation's keys and the specialised verifier's tables, built at first use;
//! about 41 KB inline, so on the heap through `try_reserve_exact`, never on a caller's stack), behind a `Mutex`, used on the worker (`super::on_worker`):
//! the C core's model without its arena. One locked `Ctx` rather than one per thread: Nethermind calls the precompile
//! from several threads (block processing, the RPC pool); a thread-local `Ctx` would build and keep a full cache set
//! per calling thread (memory × threads) and pay a cold build on each new pool thread, so a verify's time would depend
//! on the thread it lands on instead of the calibrated warm figure. Calls are serialised, as with the C core.
//! ponytail: one verify at a time; a small pool of `Ctx`s if parallel verification ever matters.
//!
//! Faults: the worker unavailable is `NodeFault`, as with the C core. A panic inside the core (the C core cannot
//! panic) is caught on the worker, the `Ctx` is dropped (rebuilt at the next call) and the panic resumes on the
//! caller's thread, where `crate::precompile` classifies it as input-caused (`…00`, status 3). An allocation failure
//! inside the core is a fault of this node, not of the input: the verifiers (`try_verify_fast` / `try_verify`) give
//! `Error::Memory` → `NodeFault` (status 4, as the C backend's arena exhaustion), never `…00`, so a node under memory
//! pressure cannot reject a proof its peers accept; `prove` gives code 2. Every other core error is the verdict
//! false, as the C backend (only `pqz_err == PQZ_ERR_ARENA` is a node fault there).
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Mutex;

use ::pqzl::Ctx;

use super::{on_worker, Decrypted, Enc, Key, NodeFault, Worker, CT_BYTES, N, PK_BYTES};

const _: () = assert!(
    super::WASM_PQZL_MAX_LEGS == ::pqzl::WASM_MAX_LEGS
        && super::MAX_PROOF == ::pqzl::MAX_PROOF
        && super::MAX_PROOF_AUD2 == ::pqzl::MAX_PROOF_AUD2
        && PK_BYTES == ::pqzl::POLYVEC_BYTES
        && N == ::pqzl::N
        && CT_BYTES == ::pqzl::CT_BYTES
);

struct State {
    /// empty or the one `Ctx`: a `Vec` so that its ~41 KB come from `try_reserve_exact` (an allocation failure is
    /// `NodeFault`; a `Box::new` would abort the node, which `catch_unwind` cannot catch)
    ctx: Vec<Ctx>,
    worker: Option<Worker>,
}

static STATE: Mutex<State> = Mutex::new(State {
    ctx: Vec::new(),
    worker: None,
});

/// Test hook (feature `test-hooks`, never in a production build): every core call panics inside `with_ctx`'s catch,
/// as a panic in the core would (`tests/fault.rs`: the panic path).
#[cfg(feature = "test-hooks")]
pub static TEST_PANIC: AtomicBool = AtomicBool::new(false);

/// Test hook: drop the process's `Ctx`, so the next call allocates a new one (`tests/fault.rs` denies that allocation
/// and the caches' with a counting allocator).
#[cfg(feature = "test-hooks")]
pub fn drop_ctx() {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).ctx = Vec::new();
}

/// Runs `f` under the lock, on the worker, with the process's `Ctx` (created at the first call). `Err(NodeFault)` if
/// the worker is unavailable or the `Ctx` cannot be allocated; a panic in `f` drops the `Ctx` and resumes on the
/// caller's thread. A poisoned lock is recovered with a fresh `Ctx`.
fn with_ctx<T: Send>(f: impl FnOnce(&mut Ctx) -> T + Send) -> Result<T, NodeFault> {
    let mut g = STATE.lock().unwrap_or_else(|e| {
        STATE.clear_poison();
        let mut g = e.into_inner();
        g.ctx = Vec::new();
        g
    });
    let State { ctx, worker } = &mut *g;
    let r = on_worker(worker, || {
        catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_empty() {
                // a failure is NodeFault (tests/fault.rs denies this allocation)
                ctx.try_reserve_exact(1).ok()?;
                ctx.push(Ctx::new());
            }
            #[cfg(feature = "test-hooks")]
            if TEST_PANIC.load(Relaxed) {
                panic!("pqz-ffi test hook TEST_PANIC");
            }
            Some(f(&mut ctx[0]))
        }))
    });
    match r {
        Some(Ok(Some(out))) => Ok(out),
        Some(Ok(None)) => Err(NodeFault),
        Some(Err(panic)) => {
            g.ctx = Vec::new();
            drop(g);
            resume_unwind(panic)
        }
        None => {
            g.ctx = Vec::new();
            Err(NodeFault)
        }
    }
}

/// Every relation's specialised-verifier tables, built in the process's `Ctx` and kept there (core-l0 F-CPZ-2: the
/// self-test). A relation whose setup refuses, or out of memory, is `Err(NodeFault)`: the self-test fails, never a verdict.
pub fn sv_setup_all() -> Result<(), NodeFault> {
    with_ctx(|c| c.sv_setup_all())?.map_err(|_| NodeFault)
}

/// The precompile path (plan R5): the specialised verifier. `stmt` / `proof` are passed through as given; the caller
/// (`crate::verify`) has decoded them.
pub fn verify_fast(op: u8, stmt: &[u8], proof: &[u8]) -> Result<bool, NodeFault> {
    verdict(with_ctx(|c| c.try_verify_fast(op, stmt, proof))?)
}

/// A verifier's result: out of memory is a node fault; any other error (`try_verify*` returns none today) is the
/// verdict false, so a future pqzl error can never become an input-reachable node fault.
fn verdict(r: Result<bool, ::pqzl::Error>) -> Result<bool, NodeFault> {
    match r {
        Ok(v) => Ok(v),
        Err(::pqzl::Error::Memory) => Err(NodeFault),
        Err(_) => Ok(false),
    }
}

/// `verify_fast` on the caller's thread, without the worker hop (bench: the FFI's overhead against the bare call;
/// the caller's stack must be large enough). The `Ctx` must exist (any earlier call). Feature `test-hooks` only: it
/// bypasses the out-of-memory → `NodeFault` mapping (an allocation failure is the verdict false here).
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn verify_fast_on_caller(op: u8, stmt: &[u8], proof: &[u8]) -> bool {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    g.ctx
        .first_mut()
        .is_some_and(|c| c.verify_fast(op, stmt, proof))
}

/// `pqzl::test_mutate` (feature `fuzz` only): decode `proof` for relation `rel` (an op, 0x81 for `R_TX0`, or an
/// `R_TXM` shape code), change one field (`kind` 0..14 with `r1` / `r2`; any other kind changes nothing) and
/// re-encode. `Ok(None)`: the proof does not decode.
#[cfg(feature = "fuzz")]
pub fn test_mutate(
    rel: u8,
    proof: &[u8],
    kind: u32,
    r1: u64,
    r2: u64,
) -> Result<Option<Vec<u8>>, NodeFault> {
    with_ctx(|_| ::pqzl::test_mutate(rel, proof, kind, r1, r2))?.map_err(|_| NodeFault)
}

/// The generic verifier (LaZer's), the reference for differential tests; never on the precompile path.
pub fn verify_generic(op: u8, stmt: &[u8], proof: &[u8]) -> Result<bool, NodeFault> {
    verdict(with_ctx(|c| c.try_verify(op, stmt, proof))?)
}

/// pk = A·s + e (`pqz_keypair_from_secret`; no norm check): the self-test reads the columns of A with it.
pub fn keypair_from_secret(s: &[i8; N], e: &[i16; N]) -> Option<Box<[u8; PK_BYTES]>> {
    with_ctx(|c| c.keypair_from_secret(s, e)).ok()?.ok()
}

/// [`try_keygen`] with a fault folded into `None`: tests and generators only.
pub fn keygen(seed32: &[u8; 32]) -> Option<Key> {
    try_keygen(seed32).ok().flatten()
}

/// The key pair of `seed32`. `Ok(None)`: the core refuses the seed (64 draws over the norm bounds). `Err(NodeFault)`: a fault
/// of this process, no verdict.
pub fn try_keygen(seed32: &[u8; 32]) -> Result<Option<Key>, NodeFault> {
    match with_ctx(|c| c.keygen(seed32))? {
        Ok(k) => Ok(Some(Key {
            pk: k.pk,
            s: k.s,
            e: k.e,
            ctr: k.ctr,
        })),
        Err(::pqzl::Error::Memory | ::pqzl::Error::Internal) => Err(NodeFault),
        Err(_) => Ok(None),
    }
}

/// [`try_enc_win`] at window 0 with a fault folded into `None`: tests and generators only.
pub fn enc(pks: &[&[u8; PK_BYTES]], msgs: &[[u8; 16]], seed_enc: &[u8; 32]) -> Option<Enc> {
    enc_win(pks, None, msgs, seed_enc)
}

/// `pqz_enc_seed_win`: recipient j's v at window `win[j]` < 4 (None: every window 0; R0-1). `None` on any failure, a
/// local fault included: tests and generators only; a caller that acts on the answer takes [`try_enc_win`].
pub fn enc_win(
    pks: &[&[u8; PK_BYTES]],
    win: Option<&[u8]>,
    msgs: &[[u8; 16]],
    seed_enc: &[u8; 32],
) -> Option<Enc> {
    try_enc_win(pks, win, msgs, seed_enc).ok().flatten()
}

/// [`enc_win`] with the outcome kept apart (early audit 2026-12-02, PQH-1): `Ok(None)` is the core's verdict on the
/// inputs (`Input`, `Reject`: the same for every node), `Err(NodeFault)` a fault of this process (the worker or the
/// `Ctx` unavailable, `Memory`, `Internal`), which says nothing about the inputs.
pub fn try_enc_win(
    pks: &[&[u8; PK_BYTES]],
    win: Option<&[u8]>,
    msgs: &[[u8; 16]],
    seed_enc: &[u8; 32],
) -> Result<Option<Enc>, NodeFault> {
    if pks.is_empty() {
        return Ok(None); // as the C backend (the core takes a count; the lengths it checks)
    }
    let c = match win {
        None => with_ctx(|c| c.enc_seed(pks, msgs, seed_enc)),
        Some(w) => with_ctx(|c| c.enc_seed_win(pks, w, msgs, seed_enc)),
    }?;
    match c {
        Ok(c) => Ok(Some(Enc {
            u: c.u,
            vs: c.vs,
            r: c.r,
            e1: c.e1,
            e2: c.e2,
            ctr: c.ctr,
        })),
        Err(::pqzl::Error::Input | ::pqzl::Error::Reject | ::pqzl::Error::Tax(_)) => Ok(None),
        Err(::pqzl::Error::Memory | ::pqzl::Error::Internal) => Err(NodeFault),
    }
}

/// `seed_enc_g` of `R_TXM` group `g` (P6-ANON D13, `pqz_enc_group_seed`): `seed_enc` for g = 0, else
/// `SHAKE256("SCAAS-PQZ-ENC-GROUP-V1" ‖ seed_enc ‖ be4(g))[0..32)`. Pure hashing (no core state, no lock).
pub fn enc_group_seed(seed_enc: &[u8; 32], g: usize) -> [u8; 32] {
    ::pqzl::enc_group_seed(seed_enc, g as u32)
}

/// An opening token's leg seed (spec K3-0004, `pqz_enc_leg_seed`), `pkt_hash` = keccak256(pk_t). Pure hashing.
pub fn enc_leg_seed(seed_enc: &[u8; 32], to_ua: &[u8; 32], pkt_hash: &[u8; 32]) -> [u8; 32] {
    ::pqzl::enc_leg_seed(seed_enc, to_ua, pkt_hash)
}

hazmat_pub! {
/// Dec of `ct = u ‖ v` (16,512 B) with `s`: the 16 digits `M` and their noise (§4.2, `pqz_dec`).
fn dec(s: &[i8; N], ct: &[u8; CT_BYTES]) -> Option<([i64; 16], [i64; 16])> {
    dec_win(s, ct, 0)
}
}

hazmat_pub! {
/// Dec of a v at window `win` < 4 (`pqz_dec_win`; the auditor's copy of an R_TXM leg j: win = j mod S_AUD, R0-1).
fn dec_win(s: &[i8; N], ct: &[u8; CT_BYTES], win: usize) -> Option<([i64; 16], [i64; 16])> {
    try_dec_win(s, ct, win).ok().flatten()
}
}

hazmat_pub! {
/// [`dec_win`] with a fault of this process kept apart. **ARCH-POS-0013:** `Err(NodeFault)` only for a cause that neither the
/// plaintext nor the key's work on the ciphertext can be: the worker, the `Ctx`, or one of the core's two vectors, of the
/// parameter set's size and asked for before the key meets the ciphertext.
/// The one thing looked at before those blocks is the ciphertext's encoding (every coefficient < q), which is public.
/// Whatever is found while decrypting is the one `Ok(None)`. The result goes to the key's holder only.
fn try_dec_win(s: &[i8; N], ct: &[u8; CT_BYTES], win: usize) -> Result<Option<Decrypted>, NodeFault> {
    match with_ctx(|_| ::pqzl::dec_win(s, ct, win))? {
        Ok(d) => Ok(Some(d)),
        Err(::pqzl::Error::Memory) => Err(NodeFault),
        Err(_) => Ok(None),
    }
}
}

/// `pqz_prove`: the proof, or the core's error code (pqz_rt.h: 1 internal, 2 memory, 3 input, 4 rejection cap; -1 a
/// node fault, `with_ctx`).
#[cfg(feature = "prove")]
pub fn prove(
    op: u8,
    stmt: &[u8],
    wit: &[u8],
    rnd32: &[u8; 32],
) -> Result<Vec<u8>, crate::ProveError> {
    use crate::ProveError::Pqzl;
    use ::pqzl::Error::*;
    with_ctx(|c| c.prove(op, stmt, wit, rnd32))
        .map_err(|NodeFault| Pqzl(-1))?
        .map_err(|e| {
            Pqzl(match e {
                Internal => 1,
                Memory => 2,
                Input | Tax(_) => 3, // the builder names a taxed refusal before it proves (PTX-0012)
                Reject => 4,
            })
        })
}

/// Encryption with chosen short vectors (`pqz_encrypt`, no norm check): `u = A^T r + e1`, `v_j = pk_j^T r + e2_j +
/// Delta m_j`. Vectors and tests only (the worst-case noise KAT builds aligned credits with it).
#[cfg(feature = "prove")]
pub fn encrypt(
    pks: &[&[u8; PK_BYTES]],
    msgs: &[[u8; 16]],
    r: &[i8; N],
    e1: &[i16; N],
    e2: &[[i16; 16]],
) -> Option<super::Encrypted> {
    encrypt_win(pks, None, msgs, r, e1, e2)
}

/// `pqz_encrypt_win` (recipient j at window `win[j]`, R0-1)
#[cfg(feature = "prove")]
pub fn encrypt_win(
    pks: &[&[u8; PK_BYTES]],
    win: Option<&[u8]>,
    msgs: &[[u8; 16]],
    r: &[i8; N],
    e1: &[i16; N],
    e2: &[[i16; 16]],
) -> Option<super::Encrypted> {
    if pks.is_empty() {
        return None;
    }
    let c = match win {
        None => with_ctx(|c| c.encrypt(pks, msgs, r, e1, e2)),
        Some(w) => with_ctx(|c| c.encrypt_win(pks, w, msgs, r, e1, e2)),
    }
    .ok()?
    .ok()?;
    Some((c.u, c.vs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_memory_is_a_node_fault() {
        assert_eq!(verdict(Ok(true)), Ok(true));
        assert_eq!(verdict(Ok(false)), Ok(false));
        assert_eq!(verdict(Err(::pqzl::Error::Memory)), Err(NodeFault));
        for e in [
            ::pqzl::Error::Internal,
            ::pqzl::Error::Input,
            ::pqzl::Error::Reject,
        ] {
            assert_eq!(verdict(Err(e)), Ok(false));
        }
    }
}
