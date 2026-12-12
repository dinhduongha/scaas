//! pqz-ffi prove feature in wasm32: `run(sel)` writes the digest lines of `pqz_ffi::fixture::digest_lines` (sel bit 0
//! PQZL, bit 1 PQZH) and the self-test hash; `out_ptr` / return value = the UTF-8 text in linear memory.
//! A test harness for a trusted caller (run_wasm.mjs, vectors/replay_wasm.mjs), never linked into a node or a wallet
//! (review P-E): the exports that read caller memory are `unsafe` with their contract stated.
use std::cell::RefCell;

use pqz_ffi::{fixture, PQZH_ID, PQZL_ID};

thread_local! {
    static OUT: RefCell<String> = const { RefCell::new(String::new()) };
}

#[no_mangle]
pub extern "C" fn run(sel: u32) -> u32 {
    let mut s = String::new();
    for (bit, id) in [(1, PQZL_ID), (2, PQZH_ID)] {
        if sel & bit != 0 {
            s += &fixture::digest_lines(&id, true);
        }
    }
    s += &fixture::selftest_line();
    s += &fixture::pool_rows_line();
    OUT.with(|o| {
        *o.borrow_mut() = s;
        o.borrow().len() as u32
    })
}

#[no_mangle]
pub extern "C" fn out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

// ---- the vectors' wasm32 replay (../vectors/replay_wasm.mjs, P6e Task 11): prove from given inputs, run the
// precompile on a given input
thread_local! {
    static PROOF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// # Safety
/// `p` points to `n` readable bytes of linear memory (an `alloc` buffer) that stay unchanged while the slice lives;
/// `n = 0` with any non-null `p`.
unsafe fn sl<'a>(p: *const u8, n: u32) -> &'a [u8] {
    // SAFETY: the caller's contract above
    unsafe { std::slice::from_raw_parts(p, n as usize) }
}

/// a buffer of `n` bytes in linear memory (leaked; the replay is one short process)
#[no_mangle]
pub extern "C" fn alloc(n: u32) -> *mut u8 {
    Box::leak(vec![0u8; n as usize].into_boxed_slice()).as_mut_ptr()
}

/// `pqz_ffi::prove` (the statement's id picks PQZL or PQZH); the proof length, 0 if the prover refused
///
/// # Safety
/// `st` / `sn`, `wit` / `wn` and `rnd` / 32 are readable buffers as [`sl`] requires (from `alloc`).
#[no_mangle]
pub unsafe extern "C" fn prove_v(
    op: u32,
    st: *const u8,
    sn: u32,
    wit: *const u8,
    wn: u32,
    rnd: *const u8,
) -> u32 {
    // SAFETY: the caller's contract above
    let (r, st, wit) = unsafe { (sl(rnd, 32), sl(st, sn), sl(wit, wn)) };
    let r: [u8; 32] = r.try_into().unwrap();
    let p = pqz_ffi::prove(op as u8, st, wit, &r).unwrap_or_default();
    PROOF.with(|o| {
        *o.borrow_mut() = p;
        o.borrow().len() as u32
    })
}

#[no_mangle]
pub extern "C" fn proof_ptr() -> *const u8 {
    PROOF.with(|o| o.borrow().as_ptr())
}

/// `pqz_ffi::precompile` on the input: 1 = `…01`, 0 = `…00`, 2 = anything else (revert, node fault, self-test hash)
///
/// # Safety
/// `input` / `n` is a readable buffer as [`sl`] requires (from `alloc`).
#[no_mangle]
pub unsafe extern "C" fn precompile_v(input: *const u8, n: u32) -> u32 {
    // SAFETY: the caller's contract above
    match pqz_ffi::precompile(unsafe { sl(input, n) }) {
        Ok(w) if w == pqz_ffi::VALID => 1,
        Ok(w) if w == pqz_ffi::INVALID => 0,
        _ => 2,
    }
}

/// `pqz_offchain::verify_offchain` on the input (the off-chain verifier's entry: also PQZL_SPLIT_ID, three-key spec K3-0004): 1 =
/// accepted, 0 = refused, 2 = a node fault
///
/// # Safety
/// `input` / `n` is a readable buffer as [`sl`] requires (from `alloc`).
#[no_mangle]
pub unsafe extern "C" fn offchain_v(input: *const u8, n: u32) -> u32 {
    // SAFETY: the caller's contract above
    match pqz_offchain::verify_offchain(unsafe { sl(input, n) }) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => 2,
    }
}

/// The largest PQZL op 7 M this module proves (`pqz_ffi::pqzl::WASM_PQZL_MAX_LEGS`: the C backend's per-set
/// `C_WASM_MAX_LEGS`, the Rust backend's 8); `vectors/replay_wasm.mjs` verifies the native proof above it and expects the
/// prover's refusal (review 3w Codex u3-2).
#[no_mangle]
pub extern "C" fn pqzl_max_legs() -> u32 {
    pqz_ffi::pqzl::WASM_PQZL_MAX_LEGS as u32
}

/// P6-ANON S3: wasm32 refuses to prove PQZL op 7 above `WASM_PQZL_MAX_LEGS` (C backend per set, set.toml `[pqzl_c] wasm_max_legs`; Rust backend 8): 1 if
/// `prove` of a PQZL (M = 8, auditor on) statement gives `Statement(Legs)` before any core work (the C backend), 0
/// otherwise (the Rust backend proves M = 8). `vectors/replay_wasm.mjs` reads it.
#[no_mangle]
pub extern "C" fn m8_refused() -> u32 {
    use pqz_ffi::stmt::{multi_len, Multi, Reject};
    let mut st = vec![0u8; multi_len(8, true)];
    for (i, w) in Multi::header(&PQZL_ID, 8, true).iter().enumerate() {
        st[32 * i..32 * i + 32].copy_from_slice(w);
    }
    (pqz_ffi::prove(7, &st, &[], &[0; 32]) == Err(pqz_ffi::ProveError::Statement(Reject::Legs)))
        as u32
}

/// The pool circuit cache's provider of this build: 0 off, 1 on-demand, 2 another. `vectors/replay_wasm_cached.mjs`
/// requires on-demand (its positive control: a module built without it replays the reference path only). Exported by
/// the cache-on-demand build only (the one with pqzh-ligero as a direct dependency)
#[cfg(feature = "cache-on-demand")]
#[no_mangle]
pub extern "C" fn pool_cache_mode() -> u32 {
    match pqzh_ligero::pool::circuit_cache::MODE {
        "off" => 0,
        "on-demand" => 1,
        _ => 2,
    }
}
