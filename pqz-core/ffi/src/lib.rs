//! `pqz-ffi`: the precompile boundary in front of both PQZ verifiers (P6e plan D10, R5; pq-zero-knowledge.md §9.1,
//! CTR-PQZ-0010).
//!
//! Input `u8(op) ‖ be32(len(stmt)) ‖ stmt ‖ proof` → `pqz_stmt::decode_input` (MAX_INPUT, op, opTag, id, the form's
//! length — op 7: the `(id, M, auditorOn)` length of the header words, P6-ANON R4 —, every D15 / R6 rule, `1 ≤
//! len(proof) ≤ MAX_PROOF(id)`) → dispatch on the `proofSystemId` word: PQZL to the specialised verifier of the PQZL
//! core (`pqzl`, one process-wide lock; the Rust crate `pqzl` by default, the C core with feature `pqzl-c`,
//! CTR-PQZ-0009), PQZH to Ligero (`pqzh`); op 6 to the cached self-test (`selftest`). Output: 32 bytes, `…01` valid,
//! `…00` anything else; the one revert is an input over `MAX_INPUT`. Every entry catches panics; nothing here aborts.
//! Faults (controller 2026-10-14): a panic in the decode / verify logic is a property of the input (every node hits
//! it on the same input) ⇒ `…00` (`PQZ_FFI_INTERNAL`); a fault of this node (worker or core unavailable; Rust core:
//! out of memory in a verifier, `Error::Memory`; PQZH: a verifier buffer not reserved, `Oom`; C core: arena
//! exhaustion) ⇒ no result ([`Error::NodeFault`],
//! `PQZ_FFI_NODE_FAULT`), which the host must not treat as an invalid input.
//!
//! Rust API for the node: [`precompile`], [`verify_input`], [`decode`]. C ABI for P6f: [`pqz_precompile`]
//! (`pqz_ffi.h`). Feature `prove` (P6h): [`prove`], keygen / enc / dec in [`pqzl`], witness layouts and test
//! fixtures in [`fixture`].
#![deny(clippy::float_arithmetic)]

// catch_unwind is the never-crash boundary (CTR-PQZ-0010): a native build with panic = "abort" would turn every caught
// panic into a process abort. wasm32 (clients, P6h) is panic = abort by design.
#[cfg(all(panic = "abort", not(target_arch = "wasm32")))]
compile_error!("pqz-ffi needs panic = \"unwind\" on native targets (catch_unwind is the precompile's never-crash boundary)");

// P6-ANON: pqz-stmt's bench-only `oversize` (op 7 M = 8 / 16 for both ids) must never be in the precompile build;
// feature unification would carry it in from any crate of the graph, so refuse to compile.
const _: () = assert!(
    !pqz_stmt::OVERSIZE,
    "pqz-stmt feature `oversize` is bench only: not in pqz-ffi's build"
);
// pqzh-ligero's research feature `fallback-retry` swaps n2304-kmax4096's preset under the same PQZH_ID (review R3-1 /
// R4-C5): never in a pqz-ffi build
#[cfg(feature = "pqzh")]
const _: () = assert!(
    !pqzh_ligero::FALLBACK_RETRY,
    "pqzh-ligero feature `fallback-retry` is research only: not in pqz-ffi's build"
);

use std::panic::{catch_unwind, AssertUnwindSafe};

pub use pqz_stmt::{self as stmt, Input, Reject, Word, MAX_INPUT, PQZH_ID, PQZL_ID};

// the parameter set (owner 2026-10-21: one per build): feature `set-<set>`, forwarded to pqz-stmt (at most one: two
// refuse to build; none builds n2048-kmax1024, core L0 review C-4) and pqzl; `stmt::SET` names it
/// whether PQZH (Ligero) is compiled in: every set whose set.json says pqzh (plan 5h Task 8c part 2: three of the four
/// sets with pqz-ffi; not n2816-kmax65536). A set without PQZH knows no PQZH id (pqz-stmt `HAS_PQZH`): its zero-word
/// `PQZH_ID` is refused by the decoder, so the verdict is `…00`, and its prover refuses
pub const PQZH: bool = cfg!(feature = "pqzh");
// a set without PQZH (pqz-stmt HAS_PQZH false; n2816-kmax65536: none of the current Ligero radices divides its q - 1)
// has no PQZH build
const _: () = assert!(
    !PQZH || pqz_stmt::HAS_PQZH,
    "feature pqzh at a set without PQZH (set.toml pqzh = false)"
);

/// CLI-UAL-0042 (owner 2026-11-06; core L0 review M7, ARCH-POS-0013): a raw decryption entry of the backend (`pqzl::dec`,
/// `pqzl::dec_win`: digits and noise) is `pub` only under feature `hazmat`, `pub(crate)` otherwise (the self-test keeps it)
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

#[cfg(feature = "prove")]
pub mod fixture;
pub mod fndsa;
#[cfg(feature = "prove")]
pub mod memo;
pub mod merkle;
#[cfg(feature = "fndsa-multi")]
pub mod multi;
#[cfg(feature = "prove")]
pub mod opening;
#[cfg(feature = "prove")]
pub mod payout_seed;
pub mod pool;
#[cfg_attr(not(feature = "pqzh"), path = "pqzh_none.rs")]
pub mod pqzh;
#[cfg_attr(
    not(feature = "hazmat"),
    doc = "Without `hazmat` no raw decryption entry is nameable (CLI-UAL-42):",
    doc = "```compile_fail,E0603",
    doc = "let _ = pqz_ffi::pqzl::dec;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = pqz_ffi::pqzl::dec_win;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = pqz_ffi::pqzl::try_dec_win;",
    doc = "```"
)]
#[cfg_attr(
    feature = "hazmat",
    doc = "With `hazmat` all are `pub` (the positive control of the `compile_fail` tests without it):",
    doc = "```no_run",
    doc = "let _ = (pqz_ffi::pqzl::dec, pqz_ffi::pqzl::dec_win, pqz_ffi::pqzl::try_dec_win);",
    doc = "```"
)]
pub mod pqzl;
pub mod selftest;
#[cfg(feature = "prove")]
pub mod tax;
/// `pub` under `test-hooks` only: no production build reaches the taxed encryption but through its seal guard (PTX-0022)
#[cfg(all(feature = "prove", feature = "test-hooks"))]
pub mod tax_enc;
#[cfg(all(feature = "prove", not(feature = "test-hooks")))]
mod tax_enc;
#[cfg_attr(
    all(feature = "prove", not(feature = "test-hooks")),
    doc = "PTX-0022: a release build returns nothing of a taxed payment but through the guard ([`opening::Sealer::build_tax`]):",
    doc = "```no_run",
    doc = "let _ = pqz_ffi::opening::Sealer::build_tax;",
    doc = "```",
    doc = "and reads one back only through its readers (PTX-0016 \"Reading\", PTX-0022):",
    doc = "```no_run",
    doc = "let _ = (pqz_ffi::tax::check_recipient, pqz_ffi::tax::check_auditor);",
    doc = "let _ = (pqz_ffi::tax::open_envelope, pqz_ffi::tax::open_own_envelope);",
    doc = "let _ = (pqz_ffi::tax::RefContext::open, pqz_ffi::tax::RefContext::open_own);",
    doc = "```",
    doc = "```compile_fail,E0425",
    doc = "let _ = pqz_ffi::tax::open_opening_hook;",
    doc = "```",
    doc = "```compile_fail,E0425",
    doc = "let _ = pqz_ffi::tax::opening_inputs;",
    doc = "```",
    doc = "```compile_fail,E0425",
    doc = "let _ = pqz_ffi::tax::fingerprint_hook;",
    doc = "```",
    doc = "```compile_fail,E0616",
    doc = "fn seed(s: &pqz_ffi::tax::GroupSeed) -> [u8; 32] { s.0 }",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = pqz_ffi::tax_enc::enc_tax;",
    doc = "```",
    doc = "```compile_fail,E0433",
    doc = "let _ = pqz_ffi::tax::hooks::envelope;",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "let _ = pqz_ffi::opening::Sealer::seal_tax_hook;",
    doc = "```"
)]
#[cfg_attr(
    all(feature = "prove", feature = "test-hooks"),
    doc = "With `test-hooks` all are `pub` (the positive control of the `compile_fail` tests without it):",
    doc = "```no_run",
    doc = "let _ = (pqz_ffi::tax_enc::enc_tax, pqz_ffi::tax::hooks::envelope);",
    doc = "let _ = pqz_ffi::opening::Sealer::seal_tax_hook;",
    doc = "let _ = (pqz_ffi::tax::open_opening_hook, pqz_ffi::tax::opening_inputs, pqz_ffi::tax::fingerprint_hook);",
    doc = "```"
)]
const _: () = ();

pub use pqzl::NodeFault;

/// Why the precompile has no 32-byte result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// the input is longer than `MAX_INPUT`: the precompile reverts (consumes all gas), pq-zero-knowledge.md §9.1
    Revert,
    /// a fault of this node, not of the input: no result; the host stops processing (P6f), never treats the input
    /// as invalid
    NodeFault,
    /// the result is longer than the caller's room (an op 13 result through the 32-byte [`precompile`]): the caller's
    /// error, no result (PQP-0054 "The native boundary")
    Capacity,
}

/// `…01`
pub const VALID: Word = {
    let mut w = [0u8; 32];
    w[31] = 1;
    w
};
/// `…00`
pub const INVALID: Word = [0u8; 32];

/// The precompile decoder (re-exported `pqz_stmt::decode_input`).
pub fn decode(input: &[u8]) -> Result<Input<'_>, Reject> {
    pqz_stmt::decode_input(input)
}

/// Decode and verify one input of op 1..5, 7, 8..12, 14 or 16..22: true only for a canonical input whose proof the id's
/// verifier accepts; a pool statement (ops 8-12, 14, 17, 20-22) after the decoder's pre-checks (PQP-0050) goes to the one pool
/// verify ([`pool::verify`], its inner tier `max_proof_len`; pqz-pool L1 Task 22). Op 16, the taxed payment, is
/// served under `PQZL_TAX_ID` only: its split id is an opening token's and, as `PQZL_SPLIT_ID`, never the precompile's; so are
/// ops 18 and 19 and C's disclosure under `PQZL_AUD2_ID` only (SAU-0025), and op 22's opening-only tags are not (SAU-0028). Op 6 and op 15 (the self-tests)
/// and anything undecodable is false. Panics propagate (callers: [`precompile`] catches them).
pub fn verify_input(input: &[u8]) -> Result<bool, NodeFault> {
    let Ok(inp) = decode(input) else {
        return Ok(false);
    };
    if let pqz_stmt::Stmt::Pool(p) = &inp.stmt {
        // by the tag, never by a length: a split shape has the same one (SAU-0028)
        if pqz_stmt::pool::opening_only(&p.header.op_tag) {
            return Ok(false);
        }
        return pool::verify(inp.op, inp.stmt_bytes, inp.proof);
    }
    match inp.stmt.proof_system_id() {
        Some(id)
            if [
                PQZL_ID,
                pqz_stmt::tax::PQZL_TAX_ID,
                pqz_stmt::aud2::PQZL_AUD2_ID,
            ]
            .contains(id) =>
        {
            pqzl::verify_fast(inp.op, inp.stmt_bytes, inp.proof)
        }
        Some(id) if *id == PQZH_ID => pqzh::verify(inp.op, inp.stmt_bytes, inp.proof),
        _ => Ok(false),
    }
}

enum Outcome {
    /// the answer: a 32-byte word (ops 1-12, 14, 15, an op 13 refusal) or an op 13 result (64, 128 or 2,048 bytes)
    Bytes(Vec<u8>),
    Revert,
    /// a panic in the decode / verify logic (input-caused)
    Panic,
    NodeFault,
}

fn run(input: &[u8]) -> Outcome {
    if input.len() > MAX_INPUT {
        return Outcome::Revert;
    }
    match catch_unwind(|| {
        if input.first() == Some(&pqz_stmt::pool::OP_POOL_MERKLE_HASH) {
            // op 13, the Merkle hash (PQP-0054): after the cap, before any other byte is read as a frame; a refusal
            // is the zero word
            return Ok(merkle::hash(input).unwrap_or_else(|| INVALID.to_vec()));
        }
        if input == [6, 0, 0, 0, 0] {
            selftest::selftest()
        } else if input == [15, 0, 0, 0, 0] {
            // the pool self-test (PQP-0051; op 15 since the owner's numbering of 2026-12-08, op 13 before): exactly this
            // input; any other op-15 input decodes to nothing (`…00`)
            selftest::pool_digest()
        } else {
            verify_input(input).map(|ok| if ok { VALID } else { INVALID })
        }
        .map(|w| w.to_vec())
    }) {
        Ok(Ok(b)) => Outcome::Bytes(b),
        Ok(Err(NodeFault)) => Outcome::NodeFault,
        Err(_) => Outcome::Panic,
    }
}

/// The precompile's one dispatch, the bytes it answers: a 32-byte word for ops 1-12, 14 and 15 (`…01`, `…00`, a
/// self-test hash) and for an op 13 refusal; an op 13 result (64 or 128 bytes for `APPEND`, 2,048 for `PATH`,
/// PQP-0054); `Err(Revert)` for an input over `MAX_INPUT`, `Err(NodeFault)` for a fault of this node. A panic in the
/// decode / verify logic gives `…00` (CTR-PQZ-0010).
pub fn precompile_bytes(input: &[u8]) -> Result<Vec<u8>, Error> {
    match run(input) {
        Outcome::Bytes(b) => Ok(b),
        Outcome::Revert => Err(Error::Revert),
        Outcome::Panic => Ok(INVALID.to_vec()),
        Outcome::NodeFault => Err(Error::NodeFault),
    }
}

/// The precompile with a 32-byte answer: [`precompile_bytes`]'s word; an op 13 result, longer than a word, is
/// `Err(Capacity)`.
pub fn precompile(input: &[u8]) -> Result<Word, Error> {
    precompile_bytes(input)?
        .try_into()
        .map_err(|_| Error::Capacity)
}

/// `out[0..n]` holds the result: a 32-byte word (`…01`, `…00`, a self-test hash, an op 13 refusal) or an op 13 result
/// (64, 128 or 2,048 bytes); `n` the count [`pqz_precompile_bytes`] reports
pub const PQZ_FFI_OK: i32 = 0;
/// input longer than `MAX_INPUT`: revert; `out[0..32]` zeroed
pub const PQZ_FFI_REVERT: i32 = 1;
/// `input` null with `len > 0`, `out` null, `written` null, or ([`pqz_precompile`]) `out_len < 32`; nothing written
pub const PQZ_FFI_BAD_ARGS: i32 = 2;
/// a panic in the decode / verify logic was caught (input-caused, the same on every node); `out` = `…00`
/// (CTR-PQZ-0010); worth a log line
pub const PQZ_FFI_INTERNAL: i32 = 3;
/// a fault of this node, not of the input (worker or core unavailable; Rust core: out of memory in a verifier,
/// `Error::Memory`; PQZH: a verifier buffer not reserved; C core: arena exhaustion or allocation): no result, nothing
/// written; the host must abort block processing, never treat the input as invalid
pub const PQZ_FFI_NODE_FAULT: i32 = 4;
/// the result is longer than the capacity given (an op 13 result, PQP-0054): the caller's error; nothing written, no
/// partial result, count 0
pub const PQZ_FFI_CAPACITY: i32 = 5;

/// C ABI for the node (P6f, P/Invoke; the Merkle hash plan, Task 3: PQP-0054 "The native boundary"), the precompile's
/// counted entry: the one dispatch's answer into `out` and the number of bytes written into `*written`, apart from the
/// capacity `cap`. A result longer than `cap` is [`PQZ_FFI_CAPACITY`]: nothing written, count 0. An input over
/// `MAX_INPUT` is [`PQZ_FFI_REVERT`] with the zero word (count 32; with `cap < 32` nothing written, count 0); a caught
/// input panic [`PQZ_FFI_INTERNAL`] with the zero word (count 32); a node fault [`PQZ_FFI_NODE_FAULT`], nothing
/// written, count 0. Thread-safe; never unwinds or aborts.
///
/// # Safety
/// `input` must point to `len` readable bytes (or be null with `len == 0`), `out` to `cap` writable bytes, `written` to
/// a writable `usize`.
#[no_mangle]
pub unsafe extern "C" fn pqz_precompile_bytes(
    input: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if (input.is_null() && len > 0) || out.is_null() || written.is_null() {
        return PQZ_FFI_BAD_ARGS;
    }
    *written = 0;
    if len > MAX_INPUT {
        // revert before any slice is built over the caller's buffer
        if cap >= 32 {
            std::ptr::write_bytes(out, 0, 32);
            *written = 32;
        }
        return PQZ_FFI_REVERT;
    }
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(input, len)
    };
    // a panic outside run()'s own catch (framing, the outcome match) cannot be classified: a node fault
    let (w, rc) = match catch_unwind(AssertUnwindSafe(|| run(inp))).unwrap_or(Outcome::NodeFault) {
        Outcome::Bytes(b) => (b, PQZ_FFI_OK),
        Outcome::Revert => (INVALID.to_vec(), PQZ_FFI_REVERT),
        Outcome::Panic => (INVALID.to_vec(), PQZ_FFI_INTERNAL),
        Outcome::NodeFault => return PQZ_FFI_NODE_FAULT,
    };
    if w.len() > cap {
        return PQZ_FFI_CAPACITY;
    }
    std::slice::from_raw_parts_mut(out, w.len()).copy_from_slice(&w);
    *written = w.len();
    rc
}

/// C ABI for the node (P6f, P/Invoke): see `pqz_ffi.h`. [`pqz_precompile_bytes`] with `out_len` as its capacity and
/// the count dropped, so a word op (ops 1-12, 14, 15) answers in `out[0..32]` exactly as before the counted entry; an
/// `out_len` below 32 is [`PQZ_FFI_BAD_ARGS`], an op 13 result longer than `out_len` [`PQZ_FFI_CAPACITY`].
/// Thread-safe (PQZL calls are serialised inside); never unwinds or aborts.
///
/// # Safety
/// `input` must point to `len` readable bytes (or be null with `len == 0`), `out` to `out_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pqz_precompile(
    input: *const u8,
    len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if (input.is_null() && len > 0) || out.is_null() || out_len < 32 {
        return PQZ_FFI_BAD_ARGS;
    }
    let mut n = 0;
    pqz_precompile_bytes(input, len, out, out_len, &mut n)
}

/// C ABI for the node: this build's precompile input limit, pqz-stmt's `MAX_INPUT` (the parameter set's `set.toml`
/// `max_input`: 524,288 at every set since the R0 review fix; `n2048-kmax1024` had 393,216). The node reads it from
/// the library it loads (`pqz_ffi.h`, Nethermind `PqzNative.MaxInput`; plan 5h Task 8d: no second literal), so its
/// limit is always the one `pqz_precompile` reverts above.
#[no_mangle]
pub extern "C" fn pqz_max_input() -> usize {
    MAX_INPUT
}

/// C ABI for the node (fndsa-precompile spec FP-3; the Merkle hash plan's Task 7b): the Falcon precompile's verdict on
/// FP-2's raw input `pk ‖ sig ‖ msg` at degree `2^logn` (9: `fndsa512`, 10: `fndsa1024`), one of
/// [`fndsa::PQZ_FNDSA_VERDICT_0`], [`fndsa::PQZ_FNDSA_VERDICT_1`] and [`fndsa::PQZ_FNDSA_FAULT`] (an unknown degree,
/// `input` null with `len > 0`, a library return code other than success, FORMAT or BADSIG, a caught panic); see
/// [`fndsa`]. Beside the precompile entry, not an op of it. Reads no state, writes nothing; thread-safe; never unwinds.
///
/// # Safety
/// `input` must point to `len` readable bytes (or be null with `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn pqz_fndsa_verify(logn: u32, input: *const u8, len: usize) -> i32 {
    if input.is_null() && len > 0 {
        return fndsa::PQZ_FNDSA_FAULT;
    }
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(input, len)
    };
    fndsa::verify(logn, inp)
}

/// C ABI for the node (spec CTR-PQZ-0051; plan 2026-12-13-fndsa-multi-l01 Task 11), feature `fndsa-multi`: the
/// fndsa512-multi precompile's word (`OP_VERIFY_512`'s verdict, `OP_SELFTEST`'s digest) into `out[0..32]`, with
/// `pqz_precompile`'s statuses. Bad arguments (`input` null
/// with `len > 0`, `out` null, `out_len < 32`) are [`PQZ_FFI_BAD_ARGS`], checked first, nothing written; an input over
/// [`pqz_fndsa_multi_max_input`] is [`PQZ_FFI_REVERT`] with the 32 bytes zeroed, before any byte is read; a caught panic
/// is [`PQZ_FFI_INTERNAL`] with `…00`; a node fault [`PQZ_FFI_NODE_FAULT`], nothing written; otherwise
/// [`PQZ_FFI_OK`] with `…01` or `…00`. Thread-safe; never unwinds.
///
/// # Safety
/// `input` must point to `len` readable bytes (or be null with `len == 0`), `out` to `out_len` writable bytes.
#[cfg(feature = "fndsa-multi")]
#[no_mangle]
pub unsafe extern "C" fn pqz_fndsa_multi(
    input: *const u8,
    len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if (input.is_null() && len > 0) || out.is_null() || out_len < 32 {
        return PQZ_FFI_BAD_ARGS;
    }
    if len > multi::MAX_INPUT {
        std::ptr::write_bytes(out, 0, 32);
        return PQZ_FFI_REVERT;
    }
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(input, len)
    };
    let (w, rc) = match catch_unwind(AssertUnwindSafe(|| multi::word(inp))) {
        Ok(Ok(w)) => (w, PQZ_FFI_OK),
        Ok(Err(_)) => return PQZ_FFI_NODE_FAULT,
        Err(_) => (INVALID, PQZ_FFI_INTERNAL),
    };
    std::slice::from_raw_parts_mut(out, 32).copy_from_slice(&w);
    rc
}

/// C ABI for the node (spec CTR-PQZ-0051), feature `fndsa-multi`: the fndsa512-multi input limit,
/// `FNDSA_MULTI_MAX_INPUT` = `hi(1,024)` = 1,028,154 bytes; the node reads it from the library.
#[cfg(feature = "fndsa-multi")]
#[no_mangle]
pub extern "C" fn pqz_fndsa_multi_max_input() -> usize {
    multi::MAX_INPUT
}

/// This build's pool length table (PQP-0051's schedule key, [`pool::rows`] in its order) as the C ABI writes it: per row
/// `u8(op) ‖ id (32 bytes) ‖ be32(stmtLen)`, 37 bytes; empty at a set without a pool
pub fn pool_rows_bytes() -> Vec<u8> {
    pool::rows()
        .iter()
        .flat_map(|r| {
            let mut b = Vec::with_capacity(37);
            b.push(r.op);
            b.extend_from_slice(&r.id);
            b.extend_from_slice(&(r.stmt_len as u32).to_be_bytes());
            b
        })
        .collect()
}

/// C ABI for the node (pqz-pool L1 Task 24; PQP-0051): writes [`pool_rows_bytes`] to `out` and returns the bytes
/// written; a null `out` or a `cap` below the table's size writes nothing and returns `-needed` (the caller allocates
/// and calls again); 0 at a set without a pool. Never unwinds.
///
/// # Safety
/// `out` must point to `cap` writable bytes, or be null.
#[no_mangle]
pub unsafe extern "C" fn pqz_pool_rows(out: *mut u8, cap: usize) -> isize {
    let b = pool_rows_bytes();
    let n = b.len() as isize;
    if out.is_null() || cap < b.len() {
        return -n;
    }
    // SAFETY: the caller's contract above, `b.len() <= cap`
    unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    n
}

/// Why `prove` failed.
#[cfg(feature = "prove")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// the statement does not decode (`pqz_stmt::parse`)
    Statement(Reject),
    /// PQZL: the core's error code (pqz_rt.h: 1 internal, 2 arena / memory, 3 input, 4 rejection cap; -1 node fault)
    Pqzl(i32),
    /// PQZL, C backend: the core's arena does not hold this form's prover (its text names the backend that proves it);
    /// decided from the statement's form alone, before anything is allocated
    PqzlArena(&'static str),
    /// PQZH: Ligero's message (every decryption-dependent failure is the one `pqzh_ligero::cs::NOT_DECRYPTABLE`)
    Pqzh(&'static str),
    /// a panic below (caught)
    Panic,
}

/// Prove `stmt` (op `op`) with the prover-API witness `wit` (pqz.h layouts, [`fixture`]) and 32 bytes of CSPRNG
/// output; the proof system is the statement's `proofSystemId`. On wasm32 a PQZL op 7 statement with M >
/// `pqzl::WASM_PQZL_MAX_LEGS` is refused (`Statement(Reject::Legs)`); the C backend (`pqzl-c`) refuses a form whose prover its
/// arena does not hold (`PqzlArena`). Deterministic in its inputs (both provers hedge
/// `rnd32` with the statement and the witness, CTR-PQZ-0019). Panics are caught on native builds; wasm32 builds with
/// `panic = "abort"`, so there a panic traps the instance and the cores' clearing guards (`Wiped`) do not run: the
/// embedder must drop the instance and its memory after a trap (review 3w u3-7).
///
/// ARCH-POS-0013 (no decryption oracle): whether a debit or an R_DR proof succeeds depends on the decryption of a
/// ciphertext in the statement under the witness's key. The result (proof, error, or only success or failure) goes to
/// the key holder only, never to whoever chose the ciphertext; PQZL fails with one code, PQZH with one message for
/// every decryption-dependent failure (review 3w u2-3).
#[cfg(feature = "prove")]
pub fn prove(op: u8, stmt: &[u8], wit: &[u8], rnd32: &[u8; 32]) -> Result<Vec<u8>, ProveError> {
    let st = pqz_stmt::parse(op, stmt).map_err(ProveError::Statement)?;
    let id = *st
        .proof_system_id()
        .ok_or(ProveError::Statement(Reject::Op))?;
    // wasm32: PQZL op 7 up to WASM_PQZL_MAX_LEGS (C backend per set, set.toml [pqzl_c]: the one client arena; Rust backend 8)
    let legs = match &st {
        pqz_stmt::Stmt::Multi(m) if id == PQZL_ID => m.m,
        pqz_stmt::Stmt::Aud2(x) => x.legs(),
        _ => 0,
    };
    if cfg!(target_arch = "wasm32") && legs > pqzl::WASM_PQZL_MAX_LEGS {
        return Err(ProveError::Statement(Reject::Legs));
    }
    catch_unwind(|| {
        // PQZL_SPLIT_ID (three-key spec K3-0004), the two tax ids (PTX-0021) and the two with the second auditor (SAU-0025): the
        // PQZL library, their own forms (pqz-stmt ties forms to the id)
        use pqz_stmt::{aud2, tax, PQZL_SPLIT_ID};
        if [
            PQZL_ID,
            PQZL_SPLIT_ID,
            tax::PQZL_TAX_ID,
            tax::PQZL_TAX_SPLIT_ID,
            aud2::PQZL_AUD2_ID,
            aud2::PQZL_AUD2_SPLIT_ID,
        ]
        .contains(&id)
        {
            pqzl::prove(op, stmt, wit, rnd32)
        } else {
            pqzh::prove(op, stmt, wit, rnd32).map_err(ProveError::Pqzh)
        }
    })
    .unwrap_or(Err(ProveError::Panic))
}
