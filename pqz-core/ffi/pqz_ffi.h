/*
 * pqz-ffi C ABI (P6e Task 7, plan D10; pq-zero-knowledge.md §9.1, CTR-PQZ-0010): the PQZ precompile for the node (P6f,
 * Nethermind P/Invoke). Hand-written; tests/c_abi.c compiles against it and links libpqz_ffi (run.sh), and the Rust
 * test `header_matches` checks every constant here against the crate.
 *
 * input  = u8(op) || be32(len(stmt)) || stmt || proof   (op 1..5, 7 and 16, the taxed payment under its
 *          PQZL_TAX_ID only; op 6 = SELFTEST, exactly 06 00000000; at a
 *          set with a pool the pool ops 8..12 and 14, and op 15 = the pool self-test, exactly 0f 00000000, PQP-0050 / 0051)
 * output = 32 bytes: ...01 valid, ...00 anything else (malformed, unknown op / opTag / proofSystemId, wrong length,
 *          non-canonical encoding, failed check), or the self-test hash for op 6 and the pool digest for op 15;
 *          op 13 (OP_POOL_MERKLE_HASH, PQP-0054; at a set with a pool) answers 64 or 128 bytes (APPEND) or 2,048 (PATH),
 *          and its refusal the 32-byte zero word: pqz_precompile_bytes reports the count written
 *
 * Thread-safe (the PQZL core's calls, Rust by default or the C core, are serialised inside, one process-wide lock,
 * and run on one worker thread with its own 16 MiB stack); never unwinds, aborts or exits (native builds;
 * except Rust's abort on a failed heap allocation; a panic = abort build does not compile; and with the opt-in C core,
 * feature pqzl-c, an arena exhaustion inside LaZer is a trap, SIGILL: README "Arenas"). The
 * caller's stack: 1 MiB suffices (test one_mib_stack).
 */
#ifndef PQZ_FFI_H
#define PQZ_FFI_H

#include <stddef.h>
#include <stdint.h>

#define PQZ_FFI_OK 0       /* out[0..n] holds the result: n = 32 for a word, 64 / 128 / 2,048 for an op 13 result */
#define PQZ_FFI_REVERT 1   /* len > pqz_max_input (): the precompile reverts (consumes all gas); out[0..32] zeroed */
#define PQZ_FFI_BAD_ARGS 2 /* input NULL with len > 0, out NULL, written NULL, or (pqz_precompile) out_len < 32:
                              nothing written */
#define PQZ_FFI_INTERNAL 3 /* a panic in the decode / verify logic was caught: input-caused, the same on every
                              node; out = ...00 (the input is invalid); log it */
#define PQZ_FFI_NODE_FAULT 4 /* a fault of this node, not of the input (worker or core unavailable; Rust core: out of
                                memory in a verifier, Error::Memory; PQZH: a verifier buffer not reserved; C core:
                                arena exhaustion or reservation failure):
                                no result, out untouched; abort block processing, never treat the input as invalid
                                (controller 2026-10-14) */
#define PQZ_FFI_CAPACITY 5 /* the result is longer than the capacity given (an op 13 result, PQP-0054): the caller's
                              error; nothing written, no partial result, count 0 */

#define PQZ_FFI_OUT_BYTES 32

/* pqz_fndsa_verify's statuses (fndsa-precompile FP-3, controller call 8); any other value is illegal (a fault) */
#define PQZ_FNDSA_VERDICT_0 0 /* the word 0: a frame shorter than PK + SIG, a wrong header, or falcon-rs's FORMAT / BADSIG */
#define PQZ_FNDSA_VERDICT_1 1 /* the word 1: the signature verifies */
#define PQZ_FNDSA_FAULT 2     /* never a word: an unknown degree, input NULL with len > 0, any other falcon-rs code
                                 (SIZE, BADARG, INTERNAL, RANDOM, unknown) or a caught panic; abort block processing */

/* pqz_fndsa_multi's ops: a Falcon-512 aggregate, the self-test (spec CTR-PQZ-0052); the input limit is the library's,
   pqz_fndsa_multi_max_input () */
#define PQZ_FNDSA_MULTI_OP_VERIFY_512 1
#define PQZ_FNDSA_MULTI_OP_SELFTEST 2 /* the input is exactly this byte: the self-test digest (CTR-PQZ-0052) */

#ifdef __cplusplus
extern "C" {
#endif

/* the 32-byte entry: pqz_precompile_bytes with out_len as the capacity and the count dropped (out_len < 32:
   PQZ_FFI_BAD_ARGS); every word op answers in out[0..32] */
int pqz_precompile (const uint8_t *input, size_t len, uint8_t *out, size_t out_len);

/* the counted entry (PQP-0054 "The native boundary"): the status, and in *written the number of bytes written to out,
   apart from the capacity cap. A result longer than cap: PQZ_FFI_CAPACITY, nothing written, count 0. Revert: the zero
   word, count 32 (cap < 32: nothing written, count 0); a caught input panic: the zero word, count 32; a node fault:
   nothing written, count 0. */
int pqz_precompile_bytes (const uint8_t *input, size_t len, uint8_t *out, size_t cap, size_t *written);

/* the library's precompile input limit (pqz-stmt MAX_INPUT of the parameter set it was built for, set.toml max_input:
   524,288 at every set since the R0 review fix; n2048-kmax1024 had 393,216). The node takes its
   limit from here (plan 5h Task 8d: no second literal). */
size_t pqz_max_input (void);

/* the library's pool length table (pqz-pool L1 Task 24, PQP-0051: the schedule's pool rows are keyed by it): per row
   u8(op) || proofSystemId (32 bytes) || be32(stmtLen), 37 bytes, in the library's order. Writes the table to out and
   returns the bytes written; out NULL or cap below the table's size: nothing written, returns -(the size needed);
   0 at a parameter set without a pool. */
ptrdiff_t pqz_pool_rows (uint8_t *out, size_t cap);

/* the Falcon precompile's verdict (fndsa-precompile FP-2, FP-3), beside the PQZ precompile and not an op of it: logn 9
   (fndsa512: pk 897 bytes, padded sig 666) or 10 (fndsa1024: 1,793, 1,280); input = pk || sig || msg, split at those
   lengths, msg every byte after (empty included). Returns one of the three PQZ_FNDSA_* statuses; reads no state,
   writes nothing; thread-safe; never unwinds. */
int pqz_fndsa_verify (uint32_t logn, const uint8_t *input, size_t len);

/* the fndsa512-multi precompile's word (spec CTR-PQZ-0051, 0052; in a library built with feature fndsa-multi):
   input = op || be16(count) || message (32) || keys (897 each) || proof. Into out[0..32]: ...01 or ...00 with
   PQZ_FFI_OK; the PQZ_FFI_* statuses of pqz_precompile: PQZ_FFI_BAD_ARGS (input NULL with len > 0, out NULL,
   out_len < 32; nothing written), checked first; PQZ_FFI_REVERT for len > pqz_fndsa_multi_max_input () (the call
   fails; out[0..32] zeroed); PQZ_FFI_INTERNAL (a caught panic; ...00); PQZ_FFI_NODE_FAULT (nothing written; abort
   block processing). Thread-safe; never unwinds. */
int pqz_fndsa_multi (const uint8_t *input, size_t len, uint8_t *out, size_t out_len);

/* the fndsa512-multi input limit, FNDSA_MULTI_MAX_INPUT (1,028,154 bytes, hi(1,024)): the node takes it from here */
size_t pqz_fndsa_multi_max_input (void);

#ifdef __cplusplus
}
#endif

#endif
