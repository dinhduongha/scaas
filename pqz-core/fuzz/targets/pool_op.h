/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/*
 * The libFuzzer targets `pool_op8` … `pool_op12`, `pool_op14`, `pool_op15`, `pool_op17` and `pool_op20` … `pool_op22` (pqz-pool L1 Task 25; PQP-0050, PQP-0051;
 * op 15 the pool self-test, op 13 until the owner's numbering of 2026-12-08): each fixes the op byte
 * POOL_OP and feeds `u8(POOL_OP) || data` into the C ABI pqz_precompile (pqz_ffi.h) twice; src/lib.rs's precompile
 * oracle checks the two results (status, determinism, the verdict: `...01` exactly for the unmodified honest inputs,
 * the pool's stored positives among them; op 15's digest exactly for `0f 00000000`; `...00` otherwise).
 * Seeds (seeds.py, at run time): the op's stored positives and named negatives of smartcontracts/vectors/pqz-pool/<set>/
 * without their op byte; op 15: its exact input and two neighbours; ops 17 and 22: also one decodable statement per form. -max_len as precompile's.
 * `tax_op16` (R_TX_TAX, not a pool op) is the same body under its own name OP_TARGET.
 */
#include <stdlib.h>
#include <string.h>

#include "../../ffi/pqz_ffi.h"

void pqz_fuzz_init(const char *target);
void pqz_fuzz_check(const uint8_t *data, size_t len, int rc1, const uint8_t *out1, int rc2, const uint8_t *out2);

#define STR2(x) #x
#define STR(x) STR2(x)
#ifndef OP_TARGET
#define OP_TARGET "pool_op" STR(POOL_OP)
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    pqz_fuzz_init(OP_TARGET);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *in = malloc(size + 1), o1[32] = {0}, o2[32] = {0};
    if (in == NULL)
        abort();
    in[0] = POOL_OP;
    if (size > 0)
        memcpy(in + 1, data, size);
    const int r1 = pqz_precompile(in, size + 1, o1, sizeof o1), r2 = pqz_precompile(in, size + 1, o2, sizeof o2);
    pqz_fuzz_check(in, size + 1, r1, o1, r2, o2);
    free(in);
    return 0;
}
