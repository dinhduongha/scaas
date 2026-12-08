/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/*
 * libFuzzer target `pool_merkle` (the Merkle hash plan's Task 7, PQP-0111): op 13 OP_POOL_MERKLE_HASH (PQP-0054). Feeds
 * `u8(13) || data` into the counted C ABI entry pqz_precompile_bytes (pqz_ffi.h) twice, each with room for the
 * 2,048-byte result (a PATH answer) and both buffers prefilled with a sentinel; src/lib.rs's merkle oracle checks the
 * status, the count written, the bytes, the untouched rest of each buffer and that both calls agree, against the
 * reference compression and the tree rules (never the op's own code). Seeds (seeds.py, at run time): every row of the
 * set's merkle-op.json without its op byte; at a set without a pool the one fixed input (95 zero bytes). -max_len as
 * precompile's.
 */
#include <stdlib.h>
#include <string.h>

#include "../../ffi/pqz_ffi.h"

#define CAP 2048

void pqz_fuzz_init(const char *target);
void pqz_fuzz_merkle(const uint8_t *data, size_t len, int rc1, const uint8_t *out1, size_t n1, int rc2,
                     const uint8_t *out2, size_t n2, size_t cap);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    pqz_fuzz_init("pool_merkle");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *in = malloc(size + 1), o1[CAP], o2[CAP];
    size_t n1 = (size_t)-1, n2 = (size_t)-1;
    if (in == NULL)
        abort();
    in[0] = 13;
    if (size > 0)
        memcpy(in + 1, data, size);
    memset(o1, 0xa5, CAP);
    memset(o2, 0xa5, CAP);
    const int r1 = pqz_precompile_bytes(in, size + 1, o1, CAP, &n1),
              r2 = pqz_precompile_bytes(in, size + 1, o2, CAP, &n2);
    pqz_fuzz_merkle(in, size + 1, r1, o1, n1, r2, o2, n2, CAP);
    free(in);
    return 0;
}
