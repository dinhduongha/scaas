/* C smoke test of pqz_ffi.h against libpqz_ffi.so (run.sh): the input limit, argument errors, revert, an invalid input, the
   self-test (printed: it must equal the Rust test's hash). Exit 0 = ok. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../pqz_ffi.h"

/* the build's set limit (run.sh passes set.json max_input): the library's pqz_max_input () must say the same */
#ifndef PQZ_SET_MAX_INPUT
#error "PQZ_SET_MAX_INPUT: the set's set.json max_input (run.sh)"
#endif

int main(void) {
    uint8_t out[PQZ_FFI_OUT_BYTES], st[5] = {6, 0, 0, 0, 0}, bad[5] = {1, 0, 0, 0, 0};
    int fails = 0;
    fails += pqz_max_input() != PQZ_SET_MAX_INPUT;
    fails += pqz_precompile(NULL, 5, out, sizeof out) != PQZ_FFI_BAD_ARGS;
    fails += pqz_precompile(st, 5, out, 31) != PQZ_FFI_BAD_ARGS;
    uint8_t *big = calloc(PQZ_SET_MAX_INPUT + 1, 1);
    fails += big == NULL || pqz_precompile(big, PQZ_SET_MAX_INPUT + 1, out, sizeof out) != PQZ_FFI_REVERT;
    free(big);
    memset(out, 0xEE, sizeof out);
    fails += pqz_precompile(bad, 5, out, sizeof out) != PQZ_FFI_OK || out[31] != 0 || out[0] != 0;
    fails += pqz_precompile(st, 5, out, sizeof out) != PQZ_FFI_OK;
    printf("c_abi: selftest ");
    for (int i = 0; i < 32; i++)
        printf("%02x", out[i]);
    /* the pool length table: size query, then the table; a short buffer is not written */
    ptrdiff_t need = -pqz_pool_rows(NULL, 0);
    uint8_t *rows = malloc(need + 1);
    fails += need < 0 || need % 37 != 0 || rows == NULL;
    if (rows != NULL && need > 0) {
        memset(rows, 0xEE, need + 1);
        fails += pqz_pool_rows(rows, need - 1) != -need || rows[0] != 0xEE;
        fails += pqz_pool_rows(rows, need + 1) != need || rows[need] != 0xEE;
    }
    free(rows);
    printf("\nc_abi: pool rows %td", need / 37);
    printf("\nc_abi: %s (%d failures)\n", fails ? "FAIL" : "ok", fails);
    return fails != 0;
}
