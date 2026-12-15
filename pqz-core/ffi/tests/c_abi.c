/* C smoke test of pqz_ffi.h against libpqz_ffi.so (run.sh): the input limit, argument errors, revert, an invalid input, the
   self-test (printed: it must equal the Rust test's hash), the pool rows, one op 13 PATH through the counted entry, the
   Falcon export per kind (a header-valid frame of zero bytes reaches falcon-rs and is refused: verdict 0; an unknown
   degree and NULL with a length: the fault status), the fndsa512-multi export (its limit and statuses). Exit 0 = ok. */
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
    /* the counted entry on one op 13 PATH (PQP-0054): 2,144 bytes of zero digests at index 0; 2,048 bytes back at a
       set with a pool (one byte less of room: the capacity status, nothing written), the refusal's 32 without one */
    uint8_t *path = calloc(2144, 1), *res = malloc(2049);
    size_t wrote = 1;
    fails += path == NULL || res == NULL;
    if (path != NULL && res != NULL) {
        const size_t want = need > 0 ? 2048 : 32;
        path[0] = 13, path[2] = 1;
        memset(res, 0xEE, 2049);
        fails +=
            pqz_precompile_bytes(path, 2144, res, want - 1, &wrote) != PQZ_FFI_CAPACITY || wrote != 0 || res[0] != 0xEE;
        fails +=
            pqz_precompile_bytes(path, 2144, res, 2048, &wrote) != PQZ_FFI_OK || wrote != want || res[2048] != 0xEE;
        printf("\nc_abi: op 13 PATH %zu bytes", wrote);
    }
    free(path);
    free(res);
    /* the Falcon export (fndsa-precompile FP-3): per kind pk 897 / 1,793 and sig 666 / 1,280 bytes, then a 3-byte msg */
    const size_t pkl[2] = {897, 1793}, sigl[2] = {666, 1280};
    for (int k = 0; k < 2; k++) {
        const uint32_t logn = 9 + (uint32_t)k;
        const size_t n = pkl[k] + sigl[k] + 3;
        uint8_t *fr = calloc(n, 1);
        fails += fr == NULL;
        if (fr != NULL) {
            fr[0] = (uint8_t)logn, fr[pkl[k]] = (uint8_t)(0x30 + logn);
            fails += pqz_fndsa_verify(logn, fr, n) != PQZ_FNDSA_VERDICT_0;
            fails += pqz_fndsa_verify(logn, fr, pkl[k] + sigl[k] - 1) != PQZ_FNDSA_VERDICT_0;
            fails += pqz_fndsa_verify(logn + 2, fr, n) != PQZ_FNDSA_FAULT;
            printf("\nc_abi: fndsa logn %u zero frame %d", logn, pqz_fndsa_verify(logn, fr, n));
        }
        free(fr);
    }
    fails += pqz_fndsa_verify(9, NULL, 1) != PQZ_FNDSA_FAULT;
    /* the fndsa512-multi export (spec CTR-PQZ-0051): its limit, bad arguments, the limit + 1 (status 1, the word
       zeroed) and the limit itself (a verdict: zero keys and proof, ...00) at count 1,024 (plan Task 20: hi(1,024); was
       548,244 = hi(512) at count 512) */
    const size_t mmax = pqz_fndsa_multi_max_input();
    fails += mmax != 1028154;
    fails += pqz_fndsa_multi(NULL, 5, out, sizeof out) != PQZ_FFI_BAD_ARGS;
    uint8_t *mi = calloc(mmax + 1, 1);
    fails += mi == NULL;
    if (mi != NULL) {
        mi[0] = PQZ_FNDSA_MULTI_OP_VERIFY_512, mi[1] = 4, mi[2] = 0;
        fails += pqz_fndsa_multi(mi, mmax + 1, out, 31) != PQZ_FFI_BAD_ARGS;
        memset(out, 0xEE, sizeof out);
        fails += pqz_fndsa_multi(mi, mmax + 1, out, sizeof out) != PQZ_FFI_REVERT || out[0] != 0 || out[31] != 0;
        memset(out, 0xEE, sizeof out);
        fails += pqz_fndsa_multi(mi, mmax, out, sizeof out) != PQZ_FFI_OK || out[0] != 0 || out[31] != 0;
        printf("\nc_abi: fndsa-multi limit %zu", mmax);
    }
    free(mi);
    printf("\nc_abi: %s (%d failures)\n", fails ? "FAIL" : "ok", fails);
    return fails != 0;
}
