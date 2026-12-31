/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
 * The C core's stack for the native test programs. __schwartz_zippel_accumulate_z3 (lazer/lnp-tbox.c) has two matrices of
 * lambda * nex * d * 72 bytes on it: 7.8 to 11.7 MiB for R_TXM2 M = 8, A = 1 (n2304-kmax4096, n2048-kmax1024), up to 12.1 MiB for
 * R_TXM16, over the usual limit of 8 MiB. 16 MiB, as pqz-ffi's worker. The main thread grows to the limit in force, so no re-exec.
 */
#ifndef PQZ_STACK_H
#define PQZ_STACK_H

#include <stdio.h>
#include <sys/resource.h>

/* 0, or -1 with an error line */
static int pqz_stack_16m(void) {
    const rlim_t bytes = (rlim_t)16 << 20;
    struct rlimit rl = {0, 0};
    getrlimit(RLIMIT_STACK, &rl);
    if (rl.rlim_cur >= bytes)
        return 0;
    rl.rlim_cur = bytes;
    if (setrlimit(RLIMIT_STACK, &rl) == 0)
        return 0;
    printf("{\"error\": \"stack limit\"}\n");
    return -1;
}

#endif
