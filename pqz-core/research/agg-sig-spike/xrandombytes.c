/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/* randombytes() for the wasm32-wasi build (xbuild.sh), in place of LaBRADOR's randombytes.c, which has no WASI branch:
 * getentropy() is WASI's random_get, at most 256 bytes per call. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

void randombytes(uint8_t *out, size_t outlen) {
    while (outlen > 0) {
        size_t len = outlen > 256 ? 256 : outlen;
        if (getentropy(out, len) != 0)
            abort();
        out += len;
        outlen -= len;
    }
}
