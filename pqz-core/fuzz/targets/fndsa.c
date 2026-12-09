/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/*
 * libFuzzer target `fndsa` (fndsa-precompile spec FP-8; the Merkle hash plan's Task 7c): the Falcon verify export
 * pqz_fndsa_verify (pqz_ffi.h). The first byte selects the degree (its low bit: 0 = Falcon-512, logn 9; 1 = Falcon-1024,
 * logn 10), the rest is the raw frame `pk || sig || msg`; the export is called twice and src/lib.rs's oracle requires a
 * verdict 0 or 1 (the fault status or an illegal one is a finding), the same both times, and no panic (the panic hook
 * aborts). It counts, per kind, the 1 verdicts and the refusals after the length and header checks. Seeds (seeds.py, at
 * run time): every `wire` row of smartcontracts/vectors/fndsa/verify.json behind its selector byte. run.sh gives it
 * -max_len=68610 (1 + 1,280 + 1,793 + 65,536 for the longest row, fndsa-precompile FP-7 revision 10) and refuses a
 * longer seed.
 */
#include <stddef.h>
#include <stdint.h>

#include "../../ffi/pqz_ffi.h"

void pqz_fuzz_init(const char *target);
void pqz_fuzz_fndsa(const uint8_t *frame, size_t len, uint32_t logn, int rc1, int rc2);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    pqz_fuzz_init("fndsa");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;
    const uint32_t logn = (data[0] & 1) ? 10 : 9;
    const int r1 = pqz_fndsa_verify(logn, data + 1, size - 1), r2 = pqz_fndsa_verify(logn, data + 1, size - 1);
    pqz_fuzz_fndsa(data + 1, size - 1, logn, r1, r2);
    return 0;
}
