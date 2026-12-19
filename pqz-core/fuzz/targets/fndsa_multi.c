/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/*
 * libFuzzer target `fndsa_multi` (plan 2026-12-13-fndsa-multi-l01 Task 10, spec CTR-PQZ-0055): the fndsa512-multi
 * precompile input (CTR-PQZ-0052) through the crate's `verify`, over edited valid inputs. Seeds (seeds.py, at run time):
 * every `kat` and `negative` input of smartcontracts/vectors/fndsa-multi/vectors.json. The oracle (src/lib.rs,
 * pqz_fuzz_fndsa_multi): the same verdict twice, never `Fault`, valid only on an unmodified `kat` input.
 */
#include <stddef.h>
#include <stdint.h>

void pqz_fuzz_init(const char *target);
void pqz_fuzz_fndsa_multi(const uint8_t *data, size_t len);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    pqz_fuzz_init("fndsa_multi");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    pqz_fuzz_fndsa_multi(data, size);
    return 0;
}
