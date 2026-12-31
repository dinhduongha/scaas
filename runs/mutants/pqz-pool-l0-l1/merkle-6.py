# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 6 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-6):
the link's fields in the stored form for linkHash (op 14), packed by each of the three packers itself.
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import VBIN, kat_pool

JS = "clients/clientkeys/src/pqz-pool.js"
KAT = "smartcontracts/vectors/pqz/pqz_kat.py"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"
TKAT = "python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool n2304-kmax4096"
BE = "                    |w: &[u64]| hex(&w.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>());\n"

MUTANTS = [
    # clientkeys hashes the be8 form (64 bits a lane: no packing)
    (
        "lk-pack-be8",
        [(JS, "map((x) => hex(poolPack(x, packBits)))", "map((x) => hex(poolPack(x, 64)))")],
        TJS,
        "linkHash over the packed fields",
    ),
    # the Rust stage notes writes linkU / linkV packed (opening::pack) instead of expanded
    (
        "lk-notes-packed",
        [
            (
                VBIN,
                BE,
                "                    |w: &[u64]| hex(&pqz_ffi::opening::pack(\n"
                "                            &w.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>(),\n"
                "                        ));\n",
            )
        ],
        kat_pool("notes"),
        "u_l = notes.json's linkU",
    ),
    # pqz_kat.py packs at 64 bits (the be8 form)
    (
        "lk-pack-width",
        [(KAT, 'pu, pv = pack_stored(fv["u_l"]), pack_stored(fv["v_l"])', 'pu, pv = fv["u_l"], fv["v_l"]')],
        TKAT,
        "linkHash = typed.json's",
    ),
]
