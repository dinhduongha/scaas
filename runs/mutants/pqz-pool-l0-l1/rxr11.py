# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutant of cx R-11 + Fable C-2 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this
directory)."""

CT = "pqz-core/pqzh/ligero/runs/ct.sh"

MUTANTS = [
    (
        # the cth binary built with the cheat hooks again: ct refuses it (exit 2), so cth fails
        "rx-r11-ct-with-hooks",
        [(CT, "--features ctgrind${4:+,set-$4} --bin ct", "--features ctgrind,test-hooks${4:+,set-$4} --bin ct")],
        "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} pqz-core/pqzh/ligero/runs/ct.sh mut-rx 1 1"
        " n2304-kmax4096; rc=$?; grep -m1 -h 'ct: built' pqz-core/pqzh/ligero/runs/ct-mut-rx.txt;"
        " rm -f pqz-core/pqzh/ligero/runs/ct-mut-rx.txt; exit $rc",
        "ct: built with test-hooks",
    ),
]
