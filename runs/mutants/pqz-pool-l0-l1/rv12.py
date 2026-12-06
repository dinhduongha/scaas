# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv12 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18, VBIN

CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
KAT = "smartcontracts/vectors/pqz/pqz_kat.py"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"
T_KAT = "python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool n2304-kmax4096"

# L0 review group 12, coverage (Codex E-16, V-6, V-12; Fable V-4): every --check refuses a missing set, stage or variant
MUTANTS = [
    (
        "rv12-rust-typed-optional",
        [(VBIN, 'if only != Some("notes") && !dir.join("typed.json").exists() {', "if false {")],
        T18,
        "full_check_refuses_missing_typed",
    ),
    (
        "rv12-js-sets-found",
        [(CKV, "    : readdirSync(SETS_DIR)\n", "    : sets()\n        .concat([])\n")],
        TJS,
        "a full check refuses a missing set or stage",
    ),
    (
        "rv12-js-notes-optional",
        [(CKV, "      bad.push(`missing ${set}/notes.json`);\n", "")],
        TJS,
        "a full check refuses a missing set or stage",
    ),
    (
        "rv12-kat-coverage-unread",
        [(KAT, '    bad = pool_coverage(gs, j["rows"])\n', "    bad = []\n")],
        T_KAT,
        "a duplicated corpus not refused",
    ),
]
