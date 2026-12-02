# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether pool L0 (plan 2026-12-02-zether-anonymity-l0, Global Constraints): one mutant list per task, selected by
ZPOOL_TASK=<n>; each mutant names its killing test, whose failure text the output must hold. runs/mutants_lib.py on
scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused):
ZPOOL_TASK=<n> python3 runs/2026-12-02-zether-pool-l0-mutants.py check | run [name ...]
Record: runs/2026-12-02-zether-pool-<n>-mutants.txt (full output in the git-ignored .log beside it)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

POOL = "clients/zether-prover/pool"
R_POOL = (
    f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release -j2"
    " --features test-hooks"
)
GEN = f"{POOL}/gen_poseidon.py"
POS = f"{POOL}/src/poseidon.rs"
NOTE = f"{POOL}/src/note.rs"
ZP = "clients/zether-prover"
PLONK = f"{POOL}/src/plonk"
DEP = f"{POOL}/src/circuit/deposit.rs"
# R-pool-wasm; the caller exports WASM_BINDGEN (the CLI 0.2.130), as CI's job does
R_WASM = f"cd {POOL} && CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped ./wasm-smoke.sh"
R_ZP = f"cd {ZP} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2 --lib"

TASKS = {
    "2": [
        (
            "pos-rc-skip-one",
            # one accepted output dropped (a rejected draw skipped would be an equivalent mutant), 195 constants kept
            [
                (
                    GEN,
                    "    for _ in range((R_F + R_P) * T):\n",
                    "    skipped = []\n    while len(rc) < (R_F + R_P) * T:\n",
                ),
                (
                    GEN,
                    "        rc.append(v)\n",
                    "        if len(rc) == 7 and not skipped:\n            skipped.append(v)\n            continue\n        rc.append(v)\n",
                ),
            ],
            f"python3 -I {POOL}/test_gen_poseidon.py GenPoseidon.test_grain_regenerates_committed",
            "FAIL: test_grain_regenerates_committed",
        ),
        (
            "pos-out-index-0",
            [(POS, "    perm([Fr::from(tag), x, y])[1]\n", "    perm([Fr::from(tag), x, y])[0]\n")],
            f"{R_POOL} --test poseidon kat_reference",
            "kat_reference",
        ),
    ],
    "3": [
        (
            "note-nf-no-poolid",
            [(NOTE, "    Fr::from(index) + pool_id * Fr::from(1u64 << 32)\n", "    Fr::from(index)\n")],
            f"{R_POOL} --test note pool_id_separates",
            "pool_id_separates",
        ),
        (
            # the mask keyed per note (as a mask from nf would be), not by the attempt's changeLeaf
            "note-wmemo-from-nf",
            [
                (
                    NOTE,
                    "    Fr::from(w) + hash2(tag::WMEMO, nsec, change_leaf)\n",
                    "    Fr::from(w) + hash2(tag::WMEMO, nsec, Fr::zero())\n",
                )
            ],
            f"{R_POOL} --test note wmemo_equal_change_differs_by_fee",
            "wmemo_equal_change_differs_by_fee",
        ),
    ],
    "4": [
        (
            "zp-shift-32",
            [(f"{ZP}/src/pool.rs", "    shr(&h, 34)\n", "    shr(&h, 32)\n")],
            f"{R_ZP} pool_id_222_bits",
            "pool_id_222_bits",
        ),
        (
            "zp-binding-zero",
            [
                (
                    f"{ZP}/src/zether.rs",
                    "        binding: Binding::Unwrap(statement_digest),\n",
                    "        binding: Binding::Direct,\n",
                )
            ],
            f"{R_ZP} pool_tags_roundtrip",
            "pool_tags_roundtrip",
        ),
    ],
    "5": [
        (
            "plonk-drop-masking",
            [
                (
                    f"{PLONK}/prover.rs",
                    "        let now_randomizer = Fr::rand(rng);\n",
                    "        let now_randomizer = Fr::zero();\n",
                )
            ],
            f"{R_POOL} --test plonk masking_check",
            "masking_check",
        ),
        (
            # upstream's usize widths: equal on a 64-bit host, 4 bytes each on wasm32
            "plonk-usize-header",
            [
                (
                    f"{PLONK}/transcript.rs",
                    "        &domain.to_be_bytes(),\n        &inputs.to_be_bytes(),\n",
                    "        &(domain as usize).to_be_bytes(),\n        &(inputs as usize).to_be_bytes(),\n",
                )
            ],
            R_WASM,
            "ERR_ASSERTION",
        ),
    ],
    "6": [
        (
            # π_k(ζ) still in PI(ζ), its v^10 / v^11 batch term dropped
            "cp-no-batch-term",
            # (prover and verifier both: honest proofs still verify, the forged fixture must be what fails)
            [
                (f"{PLONK}/verifier.rs", "    if batch_cp {\n", "    if batch_cp && false {\n"),
                (f"{PLONK}/prover.rs", "        if batch_cp {\n", "        if batch_cp && false {\n"),
            ],
            f"{R_POOL} --test cp cp_eval_must_open_commitment",
            "forgedCpNotOpened accepted",
        ),
        (
            "cp-absorb-after-beta",
            [
                (
                    f"{PLONK}/verifier.rs",
                    "    ccp.iter().for_each(|c| t.g1(c));\n    let beta = t.challenge();\n",
                    "    let beta = t.challenge();\n    ccp.iter().for_each(|c| t.g1(c));\n",
                )
            ],
            f"{R_POOL} --test cp cp_absorbed_before_beta",
            "cp_absorbed_before_beta",
        ),
        (
            "cp-one-blinder",
            [(f"{PLONK}/prover.rs", "        let r1 = Fr::rand(rng);\n", "        let r1 = Fr::zero();\n")],
            f"{R_POOL} --test cp b3_coefficient_fresh_nonzero",
            "b3_coefficient_fresh_nonzero",
        ),
    ],
    "7": [
        (
            "dep-drop-leaf",
            [(DEP, "    c.enforce_equal(cm, leaf)?;\n", "    let _ = (cm, leaf);\n")],
            f"{R_POOL} --test deposit cheat_leaf",
            "cheat_leaf",
        ),
        (
            "dep-drop-cp-copy",
            [
                (
                    DEP,
                    "    let row = committing_gate(&mut c, v)?;\n",
                    "    let fresh = c.create_variable(value)?;\n    let row = committing_gate(&mut c, fresh)?;\n",
                )
            ],
            f"{R_POOL} --test deposit cheat_committed_v_wire",
            "cheat_committed_v_wire",
        ),
        (
            "dep-drop-selector-gate",
            [(DEP, "    gadgets::selector_exercise(&mut c)?;\n", "")],
            f"{R_POOL} --test deposit every_selector_live",
            "is the identity",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("ZPOOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPOOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-zether-pool")
