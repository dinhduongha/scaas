# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the sdk-gas-split review fixes (scratchpad RULINGS of 2026-12-06; ARCH-POS-41), one per fix: V-1 / X-3 (CI
starts the SDK job on the rule table), X-2 (one flat size-baseline rule), X-6 / X-7 (`--out` a document; a directory only a
reference one), G-4 / X-4 (one checked loader), X-5 (PqChat's app class named), X-8 (tree-secrets/ split before it goes),
X-9 (the reference merge refuses a malformed file). python3 smartcontracts/evm/runs/2026-12-06-sdk-gas-review-mutants.py
check | run (`CAPPED`: another capped script, e.g. the main checkout's pinned one)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "clients" / "scaas-sdk" / "runs"))
import mutants_lib as L

L.RUNS = "smartcontracts/evm/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-06-sdk-gas-"
L.NOT_CODE = [f":!{L.RUNS}/2026-12-06-sdk-gas-*-mutants.txt"]

CI = ".github/ci_changes.py"
SIZE = "scripts/size_gate.py"
GEN = "clients/scaas-sdk/gas/generate.py"
E2E = "smartcontracts/evm/script/pqz/e2e.py"
MAP = "smartcontracts/evm/test/vectors/sdk_gas_map.json"
TS = "clients/clientkeys/scripts/tree-secrets-files.mjs"
GAS = "clients/scaas-sdk/src/op/gas.rs"

CI_T = "python3 -I .github/ci_changes.py --self-test"
SIZE_T = "python3 -I scripts/size_gate.py --self-test"
GEN_T = "python3 -I clients/scaas-sdk/gas/test_generate.py"
# e2e's self-test prints `FAIL  <row>`; shown as `FAIL: <row>` so the runner reads the failing row
E2E_T = (
    "cd smartcontracts/evm && out=$(python3 script/pqz/e2e.py --self-test 2>&1); rc=$?;"
    " printf '%s\\n' \"$out\" | sed 's/^FAIL  /FAIL: /'; exit $rc"
)
MAP_T = "python3 -I smartcontracts/evm/script/sdk_gas.py self-test"
JS_T = (
    "cd clients/clientkeys && ${CAPPED:-../../scripts/capped} node --test"
    " --test-name-pattern 'before the old files go' test/treekem.test.js"
)
SDK_T = (
    "cd clients/scaas-sdk && ${CAPPED:-../../scripts/capped} cargo test --locked --offline -j2 --lib"
    " op::gas::tests::reference_merge_refuses_a_malformed_file"
)
MUTANTS = [
    (
        "review-ci-map-prefix-dropped",
        [(CI, '        "smartcontracts/evm/test/vectors/sdk_gas_map.json",\n', "")],
        CI_T,
        "sdk_gas_map.json",
    ),
    (
        "review-size-nested-slash",
        [(SIZE, '"src")).replace(os.sep, "-")', '"src"))')],
        SIZE_T,
        "AssertionError",
    ),
    (
        "review-size-dir-allowed",
        [(SIZE, "        if os.path.isdir(os.path.join(path, d))\n    ]", "        if False\n    ]")],
        SIZE_T,
        "AssertionError",
    ),
    (
        "review-out-json-split",
        [(GEN, '    if out.endswith(".json"):\n        return {out:', "    if False:\n        return {out:")],
        GEN_T,
        "AssertionError",
    ),
    (
        "review-out-dir-unguarded",
        [(GEN, '    if have and os.path.join(out, "table.json") not in have:', "    if False:")],
        GEN_T,
        "AssertionError",
    ),
    (
        "review-e2e-update-merge",
        [
            (
                E2E,
                '    if errs:\n        raise SystemExit(f"size baseline',
                '    if False:\n        raise SystemExit(f"size baseline',
            )
        ],
        E2E_T,
        "release_runtime: a row in two files refused",
    ),
    (
        "review-measure-dup-allowed",
        [(GEN, "                if k in m:\n", "                if False:\n")],
        GEN_T,
        "AssertionError",
    ),
    (
        "review-map-app-catchall",
        [(MAP, '    "app_3_",\n', '    "app_",\n')],
        MAP_T,
        "an app class without a rule passed",
    ),
    (
        "review-ts-rm-before-split",
        [
            (
                TS,
                "  const files = split(table);\n  rmSync(dir, { recursive: true, force: true });",
                "  rmSync(dir, { recursive: true, force: true });\n  const files = split(table);",
            )
        ],
        JS_T,
        "before the old files go",
    ),
    (
        "review-merge-ignores-other",
        [(GAS, "                _ => return None, // a row list", "                _ => {} // a row list")],
        SDK_T,
        "reference_merge_refuses_a_malformed_file",
    ),
]

if __name__ == "__main__":
    L.main("review", MUTANTS)
