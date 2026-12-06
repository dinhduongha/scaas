# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the gas-split follow-up (the sdk-gas-split fix check's FC-1..FC-3; the runners' refusal of a run of no
test), one per item. python3 smartcontracts/evm/runs/2026-12-06-sdk-gas-followup-mutants.py check | run (`CAPPED`:
another capped script, e.g. the main checkout's pinned one)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "clients" / "scaas-sdk" / "runs"))
import mutants_lib as L

L.RUNS = "smartcontracts/evm/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-06-sdk-gas-"
L.NOT_CODE = [f":!{L.RUNS}/2026-12-06-sdk-gas-*-mutants.txt"]

SIZE = "scripts/size_gate.py"
CI = ".github/ci_changes.py"
E2E = "smartcontracts/evm/script/pqz/e2e.py"
LIB = "runs/mutants_lib.py"
GUARD = "scripts/mutant_guard.py"

SIZE_T = "python3 -I scripts/size_gate.py --self-test"
CI_T = "python3 -I .github/ci_changes.py --self-test"
# FC-3: the contract-evm step `e2e.py --self-test (offline)` as ci.yml writes it, its run lines run in smartcontracts/evm;
# e2e's `FAIL  <row>` shown as `FAIL: <row>`
STEP = (
    "import re,sys; s=open('../../.github/workflows/ci.yml').read();"
    " b=s.split('- name: e2e.py --self-test (offline)',1)[1].split('run: |',1)[1];"
    " import itertools; print('\\n'.join(l.strip() for l in itertools.takewhile("
    " lambda l: l.startswith(' ' * 10), b.splitlines()[1:])))"
)
# npm, the step's heavy command, through scripts/capped (`CAPPED` or the worktree's) as every heavy run here
FC3_T = (
    'cd smartcontracts/evm && C="${CAPPED:-$(cd ../.. && pwd)/scripts/capped}"; export C;'
    f' out=$(sh -e -c "npm() {{ \\"\\$C\\" npm \\"\\$@\\"; }}; $(python3 -I -c "{STEP}")" 2>&1); rc=$?;'
    " printf '%s\\n' \"$out\" | sed 's/^FAIL  /FAIL: /'; exit $rc"
)
LIB_T = "python3 -I runs/test_mutants_lib.py"
MUTANTS = [
    (
        "fc1-non-json-allowed",
        [(SIZE, '        elif not d.endswith(".json"):', "        elif False:")],
        SIZE_T,
        "AssertionError",
    ),
    (
        "fc2-forge-prefix-dropped",
        [(CI, '        "smartcontracts/evm/test/pqchat/PqChatGas.t.sol",\n', "")],
        CI_T,
        "PqChatGas.t.sol",
    ),
    (
        "fc3-step-misses-a-duplicate",
        [
            (
                E2E,
                '    if errs:\n        raise SystemExit(f"size baseline',
                '    if False:\n        raise SystemExit(f"size baseline',
            )
        ],
        FC3_T,
        "release_runtime: a row in two files refused",
    ),
    (
        "mlib-mutant-zero-allowed",
        [(LIB, "                    if not p.timeout and G.ran_nothing(text):", "                    if False:")],
        LIB_T,
        "test_mutant_of_no_test_refused",
    ),
    (
        "mlib-node-count-ignored",
        [(GUARD, '    r"^ℹ tests (\\d+)",', '    r"^ℹ testsX (\\d+)",')],
        LIB_T,
        "test_counts_of_each_runner",
    ),
]

if __name__ == "__main__":
    L.main("followup", MUTANTS)
