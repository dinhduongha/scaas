# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK reference table's split (ARCH-POS-41, clients/scaas-sdk/gas/reference/): the SDK merging the files
without their verify rows, and the generator writing every row into one contract's file. python3
smartcontracts/evm/runs/2026-12-06-sdk-gas-reference-mutants.py check | run (`CAPPED`: another capped script, e.g. the
main checkout's pinned one)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "clients" / "scaas-sdk" / "runs"))
import mutants_lib as L

L.RUNS = "smartcontracts/evm/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-06-sdk-gas-"
L.NOT_CODE = [f":!{L.RUNS}/2026-12-06-sdk-gas-*-mutants.txt"]

GAS = "clients/scaas-sdk/src/op/gas.rs"
GEN = "clients/scaas-sdk/gas/generate.py"
SDK = "cd clients/scaas-sdk && ${CAPPED:-../../scripts/capped} cargo test --locked --offline -j2 --lib op::gas::tests"
CHECK = "python3 -I clients/scaas-sdk/gas/generate.py --check || { echo 'FAIL: generate --check'; exit 1; }"
MUTANTS = [
    (
        "merge-drops-verify",
        [
            (
                GAS,
                '                ("verify", serde_json::Value::Array(r)) => verify.extend(r),',
                '                ("verify", serde_json::Value::Array(r)) => verify.extend(r.into_iter().take(0)),',
            )
        ],
        SDK,
        "op::gas::tests",
    ),
    (
        "split-one-file",
        [(GEN, 'files.setdefault(contract_of(key(r), rules) + ".json", {})', 'files.setdefault("Token.json", {})')],
        CHECK,
        "generate",
    ),
]

if __name__ == "__main__":
    L.main("reference", MUTANTS)
