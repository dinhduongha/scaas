# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the selector audit's split (ARCH-POS-41, smartcontracts/evm/test/vectors/selector_audit/): forge reading
one contract's file for every contract, and the node merging only the first file. python3
smartcontracts/evm/runs/2026-12-06-sdk-gas-selector-mutants.py check | run (`CAPPED`: another capped script, e.g. the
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

AUDIT = "smartcontracts/evm/test/governance/SelectorAudit.t.sol"
GUARD = "scaas-node/src/guard.rs"
FORGE = (
    "cd smartcontracts/evm && ${CAPPED:-../../scripts/capped} forge test --match-path test/governance/SelectorAudit.t.sol"
    " --match-test test_everySelectorIsClassified"
)
NODE = (
    "cd scaas-node && ${CAPPED:-../scripts/capped} cargo test --locked --offline -j2 --lib"
    " guard::tests::allow_lists_equal_the_selector_audit_both_directions"
)
MUTANTS = [
    (
        "forge-one-file",
        [(AUDIT, 'string.concat(PIN, "/", name, ".json")', 'string.concat(PIN, "/NormalToken.json")')],
        FORGE,
        "test_everySelectorIsClassified",
    ),
    (
        "node-first-file-only",
        [
            (
                GUARD,
                "    for p in names {\n        let f: serde_json::Map",
                "    for p in names.into_iter().take(1) {\n        let f: serde_json::Map",
            )
        ],
        NODE,
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
]

if __name__ == "__main__":
    L.main("selector", MUTANTS)
