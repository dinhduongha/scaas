# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the tree secrets' split (ARCH-POS-41, smartcontracts/vectors/pqchat/tree-secrets/): each reader dropping its
last file or taking the files out of number order, the JS reader's name check and the writer's slug check skipped.
python3 smartcontracts/evm/runs/2026-12-06-sdk-gas-tree-secrets-mutants.py check | run (`CAPPED`: another capped
script, e.g. the main checkout's pinned one)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "clients" / "scaas-sdk" / "runs"))
import mutants_lib as L

L.RUNS = "smartcontracts/evm/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-06-sdk-gas-"
L.NOT_CODE = [f":!{L.RUNS}/2026-12-06-sdk-gas-*-mutants.txt"]

JS = "clients/clientkeys/scripts/tree-secrets-files.mjs"
RS = "clients/ua-rs/tests/support/tree_secrets.rs"
SOL = "smartcontracts/evm/test/pqchat/PqChatTreeCommit.t.sol"
JS_T = "cd clients/clientkeys && ${CAPPED:-../../scripts/capped} node --test test/treekem.test.js"
RS_T = (
    "cd clients/ua-rs && ${CAPPED:-../../scripts/capped} cargo test --locked --offline -j2 --features app-core,vectors"
    " --test tree tree_secrets_layout"
)
SOL_T = (
    "cd smartcontracts/evm && ${CAPPED:-../../scripts/capped} forge test --match-path test/pqchat/PqChatTreeCommit.t.sol"
    " --match-test 'test_scenario_(worldCount|pathlessNames)'"
)
MUTANTS = [
    (
        "js-drops-last",
        [(JS, "readdirSync(join(dir, part)).sort();", "readdirSync(join(dir, part)).sort().slice(0, -1);")],
        JS_T,
        "treekem.test.js",
    ),
    ("js-name-check-skipped", [(JS, "if (f !== want) throw", "if (false) throw")], JS_T, "treekem.test.js"),
    ("js-slug-twice-allowed", [(JS, "if (!s || seen.has(s)) throw", "if (!s) throw")], JS_T, "treekem.test.js"),
    (
        "rs-drops-last",
        [
            (
                RS,
                "names(dir.join(part))\n            .iter()",
                "names(dir.join(part))\n            .iter()\n            .rev()\n            .skip(1)\n            .rev()",
            )
        ],
        RS_T,
        "tree_secrets_layout",
    ),
    ("rs-sort-skipped", [(RS, "        n.sort();", "        n.dedup();")], RS_T, "tree_secrets_layout"),
    (
        "sol-drops-last",
        [(SOL, "for (uint256 k; k < e.length; ++k) {", "for (uint256 k; k + 1 < e.length; ++k) {")],
        SOL_T,
        "test_scenario_worldCount",
    ),
    (
        "sol-number-order-skipped",
        [(SOL, "uint256 i = (uint8(f[0]) - 48) * 10 + uint8(f[1]) - 48;", "uint256 i = k;")],
        SOL_T,
        "test_scenario_pathlessNames",
    ),
]

if __name__ == "__main__":
    L.main("tree-secrets", MUTANTS)
