# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the tree secrets' split (ARCH-POS-41, smartcontracts/vectors/pqchat/tree-secrets/): each reader dropping its
last file, the Rust reader's sort, the JS and forge readers' number and name checks and the writer's slug check skipped.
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
    " --match-test 'test_(treeSecrets_layoutRefusals|scenario_worldCount|scenario_pathlessNames)'"
)
MUTANTS = [
    (
        "js-drops-last",
        [(JS, "readdirSync(join(dir, part)).sort();", "readdirSync(join(dir, part)).sort().slice(0, -1);")],
        JS_T,
        "every file read once",
    ),
    ("js-name-check-skipped", [(JS, "if (f !== want) throw", "if (false) throw")], JS_T, "are refused"),
    ("js-slug-twice-allowed", [(JS, "if (!s || seen.has(s)) throw", "if (!s) throw")], JS_T, "are refused"),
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
        [
            (
                SOL,
                '.readDir(string.concat(dir, "/scenarios"));',
                '.readDir(string.concat(dir, "/scenarios"));\n        assembly ("memory-safe") {\n            mstore(e, sub(mload(e), 1))\n        }',
            )
        ],
        SOL_T,
        "test_scenario_worldCount",
    ),
    (
        "sol-number-check-skipped",
        [(SOL, "require(i < e.length && rows[i].length == 0,", "require(i < e.length,")],
        SOL_T,
        "test_treeSecrets_layoutRefusals",
    ),
    (
        "sol-name-check-skipped",
        [
            (
                SOL,
                "require(keccak256(f) == keccak256(bytes(want)),",
                "require(true || keccak256(f) == keccak256(bytes(want)),",
            )
        ],
        SOL_T,
        "test_treeSecrets_layoutRefusals",
    ),
]

if __name__ == "__main__":
    L.main("tree-secrets", MUTANTS)
