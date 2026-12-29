# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T3 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of the deploy scripts' chain_uid
(the word derived from block 0 and the chain id, NET-ALL-22) or of the table's checks (NET-ALL-25) and must fail its test
(runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing
from HEAD refused): python3 runs/2026-12-02-chain-uid-derived-t3-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm/"
BOOK = EVM + "script/DeployBook.sol"
PY = EVM + "script/deploybook.py"
E2E = EVM + "script/pqz/e2e.py"
PQV = EVM + "script/pq_verifiers.py"
CHAT = EVM + "script/deploy_pqchatstore.py"
T_PY = "cd smartcontracts/evm && python3 -I script/test_deploybook.py"
T_SOL = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/governance/DeployBook.t.sol"
T_CTX = "cd smartcontracts/evm && python3 -I script/pqz/test_set_ctx.py"
T_PQV = "cd smartcontracts/evm && python3 -I script/test_pq_verifiers.py"
T_CHAT = "cd smartcontracts/evm && python3 -I script/test_deploy_pqchatstore.py"
MUTANTS = [
    (
        "table() derivation check removed",
        [(PY, 'if int(g, 16) == 0 or r["chainUid"].lower() != chain_uid(g, r["chainId"]):', "if int(g, 16) == 0:")],
        T_PY,
        "FAIL derivation_checked",
    ),
    (
        "_bookRowsAt derivation check removed",
        [
            (
                BOOK,
                "if (r[i].genesisHash == bytes32(0) || r[i].chainUid != ChainUid.derive(r[i].genesisHash, r[i].chainId)) {",
                "if (r[i].genesisHash == bytes32(0)) {",
            )
        ],
        T_SOL,
        "test_tableCheckedWhole",
    ),
    (
        "table() CHAIN_UID_PRIVATE compares chainUid",
        [
            (
                PY,
                'o["genesisHash"].lower() == r["genesisHash"].lower()]',
                'o["chainUid"].lower() == r["chainUid"].lower()]',
            )
        ],
        T_PY,
        "FAIL private_genesis_refused",
    ),
    (
        "_bookRowsAt CHAIN_UID_PRIVATE compares chainUid",
        [
            (
                BOOK,
                "if (k != i && r[k].genesisHash == r[i].genesisHash) {",
                "if (k != i && r[k].chainUid == r[i].chainUid) {",
            )
        ],
        T_SOL,
        "test_privateGenesisRefused",
    ),
    (
        "resolve CHAIN_UID_PRIVATE compares chainUid",
        [(PY, 'if r["private"] and r["genesisHash"].lower() == g:', 'if r["private"] and r["chainUid"].lower() == g:')],
        T_PY,
        "FAIL private_genesis_refused",
    ),
    (
        "_bookKey CHAIN_UID_PRIVATE compares chainUid",
        [
            (
                BOOK,
                "if (r[i].priv && ChainUid.derive(r[i].genesisHash, block.chainid) == uid) priv = r[i].key;",
                "if (r[i].priv && r[i].chainUid == uid) priv = r[i].key;",
            )
        ],
        T_SOL,
        "test_privateGenesisRefused",
    ),
    (
        "resolve matches the raw genesis",
        [(PY, "uid = chain_uid(_block0(chain_id, genesis), int(chain_id))", "uid = _block0(chain_id, genesis)")],
        T_PY,
        # the first check, "a known chain resolves" (d.resolve(*SCAAS)): the testnet's own block 0 is refused (BookError exits)
        "CHAIN_UID_PRIVATE: chain 22779 has the genesis of the private chain scaas-testnet (22779)",
    ),
    (
        "_chainUid returns block 0",
        [(BOOK, "u = ChainUid.derive(block0, block.chainid);", "u = block0;")],
        T_SOL,
        "test_chainUidDerived",
    ),
    (
        "_chainUid's zero guard moved from block 0 to the word",
        [
            (BOOK, '        require(block0 != bytes32(0), "RPC gave no block 0 hash");\n', ""),
            (
                BOOK,
                "u = ChainUid.derive(block0, block.chainid);",
                'u = ChainUid.derive(block0, block.chainid);\n        require(u != bytes32(0), "RPC gave no block 0 hash");',
            ),
        ],
        T_SOL,
        "test_chainUidDerived",
    ),
    (
        "_chainUid's RPC chain id check removed",
        [
            (
                BOOK,
                '        require(rpcChainId == block.chainid, "block.chainid differs from the RPC\'s eth_chainId");\n',
                "",
            )
        ],
        T_SOL,
        "test_chainUidDerived",
    ),
    (
        "set_ctx stores block 0",
        [
            (
                E2E,
                "CTX[:] = [chain, bytes.fromhex(deploybook.chain_uid(block0, chain)[2:])]",
                "CTX[:] = [chain, bytes.fromhex(block0[2:])]",
            )
        ],
        T_CTX,
        "AssertionError",
    ),
    (
        "pq_verifiers back to its own row match",
        [
            (
                PQV,
                "row = deploybook.row(chain, block0)",
                'row = next((r for r in deploybook.rows() if r["chainId"] == chain and r["chainUid"].lower() == block0), None)',
            )
        ],
        T_PQV,
        "the flagged row was not found",
    ),
    (
        "deploy_pqchatstore header given block 0",
        [(CHAT, "uid = deploybook.chain_uid(block0, cid)", "uid = block0")],
        T_CHAT,
        "book_entry_under_the_chain_key",
    ),
]

if __name__ == "__main__":
    main("t3", MUTANTS, prefix="2026-12-02-chain-uid-derived")
