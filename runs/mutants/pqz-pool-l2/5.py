# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 5's mutants (plan 2026-12-05-pqz-anonymity-l2): the note tree on both paths (PQP-0007), the pool constant
(PQP-0006), the stand-in's op 13 replay (controller call 4), and the empty-subtree output of gen_pool_hash.py (controller
call 22's class); loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

TREE = "smartcontracts/evm/src/pqz/pool/PqzPoolTree.sol"
STORE = "smartcontracts/evm/src/pqz/pool/PqzPoolStore.sol"
STAND = "smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol"
GEN = "pqz-core/params/sets/gen_pool_hash.py"
T = "test/pqz/pool/PqzPoolTree.t.sol"
FULL_CHECK = "if (uint256(t.nextIndex) + t.reservedLeaves >= CAPACITY) revert TreeFull();"
INSERT_HEAD = "        requireFree(t);\n        n = t.nextIndex;\n"
FRONTIER_WRITE = "if (n != CAPACITY - 1) t.frontier[lowestZero(n)] = node;"
OP13 = "    function _op13(bytes calldata input) internal returns (bytes memory) {\n"
LEN_CHECK = "if (!ok || ans.length != want) revert PoolMerkleHashFailed();"


def tree(name, edits, test):
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    tree(
        "tree-ring-29",
        [(TREE, "uint256 internal constant RING = 30;", "uint256 internal constant RING = 29;")],
        "test_ring_keepsLast30",
    ),
    tree(
        "tree-full-ignores-reserved",
        [(TREE, FULL_CHECK, "if (uint256(t.nextIndex) >= CAPACITY) revert TreeFull();")],
        "test_reserved_countsAgainstCapacity",
    ),
    tree(
        "tree-full-off-by-one",
        [(TREE, FULL_CHECK, "if (uint256(t.nextIndex) + t.reservedLeaves >= CAPACITY - 1) revert TreeFull();")],
        "test_lastIndexAccepted",
    ),
    tree("tree-leaf-not-stored", [(TREE, "        t.leaves[n] = leaf;\n", "")], "test_everyLeafStored"),
    tree(
        "dom-token-omitted",
        [
            (
                STORE,
                'abi.encodePacked("SCAAS-POOL-DOM-V0", chainUid, token, ctr)',
                'abi.encodePacked("SCAAS-POOL-DOM-V0", chainUid, ctr)',
            )
        ],
        "test_poolDom_rows",
    ),
    # PQP-0007's five
    tree(
        "tree-node-at-other-zero-bit",
        [(TREE, FRONTIER_WRITE, "if (n != CAPACITY - 1) t.frontier[lowestZero(n | (1 << lowestZero(n)))] = node;")],
        "test_lazy_writesOneFrontierEntry",
    ),
    tree(
        "tree-eager-zero-bit-writes",
        [
            (
                TREE,
                FRONTIER_WRITE,
                "if (n != CAPACITY - 1) {\n            for (uint256 b; b < DEPTH; ++b) {\n"
                "                if ((n >> b) & 1 == 0) t.frontier[b] = node;\n            }\n        }",
            )
        ],
        "test_lazy_writesOneFrontierEntry",
    ),
    tree(
        "tree-reads-zero-bit-entry",
        [
            (
                TREE,
                "            if ((n >> i) & 1 == 1) {\n                (uint256 a, uint256 b)",
                "            if ((n >> i) & 1 == 1 || t.frontier[i].w0 == type(uint256).max) {\n                (uint256 a, uint256 b)",
            )
        ],
        "test_lazy_readsOnlySetBits",
    ),
    tree(
        "tree-append-length-unchecked",
        [(TREE, LEN_CHECK, "if (!ok) revert PoolMerkleHashFailed();")],
        "test_merkleHashFailed_append",
    ),
    tree(
        "tree-terminal-length-any-valid",
        [(TREE, LEN_CHECK, "if (!ok || (ans.length != 64 && ans.length != 128)) revert PoolMerkleHashFailed();")],
        "test_merkleHashFailed_appendTerminal",
    ),
    tree(
        "tree-leaf-canonical-dropped",
        [
            (
                TREE,
                "uint256[8] memory e = PqzPoolDigestLib.unpack(leaf); // PoolNotCanonical() before any call",
                "uint256[8] memory e;\n        if (!op) e = PqzPoolDigestLib.unpack(leaf);",
            )
        ],
        "test_leafNotCanonical_noCall",
    ),
    tree(
        "tree-full-after-call",
        [
            (TREE, INSERT_HEAD, "        n = t.nextIndex;\n"),
            (TREE, "        _push(t, r, false);\n", "        requireFree(t);\n        _push(t, r, false);\n"),
        ],
        "test_treeFull_beforeCall",
    ),
    tree(
        "tree-op-falls-back-to-library",
        [
            (TREE, LEN_CHECK, "if (!ok || ans.length != want) return (r, node);"),
            (
                TREE,
                "op ? _appendOp(t, leaf, n, matrix) : _appendSol(t, e, n, matrix, hash);\n",
                "op ? _appendOp(t, leaf, n, matrix) : _appendSol(t, e, n, matrix, hash);\n"
                "        if (op && r.w0 == 0 && r.w1 == 0) (r, node) = _appendSol(t, e, n, matrix, hash);\n",
            ),
        ],
        "test_opPath_neverFallsBack",
    ),
    tree(
        "tree-node-from-argument",
        [
            (
                TREE,
                "(uint256 a, uint256 b) = (t.frontier[i].w0, t.frontier[i].w1);",
                "(uint256 a, uint256 b) = i == 4 ? (leaf.w0, leaf.w1) : (t.frontier[i].w0, t.frontier[i].w1);",
            )
        ],
        "test_opInput_isHeaderLeafAndSetBitNodes",
    ),
    # the stand-in (controller call 4)
    tree(
        "standin-prefix-match",
        [
            (
                STAND,
                "        rows[keccak256(input)] = SSTORE2.write",
                "        rows[keccak256(input[:input.length - 1])] = SSTORE2.write",
            ),
            (
                STAND,
                OP13 + "        bytes32 k = keccak256(input);",
                OP13 + "        bytes32 k = keccak256(input[:input.length - 1]);",
            ),
        ],
        "test_standIn_wholeInputMatch",
    ),
    tree(
        "standin-miss-answers-refusal",
        [(STAND, "return _poison(input);", "return new bytes(32);")],
        "test_standIn_miss_failsTheTest",
    ),
    # the generator's empty subtrees
    (
        "gen-sol-zeros-order",
        [(GEN, "for d in zeros(h) for w in d) if h", "for d in zeros(h)[::-1] for w in d) if h")],
        "python3 -I pqz-core/params/sets/test_gen_pool_hash.py GenPoolHash.test_solidity_zeros_equal_rows",
        "test_solidity_zeros_equal_rows",
    ),
]
