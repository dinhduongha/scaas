# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 18's mutants (plan 2026-12-05-pqz-anonymity-l2): the CHAIN_DERIVED association tree by APPEND and PATH,
poolExclude and the frontier repair, the router pins (PQP-0037, PQP-0007's PATH uses, PQP-0110). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

PQP-0007's length mutants reroute one call position through a copy of `_path` without the length check (`_pathNL`): the
stored write and the stored exclusion share `pathWrite` and are told apart by its `restart` flag. `excl-path-unchecked`
runs twice, once per test the plan names for it. `excl-params-swapped` is killed by the fresh relayed op (the plan names
it and the row's decode test; the row's decode runs on the router's calldata, which a token-side swap does not reach:
controller call T18-9)."""

TREE = "smartcontracts/evm/src/pqz/pool/PqzPoolTree.sol"
EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
RBASE = "smartcontracts/evm/src/governance/GovernanceRouterBase.sol"
AT = "test/pqz/pool/PqzPoolAssocTree.t.sol"
AS = "test/pqz/pool/PqzPoolAssoc.t.sol"
EX = "test/pqz/pool/PqzPoolExclude.t.sol"
RT = "test/pqz/pool/PqzPoolExcludeRouter.t.sol"

SIB = "            sib[i] = nodeAt(nodes, matrix, i, (j >> i) ^ 1);\n"
WRITE_CALL = "        bytes memory out = _path(j, leaf, sib, matrix, op, hash);\n        nodes[0][j] = leaf;\n"
NODES = "            nodes[i + 1][j >> (i + 1)] = _node(out, i);\n"
FIRST = "        bytes memory out = _path(j, leaf, sib, matrix, op, hash);\n        PqzPoolDigest memory r = root(t);\n"
ROOTCHK = "        if (got.w0 != r.w0 || got.w1 != r.w1) revert PoolPathMismatch();\n"
SECOND = "        out = _path(j, z, sib, matrix, op, hash);\n"
NX = "        for (uint256 x = uint256(t.nextIndex) ^ j; x > 1; x >>= 1) {\n"
H0 = "        if (h == 0) t.frontier[0] = z;\n"
HN = "        else if (h < DEPTH) t.frontier[h] = _node(out, h - 1);\n"
RESTART = "        if (restart) t.rootCount = 0;\n"
LENCHK = "            if (!ok || out.length != 64 * DEPTH) revert PoolMerkleHashFailed();\n"
PATH_FN = "    function _path(\n"
NODE_FN = "    /// `PATH[i]`, the node at level `i + 1` (bytes `64·i` to `64·i + 63`)\n"

SKIP_EXCL = "        if (l.deposits[n].excluded) return;\n"
IN_TREE = "        bool inTree = l.assocStep == 1 || d.status == 2;\n"
EPOCH = "        if (inTree) l.assocEpoch += 1;\n"
FORM2 = "            if (path.length != 0) revert PqzPoolTree.PoolPathMismatch();\n"
COUNT = "        if (depositNo >= l.depositCount) revert IPqzPool.PoolCreditUnknown(depositNo);\n"
REF0 = "        if (ref == 0) revert IRegulatedToken.RefRequired();\n"
USE = "        GovernanceUse.use(GovernanceBits.FREEZE, _holderOnChain(GovernanceBits.FREEZE, chainUid_), 0);\n"
KNOWN = "            known = PqzPoolTree.isKnownRoot(l.assoc, a);\n"
SEL = "    bytes4 internal constant POOL_EXCLUDE_PQZ_SELECTOR = 0x034cfbb0;\n"
CALLFN = "    function _call(bytes32 s, address target, bytes memory data) private {\n"
UACALL = (
    "        _uaCall(\n"
    "            T.UA_PQZ_POOL_EXCLUDE,\n"
    "            e,\n"
    "            target,\n"
    "            abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), chainUid),\n"
    "            abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR, depositNo, ref, path, chainUid),\n"
    "            auth\n"
    "        );\n"
)


def path_nl():
    """`_path` copied as `_pathNL` without the length check (only the op's call result's `ok` kept)."""
    src = (L.ROOT / TREE).read_text()
    a = src.index(PATH_FN)
    b = src.index(NODE_FN)
    body = src[a:b].replace("function _path(", "function _pathNL(").replace(LENCHK, LENCHK.replace(" || out.length != 64 * DEPTH", ""))
    return (TREE, NODE_FN, body + NODE_FN)


def m(name, edits, test, path=AT):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("assoc-level0-sibling-empty", (TREE, SIB, SIB.replace("nodeAt(", "i == 0 ? zero(matrix, 0) : nodeAt(")),
      "test_stored_adjacentCompletedOutOfOrder"),
    m("assoc-step2-inserts-excluded", (EXIT, SKIP_EXCL, ""), "test_status1Record_flagOnly", EX),
    m("excl-status1-touches-root", (EXIT, IN_TREE, "        bool inTree = true;\n"), "test_status1Record_flagOnly", EX),
    m("excl-epoch-not-bumped", (EXIT, EPOCH, ""), "test_effects_leafInTree", EX),
    m("excl-window-not-restarted", (TREE, RESTART, ""), "test_effects_leafInTree", EX),
    m("excl-path-unchecked", (TREE, ROOTCHK, ""), "test_frontier_siblingChanged_pathMismatch"),
    m("excl-path-unchecked-token", (TREE, ROOTCHK, ""), "test_step1Form_pathReproducesRoot", EX),
    m("excl-second-call-other-siblings", (TREE, SECOND, "        sib[0] = z;\n" + SECOND),
      "test_frontier_secondCall_sameSiblings"),
    m("excl-path-form-unchecked", (EXIT, FORM2, ""), "test_wrongPathForm_refused", EX),
    m("assoc-stored-sibling-from-path",
      (EXIT, FORM2,
       "            if (path.length == 32) {\n"
       "                PqzPoolTree.excludeFrontier(l.assoc, depositNo, assocLeaf(l, depositNo, hash), path, m, op, hash);\n"
       "                d.excluded = true;\n"
       "                return;\n"
       "            }\n"),
      "test_wrongPathForm_refused", EX),
    m("assoc-node-wrong-level", (TREE, NODES, NODES.replace("_node(out, i)", "_node(out, i + 1 < DEPTH ? i + 1 : i)")),
      "test_stored_nodesAtTheirLevels"),
    m("path-length-unchecked-stored-write",
      [path_nl(), (TREE, WRITE_CALL, WRITE_CALL.replace(
          "_path(j, leaf, sib, matrix, op, hash)",
          "restart ? _path(j, leaf, sib, matrix, op, hash) : _pathNL(j, leaf, sib, matrix, op, hash)"))],
      "test_merkleHashFailed_path"),
    m("path-length-unchecked-exclusion-single",
      [path_nl(), (TREE, WRITE_CALL, WRITE_CALL.replace(
          "_path(j, leaf, sib, matrix, op, hash)",
          "restart ? _pathNL(j, leaf, sib, matrix, op, hash) : _path(j, leaf, sib, matrix, op, hash)"))],
      "test_merkleHashFailed_path"),
    m("path-length-unchecked-exclusion-first", [path_nl(), (TREE, FIRST, FIRST.replace("= _path(", "= _pathNL("))],
      "test_merkleHashFailed_path"),
    m("path-length-unchecked-exclusion-second", [path_nl(), (TREE, SECOND, SECOND.replace("= _path(", "= _pathNL("))],
      "test_merkleHashFailed_path"),
    m("repair-path-h", (TREE, HN, HN.replace("_node(out, h - 1)", "_node(out, h)")),
      "test_frontier_exclusionThenAppend_h16"),
    m("repair-h0-stores-path0", (TREE, H0, H0.replace("= z;", "= _node(out, 0);")),
      "test_frontier_exclusionThenAppend_h0"),
    m("repair-n-narrowed-32", (TREE, NX, NX.replace("uint256(t.nextIndex)", "uint256(uint32(t.nextIndex))")),
      "test_frontier_exclusionAtCapacity"),
    m("repair-writes-other-entry",
      (TREE, HN, "        else if (h < DEPTH) {\n            t.frontier[h] = _node(out, h - 1);\n"
                 "            t.frontier[h - 1] = _node(out, h - 1);\n        }\n"),
      "test_frontier_repair_writesOneEntry"),
    m("excl-count-unchecked", (EXIT, COUNT, ""), "test_depositNoPastCount_nothingWritten", EX),
    m("excl-ref-zero-accepted", (EXIT, REF0, ""), "test_refZero", EX),
    m("excl-use-not-debited", (LAYER, USE, "        _holderOnChain(GovernanceBits.FREEZE, chainUid_);\n"),
      "test_freezePairFirst", EX),
    m("excl-recompute-skips-node", (TREE, NODES, "            if (!restart || i != 0) " + NODES.lstrip()),
      "test_exclusionThenInserts_againstFullRecompute", EX),
    m("wd-asproot-any-epoch",
      (WD, KNOWN, "            for (uint256 i; i < 30 && !known; ++i) {\n"
                  "                known = l.assoc.roots[i].w0 == a.w0 && l.assoc.roots[i].w1 == a.w1;\n"
                  "            }\n"),
      "test_withdraw_aspRootWindow_ofCurrentEpoch", AS),
    m("token-selector-differs-from-router", (RBASE, SEL, SEL.replace("0x034cfbb0", "0x034cfbb1")),
      "test_selectorEqualsRoutersConstant", RT),
    m("excl-params-swapped",
      (LAYER, "        PqzPoolExitLib.exclude(\n            depositNo,\n            ref,\n",
       "        PqzPoolExitLib.exclude(\n            uint64(uint256(ref)),\n            bytes32(uint256(depositNo)),\n"),
      "test_relayedFreshOpLandsOnRealToken", RT),
    m("excl-relayed-holder-unchecked",
      [(RBASE, CALLFN, CALLFN.replace(") private {", ") internal {")),
       (RTR, UACALL, "        auth;\n        _call(e.from, target, abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR, depositNo, ref, path, chainUid));\n")],
      "test_relayedAuthoritySet", RT),
]
