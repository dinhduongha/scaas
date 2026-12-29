# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 11's mutants (plan 2026-12-05-pqz-anonymity-l2): the hidden deposit's step 2 (PQP-0021), its statement
(`R_NOTE_IN`, core §7.2), the completion log (PQP-0009), the tree's path by the verify mode (PQP-0007), the face's
guard, module O's pool hash (controller call T11-1) and the node's plain row (PQP-0124). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

DEP = "smartcontracts/evm/src/pqz/pool/PqzPoolDepositLib.sol"
STMT = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
TYPES = "smartcontracts/evm/src/pqz/pool/PqzPoolTypes.sol"
TREE = "smartcontracts/evm/src/pqz/pool/PqzPoolTree.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
FACE5 = "smartcontracts/evm/src/pqz/WrappedPqzToken.sol"
MOD4 = "smartcontracts/evm/src/pqz/NormalPqzTokenModules.sol"
T = "test/pqz/pool/PqzPoolDepositComplete.t.sol"

CTX = "abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, s.depositNo, hashDigest(s.leaf), s.validUntilBlock)"
LABEL = "_label(l, n.depositNo, hash)"
BODY = f"abi.encode({LABEL}, l.deposits[n.depositNo].commitment, n.leaf),"
INTO = "        PqzPoolDepositLib.complete(n.depositNo, n.leaf, "
MODE = INTO + "PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, h);"
HASH = "return matrix == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);"
STUB = (
    "    function mtxPoolDepositComplete(PqzPoolNoteIn calldata, bytes calldata, IPqzToken.PqzSignedVerdict calldata)\n"
    "        external\n    {\n        _forward(_MO);"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "step2-leaf-unbound-to-proof",
        (STMT, BODY, BODY.replace("n.leaf)", "PqzPoolDigest(0, 0))")),
        "test_changedInput_proofRejected",
    ),
    m(
        "step2-commitment-from-calldata",
        (STMT, BODY, BODY.replace("l.deposits[n.depositNo].commitment", "n.leaf")),
        "test_statementBody_fromState_onlyLeafFromCalldata",
    ),
    m(
        "step2-ctx-omits-deadline",
        (TYPES, CTX, "abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, s.depositNo, hashDigest(s.leaf), uint64(0))"),
        "test_ctx_bindsValidUntilBlock",
    ),
    m(
        "step2-ctx-omits-depositNo",
        (
            TYPES,
            CTX,
            "abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, uint64(0), hashDigest(s.leaf), s.validUntilBlock)",
        ),
        "test_ctx_bindsDepositNo",
    ),
    m(
        "step2-consumed-not-set",
        (DEP, "        l.sinkCredit[depositNo].consumed = true;\n", ""),
        "test_consumedTwice",
    ),
    m(
        "step2-reserved-not-released",
        (TREE, "        t.reservedLeaves -= 1;\n", ""),
        "test_reservedReleased",
    ),
    m(
        "step2-accepts-source-2",
        (DEP, "if (l.deposits[n.depositNo].source != 1)", "if (l.deposits[n.depositNo].source == 0)"),
        "test_publicDepositNo_refused",
    ),
    m(
        "step2-completion-not-logged",
        (DEP, "        l.completedDeposit.push(uint32(depositNo));\n", ""),
        "test_lands_insertsLeaf_setsStatus2_logsCompletion",
    ),
    m(
        "step2-tree-path-ignores-mode-op",  # an OFFCHAIN token sent to the op
        (LAYER, MODE, INTO + "true, h);"),
        "test_treePath_followsVerifyMode",
    ),
    m(
        "step2-tree-path-ignores-mode-lib",  # a PRECOMPILE token sent to the library
        (LAYER, MODE, INTO + "false, h);"),
        "test_treePath_followsVerifyMode",
    ),
    m(
        "step2-pool-hash-swapped",  # module O's `_poolHash` (T11-1): Cauchy answered by Poseidon2
        (MOD4, HASH, "return matrix == 0 ? address(PqzPoolHashP2) : address(PqzPoolHashMds);"),
        "test_treePath_followsVerifyMode",
    ),
    m(
        "mtxPoolDepositComplete-guard-dropped",  # the face's guarded forward made raw (no reentrancy lock)
        (FACE5, STUB, STUB.replace("_forward(_MO);", "_forwardRaw(_MO);")),
        "test_reentry_refused",
    ),
    (
        "node-step2-row-missing",
        [
            (
                TYPED,
                '    ("mtxPoolDepositComplete", P, "PqzPoolNoteIn n,bytes proof,PqzSignedVerdict pqzVerdict"),\n',
                "",
            )
        ],
        node("guard::tests::allow_lists_equal_the_selector_audit_both_directions"),
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
]
