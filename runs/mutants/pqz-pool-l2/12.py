# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 12's mutants (plan 2026-12-05-pqz-anonymity-l2): the public deposit (PQP-0024), the delivery record (PQP-0081,
PQP-0009), the face's guard and the node's plain row (PQP-0124). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope. UNAUDITED tooling."""

DEP = "smartcontracts/evm/src/pqz/pool/PqzPoolDepositLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
FACE5 = "smartcontracts/evm/src/pqz/WrappedPqzToken.sol"
T = "test/pqz/pool/PqzPoolDepositPublic.t.sol"
TD = "test/pqz/pool/PqzPoolDelivery.t.sol"

NONCE = "        _useNonce(d.depositor, d.batch);\n"
PASSED = "if (d.passed > 1 || (d.passed == 1 && l.config.ragequitMode == 0)) revert IPqzPool.PoolFieldForMode();"
LEAF = "(m[0], m[1], m[2]) = (v & 0xffffffff, v >> 32, beta);"
CAP = "if (d.denomination > room) revert IPqzToken.AmountOutOfRange(d.denomination, room);"
DENOM = "if (k == ds.length) revert IPqzPool.PoolDenomination(d.denomination);"
FULL = "d.kemScheme == 1 && d.kemCt.length == 1600 && d.sealedNote.length == 133 && d.creatorMemo.length == 81;"
WRITE = "        l.deliveries[i] = PqzPoolStore.Delivery(leafIndex, depositNo, ptr);\n"
STEP2 = "        (d.leafIndex, d.status) = (i, 2);\n"
STUB = (
    "    function mtxPoolDepositPublic(PqzPoolPublicDeposit calldata, IUARegistry.UASig calldata) external {\n"
    "        _forward(_MO);"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("pub-nonce-not-consumed", (LAYER, NONCE, ""), "test_nonceConsumed_replayRefused"),
    m(
        "pub-passed-unchecked-lineage",
        (DEP, PASSED, "if (d.passed > 1) revert IPqzPool.PoolFieldForMode();"),
        "test_passed1_underLineage_refused",
    ),
    m("pub-leaf-omits-passed", (DEP, LEAF, "(m[0], m[1], m[2]) = (v & 0xffffffff, v >> 32, 0);"), "test_leaf_rows"),
    m("pub-cap-skipped", (LAYER, CAP, ""), "test_maxShielded_asMtxShield"),
    m("pub-denomination-any", (DEP, DENOM, ""), "test_denominationNotListed"),
    m(
        "delivery-kemct-len-unchecked",
        (DEP, FULL, FULL.replace("d.kemCt.length == 1600", "d.kemCt.length > 0")),
        "test_publicDeposit_deliveryMalformed",
    ),
    m("delivery-event-only", (DEP, WRITE, ""), "test_record_public_leafIndex", TD),
    m(
        "delivery-empty-recorded",
        (DEP, "        if (d.kemScheme == 0) return;\n", ""),
        "test_delivery_emptyAppendsNothing",
        TD,
    ),
    m(
        "delivery-count-not-advanced",
        (DEP, "        l.deliveryCount = i + 1;\n", ""),
        "test_delivery_orderInterleaved",
        TD,
    ),
    m(
        "delivery-hidden-leaf-rewritten",  # step 2 writes its leaf into the last delivery record
        (DEP, STEP2, STEP2 + "        l.deliveries[l.deliveryCount - 1].leafIndex = i;\n"),
        "test_record_hidden_leafIndexSentinel_thenDepositRecords",
        TD,
    ),
    m(
        "mtxPoolDepositPublic-guard-dropped",  # the face's guarded forward made raw (no reentrancy lock)
        (FACE5, STUB, STUB.replace("_forward(_MO);", "_forwardRaw(_MO);")),
        "test_reentry_refused",
    ),
    (
        "node-public-row-missing",
        [(TYPED, '    ("mtxPoolDepositPublic", P, "PqzPoolPublicDeposit d,UASig poolAuth"),\n', "")],
        node("guard::tests::allow_lists_equal_the_selector_audit_both_directions"),
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
]
