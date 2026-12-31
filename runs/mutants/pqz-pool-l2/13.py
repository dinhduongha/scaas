# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 13's mutants (plan 2026-12-05-pqz-anonymity-l2): the public withdraw (PQP-0026), its fee rules (PQP-0005) and
payout destination, the withdraw's delivery record (PQP-0081) and the node's plain row (PQP-0124). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolWithdraw.t.sol"
TF = "test/pqz/pool/PqzPoolFees.t.sol"

# `check` (PQP-0026) alone: the hidden and the two-step forms repeat these lines, so each anchor takes its neighbour
RELAYER = "        if (w.relayer != address(0) && msg.sender != w.relayer) revert IPqzPool.PoolNotRelayer();\n"
FEES = "        _feeAmounts(w.fee, 0, w.feeL);\n"
EMIT = "        emit IPqzPool.PoolWithdrawn("
ROOT = "        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();\n"
RECORD = "(s.kind, s.changeIndex, s.w, s.fee, s.salt) = (1, ci, w.amount, w.fee, w.salt);"
KEY = "        if (l.config.auditorLink) _auditorKey();\n        PqzPoolTree.requireFree(l.notes);\n"
SPEND = (
    "    function spend(PqzPoolWithdraw calldata w, bool op, address hash) public {\n"
    "        PqzPoolStore.Layout storage l = PqzPoolStore.layout();\n"
)
CHECK = "        PqzPoolWithdrawLib.check(w);\n"
INSERT = "        uint32 ci = uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));\n"
NO_INSERT = (
    "        uint32 ci = w.changeLeaf.w0 == 0 && w.changeLeaf.w1 == 0 ? uint32(l.notes.nextIndex)\n"
    "            : uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));\n"
)
TOTAL = "PqzCore.$().totalShielded -= uint256(w.amount) + w.fee;"
PAYOUT = "        _payoutDestination(w.recipient, l.config.auditorLink ? 1 : w.amount);\n"
FEE_TO = "        _payoutDestination(to, fee);\n"
RANGE = "        if (uint256(w.amount) + w.fee + w.feeL >= 1 << 64) revert IPqzPool.PoolAmountRange();\n"
LINEAGE = "if (vMemo.w0 != 0 || vMemo.w1 != 0 || kemScheme != 0) revert IPqzPool.PoolFieldForMode();"
CREATOR = "} else if (uint128(vMemo.w0) != 0 || vMemo.w1 != 0) {"
DELIVERY = "        PqzPoolDepositLib.requireDelivery(w.delivery);\n"
VERIFY = "        _keepSpendProof(\n            w.nullifier, _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.withdraw(w), proof, pqzVerdict)\n        );\n"
PAUSE = "        _poolPaused();\n"


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("wd-relayer-unbound", (WD, RELAYER + FEES, FEES), "test_relayerBound_otherSender"),
    m(
        "wd-fee-checked-after-spend",  # the maxFee check moved behind the effects
        [(WD, FEES, ""), (WD, EMIT, "        _feeAmounts(w.fee, 0, w.feeL);\n" + EMIT)],
        "test_checkOrder",
    ),
    m("wd-root-window-unchecked", (WD, KEY + ROOT, KEY), "test_unknownRoot"),
    m("wd-nullifier-not-recorded", (WD, RECORD, RECORD.replace("(1, ci,", "(0, ci,")), "test_nullifierSpent"),
    m("wd-zero-change-not-inserted", (WD, SPEND + INSERT, SPEND + NO_INSERT), "test_lands"),
    m("wd-totalShielded-omits-fee", (WD, TOTAL, "PqzCore.$().totalShielded -= uint256(w.amount);"), "test_lands"),
    m("wd-recipient-reserved-unchecked", (WD, PAYOUT, ""), "test_recipient_reserved_table"),
    m("wd-fee-recipient-reserved-unchecked", (WD, FEE_TO, ""), "test_feeRecipient_reserved_table", TF),
    m("wd-amount-range-wraps", (WD, RANGE, ""), "test_amountRange", TF),
    m(
        "wd-lineage-accepts-vmemo",
        (WD, LINEAGE, LINEAGE.replace("vMemo.w0 != 0 || vMemo.w1 != 0 || ", "")),
        "test_lineage_vMemoOrDelivery_refused",
    ),
    m(
        "wd-creator-lanes-unchecked",
        (WD, CREATOR, "} else if (vMemo.w1 != 0) {"),
        "test_creator_vMemoLanes2to7_nonZero",
    ),
    m(
        "wd-delivery-after-proof",
        [(LAYER, DELIVERY + VERIFY, VERIFY + DELIVERY)],
        "test_malformedDelivery_noVerifierCall",
    ),
    m("wd-pause-unchecked", (LAYER, PAUSE + CHECK, CHECK), "test_paused_refuses"),
    (
        "node-withdraw-row-missing",
        [(TYPED, '    ("mtxPoolWithdraw", P, "PqzPoolWithdraw w,bytes proof,PqzSignedVerdict pqzVerdict"),\n', "")],
        node("guard::tests::allow_lists_equal_the_selector_audit_both_directions"),
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
]
