# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 21's mutants (PQP-0042, PQP-0039): the pool's views and ordered pages (PqzPoolViewLib) and the delivery count on the
face. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`view-spends-prefix-key` serves the spend log's key cut to a 31-byte prefix; `view-delivery-count-absent` deletes the view's
forwarder from kind 4's face (the generated file in the lane: the call on the token then reverts)."""

VL = "smartcontracts/evm/src/pqz/pool/PqzPoolViewLib.sol"
FACE = "smartcontracts/evm/src/pqz/NormalPqzToken.sol"
T = "test/pqz/pool/PqzPoolViews.t.sol"
SPEND = "            (r[i].nullifier, r[i].stepA, r[i].link) = (_nullifier(k), _stepA(k), _link(k));\n"


def m(name, edits, test):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "view-page-cap-dropped",
        (VL, "        if (count > MAX_PAGE) revert IOpenFactory.PageTooLarge(count);\n", ""),
        "test_pages_countAbove100_refused",
    ),
    m(
        "view-spends-prefix-key",
        (VL, "(r[i].key, r[i].spendEvent) = (k,", "(r[i].key, r[i].spendEvent) = (k >> 8 << 8,"),
        "test_poolSpends_fullKey_andRecordsUnderIt",
    ),
    m(
        "view-spends-omits-epoch",
        (VL, SPEND, SPEND + "            r[i].nullifier.auditorEpoch = 0;\n"),
        "test_poolSpends_fullKey_andRecordsUnderIt",
    ),
    m(
        "view-nullifier-omits-epoch",
        (VL, "        r = _nullifier(_key(nf));\n", "        r = _nullifier(_key(nf));\n        r.auditorEpoch = 0;\n"),
        "test_view_poolNullifier",
    ),
    m(
        "view-deposits-omits-excluded",
        (
            VL,
            "            r[i] = poolDeposit(uint64(from + i));\n",
            "            r[i] = poolDeposit(uint64(from + i));\n            r[i].excluded = false;\n",
        ),
        "test_view_poolDeposits",
    ),
    m(
        "view-completions-off-by-one",
        (VL, "            depositNos[i] = c[from + i];\n", "            depositNos[i] = c[from + i + 1];\n"),
        "test_view_poolCompletions",
    ),
    m(
        "view-delivery-count-off-by-one",
        (
            VL,
            "        return PqzPoolStore.layout().deliveryCount;\n",
            "        return PqzPoolStore.layout().deliveryCount + 1;\n",
        ),
        "test_view_poolDeliveryCount",
    ),
    m(
        "view-delivery-count-is-deposit-count",
        (
            VL,
            "        return PqzPoolStore.layout().deliveryCount;\n",
            "        return PqzPoolStore.layout().depositCount;\n",
        ),
        "test_view_poolDeliveryCount",
    ),
    m(
        "view-delivery-count-absent",
        (
            FACE,
            "    function poolDeliveryCount() external view returns (uint64 _p0) {\n        _forwardView(_MO);\n"
            '        assembly ("memory-safe") { revert(0, 0) }\n    }\n\n',
            "",
        ),
        "test_view_poolDeliveryCount",
    ),
]
