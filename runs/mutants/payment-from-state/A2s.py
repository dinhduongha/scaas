# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A2s (PFS-0009): the payers under a PQZ shield's slot."""

LIST_CORE = f"{EVM}/src/pqz/PqzCore.sol"
MERGED = "b.pending[i] = e + (amount << 96) + (more << 80);"


def _l(name, old, new, test, expect):
    return (name, [(LIST_CORE, old, new)], forge("test/pqz/PqzShieldPayers.t.sol", test), expect)


SAME_BLOCK = "test_payers_sameBlock_thenTheNext"
TASKS["A2s"] = [
    _l(
        "no-length-in-the-word",
        MERGED,
        "b.pending[i] = e + (amount << 96);",
        SAME_BLOCK,
        "the length in the slot's word",
    ),
    _l(
        "the-previous-payer-credited",
        "if (r.payer == MetaTxLib.seen(payer) && _payerAt(ua, v, i, k) == payer) {",
        "if (r.payer != address(0)) {",
        SAME_BLOCK,
        "the length in the slot's word",
    ),
    _l(
        "a-derived-payer-taken-for-another",
        "if (r.payer == MetaTxLib.seen(payer) && _payerAt(ua, v, i, k) == payer) {",
        "if (r.payer == MetaTxLib.seen(payer)) {",
        "test_payers_derivedUA",
        "the length in the slot's word",
    ),
    _l(
        "an-earlier-record-rewritten",
        "        _payer(ua, v, i, k + 1, amount, payer);",
        "        _payer(ua, v, i, k, amount, payer);",
        SAME_BLOCK,
        "the payer",
    ),
    _l(
        "a-record-of-shieldIn",
        "        s.totalShielded = s.totalShielded + o.shieldIn - o.fee - o.amount;",
        "        s.totalShielded = s.totalShielded + o.shieldIn - o.fee - o.amount;\n"
        "        if (o.shieldIn != 0) _payerMerged(o.from, o.kv, o.p - 1, 0, o.shieldIn, MetaTxLib.pad(msg.sender));",
        "test_payers_statementAndShieldIn",
        "the payer",
    ),
    _l(
        "the-length-in-the-amount",
        MERGED,
        "b.pending[i] = e + (amount << 96) + (more << 96);",
        SAME_BLOCK,
        "the length in the slot's word",
    ),
]
