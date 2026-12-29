# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task C1 (PFS-0020, PFS-0021): what an order named, in its record."""

REG = f"{EVM}/src/regulated/RegulatedLib.sol"
BASE = f"{EVM}/src/regulated/RegulatedBase.sol"
ORDER_T = forge("test/as/Record.t.sol", "test_orderFromState")

TASKS["C1"] = [
    (
        "a-word-for-no-document",
        [(REG, "if (documentHash != 0) o.documentHash = documentHash;", "o.documentHash = documentHash;")],
        ORDER_T,
        "the document hash's word",
    ),
    (
        "order-id-optional",
        [(REG, "        if (orderId == 0) revert IRegulatedToken.RefRequired();\n", "")],
        ORDER_T,
        "next call did not revert as expected",
    ),
    (
        "the-hash-of-another-record",
        [
            (
                BASE,
                "        return RegulatedLib.$().orders[recordId];",
                "        IRegulatedToken.OrderRecord memory o = RegulatedLib.$().orders[recordId];\n"
                "        o.documentHash = RegulatedLib.$().orders[0].documentHash;\n        return o;",
            )
        ],
        ORDER_T,
        "the document hash, 0 for none",
    ),
    (
        "the-reason-at-the-creation",
        [(REG, "        o.orderId = orderId;\n", "        o.orderId = orderId;\n        o.reasonRef = orderId;\n")],
        ORDER_T,
        "no reason before a revocation",
    ),
    (
        "the-reason-not-kept",
        [(REG, "(o.revoked, o.reasonRef) = (true, reasonRef);", "o.revoked = true;")],
        ORDER_T,
        "the reason of the revocation",
    ),
]
