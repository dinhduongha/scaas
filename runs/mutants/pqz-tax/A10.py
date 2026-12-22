# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A10: the payment envelope and the sealed reference, in clientkeys."""

TJS = f"{CK}/src/tax.js"
_ENV = "tax.envelope.test.js"
_REFK = 'concatBytes(utf8ToBytes("SCAAS-PQZ-TAX-PAYREF-V1"), payRefContext(r))'
_CMP = "pt.length === 64 && committed(salt, payNo) === hex(payId)"

TASKS["A10"] = [
    (
        "js-commitment-not-compared-envelope",
        [(TJS, _CMP, "pt.length === 64")],
        ck(_ENV, "envelope: one change of a row"),
        "another commitment",
    ),
    (
        "js-commitment-not-compared-reference",
        [(TJS, _CMP, "pt.length === 64")],
        ck(_ENV, "groupRef: every row"),
        "another commitment",
    ),
    (
        "js-role-out-of-the-info",
        [(TJS, "family(r.family), role(r.role)), 32)", "family(r.family)), 32)")],
        ck(_ENV, "envelope: every row"),
        "zether-pool, the payee",
    ),
    (
        "js-payid-out-of-the-reference-key",
        [(TJS, _REFK, _REFK.replace("payRefContext(r)", "payRefContext(r).subarray(0, -32)"))],
        ck(_ENV, "groupRef: every row"),
        "the auditor on",
    ),
    (
        "js-envhash-in-the-order-given",
        [(TJS, "[...envelopes].sort((a, b) => a.role - b.role)", "[...envelopes]")],
        ck(_ENV, "envHash: none"),
        "the order given does not matter",
    ),
]
