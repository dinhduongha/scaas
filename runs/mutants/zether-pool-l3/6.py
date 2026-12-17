# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (delivery, request and resend rows, clientkeys): each killed by clients/clientkeys/test/zether-pool-delivery.test.js.
_ZP = "clients/clientkeys/src/zether-pool.js"
_T6 = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-delivery.test.js"
_AAD = "concatBytes(u8(family), chainUid, token, anchor);"
_OPEN = "the openings: the right key opens"
TASKS["6"] = [
    ("dlv-aad-without-token", [(_ZP, _AAD, "concatBytes(u8(family), chainUid, anchor);")], _T6, _OPEN),
    (
        "dlv-anchor-not-leaf",
        [
            (
                _ZP,
                "aeadOpen(deliveryKey(1, ss, chainUid, token, anchor),",
                "aeadOpen(deliveryKey(1, ss, chainUid, token, new Uint8Array(32)),",
            )
        ],
        _T6,
        _OPEN,
    ),
    ("dlv-family-byte-dropped", [(_ZP, _AAD, "concatBytes(chainUid, token, anchor);")], _T6, _OPEN),
    (
        "req-length-after-parse",
        [
            (_ZP, "  lengths(REQUEST, fields);\n", ""),
            (
                _ZP,
                "  return { kemVersion: int(fields.kemVersion), k: Number",
                "  lengths(REQUEST, fields);\n  return { kemVersion: int(fields.kemVersion), k: Number",
            ),
        ],
        _T6,
        "the payment request and the resend",
    ),
]
