# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 26 (refusal parity of the pool lists; S6 §6), one list of each file: derivations.json viewKeyMalformed,
# delivery.json sealing.requests, typed.json custody.checks, ua/payment_request_state.json rows. Each mutant runs
# EVERY reader of its list (runs/2026-12-09-zether-pool-l3-all-red.py: killed only when every reader is red, each by its
# own text where one is named): one outcome removed (the check and every reader red), one row of an unknown shape
# appended with a valid outcome (every reader's count assertion red; the check stays green), and for derivations.json
# one outcome replaced (25.py replaced the others per wrapper). Then one ua-rs boundary check one step stricter (the
# accept twin red) and the check's own rows (an undeclared refusal-named list; a reader renamed in the table).
import json as _json
import shlex as _shlex

_ALLRED = "python3 runs/2026-12-09-zether-pool-l3-all-red.py"
_CHECK = ("check", "python3 scripts/vector_refusals.py --check", "(point 1)")
_CK = "cd clients/clientkeys && ../../scripts/capped node --test "


def all_red(readers):
    """One command running every reader [(name, command, text or None)]."""
    return f"{_ALLRED} {_shlex.quote(_json.dumps([list(r) for r in readers]))}"


def _readers(rs, ck, c, py, go, cs, cxx, qt, frb, n):
    """Every signer's reader of one list (the table's columns), each red by its count assertion at n + 1 rows when
    `n` is given (an unknown-shape row appended), else red by anything (an outcome removed or replaced)."""
    m = None if n is None else n + 1
    t = {
        "ua-rs": None if m is None else f"left: {m}",
        "clientkeys": None if m is None else f"{m} !== {n}",
        "py": None if m is None else f"{m} != {n}",
        "cs": None if m is None else f"Expected: {n}",
        "eq": None if m is None else f": got {m}, want {n}",
    }
    out = [
        ("ua-rs", ua_test(rs), t["ua-rs"]),
        ("ua-c", uac_test(c), t["py"]),
        ("ua-py", uapy_test(py), t["py"]),
        ("ua-go", uago_test(go), t["eq"]),
        ("ua-cs", uacs_test(cs), t["cs"]),
        ("ua-cxx", uacxx_test(cxx), t["eq"]),
        ("ua-dart-frb", uafrb_test(frb), t["eq"]),
    ]
    if ck:
        out.insert(1, ("clientkeys", _CK + ck, t["clientkeys"]))
    if qt:
        out.append(("ua-qt", uaqt_test(qt), t["eq"]))
    return out


def _derivations(n=None):
    return _readers(
        "--features vectors --test zether_pool_view malformed_rows",
        "test/zether-pool-derive.test.js",
        "PoolDerivations.test_view_key_malformed_rows",
        "PoolDerivations.test_view_key_malformed_rows",
        "^TestPoolDerivationSecretRows$",
        "DerivationSecretRows",
        "derivation_secret_rows",
        None,
        "derivation_secret_rows",
        n,
    )


def _requests(n=None):
    return _readers(
        "--test zether_pool_wire request_rows",
        "test/zether-pool-delivery.test.js",
        "PoolDelivery.test_request_rows",
        "PoolDelivery.test_request_rows",
        "^TestPoolDeliveryRows$",
        "DeliveryRows",
        "delivery_rows",
        "test_delivery_rows",
        "delivery_rows",
        n,
    )


def _checks(n=None):
    return _readers(
        "--test zether_pool_custody cosigner_check_rows",
        "test/zether-pool-typed.test.js",
        "PoolTyped.test_custody_check_rows",
        "PoolTyped.test_custody_check_rows",
        "^TestPoolCustodyRows$",
        "CustodyRows",
        "custody_rows",
        "test_custody_rows",
        "custody_rows",
        n,
    )


def _published(n=None):
    return _readers(
        "--test zether_pool_published every_row_with_its_outcome",
        None,
        "PoolPayment.test_published_request_rows",
        "PoolPayment.test_published_request_rows",
        "^TestPoolPaymentRows$",
        "PaymentRows",
        "payment_rows",
        "test_payment_rows",
        "payment_rows",
        n,
    )


_D = f"{_V}/zether-pool/derivations.json"
_DL = f"{_V}/zether-pool/delivery.json"
_T = f"{_V}/zether-pool/typed.json"
_PS = f"{_V}/ua/payment_request_state.json"
_EVERY = "every reader red"
# the last row of each list and what follows it in its file (the appended row: a name, a valid outcome, no other field)
_D_LAST = '      "name": "list/one-version-two-chains",\n      "accept": true,\n'
_DL_TAIL = '"outcome": "Argument"\n   }\n  ],\n  "resends": ['
_T_TAIL = '    "outcome": "Argument"\n   }\n  ],\n  "attesting": ['
_PS_TAIL = "]]}\n]\n}"


def _resends(n=None):
    return _readers(
        "--features zether,vectors --test zether_pool_wire resend_rows",
        "test/zether-pool-delivery.test.js",
        "PoolDelivery.test_resend_rows",
        "PoolDelivery.test_resend_rows",
        "^TestPoolDeliveryRows$",
        "DeliveryRows",
        "delivery_rows",
        "test_delivery_rows",
        "delivery_rows",
        n,
    )


def _openings(n=None):
    # ua-qt's reader is ua-cxx's delivery_secret_rows in its own build (CMake), run here as ua-cxx's
    return _readers(
        "--features zether,vectors --test zether_pool_delivery opening_rows",
        "test/zether-pool-delivery.test.js",
        "PoolDelivery.test_opening_rows",
        "PoolDelivery.test_opening_rows",
        "^TestPoolDeliverySecretRows$",
        "DeliverySecretRows",
        "delivery_secret_rows",
        None,
        "delivery_secret_rows",
        n,
    )


def _attesting(n=None):
    return _readers(
        "--features zether,vectors --test zether_pool_custody attesting_rows",
        None,
        "PoolCustodyAttest.test_attesting_rows",
        "PoolCustodyAttest.test_attesting_rows",
        "^TestPoolCustodyAttestRows$",
        "CustodyAttestRows",
        "custody_attest_rows",
        None,
        "custody_attest_rows",
        n,
    )


def _imports(n=None):
    return _readers(
        # the whole file: import_rows alone is refused (genuine/shared: Argument) without a test before it that
        # unlocks the test door (an order dependence of zether_pool_view.rs, reported apart)
        "--features zether,vectors --test zether_pool_view",
        "test/zether-pool-derive.test.js",
        "PoolDerivations.test_view_key_import_rows",
        "PoolDerivations.test_view_key_import_rows",
        "^TestPoolViewKeyRows$",
        "ViewKeyRows",
        "view_key_rows",
        None,
        "view_key_rows",
        n,
    )


TASKS["26"] = [
    (
        "rfp-derivations-outcome-removed",
        [(_D, '      "name": "tier/short",\n      "error": "Argument",\n', '      "name": "tier/short",\n')],
        all_red([_CHECK, *_derivations()]),
        _EVERY,
    ),
    (
        "rfp-derivations-outcome-replaced",
        [
            (
                _D,
                '      "name": "tier/short",\n      "error": "Argument",\n',
                '      "name": "tier/short",\n      "error": "Aead",\n',
            )
        ],
        all_red(_derivations()),
        _EVERY,
    ),
    (
        "rfp-derivations-unknown-row",
        [(_D, _D_LAST, '      "name": "unknown/shape",\n      "error": "Argument"\n    },\n    {\n' + _D_LAST)],
        all_red(_derivations(61)),
        _EVERY,
    ),
    (
        "rfp-requests-outcome-removed",
        [(_DL, '    },\n    "outcome": "KemHashMismatch"\n   },', "    }\n   },")],
        all_red([_CHECK, *_requests()]),
        _EVERY,
    ),
    (
        "rfp-requests-unknown-row",
        [
            (
                _DL,
                _DL_TAIL,
                '"outcome": "Argument"\n   },\n   {"name": "unknown/shape", "outcome": "Argument"}\n  ],\n  "resends": [',
            )
        ],
        all_red(_requests(29)),
        _EVERY,
    ),
    (
        "rfp-checks-outcome-removed",
        [
            (
                _T,
                '    "payee": null,\n    "outcome": "Argument"\n   },\n   {\n    "name": "not-a-member",',
                '    "payee": null\n   },\n   {\n    "name": "not-a-member",',
            )
        ],
        all_red([_CHECK, *_checks()]),
        _EVERY,
    ),
    (
        "rfp-checks-unknown-row",
        [
            (
                _T,
                _T_TAIL,
                '    "outcome": "Argument"\n   },\n   {"name": "unknown/shape", "outcome": "Argument"}\n  ],\n  "attesting": [',
            )
        ],
        all_red(_checks(18)),
        _EVERY,
    ),
    (
        "rfp-published-outcome-removed",
        [
            (
                _PS,
                '{"name": "kemPkHash/A-request/B-record", "outcome": "KemHashMismatch", ',
                '{"name": "kemPkHash/A-request/B-record", ',
            )
        ],
        all_red([_CHECK, *_published()]),
        _EVERY,
    ),
    (
        "rfp-published-unknown-row",
        [(_PS, _PS_TAIL, ']]},\n{"name": "unknown/shape", "outcome": "AnonRequestUnverified"}\n]\n}')],
        all_red(_published(19)),
        _EVERY,
    ),
    (
        # a_k < r made a_k < r - 1: the accept twin aK/r-1 refused
        "rfp-request-ak-bound-stricter",
        [
            (
                "clients/ua-rs/src/facade/zether_pool/wire.rs",
                "    if family[0] != 1 || arr::<32>(&a) >= R {",
                "    if family[0] != 1 || arr::<32>(&a) >= { let mut m = R; m[31] -= 1; m } {",
            )
        ],
        ua_test("--test zether_pool_wire request_rows"),
        "aK/r-1",
    ),
    (
        # a refusal-named list nobody declared (RFP-0008 point 3)
        "rfp-undeclared-list",
        [(_PS, _PS_TAIL, ']]}\n],\n"mustRefuse": [{"name": "x", "error": "Argument"}]\n}')],
        "python3 scripts/vector_refusals.py --check",
        "ua/payment_request_state.json mustRefuse: a list with a refusal name, not in the table (point 3)",
    ),
    (
        # one signer's reader renamed in the table (RFP-0008 point 4)
        "rfp-reader-renamed",
        [("scripts/vector_refusals.py", 'f"{_GO}::TestPoolPaymentRows"', 'f"{_GO}::TestPoolPaymentRowz"')],
        "python3 scripts/vector_refusals.py --check",
        "ua-go: reader 'TestPoolPaymentRowz' does not occur in clients/ua-go/wallet/pool_test.go (point 4)",
    ),
    # review D-6: one outcome replaced under every reader of the four lists Task 26 left out
    (
        "rfp-resends-outcome-replaced",
        [
            (
                _DL,
                '"outcome": "accept",\n    "leafIndex": "41",\n    "kemVersion": "72623859790382856"\n   }\n  ],\n  "control"',
                '"outcome": "Argument",\n    "leafIndex": "41",\n    "kemVersion": "72623859790382856"\n   }\n  ],\n  "control"',
            )
        ],
        all_red(_resends()),
        _EVERY,
    ),
    (
        "rfp-openings-outcome-replaced",
        [
            (
                _DL,
                '"outcome": "Argument"\n   }\n  ],\n  "requests": [',
                '"outcome": "Aead"\n   }\n  ],\n  "requests": [',
            )
        ],
        all_red(_openings()),
        _EVERY,
    ),
    (
        "rfp-attesting-outcome-replaced",
        [
            (
                _T,
                '"outcome": "Argument"\n   }\n  ],\n  "depositRecord"',
                '"outcome": "Aead"\n   }\n  ],\n  "depositRecord"',
            )
        ],
        all_red(_attesting()),
        _EVERY,
    ),
    (
        "rfp-imports-outcome-replaced",
        [
            (
                _D,
                '"error": "Argument"\n    },\n    {\n      "name": "substituted/seed-key"',
                '"error": "Aead"\n    },\n    {\n      "name": "substituted/seed-key"',
            )
        ],
        all_red(_imports()),
        _EVERY,
    ),
]
