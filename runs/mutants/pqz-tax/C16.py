# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks C8 to C15, one list (owner 2026-12-23: about five security mutants a commit): what the buyer signs, the id a verdict
carries, the tax account's fee-leg seat, the keys' distinctness, the terms in force."""

_LIB = f"{EVM}/src/pqz/PqzTaxLib.sol"
_LAYER = f"{EVM}/src/pqz/PqzTaxLayer.sol"
_T = "test/as/confidential/PqzTax.t.sol"

TASKS["C16"] = [
    (
        "class-left-unsigned",
        [(_LIB, "mstore(add(p, 1088), and(taxClass, 0xff))", "mstore(add(p, 1088), and(0, taxClass))")],
        forge(_T, "test_auth_eachWordBound"),
        "test_auth_eachWordBound",
    ),
    (
        "the-tokens-id-in-the-verdict",
        [
            (
                _LIB,
                "bytes32 id = f.open ? PqzSet.PQZL_TAX_SPLIT_ID : PqzSet.PQZL_TAX_ID;",
                "bytes32 id = f.open ? PqzCore.$().psid : PqzCore.$().psid;",
            )
        ],
        forge(_T, "test_verdict_taxId"),
        "test_verdict_taxId",
    ),
    (
        "no-seat-for-the-tax-account",
        [(_LAYER, "        _regName(t.taxAccount);\n", "")],
        forge(_T, "test_creditSeats"),
        "test_creditSeats",
    ),
    (
        "equal-keys-accepted",
        [(_LIB, "        PqzCore._distinct(o);\n", "")],
        forge(_T, "test_keyReused_eachPair"),
        "test_keyReused_eachPair",
    ),
    (
        "terms-not-compared",
        [(_LAYER, "        _requireTerms();\n        _pullShieldIn(", "        _pullShieldIn(")],
        forge(_T, "test_terms_eachWord"),
        "test_terms_eachWord",
    ),
]
