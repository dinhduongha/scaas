# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pre-merge review of Tasks C8 to C16: one mutant per case its reviewers found without a test (key versions per leg, the
verifier payee's seat, the sender as auditor, a non-canonical auditor share, the statement's rate words)."""

_LIB = f"{EVM}/src/pqz/PqzTaxLib.sol"
_LAYER = f"{EVM}/src/pqz/PqzTaxLayer.sol"
_T = "test/as/confidential/PqzTax.t.sol"

TASKS["C17"] = [
    (
        "tax-credit-at-the-payees-version",
        [(_LIB, "PqzCore._credit(o.rec[1], o.vers[1],", "PqzCore._credit(o.rec[1], o.vers[0],")],
        forge(_T, "test_keyVersions_perLeg"),
        "test_keyVersions_perLeg",
    ),
    (
        "no-seat-for-the-verifiers-payee",
        [(_LAYER, "        _regName(PqzCore.verifierPayee());\n" + _ACC + _FEE + _TERMS + _PAY, _ACC + _FEE + _TERMS + _PAY)],
        forge(_T, "test_verifierSeat"),
        "test_verifierSeat",
    ),
    (
        "the-sender-as-auditor",
        [(_LIB, "        PqzCore._noAuditorParty(o, o.from);\n", "")],
        forge(_T, "test_equalParties_refused"),
        "test_equalParties_refused",
    ),
    (
        "auditor-share-not-canonical",
        [(_LIB, "_part(t.vTaxAuditor, f.aud ? v : 0);", "_len(t.vTaxAuditor, f.aud ? v : 0);")],
        forge(_T, "test_canonicalAndZeroU"),
        "test_canonicalAndZeroU",
    ),
    (
        "rate-words-swapped-in-the-statement",
        [
            (
                _LIB,
                "                t.taxRateLo,\n                t.taxFloor,\n                t.taxRateHi,\n",
                "                t.taxRateHi,\n                t.taxFloor,\n                t.taxRateLo,\n",
            )
        ],
        forge(_T, "test_everyForm_precompile"),
        "test_everyForm_precompile",
    ),
]
