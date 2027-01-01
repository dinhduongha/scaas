# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks PC1 to PC6, one list (owner 2026-12-23: about five security mutants a commit): the id a pool tax verdict carries, the
keys' distinctness, the tax account's fee-leg seat, the terms in force, where disclosure finds a shared fee leg."""

_LIB = f"{EVM}/src/pqz/pool/PqzPoolTaxLib.sol"
_LAYER = f"{EVM}/src/pqz/PqzTaxLayer.sol"
_T = "test/pqz/pool/PqzPoolTax.t.sol"
# the end of the twin's own check: the entry with a second auditor reads the same two seats
_ANSWER = "encoder wrote it\n        }\n"

TASKS["PC6"] = [
    (
        "the-pools-id-in-the-verdict",
        [(_LAYER, "return op == PqzPoolTaxLib.OP ? PqzPoolTaxLib.psid() : super", "return super")],
        forge(_T, "test_verdict_idBound"),
        "test_verdict_idBound",
    ),
    (
        "equal-keys-accepted",
        [(_LIB, "                if (h[i] != 0 && h[i] == h[j]) revert IPqzToken.KeyReused(ua[i]);\n", "")],
        forge(_T, "test_keyReused_eachPair"),
        "test_keyReused_eachPair",
    ),
    (
        "no-seat-for-the-tax-account",
        [(_LAYER, _ANSWER + "        _regName(b.taxAccount);\n", _ANSWER)],
        forge(_T, "test_seats"),
        "test_seats",
    ),
    (
        "terms-not-compared",
        [(_LIB, "        ConfTaxLib.requireTerms(p);\n", "")],
        forge(_T, "test_terms_eachWord"),
        "test_terms_eachWord",
    ),
    (
        "shared-fee-leg-looked-for-in-other",
        [(_LIB, "(f.shared ? PqzCore.PART_FEE_SHARED : 0)", "0")],
        forge(_T, "test_everyForm_precompile"),
        "test_everyForm_precompile",
    ),
]
