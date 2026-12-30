# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Z10, Z13 to Z16: the entry's seats, the auditor rule, the tax account from state, the record's flags."""

LIB = f"{EVM}/src/zether/ZetherTaxLib.sol"
LAYER = f"{EVM}/src/zether/ZetherLayer.sol"
_REST = "        _regName(feePayee);\n        uint256 fee;\n        (entryRef, fee) = abi.decode(\n            _lib(address(ZetherTaxLib)"  # the built entry, not its twin


def entry(name):
    return forge("test/zether/ZetherTax.t.sol", name)


TASKS["ZC2"] = [
    ("tax-account-seat", [(LAYER, "        _regName(taxAccount);\n" + _REST, _REST)], entry("test_creditSeats"), "[FAIL"),
    ("fee-payee-seat", [(LAYER, _REST, _REST.replace("        _regName(feePayee);\n", ""))], entry("test_creditSeats"), "[FAIL"),
    (
        "auditor-key-only-with-copies",
        [(LIB, "        _auditorNoParty(c, pp.from, pp.to);",
          "        if (_audOff(t, pp.to.length) == 0) _auditorNoParty(c, pp.from, pp.to);")],
        entry("test_auditorKeyAsParty_withoutCopies"),
        "[FAIL",
    ),
    (
        "tax-account-from-the-call",
        [(LIB, "bytes32 expected = ConfTaxLib.accountOf(ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.net.yTo)));",
          "bytes32 expected = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo));")],
        entry("test_taxToAccount"),
        "[FAIL",
    ),
    (
        "envelope-flags-swapped",
        [(LIB, "f |= FLAG_ENVELOPE_PAYEE;", "f |= FLAG_ENVELOPE_TAX;"), (LIB, "f |= FLAG_ENVELOPE_TAX;\n            d = bytes.concat(d,", "f |= FLAG_ENVELOPE_PAYEE;\n            d = bytes.concat(d,")],
        forge("test/zether/ZetherTaxEffects.t.sol", "test_envelopes_toldByFlags"),
        "[FAIL",
    ),
]
