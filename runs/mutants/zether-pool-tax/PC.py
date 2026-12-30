# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""P6 to P9 (group PC), five in all: a credit's seat, the auditor rule, the note's kind, the opening proof, the envelopes."""

LIB = f"{EVM}/src/zether/pool/ZetherPoolTaxLib.sol"
LAYER = f"{EVM}/src/zether/pool/ZetherPoolLayer.sol"
VERIFY = "        _zpLib(lib, ZetherPoolTaxLib.payVerify"  # the built entry, not its twin with a second auditor


def entry(name):
    return forge("test/zether/pool/PoolWithdrawTax.t.sol", name)


TASKS["PC"] = [
    (
        "fee-payee-seat",
        [(LAYER, "        _zpRegName(p.feePayee);\n" + VERIFY, VERIFY)],
        entry("test_creditSeats"),
        "[FAIL",
    ),
    (
        "auditor-key-only-with-copies",
        [(LIB, "if (m != ZetherTypes.AuditorMode.NONE) {", "if (n != 0) {")],
        entry("test_auditorKeyAsParty_withoutCopies"),
        "[FAIL",
    ),
    (
        "kind-3-written",
        [(LIB, "ZetherPoolTypes.SPEND_PAY_WITH_TAX |", "ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN |")],
        entry("test_noteSide_asHiddenWithdraw"),
        "[FAIL",
    ),
    (
        "opening-proof-of-the-sum-skipped",
        [(LIB, "        _verifyPok(2, ph, b, credit.cCpW, sigma.pok);\n", "")],
        entry("test_openingPok_fromPlainWithdraw_refused"),
        "[FAIL",
    ),
    (
        "envelopes-checked-and-not-hashed",
        [(LIB, "h.env = _envHash(p, envelopePayee, envelopeTax);", "_envHash(p, envelopePayee, envelopeTax);")],
        entry("test_envelope_changedAfterProving"),
        "[FAIL",
    ),
]
