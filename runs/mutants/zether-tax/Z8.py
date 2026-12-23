# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z8: ZetherTaxVerifier's new checks (owner 2026-12-23: about five a task, run at the group's end)."""

TV = "smartcontracts/evm/src/zether/ZetherTaxVerifier.sol"
TVT = "test/zether/ZetherTaxVerifier.t.sol"


def tv(name):
    return f"cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH {CAPPED}forge test --match-path {TVT} --match-test {name}"


TASKS["Z8"] = [
    ("keys-against-the-sender-alone", [(TV, "for (uint256 k; k < i; ++k) {", "for (uint256 k; k < 1; ++k) {")], tv("test_equalKeys_eachPair"), "2 = 1: ACCEPTED"),
    ("the-fee-bound-removed", [(TV, "if (!ok || w.fee >= W64) return (w, 0);", "if (!ok) return (w, 0);")], tv("test_blockWordOutOfRange_refused"), "Fee: ACCEPTED"),
    ("the-floor-shift-not-applied", [(TV, "w.rateLo == 0 ? -int256(w.floor) : int256(0)", "int256(0)")], tv("test_tax_roundtrip"), "T3 above a floor"),
    (
        "E3-on-leg-0-alone",
        [(TV, "_eq(x, [SLOT_G, t, t + 1, l + 1], [zvj, x.z[1], nc, x.r - 1], 4);", "if (j == 0) _eq(x, [SLOT_G, t, t + 1, l + 1], [zvj, x.z[1], nc, x.r - 1], 4);")],
        tv("test_sigmaEquations_eachHasAFixture"),
        "E3_1: ACCEPTED",
    ),
    (
        "A_aud-unread-without-the-auditor",
        [(TV, "} else if (ztj != 0 || !_zero(_pf(proof, 6 + 5 * j + 2)) || !_zero(_pf(proof, 6 + 5 * j + 3))) {", "} else if (ztj != 0 || !_zero(_pf(proof, 6 + 5 * j + 3))) {")],
        tv("test_auditorOffLegFieldsRefused_tax"),
        "A_aud_0: ACCEPTED",
    ),
]
