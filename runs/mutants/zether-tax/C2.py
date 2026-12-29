# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Conformance run C2 on the pool's tax link (ZAP-0036, ZPX-0004): one identity point admitted, one comparison of the copies left out."""

PTV = f"{EVM}/src/zether/pool/ZetherPoolTaxVerifier.sol"
_PTVT = "test/zether/pool/ZetherPoolTaxVerifier.t.sol"
_O = forge(_PTVT, "test_identityPoint_eachFieldRefused")
_EACH = forge(_PTVT, "test_auditorCopiesDistinct_eachAlone")


def _admits(name, old, new=""):
    return (f"{name}-may-be-O", [(PTV, old, new)], _O, f"{name} is O" if name in ("cCpW", "dW", "a1", "a5") else f"{name}0 is O")


def _copy(name, at):
    return _admits(name, f"_o(pts, {at}) == on", f"(!on && !_o(pts, {at}))")


TASKS["C2"] = [
    _admits("cCpW", "_o(pts, CCP_W) || "),
    _admits("dW", "_o(pts, D_W) || "),
    _admits("a1", "_o(pts, a1) || "),
    _admits("a5", " || _o(pts, a1 + 1)"),
    _admits("V", "_o(pts, v) || "),
    _admits("a2", "_o(pts, v + 1) || "),
    _admits("a6", "_o(pts, v + 4) || "),
    _admits("Y", "_o(pts, i) || "),
    _admits("c", " || _o(pts, i + 1)"),
    _copy("a3", "v + 2"),
    _copy("a4", "v + 3"),
    _copy("cA", "i + 2"),
    _copy("dA", "i + 3"),
    ("one-cA-on-two-legs", [(PTV, "_same(pts, i + 2, o + 2) || ", "")], _EACH, "one cA on legs"),
    ("one-dA-on-two-legs", [(PTV, " || _same(pts, i + 3, o + 3)", "")], _EACH, "one dA on legs"),
]
