# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Conformance run C1, rows C1-03 to C1-05: one equation, one point, one id or tag."""

TVC = f"{EVM}/src/zether/ZetherTaxVerifier.sol"
IPC = f"{EVM}/src/zether/ZetherTaxInnerProduct.sol"
BVC = f"{EVM}/src/zether/ZetherVerifier.sol"
_BP2 = forge("test/zether/ZetherTaxMsm.t.sol", "test_rangeEquationsAloneRefused_tax")
_DIF = forge("test/zether/ZetherTaxDifferential.t.sol", "test_differential_narrow")
_IDS = forge("test/zether/ZetherTaxVerifier.t.sol", "test_oneIdOrTagChanged_refused")
_VERDICT = "        return (_isZero(_msm(pts, b.f)), st);\n"
_TAXED = "if (bytes32(s[0:32]) != OP_TAX || bytes32(s[32:64]) != proofSystemIdTax()) return (w, 0);"

TASKS["C1"] = [
    # C1-03: a proof that is the last of none of the rows whose mu is changed; its power of rho kept
    ("bp2-of-the-fifth-proof-left-out", [(IPC, "_bp2(b);", "if (i == 4) b.wt = mulmod(b.wt, b.rho, b.r);\n            else _bp2(b);")], _BP2, "rho-weighted"),
    # C1-04: a point left out of the fold refuses the honest vector already
    ("the-point-S-left-out", [(IPC, "_term(b.f, a + 1, w, b.x, r);", "")], _DIF, "the vector"),
    # C1-04: the last R of a list, changed to the test's point, taken: every scalar row still agrees, only the points' loop sees it
    (
        "a-changed-last-R-taken",
        [
            (
                IPC,
                _VERDICT,
                "        uint256[] memory k = new uint256[](1);\n        k[0] = 7;\n"
                "        ok = keccak256(_slice(b.pr, b.sOff - b.p, b.p)) == keccak256(_msm(_base(), k));\n"
                "        return (ok || _isZero(_msm(pts, b.f)), st);\n",
            )
        ],
        _DIF,
        "a range proof's point",
    ),
    # C1-05
    ("the-taxed-decoder-without-its-tag", [(TVC, _TAXED, "if (bytes32(s[32:64]) != proofSystemIdTax()) return (w, 0);")], _IDS, "the decoder takes the built op tag"),
    ("the-taxed-decoder-without-its-id", [(TVC, _TAXED, "if (bytes32(s[0:32]) != OP_TAX) return (w, 0);")], _IDS, "the decoder takes the built id"),
    (
        "the-built-decoder-without-its-tag",
        [(BVC, "                && op != ZetherTypes.OP_POOL_DEPOSIT_BUNDLE\n        ) return 0;", "                && op != ZetherTypes.OP_POOL_DEPOSIT_BUNDLE && op == 0\n        ) return 0;")],
        _IDS,
        "the built decoder takes the taxed op tag",
    ),
    ("the-built-decoder-without-its-id", [(BVC, "        if (bytes32(statement[32:64]) != proofSystemIdMulti()) return 0;\n", "")], _IDS, "the built decoder takes the taxed id"),
]
