# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P5: ZetherPoolTaxVerifier's checks (owner 2026-12-23: about five a task, run at the group's end)."""

PV = "smartcontracts/evm/src/zether/pool/ZetherPoolTaxVerifier.sol"
FORGE = "" if os.environ.get("CAPPED_SCOPE") else "../../scripts/capped "


def pv(file, name):
    return f"cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH {FORGE}forge test --match-path test/zether/pool/{file}.t.sol --match-test {name}"


TASKS["P5"] = [
    ("the-word-ranges-removed", [(PV, "if (!_inRange(w) || (!w.feeLeg", "if ((!w.feeLeg")], pv("ZetherPoolTaxVerifier", "test_blockWordOutOfRange_refused"), "taxRateLo above 10^6: ACCEPTED"),
    ("the-key-comparison-removed", [(PV, "if (_same(pts, i, o)) return false;", "")], pv("ZetherPoolTaxVerifier", "test_equalKeys_eachPair"), "equal keys: payee and tax account: ACCEPTED"),
    # the last leg's proof not asked for: the row before the balance row dropped with it
    (
        "a-leg-proof-not-asked-for",
        [(PV, "uint256 n = l.length - 1;", "uint256 n = l.length - 2;"), (PV, "for (uint256 i = x.m; i < n; ++i) {", "for (uint256 i = x.m - 1; i < n; ++i) {"), (PV, "l[i] = l[i + 1];", "l[i] = l[i + 2];")],
        pv("ZetherPoolTaxVerifier", "test_legProofDropped"),
        "T is r - 5, its proof left out: ACCEPTED",
    ),
    ("L5-removed", [(PV, "_term(x.f, x.a + CCP_W, x.w, ne, x.r);", ""), (PV, "_eq(x, [x.a + B1, x.a + B1 + 1, x.a + B1 + 2, x.s + 1], [zw, x.z[n - 2], x.z[n - 1], r1], 4);", "")], pv("ZetherPoolTaxMsm", "test_linkEquationsAloneRefused"), "L5: the legs sum to w - 1: ACCEPTED"),
    # zS after the legs, as the struct has it
    (
        "rho-over-the-structs-order",
        [(PV, "x.rho = _rho(x.st, bytes.concat(abi.encodePacked(x.z), rangeProofs));", "x.rho = _rho(x.st, bytes.concat(_slice(abi.encodePacked(x.z), 32, 96 * x.m), abi.encode(x.z[0], x.z[1 + 3 * x.m], x.z[2 + 3 * x.m]), rangeProofs));")],
        pv("ZetherPoolTaxMsm", "test_transcript_rows"),
        "foldRho",
    ),
]
