# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z9: the merged check (CTR-ZTH-0053's mutations with the tax form), run at the group's end."""

TVS = "smartcontracts/evm/src/zether/ZetherTaxVerifier.sol"
TIP = "smartcontracts/evm/src/zether/ZetherTaxInnerProduct.sol"
MSM = "test/zether/ZetherTaxMsm.t.sol"


def msm(name):
    return f"cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH {CAPPED}forge test --match-path {MSM} --match-test {name}"


TASKS["Z9"] = [
    ("E5-removed", [(TVS, "_e5(x, fee);", "")], msm("test_sigmaEquationsAloneRefused_tax"), "rho-weighted"),
    ("BP-2-removed", [(TIP, "_bp2(b);", "")], msm("test_rangeEquationsAloneRefused_tax"), "rho-weighted"),
    (
        "a-statement-point-out-of-the-msm",
        [(TIP, "_copy(pts, (3 + 2 * n) * b.p, fold.points, 0, fold.points.length);", "_copy(pts, (3 + 2 * n) * b.p, fold.points, 0, fold.points.length - 128);")],
        msm("test_everyTaxPointReachesTheMsm"),
        "the statement's points",
    ),
    (
        "a-shared-slot-overwritten",
        [(TIP, "_term(b.f, g.slots[t], w, mulmod(nz2, g.coeffs[t] % r, r), r);", "b.f[g.slots[t]] = mulmod(w, mulmod(nz2, g.coeffs[t] % r, r), r);")],
        msm("test_sharedSlotsAddModR_tax"),
        "two terms on one slot",
    ),
    ("rho-without-the-proof", [(TVS, "x.rho = _rho(x.st, proof);", 'x.rho = _rho(x.st, "");')], msm("test_foldRho_againstVectors"), "foldRho"),
]
