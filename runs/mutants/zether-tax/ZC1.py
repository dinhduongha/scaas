# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Z11, Z12 and the release of Z16: the taxed verifiers' positions and roles, the statement's class word, the dependency cap."""

LIB = f"{EVM}/src/zether/ZetherTaxLib.sol"
ROLES = forge("test/v2/Factory.t.sol", "test_env_taxVerifierRoles")

TASKS["ZC1"] = [
    (
        "role-by-the-id-alone",
        [(LIB, "|| !ZetherLib._answers(v, own) || ZetherLib._answers(v, other)", "")],
        ROLES,
        "[FAIL: swapped",
    ),
    ("role-without-the-other-absent", [(LIB, " || ZetherLib._answers(v, other)", "")], ROLES, "[FAIL: both roles at 5"),
    (
        "one-verifier-in-both-positions",
        [(LIB, "if (d[ENV_ZETHER_TAX] == d[ENV_ZETHER_POOL_TAX]) revert IZetherToken.BadInit();", "")],
        ROLES,
        "[FAIL: an adaptive verifier in both",
    ),
    (
        "tax-class-out-of-the-statement",
        [(LIB, "t.payId, envHash, t.taxClass)", "t.payId, envHash, uint8(0))")],
        forge("test/zether/ZetherTaxStatements.t.sol", "test_taxStatement_equalsVectors"),
        "[FAIL",
    ),
    (
        "cap-kept-at-five",
        [(f"{EVM}/src/factory/ChainEnvCode.sol", "MAX_DEPS = 7", "MAX_DEPS = 5")],
        forge("test/v2/Factory.t.sol", "test_env_taxedRelease_lengths"),
        "[FAIL",
    ),
]
