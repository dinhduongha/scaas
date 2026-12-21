# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's calibration (B-1, B-6, D-1) and of its re-review's (R1-1): the figures (the lane's `PqzSet.sol` one step lower) and the
measurement (each variant or state the figures gained, taken back). Each is killed by a test that holds the figure equal
to the largest measured term. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED
tooling."""

SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
PINS = "smartcontracts/evm/test/vectors/pqz-pool-gas/n2304-kmax4096.json"
REST = "test/pqz/pool/PqzPoolRest.t.sol"
TEST = "test_offchainRest_isTheCostliestVerdictEntry"


def m(name, path, old, new, test=TEST):
    return (name, [(path, old, new)], forge(REST, test, "pqz/pool"), test)


def t(name, old, new):
    return m(name, "smartcontracts/evm/" + REST, old, new)


MUTANTS = [
    m(
        "rest-one-step-low", SET, "PQZ_VERIFIER_REST_MEASURED_GAS = 9_701_000;", "PQZ_VERIFIER_REST_MEASURED_GAS = 9_700_000;"
    ),
    m(
        "rest-floor-one-step-low",
        SET,
        "PQZ_VERIFIER_REST_FLOOR_GAS = 14_897_000;",
        "PQZ_VERIFIER_REST_FLOOR_GAS = 14_896_000;",
    ),
    m(
        "rest-before-the-review",
        SET,
        "PQZ_VERIFIER_REST_GAS = 10_078_000;",
        "PQZ_VERIFIER_REST_GAS = 9_309_000;",
        "test_offchainRest_coversTheFirstInserts",
    ),
    # R1-1: REST by the forge build alone (no via-IR face), the release pin under its measured figure, each gained state
    m(
        "rest-forge-build-alone",
        SET,
        "PQZ_VERIFIER_REST_MEASURED_GAS = 9_701_000;",
        "PQZ_VERIFIER_REST_MEASURED_GAS = 9_698_000;",
    ),
    m(
        "release-pin-too-small",
        PINS,
        '"pqz_pool_release_rest_standard": 9700165',
        '"pqz_pool_release_rest_standard": 9692000',
    ),
    t("measure-without-the-linkless-token", '        _all(2, "kind 12, CHAIN_DERIVED, no link");\n', ""),
    t("measure-native-payees", "        a.feeRecipient = more[3];\n", "        a.feeRecipient = _feeTo();\n"),
    t("measure-without-the-controls", "        if (v.kind == 12 || v.kind == 13) _regulate();\n", ""),
    t("measure-zero-bytes", "_dense(_aOf(3220, v.l, v.c), v.l));", "_aOf(3220, v.l, v.c));"),
    t("measure-payouts-without-openings", "        (x.oh, x.rh.openingsHash) = _opened(3190);\n", ""),
    t("measure-ring-of-one-root", "        _fullRing(S_RING - 65);\n", ""),
    t("measure-without-pass-delivery", "_aOf(3220, v.l, v.c)", "_aOf(3220, v.l, false)"),
]
