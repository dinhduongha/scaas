# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's calibration (B-1, B-6, D-1): the figures (the lane's `PqzSet.sol` one step lower) and the
measurement (each variant or state the figures gained, taken back). Each is killed by a test that holds the figure equal
to the largest measured term. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED
tooling."""

SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
REST = "test/pqz/pool/PqzPoolRest.t.sol"
TEST = "test_offchainRest_isTheCostliestVerdictEntry"


def m(name, path, old, new, test=TEST):
    return (name, [(path, old, new)], forge(REST, test, "pqz/pool"), test)


def t(name, old, new):
    return m(name, "smartcontracts/evm/" + REST, old, new)


MUTANTS = [
    m("rest-one-step-low", SET, "PQZ_VERIFIER_REST_GAS = 9_637_000;", "PQZ_VERIFIER_REST_GAS = 9_636_000;"),
    m(
        "rest-floor-one-step-low",
        SET,
        "PQZ_VERIFIER_REST_FLOOR_GAS = 14_897_000;",
        "PQZ_VERIFIER_REST_FLOOR_GAS = 14_896_000;",
    ),
    m(
        "rest-before-the-review",
        SET,
        "PQZ_VERIFIER_REST_GAS = 9_637_000;",
        "PQZ_VERIFIER_REST_GAS = 9_309_000;",
        "test_offchainRest_coversTheFirstInserts",
    ),
    t("measure-payouts-without-openings", "        (x.oh, x.rh.openingsHash) = _opened(3190);\n", ""),
    t("measure-ring-of-one-root", "        _fullRing(S_RING - 65);\n", ""),
    t("measure-without-pass-delivery", "(_wl(3210, v.c), _al(3220, v.c))", "(_wl(3210, false), _al(3220, false))"),
]
