# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the re-review R2's row R2-1, rulings 2 and 3 (controller 2026-12-19) and the owner's ruling of that date on
the holder's debit bound: REST without its measured retention gap, that gap or the margin under its figure, the debit bound
without its retention term or with the term under its chain measurement. Each is killed by the test that holds the named
number to its measurement. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
REG = "smartcontracts/evm/src/ua/UARegistryRegLib.sol"
REST = "test/pqz/pool/PqzPoolRest.t.sol"
BOUND = "test/ua/UARegistryPqzBound.t.sol"
GAP = "test_offchainRest_holdsTheChainGap"


def m(name, path, old, new, test, file, d):
    return (name, [(path, old, new)], forge(file, test, d), test)


MUTANTS = [
    m(
        "rest-without-its-retention",
        SET,
        "PQZ_VERIFIER_REST_GAS = 10_078_000;",
        "PQZ_VERIFIER_REST_GAS = 9_751_000;",
        GAP,
        REST,
        "pqz/pool",
    ),
    m(
        "retention-under-its-measure",
        SET,
        "PQZ_VERIFIER_RETENTION_GAS = 327_000;",
        "PQZ_VERIFIER_RETENTION_GAS = 326_000;",
        GAP,
        REST,
        "pqz/pool",
    ),
    m(
        "margin-under-its-figure",
        SET,
        "PQZ_VERIFIER_REST_MARGIN_GAS = 50_000;",
        "PQZ_VERIFIER_REST_MARGIN_GAS = 33_000;",
        GAP,
        REST,
        "pqz/pool",
    ),
    m(
        "debit-without-its-retention",
        REG,
        "+ debit + PqzSet.PQZ_DEBIT_RETENTION_GAS + 16 * a <= cap",
        "+ debit + 16 * a <= cap",
        "test_register_singleHolderBoundary_mldsa87",
        BOUND,
        "ua",
    ),
    m(
        "debit-retention-under-its-measure",
        SET,
        "PQZ_DEBIT_RETENTION_GAS = 935_000;",
        "PQZ_DEBIT_RETENTION_GAS = 934_000;",
        "test_debitBound_insideTheChainEdge",
        BOUND,
        "ua",
    ),
]
