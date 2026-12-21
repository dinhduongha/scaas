# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B6's mutants that run without a chain (plan 2026-12-04-public-wraps), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`). PW-B6-2: the deploy script's hook check
dropped (`PublishGuard.wrapHooks` answering "" for every candidate), killed by
test/pqz/pool/PublicWrapsKind5.t.sol `test_publish_refusesHooklessWrapRelease`. PW-B6-1 (the leg's reserve not raised
on wrap, killed by the stranger's `rescue` on a public wrap the e2e created) needs the chain run B6 leaves to the
owner. UNAUDITED tooling."""

PG = "smartcontracts/evm/script/pqz/PublishGuard.sol"
T = "test/pqz/pool/PublicWrapsKind5.t.sol"
CHECK = '        if (kind != 3 && kind != 5) return "";\n'

MUTANTS = [
    (
        "PW-B6-2-hook-check-dropped",
        [(PG, CHECK, '        if (kind != 3 && kind != 5 || true) return "";\n')],
        forge(T, "test_publish_refusesHooklessWrapRelease", "pqz"),
        "test_publish_refusesHooklessWrapRelease",
    ),
]
