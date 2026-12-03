# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T6 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of the SDK's test-only opener
(feature `test-fixtures`: a checkpoint per EVM endpoint for the vector-pinned suites, spec §6 "Fixtures") or its guard in
scripts/check_test_features.py, and must fail its named test (runs/mutants_lib.py on scripts/mutant_guard.py: baseline first,
every file restored byte for byte, a target differing from HEAD refused):
python3 runs/2026-12-02-chain-uid-derived-t6-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

LIB = "clients/scaas-sdk/src/lib.rs"
FULL = (
    "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records,near,algorand,"
    "cosmos,aptos,solana,soroban,sui,ton"
)
DEX = f"cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --features {FULL} --test dex"
FTF = "python3 scripts/check_test_features.py"
MUTANTS = [
    (
        "list_at drops the checkpoint",
        [
            (
                LIB,
                "Some((n, h)) => x.with_checkpoint(n, h),",
                "Some((n, h)) => {\n                    let _ = (n, h);\n                    x\n                }",
            )
        ],
        DEX,
        "place_posts_the_named_order_signed_in_its_form",
    ),
    (
        "open_with_checkpoints passes no checkpoint",
        [
            (
                LIB,
                "Self::open_at(config, &|u| checkpoints.get(u).copied()).await",
                "Self::open_at(config, &|_| None).await",
            )
        ],
        DEX,
        "place_posts_the_named_order_signed_in_its_form",
    ),
    (
        "test-fixtures is no test feature",
        [
            (
                "scripts/check_test_features.py",
                'TEST = ("vectors", "hazmat", "test-hooks", "test-fixtures")',
                'TEST = ("vectors", "hazmat", "test-hooks")',
            )
        ],
        FTF,
        "positive control (graph, scaas-sdk test-fixtures) failed",
    ),
]

if __name__ == "__main__":
    main("t6", MUTANTS, prefix="2026-12-02-chain-uid-derived")
