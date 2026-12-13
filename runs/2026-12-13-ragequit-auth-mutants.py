# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""PQZ pool L1, the ragequit depositor authorization per depositor kind (owner 2026-12-13): its mutant must fail its named
check (runs/mutants_lib.py on scripts/mutant_guard.py):
  python3 runs/2026-12-13-ragequit-auth-mutants.py check | run"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

TEST = "python3 -I pqz-core/nethermind/test_pool_ceilings.py"
MUTANTS = [
    (
        "the kind's verifier cap dropped from its ragequit figure",
        [
            (
                "pqz-core/nethermind/pool_ceilings.py",
                '"figure": figure(kind_of(cd), cd, e + cap + AUTH_OVERHEAD),',
                '"figure": figure(kind_of(cd), cd, e + AUTH_OVERHEAD),',
            )
        ],
        TEST,
        "test_depositor_authorization_per_kind",
    ),
]

if __name__ == "__main__":
    main("ragequit-auth", MUTANTS, prefix="2026-12-13")
