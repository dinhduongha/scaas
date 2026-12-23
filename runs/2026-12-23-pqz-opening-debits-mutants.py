# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the round that spends from `OFFCHAIN` PQZ tokens in ua-rs (debits, the holder's rollover): one list per
commit of the round, chosen by PQZOD_TASK=<n>; record runs/2026-12-23-pqz-opening-debits-<n>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that
test's failure text.
Usage: PQZOD_TASK=<n> python3 -I runs/2026-12-23-pqz-opening-debits-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"


def ua_test(args):
    """A `ua-rs` test command with feature `vectors`, from the worktree root, through scripts/capped."""
    return (
        f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors {args}"
    )


TASKS = {}

# --- commit 0: the pieces shared with the PQZ pool -----------------------------------------------------------------------
_SEALER = f"{UA}/src/facade/pqz_sealer.rs"
_LIB = ua_test("--lib pqz_sealer")
_KEM = ua_test("--lib wallet::kem")
_SRC = ua_test("--test pqz_sealer the_crate_makes_one_sealer")
TASKS["0"] = [
    (
        "second-sealer",
        [
            (
                f"{UA}/src/facade/pqz_path.rs",
                "use super::pqz_pack::VP;",
                "use super::pqz_pack::VP;\n#[allow(dead_code)]\nfn second() -> pqz_ffi::opening::Sealer {\n    Default::default()\n}",
            )
        ],
        _SRC,
        "pqz_path.rs",
    ),
    (
        "poisoned-sealer-used",
        [
            (
                _SEALER,
                "    m.lock().map_err(|_| Error::PqzSealerUnusable)",
                "    Ok(m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))",
            )
        ],
        _LIB,
        "a_poisoned_sealer_is_unusable",
    ),
    (
        "full-sealer-as-a-reused-seed",
        [
            (
                _SEALER,
                "        SealError::Full => Error::PqzSealerUnusable,",
                "        SealError::Full => Error::PqzSeedReused,",
            )
        ],
        _LIB,
        "sealer_refusals_are_told_apart",
    ),
    (
        "kem-pk-unchecked",
        [
            (
                f"{UA}/src/wallet/kem.rs",
                "    encaps(kem_pk, &[1; 32], &[1; 32]).map(drop)",
                "    let _ = encaps(kem_pk, &[1; 32], &[1; 32]);\n    Ok(())",
            )
        ],
        _KEM,
        "scheme 2",
    ),
    (
        "store-check-dropped",
        [
            (
                f"{UA}/src/wallet/signer.rs",
                "        Some(s) if s != handle => Err(Error::Argument),",
                "        Some(s) if s != handle => Ok(()),",
            )
        ],
        ua_test("--test zether_pool_deposit"),
        "another",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("PQZOD_TASK", "")
    if task not in TASKS:
        sys.exit(f"PQZOD_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-23-pqz-opening-debits")
