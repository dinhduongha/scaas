# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The registry's PQZ rotation lists (CTR-UA-0078; docs/superpowers/plans/2026-12-23-pqz-pool-key-refresh.md Task 1): five of
PKR-0007's mutants, each killed by one forge test at the default set (runs/mutants_lib.py on scripts/mutant_guard.py: baseline
first, every file restored byte for byte, a target differing from HEAD refused). UNAUDITED tooling.
python3 runs/2026-12-23-pqz-rotation-lists-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"
REG = f"{EVM}/src/ua/UARegistryRegLib.sol"
AUX = f"{EVM}/src/ua/UARegistryAuxLib.sol"
FACE = f"{EVM}/src/ua/UARegistry.sol"


def forge(path, test):
    """One forge test at the default set, in the lane of the mutants (script/pqz/lanes.sh)."""
    return (
        f"{EVM}/script/pqz/at-set.sh mutants ../../../../../scripts/capped forge test"
        f" --match-path '{path}' --match-test '{test}'"
    )


LISTS = "test/ua/PqzRotationLists.t.sol"
MUTANTS = [
    (
        "registry-key-append-on-a-strict-rise-only",
        [
            (
                REG,
                "        vs.current = v;\n        UAStore.layout().pqzRotations.push(ua);",
                "        if (v > vs.current) UAStore.layout().pqzRotations.push(ua);\n        vs.current = v;",
            )
        ],
        forge(LISTS, "test_register_counts"),
        "a key and its eligible proof",
    ),
    (
        "scoped-version-0-store-without-the-append",
        [(AUX, "        if (version == 0) s.scopedRotations[scope].push(ua); // CTR-UA-0078\n", "")],
        forge(LISTS, "test_stores_and_proofs_counts"),
        "version 0 stored",
    ),
    (
        "scoped-append-above-the-return",
        [
            (
                AUX,
                "        if (version < vs.current) return;\n        vs.current = version;\n        s.scopedRotations[scope].push(ua);",
                "        s.scopedRotations[scope].push(ua);\n        if (version < vs.current) return;\n        vs.current = version;",
            )
        ],
        forge(LISTS, "test_stores_and_proofs_counts"),
        "version 1 after it: below current",
    ),
    (
        "append-for-a-listed-ua-only",
        [
            (
                REG,
                "        UAStore.layout().pqzRotations.push(ua);",
                "        if (vs.listed) UAStore.layout().pqzRotations.push(ua);",
            )
        ],
        forge(LISTS, "test_notListed_v1Proof_appends"),
        "version 1 proven",
    ),
    (
        "scoped-length-left-out-of-the-probe",
        [
            (
                FACE,
                "        try p.pqzScopedRotationCount(address(0)) {}\n        catch {\n            revert UAConfig(0);\n        }\n",
                "",
            )
        ],
        forge("test/ua/UARegistryLine.t.sol", "test_probe_missingView_UAConfig0"),
        "test_probe_missingView_UAConfig0",
    ),
]

if __name__ == "__main__":
    main("lists", MUTANTS, prefix="2026-12-23-pqz-rotation")
