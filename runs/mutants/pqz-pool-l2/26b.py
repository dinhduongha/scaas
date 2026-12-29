# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 26 Step 4b's mutants (PQP-0053: L2's measurement replaces the bounds; fix-round question 2, controller call (a) +
(i)): `bounds.py --check` holding an L2-sourced `bounds.json` to L2's pinned figures, and the L2 figures' own accounting
(the call's state gas out of a regular figure; the exclusion's epoch write inside its interval). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

B = "pqz-core/nethermind/pool-evm-bounds/bounds.py"
T = "test/pqz/pool/PqzPoolBounds.t.sol"
TF = "smartcontracts/evm/test/pqz/pool/PqzPoolBounds.t.sol"
PY = "python3 -I pqz-core/nethermind/test_pool_ceilings.py BoundsL2.test_check_holds_l2_figures"

MUTANTS = [
    (
        "bounds-check-skips-l2",
        [(B, '    if j.get("source") == "L2":\n        for s, b in l2_figures(figs).items():', '    if False:\n        for s, b in l2_figures(figs).items():')],
        PY,
        "test_check_holds_l2_figures",
    ),
    (
        "bounds-l2-state-in-regular",
        [(TF, "        return g - meterCost - (stateInInterval ? uint256(int256(x.gasStateUsed)) : 0);", "        return g - meterCost;")],
        forge(T, "test_bounds_pathStored", "pqz/pool"),
        "test_bounds_pathStored",
    ),
    (
        "bounds-l2-exclusion-epoch-outside",
        [(TF, "        PqzPoolTree.pathWrite(l.assoc, l.assocNodes, j, z, m, true, _hash(m), true);\n        l.assocEpoch += 1;", "        PqzPoolTree.pathWrite(l.assoc, l.assocNodes, j, z, m, true, _hash(m), true);")],
        forge(T, "test_bounds_exclusion1", "pqz/pool"),
        "test_bounds_exclusion1",
    ),
]
