# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 8 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CSF, T8

MUTANTS = [
    ("cs-sbox-square", [(CSF, "        let z = x.v * x.v * x.v;", "        let z = x.v * x.v;")], T8, "perm_gadget_matches_reference"),
    (
        "cs-range-bits-minus-one",
        [(CSF, "        self.range_off(x, bits as usize, 0);", "        self.range_off(x, bits as usize - 1, 0);")],
        T8,
        "range_refuses_2_pow_32",
    ),
    ("cs-pool-weight-exp-0", [(CSF, "        let mut w = rho;", "        let mut w = F4::ONE;")], T8, "pool_compensated_blind_refused"),
]
