# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 9 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GF, T9

MUTANTS = [
    ("g-drop-bit", [(GF, "    std::array::from_fn(|i| b.bit(v[i]))", "    std::array::from_fn(|i| b.free(v[i]))")], T9, "cheat_path_bit_two"),
    ("g-drop-sel", [(GF, "        b.eq(&sel, bit);\n", "")], T9, "cheat_path_sel"),
    ("g-drop-limb-range", [(GF, "    let v = b.free(x);\n    b.range(&v, 32);\n    v\n", "    b.free(x)\n")], T9, "cheat_limb_2_pow_32"),
    (
        "g-drop-carry-range",
        [
            (
                GF,
                "    b.range(k, carry_bits(m));\n    b.range(&k.scale(-Fq::ONE).addc(Fq(m as u64 - 1)), carry_bits(m));\n",
                "    let _ = (b, k, m);\n",
            )
        ],
        T9,
        "cheat_carry_m",
    ),
    ("g-drop-hi", [(GF, "    b.eq(&hi.add(&k), &rhs[1]);\n", "    let _ = hi;\n")], T9, "cheat_high_limb_off"),
    ("g-drop-lo", [(GF, "    b.eq(&lo, &rhs[0].add(&k.scale(Fq(1 << 32))));\n", "    let _ = lo;\n")], T9, "cheat_low_limb_off"),
    ("g-drop-digit-range", [(GF, "    for d in dg {\n        b.range(d, 4);\n    }\n", "")], T9, "cheat_digit_16"),
    ("g-drop-e2-norm", [(GF, "    b.norm(&sq, e2, BETA_2);\n", "    let _ = sq;\n")], T9, "cheat_enc_e2_over_beta2"),
]
