# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 12 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import RF, T12

MUTANTS = [
    ("ni-drop-c", [(RF, "    eq_pub8(b, &c, &d8(&s.c));\n", "    let _ = &c;\n")], T12, "cheat_c_p"),
    ("ni-drop-beta-bool", [(RF, "        b.bit(Fq(n.beta))\n", "        b.free(Fq(n.beta))\n")], T12, "cheat_beta_two"),
    (
        "ni-drop-cm-digits",
        [
            (
                RF,
                "    let cm = leaf(b, m, &pi, &l, &beta, &label, &pv);\n",
                "    let l = limbs(b, value_of(&n.digits) + u64::from(cheat!(CmValue)));\n"
                "    let cm = leaf(b, m, &pi, &l, &beta, &label, &pv);\n",
            ),
            (
                RF,
                "pub(super) fn polys_of(",
                "fn value_of(d: &[u64; 16]) -> u64 { d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum() }\n"
                "pub(super) fn polys_of(",
            ),
        ],
        T12,
        "cheat_cm_value",
    ),
    (
        "ni-drop-beta-const",
        [(RF, "        b.bit(Fq(n.beta))\n    } else {\n        V::konst(Fq::ZERO)\n", "        b.bit(Fq(n.beta))\n    } else {\n        b.free(Fq(n.beta))\n")],
        T12,
        "cheat_beta_c0",
    ),
    (
        "ni-drop-r-range",
        [(RF, "    let rv = b.long(&n.r, BETA_S);\n", "    let rv = b.frees(&n.r.iter().map(|&x| Fq::from_i64(x)).collect::<Vec<_>>());\n")],
        T12,
        "cheat_r_norm",
    ),
    (
        "ni-drop-e1-range",
        [(RF, "    let e1v = b.long(&n.e1, BETA_E);\n", "    let e1v = b.frees(&n.e1.iter().map(|&x| Fq::from_i64(x)).collect::<Vec<_>>());\n")],
        T12,
        "cheat_e1_norm",
    ),
    ("ni-drop-digit-range", [(RF, "    let l = digits16(b, &dg);\n", "    let l = super::gadgets::digit_limbs(&dg);\n")], T12, "cheat_ni_digit_16"),
    ("ni-drop-enc", [(RF, "    enc_leg(b, &pk, &vt, &rv, &n.e2, &dg);\n", "    let _ = (&pk, &vt);\n")], T12, "cheat_ni_enc"),
]
