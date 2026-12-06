# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 13 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CSF, RF, T13

MUTANTS = [
    (
        "h-two-r",
        [
            (
                RF,
                "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &rv, &e2v, &dg);\n",
                "                let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &ra, &e2v, &dg);\n",
            )
        ],
        T13,
        "cheat_shared_r",
    ),
    ("h-drop-va", [(RF, "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &rv, &e2v, &dg);\n", "                let _ = (pa, va, &e2v);\n")], T13, "cheat_va_digits"),
    (
        "no-two-r",
        [
            (
                RF,
                "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &rv, e2a, &dg);\n",
                "        let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &ra, e2a, &dg);\n",
            )
        ],
        T13,
        "cheat_shared_r",
    ),
    ("no-drop-va", [(RF, "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &rv, e2a, &dg);\n", "        let _ = (pa, va, e2a);\n")], T13, "cheat_va_digits"),
    (
        "h-drop-w-conserve",
        [
            (
                RF,
                "            lhs.push(dl);\n",
                "            lhs.push(limbs(b, o.digits.iter().enumerate().map(|(i, x)| x << (4 * i)).sum::<u64>() - u64::from(cheat!(WConserve))));\n",
            )
        ],
        T13,
        "cheat_w_digits_conservation",
    ),
    ("no-drop-cw", [(RF, "    eq_pub8(b, &c, &d8(&s.cw));\n", "    let _ = &c;\n")], T13, "cheat_noteout_cw"),
    (
        "h-drop-enc",
        [(RF, "            enc_leg(b, &pkh, &vh, &rv, &o.e2_r, &dg);\n", "            let _ = (&pkh, &vh, &o.e2_r);\n")],
        T13,
        "cheat_h_enc",
    ),
    (
        "no-drop-enc",
        [(RF, "    enc_leg(b, &pko, &vo, &rv, &o.e2_r, &dg);\n", "    let _ = (&pko, &vo, &o.e2_r);\n")],
        T13,
        "cheat_noteout_enc",
    ),
    ("h-drop-e2a-norm", [(RF, "                b.norm(&sq, e2a, BETA_2);\n", "                let _ = &sq;\n")], T13, "cheat_e2a_norm"),
    (
        "h-drop-rest",
        [(CSF, "                for &z in &g.rest {\n                    acc[z].add(&w, Fq::ONE);\n                }\n", "")],
        T13,
        "cheat_l3_remainder",
    ),
    ("h-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T13, "cheat_h_ak"),
    ("h-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T13, "cheat_h_ivk"),
    ("h-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T13, "cheat_h_addr"),
    ("h-drop-nf-nk", [(RF, "        eq8(b, &nk_nf, &nkv);\n", "")], T13, "cheat_h_nf_nk"),
]
