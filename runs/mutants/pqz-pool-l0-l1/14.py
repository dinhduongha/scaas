# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 14 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import RF, T14

MUTANTS = [
    ("rq-drop-leaf", [(RF, "    eq_pub8(b, &cm, &d8(&rq.cm));\n", "    let _ = &cm;\n")], T14, "cheat_rq_leaf"),
    ("rq-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(&rq.nf));\n", "    let _ = &nf;\n")], T14, "cheat_rq_nf"),
    ("rq-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T14, "cheat_rq_ak"),
    ("rq-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T14, "cheat_rq_ivk"),
    ("rq-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T14, "cheat_rq_addr"),
    ("rq-drop-nf-nk", [(RF, "            eq8(b, &nkr, &nkv);\n", "")], T14, "cheat_rq_nf_nk"),
    (
        "rq-drop-payout",
        [(RF, "            b.eq_pub(&vq[0], Fq(x & M32));\n            b.eq_pub(&vq[1], Fq(x >> 32));\n", "            let _ = x;\n")],
        T14,
        "cheat_rq_payout_value",
    ),
    ("rq-drop-enc", [(RF, "            enc_leg(b, &pkq, &vdq, &rv, &o.e2_r, &dg);\n", "            let _ = (&pkq, &vdq, &o.e2_r);\n")], T14, "cheat_rq_enc"),
    (
        "rq-drop-va",
        [(RF, "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &rv, e2q, &dg);\n", "                let _ = (qa, qv, e2q);\n")],
        T14,
        "cheat_rq_va_digits",
    ),
    (
        "rq-two-r",
        [
            (
                RF,
                "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &rv, e2q, &dg);\n",
                "                let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &ra, e2q, &dg);\n",
            )
        ],
        T14,
        "cheat_rq_shared_r",
    ),
    ("ln-drop-high-digits", [(RF, "    for d in &dg[8..] {\n        b.eq_pub(d, Fq::ZERO);\n    }\n", "")], T14, "cheat_link_digit8"),
    ("ln-drop-commit", [(RF, "    eq_pub8(b, &c, &d8(&s.link_commit));\n", "    let _ = &c;\n")], T14, "cheat_link_commit"),
    ("ln-drop-enc", [(RF, "    enc_leg(b, &pkl, &vl, &rv, &x.e2, &dg);\n", "    let _ = (&pkl, &vl, &x.e2);\n")], T14, "cheat_link_enc"),
]
