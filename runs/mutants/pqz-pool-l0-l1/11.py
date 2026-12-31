# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 11 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import RF, T11

MUTANTS = [
    ("c-drop-beta-bool", [(RF, "        b.bit(Fq(w.beta))\n", "        b.free(Fq(w.beta))\n")], T11, "cheat_beta_not_boolean"),
    ("c-drop-x-bool", [(RF, "    let x = b.bit(Fq(xw));\n", "    let x = b.free(Fq(xw));\n")], T11, "cheat_x_not_boolean"),
    ("c-drop-beta-prime-rule", [(RF, "    b.eq(&beta2, &sp.beta.add(&x));\n", "")], T11, "cheat_beta_prime_flag"),
    (
        "c-drop-kept-owner",
        [(RF, "        let d = b.mul(&a2[j].sub(&sp.a[j]), &nx);\n        b.eq_pub(&d, Fq::ZERO);\n", "        let _ = (&a2[j], &nx);\n")],
        T11,
        "cheat_passed_twice",
    ),
    ("c-drop-no-second-pass", [(RF, "    b.eq_pub(&xb, Fq::ZERO);\n", "    let _ = xb;\n")], T11, "cheat_second_pass"),
    (
        "c-drop-rho-next",
        [(RF, "        let d = b.mul(&rho2[j].sub(&h8[j]), &beta2);\n        b.eq_pub(&d, Fq::ZERO);\n", "        let _ = (&rho2[j], &h8[j]);\n")],
        T11,
        "cheat_rho_next",
    ),
    ("c-drop-vmemo", [(RF, "        b.eq_pub(&c2[j].add(&pad[j]), Fq(memo[j]));\n", "        let _ = (&c2[j], &pad[j], memo);\n")], T11, "cheat_vmemo_pad"),
    ("c-pad-no-salt", [(RF, "    pd[0] = pd[0].addc(salt[0]);\n    pd[1] = pd[1].addc(salt[1]);\n", "")], T11, "cheat_pad_bare_pi"),
    (
        "c-pad-free-nf",
        [
            (
                RF,
                "    let pad = tcompress(b, m, TAG_PAD, &pd, &rho2, sp.nf);\n",
                "    let pn = frees8(b, &if cheat!(PadNf) { X::sponge(m, super::hash::TAG_NF, &h::nf_dom(pid, w.idx + 1), &w.rho.map(X::from)) } else { vals(sp.nf) });\n"
                "    let pad = tcompress(b, m, TAG_PAD, &pd, &rho2, &pn);\n",
            )
        ],
        T11,
        "cheat_pad_domain",
    ),
    ("c-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(s.nf));\n", "    let _ = &nf;\n")], T11, "cheat_nf_creator_uses_nk"),
    (
        "c-h8-no-salt",
        [(RF, "    hd[0] = hd[0].add(&x.scale(salt[0]));\n    hd[1] = hd[1].add(&x.scale(salt[1]));\n", "")],
        T11,
        "cheat_first_pass_bare_pi",
    ),
    ("c-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T11, "cheat_c1_ak"),
    ("c-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T11, "cheat_c1_ivk"),
    ("c-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T11, "cheat_c1_addr"),
]
