# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 10 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GF, RF, T10

MUTANTS = [
    ("w-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T10, "cheat_ak"),
    ("w-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T10, "cheat_ivk"),
    ("w-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T10, "cheat_addr"),
    ("w-drop-nf-nk", [(RF, "        eq8(b, &nk_nf, &nkv);\n", "")], T10, "cheat_nf_nk"),
    ("w-drop-root", [(RF, "    eq_pub8(b, &root, &d8(s.root));\n", "    let _ = root;\n")], T10, "cheat_root"),
    (
        "w-drop-asp-leaf-hash",
        [(RF, "        let al = sponge(b, m, TAG_ASP, &pi, &labelv);\n", "        let al = labelv.clone();\n")],
        T10,
        "cheat_asp_leaf_raw_label",
    ),
    ("w-drop-asp-bit", [(RF, "            b.bit(Fq(x))\n", "            b.free(Fq(x))\n")], T10, "cheat_asp_bit"),
    ("w-drop-asp-root", [(RF, "        eq_pub8(b, &r, &d8(ar));\n", "        let _ = (r, ar);\n")], T10, "cheat_asp_root"),
    ("w-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(s.nf));\n", "    let _ = nf;\n")], T10, "cheat_nf"),
    (
        "w-drop-idx",
        [
            (
                RF,
                "        nf_lineage(b, m, &pi, &bits, &rhov, &nk_nf)\n",
                "        let fb: [V<X>; DEPTH] = std::array::from_fn(|i| b.free(Fq(u64::from(((w.idx + u32::from(cheat!(NfIdx))) >> i) & 1))));\n"
                "        nf_lineage(b, m, &pi, &fb, &rhov, &nk_nf)\n",
            )
        ],
        T10,
        "cheat_nf_free_idx",
    ),
    (
        "w-drop-owner",
        [(RF, "        let a2 = av.clone();\n", "        let a2 = frees8(b, &if cheat!(Owner2) { bump(&a) } else { a });\n")],
        T10,
        "cheat_owner2",
    ),
    (
        "w-drop-beta-prime",
        [(RF, "        let beta2 = V::konst(Fq::ZERO);\n", "        let beta2 = b.free(Fq(u64::from(cheat!(BetaPrimeOne))));\n")],
        T10,
        "cheat_beta_prime_one",
    ),
    (
        "w-drop-change-p",
        [(RF, "    let x = precommit(b, m, &pi, &a2, &rho2v);\n    eq8(b, &p2v, &x);\n", "    let _ = (&a2, &rho2v);\n")],
        T10,
        "cheat_change_p",
    ),
    ("w-drop-spent-p", [(RF, "    let x = precommit(b, m, &pi, &av, &rhov);\n    eq8(b, &pv, &x);\n", "")], T10, "cheat_spent_p"),
    ("w-drop-link-label", [(RF, "        eq8(b, &labelv, &x);\n", "        let _ = x;\n")], T10, "cheat_link_label"),
    ("w-drop-link-commit", [(RF, "        eq_pub8(b, &c, &d8(lc));\n", "        let _ = (c, lc);\n")], T10, "cheat_link_commit"),
    ("w-drop-cw", [(RF, "            eq_pub8(b, &c, &d8(cw));\n", "            let _ = (c, cw);\n")], T10, "cheat_cw"),
    (
        "w-carry-bits-2",
        [(GF, "    usize::BITS - (m - 1).leading_zeros()\n", "    if usize::BITS - (m - 1).leading_zeros() > 2 { 2 } else { usize::BITS - (m - 1).leading_zeros() }\n")],
        T10,
        "carry_max_linked_step_a",
    ),
    (
        "w-drop-carry-range",
        [
            (
                GF,
                "    b.range(k, carry_bits(m));\n    b.range(&k.scale(-Fq::ONE).addc(Fq(m as u64 - 1)), carry_bits(m));\n",
                "    let _ = (b, k, m);\n",
            )
        ],
        T10,
        "cheat_carry_field",
    ),
]
