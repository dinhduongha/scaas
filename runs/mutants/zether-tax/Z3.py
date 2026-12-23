# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z3: the prover and the reference verifier."""

PROOF = f"{ZP}/src/tax_proof.rs"
ZETHER = f"{ZP}/src/zether.rs"


def proofs(name):
    return zp("--test tax_proofs", name)


_check = "    p.check(&key.y)?;\n    p.check_amounts(key)?;\n"
_blinds = "    draw_blinds(&stmt, &mut w, rng)?;\n    let proof = prove_core(gens, &stmt, &st, &w, |_| (), false, rng)?;\n"

TASKS["Z3"] = [
    (
        "bound-blinding-drawn",
        [
            (
                PROOF,
                "        let gamma = Zeroizing::new(r.combine::<C>(&w.gamma_v, &w.gamma_b));\n",
                "        let gamma = Zeroizing::new(if r.row > 4 {\n            n.next::<C>()\n        } else {\n"
                "            r.combine::<C>(&w.gamma_v, &w.gamma_b)\n        });\n",
            )
        ],
        proofs("tax_roundtrip"),
        "tax_roundtrip",
    ),
    (
        "witness-check-after-the-salt",
        [(PROOF, _check, ""), (PROOF, _blinds, _blinds + _check)],
        proofs("tax_refused_before_the_salt"),
        "a random byte drawn",
    ),
    (
        "one-key-pair-uncompared",
        [
            (
                TAX,
                "(0..keys.len()).any(|i| keys[..i].contains(&keys[i]));\n",
                "(0..keys.len()).any(|i| keys[..i].contains(&keys[i]))\n            && !(keys.len() == 4 && keys[3] == keys[2]);\n",
            )
        ],
        proofs("tax_equal_keys"),
        "3 = 2",
    ),
    (
        "statement-after-the-commitments",
        [
            (
                ZETHER,
                '    tr.absorb("statement", stmt);\n    tr.absorb("sigma.commit", &commits);\n',
                '    tr.absorb("sigma.commit", &commits);\n    tr.absorb("statement", stmt);\n',
            ),
            (
                PROOF,
                '    tr.absorb("statement", statement);\n    tr.absorb("sigma.commit", &m.commit_bytes());\n',
                '    tr.absorb("sigma.commit", &m.commit_bytes());\n    tr.absorb("statement", statement);\n',
            ),
        ],
        proofs("tax_transcript_order"),
        "the transcript's operations",
    ),
    (
        "V_Y-with-the-upper-rate",
        [(TAX, "[-i(self.tax_rate_lo), ppm, 0]", "[-i(self.tax_rate_hi), ppm, 0]")],
        proofs("tax_roundtrip"),
        "witness out of range",
    ),
    (
        "transfer-gas-cap-applied",
        [
            (
                PROOF,
                _check,
                _check
                + "    let relayed = matches!(p.header.binding, Binding::Relayed(_));\n"
                "    crate::zether::check_gas::<C>(\n        crate::zether::TransferMode::Hash,\n        p.auditor,\n"
                "        relayed,\n        p.legs().len(),\n        false,\n        10_000_000,\n    )?;\n",
            ),
            (ZETHER, "fn check_gas<C: ZCurve>(", "pub(crate) fn check_gas<C: ZCurve>("),
        ],
        proofs("tax_build_ignores_gas_table"),
        "per-transaction cap",
    ),
    (
        "weight-not-advanced",
        [(PROOF, "        self.w *= self.rho;\n", "")],
        proofs("tax_every_part_bound"),
        "opposite errors cancelled",
    ),
    (
        "rho-without-the-proof",
        [(PROOF, '    fork.absorb("fold.proof", proof);\n', "")],
        zp("--test tax_proofs", "tax_fold_rho"),
        "tax_fold_rho",
    ),
    (
        "auditor-uncompared",
        [(PROOF, "        if !self.token_auditor.is_zero() {\n            keys.push", "        if self.auditor {\n            keys.push")],
        proofs("tax_equal_keys"),
        "a random byte drawn",
    ),
]
