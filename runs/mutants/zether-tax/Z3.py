# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z3: the prover and the reference verifier."""

PROOF = f"{ZP}/src/tax_proof.rs"
ZETHER = f"{ZP}/src/zether.rs"


def proofs(name):
    return zp("--test tax_proofs", name)


def second(name):
    """The same fault on the form with a second auditor (SAU-0012), killed by a test of tests/aud2_tax.rs."""
    return zp("--test aud2_tax", name)


# both forms' builder is `build`: the checks, then `assemble`, which draws the salt
_check = "    p.check(&key.y, y_c)?;\n    p.check_amounts(key)?;\n"
_draw = "    assemble(key, p, y_c, p.values(), b_prime, rng)\n"
_late = "    let built = assemble(key, p, y_c, p.values(), b_prime, rng)?;\n" + _check + "    Ok(built)\n"
_order = [
    (
        ZETHER,
        '    tr.absorb("statement", stmt);\n    tr.absorb("sigma.commit", &commits);\n',
        '    tr.absorb("sigma.commit", &commits);\n    tr.absorb("statement", stmt);\n',
    ),
    (
        PROOF,
        '    tr.absorb("statement", statement);\n    tr.absorb("sigma.commit", &m.commit_bytes_with(&a_aud2));\n',
        '    tr.absorb("sigma.commit", &m.commit_bytes_with(&a_aud2));\n    tr.absorb("statement", statement);\n',
    ),
]
# 13,000,000 of signer gas puts 3 legs relayed with the auditor over the cap less its margin: 4,179,691 + it = 17,179,691 against
# 16,777,216 - 167,772 = 16,609,444. 2 legs relayed stay under (3,445,757 + it = 16,445,757), a direct payment adds no signer gas
# (2 legs 3,362,110). It was 10,000,000: killed at 5fbd923a1 (7,189,978 + it), dead since 5b91d2dcd re-measured the table
# (4,127,301 + it = 14,127,301). Below 3,609,444 for the 3 legs this one is dead too.
_gas = [
    (
        PROOF,
        _check,
        _check
        + "    let relayed = matches!(p.header.binding, crate::zether::Binding::Relayed(_));\n"
        "    crate::zether::check_gas::<C>(\n        crate::zether::TransferMode::Hash,\n        p.auditor,\n"
        "        relayed,\n        p.legs().len(),\n        false,\n        13_000_000,\n        Some(crate::zether::TX_GAS_CAP),\n        false,\n    )?;\n",
    ),
    (ZETHER, "fn check_gas<C: ZCurve>(", "pub(crate) fn check_gas<C: ZCurve>("),
]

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
        [(PROOF, _check, ""), (PROOF, _draw, _late)],
        proofs("tax_refused_before_the_salt"),
        "a random byte drawn",
    ),
    (
        "witness-check-after-the-salt-second",
        [(PROOF, _check, ""), (PROOF, _draw, _late)],
        second("aud2_tax_refused_before_the_salt"),
        "is not TAX_BELOW_FLOOR",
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
        _order,
        proofs("tax_transcript_order"),
        "the transcript's operations",
    ),
    (
        "statement-after-the-commitments-second",
        _order,
        second("aud2_tax_statement_and_transcript_order"),
        "assertion `left == right` failed",
    ),
    (
        "V_Y-with-the-upper-rate",
        [(TAX, "[-i(self.tax_rate_lo), ppm, 0]", "[-i(self.tax_rate_hi), ppm, 0]")],
        proofs("tax_roundtrip"),
        "witness out of range",
    ),
    (
        "transfer-gas-cap-applied",
        _gas,
        proofs("tax_build_ignores_gas_table"),
        "per-transaction gas cap",
    ),
    ("transfer-gas-cap-applied-second", _gas, second("aud2_tax_roundtrip"), "GasCap {"),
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
