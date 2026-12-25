# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 15 (PQP-0030, PQP-0036, PQP-0064's Change of 2026-12-22, PQP-0114): the ragequit's and the link's new security checks,
# each killed by its named test of tests/pqz_pool_withdraw.rs (Task 15's tests sit in Task 14's file), run alone (feature
# vectors: the counters), with that test's own failure text.
_E15 = f"{UA}/src/facade/pqz_pool/exit.rs"


def _t15(name):
    return ua_test(f"--features vectors --test pqz_pool_withdraw -- --exact {name}")


TASKS["15"] = [
    (
        "coop-skips-depositor-term",
        [
            (
                _E15,
                "            PqzPoolRagequitTo::Cooperative { depositor, .. } if *depositor == a.depositor => None,\n",
                "            PqzPoolRagequitTo::Cooperative { .. } => None,\n",
            )
        ],
        _t15("cooperative_proof_refused_on_other_depositor"),
        "another depositor shown",
    ),
    (
        "coop-skips-value-term",
        [(_E15, "                || shown_value != note.v\n", "")],
        _t15("cooperative_proof_refused_on_other_value"),
        "shown",
    ),
    (
        "ragequit-handoff-ctx-unchecked",
        [(_E15, "    verified(12, &stmt, a.proof)?;\n", "    let _ = verified(12, &stmt, a.proof);\n")],
        _t15("handoff_with_other_keyversion_or_openingshash_refused"),
        "keyVersion",
    ),
    (
        "link-n-unchecked",
        [
            (
                _E15,
                "            if link_commitment(h.set, h.m, &h.pi, &rho_l, a.deposit_no)? != r.link_commit {\n",
                "            if false && link_commitment(h.set, h.m, &h.pi, &rho_l, a.deposit_no)? != r.link_commit {\n",
            )
        ],
        _t15("link_n_is_the_record_s"),
        "nothing encrypted or proved",
    ),
    (
        "link-check-after-encryption",
        [
            (
                _E15,
                "            let rho_l = l.el(h.set, &Line::RhoL(id.clone()))?;\n",
                "            let rho_l = l.el(h.set, &Line::RhoL(id.clone()))?;\n            let _ = encrypt(&[pk], a.deposit_no.into(), &[1; 32]);\n",
            )
        ],
        _t15("link_n_is_the_record_s"),
        "nothing encrypted or proved",
    ),
    (
        "link-seed-omits-auditor-key",
        [(_E15, "                pk_a_hash: crate::keccak256(pk),\n", "                pk_a_hash: [0; 32],\n")],
        _t15("link_seed_binds_auditor_key"),
        "a rotated key: other randomness",
    ),
]
