# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z5: seedPay, the salt's context, the envelope, the entry reader."""

BUILD = f"{ZP}/src/tax_build.rs"
SALT = zp("--test tax_build", "tax_salt_covers_envelope")


def left_out(name, line, text):
    return (f"context-without-{name}", [(BUILD, line, "")], SALT, f"{text} is in the context")


TASKS["Z5"] = [
    (
        "label-of-s-reused",
        [(BUILD, 'LABEL_SEED: &[u8] = b"ZTX/pay-env/v1";', 'LABEL_SEED: &[u8] = b"ZTX/s/v2";')],
        zp("--test tax_build", "tax_env_seed_apart"),
        "tax_env_seed_apart",
    ),
    (
        "context-without-the-second-envelope",
        [
            (BUILD, "    env.push(envelopes.len() as u8);\n", ""),
            (BUILD, "    for e in envelopes {\n        env.push(e", "    for e in &envelopes[..envelopes.len().min(1)] {\n        env.push(e"),
        ],
        SALT,
        "the second envelope is in the context",
    ),
    left_out("the-role", "        env.push(e.role as u8);\n", "the role"),
    left_out("the-recipient", "        env.extend_from_slice(&e.recipient);\n", "the recipient"),
    left_out("kemVersion", "        env.extend_from_slice(&e.kem_version.to_be_bytes());\n", "kemVersion"),
    left_out("kemPk", "        env.extend_from_slice(&e.kem_pk_hash);\n", "keccak256(kemPk)"),
    left_out("the-reference", "        env.extend_from_slice(&e.reference_hash);\n", "keccak256(salt ‖ payNo)"),
    (
        "builder-role-0-for-both",
        [(PROOF, "                role: e.role,\n                recipient: *e.role", "                role: Role::Payee,\n                recipient: *e.role")],
        SALT,
        "the builder hands the encoder its own fields",
    ),
    (
        "reader-fills-N",
        [
            (
                f"{ZP}/src/api.rs",
                "    out[field] = json!(c.amount.to_string());\n",
                '    out[field] = json!(c.amount.to_string());\n    if field == "tax" {\n'
                '        out["net"] = json!((c.amount * 10).to_string());\n    }\n',
            )
        ],
        zp("--test tax_build", "tax_commands"),
        "its own leg and nothing computed from it",
    ),
    (
        "commitment-uncompared",
        [(BUILD, "        r.commits_to(self.pay_id).then_some(r)\n", "        Some(r)\n")],
        zp("--test tax_build", "tax_envelope_rows"),
        "another commitment",
    ),
    (
        "coins-without-payId",
        [(BUILD, "        &[c.role as u8],\n        c.pay_id,\n", "        &[c.role as u8],\n")],
        zp("--test tax_build", "tax_envelope_rows"),
        "the sealed bytes",
    ),
]
