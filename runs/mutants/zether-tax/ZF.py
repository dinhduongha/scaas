# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The ZA review's fix round (2026-12-23): the new checks only (owner 2026-12-23), run at the group's end."""

BUILD = f"{ZP}/src/tax_build.rs"
API = f"{ZP}/src/api.rs"
TAXRS = f"{ZP}/src/tax.rs"

TASKS["ZF"] = [
    (
        "a-zero-salt-commits",
        [(BUILD, "self.salt != [0u8; 32] && self.pay_id() == *pay_id", "self.pay_id() == *pay_id")],
        zp("--test tax_build", "tax_envelope_roundtrip"),
        "a salt of 0 sealed",
    ),
    (
        "any-auditor-key",
        [(TAXRS, "if !(self.y_a.is_zero() || self.y_a == *token_auditor) {", "if false {")],
        zp("--test tax_proofs", "tax_token_rules"),
        "tax_token_rules",
    ),
    (
        "a-full-meta-taken",
        [(API, "Some(r) if meta_beyond_simple(r) =>", "Some(r) if false && meta_beyond_simple(r) =>")],
        zp("--test tax_build", "tax_commands"),
        "PAY_ENVELOPE_META",
    ),
    (
        "a-fixed-field-through-a-vec",
        [
            (
                API,
                "    hex::decode_to_slice(s, &mut o).map_err(|_| format!(\"`{k}` is not hex\"))?;\n",
                "    o.copy_from_slice(&hex::decode(s).map_err(|_| format!(\"`{k}` is not hex\"))?);\n",
            )
        ],
        zp("--test secret_heap", "no_secret_is_freed_unwiped"),
        "openPayEnvelope's kemSeed",
    ),
]
