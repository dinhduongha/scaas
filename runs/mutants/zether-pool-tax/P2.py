# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P2: the range proofs on the link's transcript and the merged check."""

RANGE = f"{PL}/src/tax_range.rs"
RULE = "clients/zether-prover/src/tax.rs"
BRIDGE = "clients/zether-prover/src/tax_pool.rs"

TASKS["P2"] = [
    (
        "row-7-at-the-tax-rows-width",
        [(RULE, "l.push(row(7, 128,", "l.push(row(7, w,")],
        pool("tax_range", "tax_pool_range_list"),
        "tax_pool_range_list",
    ),
    (
        "empty-secrets",
        [(RANGE, "Nonces::new(&secrets, rng)", "Nonces::new(&secrets[..0], rng)")],
        pool("tax_range", "tax_repeated_source"),
        "tax_repeated_source",
    ),
    (
        "the-tax-leg-not-ranged",
        [(RULE, "l.0.retain(|r| !r.vb);", "l.0.retain(|r| !r.vb && r.row != 2);")],
        pool("tax_range", "tax_leg_proof_excludes_wraparound"),
        "tax_leg_proof_excludes_wraparound",
    ),
    (
        "the-word-ranges-not-checked",
        [
            (
                RULE,
                "    pub(crate) fn pool_ranges_but(&self, skip: Option<Check>) -> Result<Ranges, ZError> {\n        self.check_but(skip)?;",
                "    pub(crate) fn pool_ranges_but(&self, skip: Option<Check>) -> Result<Ranges, ZError> {\n        let _ = self.check_but(skip);",
            )
        ],
        pool("tax_range", "tax_word_ranges"),
        "tax_word_ranges",
    ),
    (
        "the-fold-weight-without-the-responses",
        [(BRIDGE, "&[l.responses, l.proofs].concat()", "l.proofs")],
        pool("vectors", "tax_fold_weight_is_the_rows"),
        "tax_fold_weight_is_the_rows",
    ),
]
