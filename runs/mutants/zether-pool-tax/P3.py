# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P3: the split memo, the envelopes' seed, recovery from pages."""

CTX = f"{PL}/src/tax_ctx.rs"

TASKS["P3"] = [
    (
        "the-info-ends-at-changeLeaf",
        [(CTX, "            &self.record_hash,\n            tail,", "            tail,")],
        pool("tax_memo", "tax_mask_per_record"),
        "tax_mask_per_record",
    ),
    (
        "seedPay-from-nsec",
        [
            (CTX, "&at.seed_pay(&wit.ask, kem)", "&at.seed_pay(if var.creator { &wit.rho } else { &wit.nk }, kem)"),
            (
                CTX,
                "at.seed_pay(note.ask, versions(&taxed.envelopes))",
                "at.seed_pay(note.nsec, versions(&taxed.envelopes))",
            ),
        ],
        pool("tax_memo", "tax_envelope_seed_not_from_nsec"),
        "tax_envelope_seed_not_from_nsec",
    ),
    (
        "kemVersionTax-left-out",
        [
            (
                CTX,
                "kem_versions.map(u64::to_be_bytes).concat();",
                "kem_versions[..1].iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<_>>();",
            )
        ],
        pool("tax_memo", "tax_mask_per_record"),
        "tax_mask_per_record",
    ),
    (
        "the-latest-KEM-version-at-recovery",
        [
            (
                CTX,
                "k.recipient == *recipient && k.version == e.kem_version",
                "k.recipient == *recipient && k.version >= e.kem_version",
            )
        ],
        pool("tax_memo", "tax_recover_from_pages"),
        "tax_recover_from_pages",
    ),
    (
        "the-sum-not-compared",
        [(CTX, "(sum == w as u128).then_some(split)", "(sum == w as u128 || sum > 0).then_some(split)")],
        pool("tax_memo", "tax_split_memo_checked_against_wmemo"),
        "tax_split_memo_checked_against_wmemo",
    ),
]
