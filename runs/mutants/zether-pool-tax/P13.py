# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The SDK's taxed payment from the pool (Tasks P13 and P14): the word before the proof, what the wallet can be sure of, whom a
hidden fee counts for, the kept record, the limits."""

TAX = "clients/scaas-sdk/src/confidential/pool_tax.rs"

TASKS["P13"] = [
    (
        "proven-without-the-word",
        [(TAX, "                if p.confirm != confirm {", "                if false && p.confirm != confirm {")],
        sdk("pay::zpool_tax_confirmation_gate"),
        "FAILED",
    ),
    (
        "a-hidden-deposit-is-sure",
        [
            (
                TAX,
                "        let least = others.saturating_add(1).saturating_sub(self.ragequits);",
                "        let least = (others + self.hidden).saturating_add(1).saturating_sub(self.ragequits);",
            )
        ],
        sdk("pay::zpool_tax_effective_set_warning"),
        "FAILED",
    ),
    (
        "ragequits-ignored",
        [(TAX, "others.saturating_add(1).saturating_sub(self.ragequits)", "others.saturating_add(1)")],
        sdk("pay::zpool_tax_effective_set_warning"),
        "FAILED",
    ),
    (
        "deposits-of-the-newest-pages",
        [
            (
                TAX,
                "    let counts = match &k.deposits {",
                "    let counts = match &k.deposits.clone().filter(|_| false) {",
            )
        ],
        sdk("pay::zpool_tax_pending_record_reused"),
        "FAILED",
    ),
    (
        "a-hidden-fee-to-a-stranger-counts",
        [
            (
                "clients/scaas-sdk/src/op/pool_door.rs",
                "(Some((ua, floor)), Some(named)) if *ua == super::hex(&named) => of(floor),",
                "(Some((_, floor)), _) => of(floor),",
            )
        ],
        sdk("pay::zpool_tax_announce_fields"),
        "FAILED",
    ),
    (
        "retried-from-the-refused-record",
        [
            (
                "clients/scaas-sdk/src/confidential/zether_tax_read.rs",
                "        || (b.note.is_some() && REJECTED_FROM_A_NOTE.iter().any(|e| names(why, e)))",
                "        || (false && b.note.is_some() && REJECTED_FROM_A_NOTE.iter().any(|e| names(why, e)))",
            )
        ],
        sdk("pay::zpool_tax_auditor_replaced"),
        "FAILED",
    ),
    (
        "a-limit-read-after-the-review-ignored",
        [
            (
                TAX,
                "                p.fits(&at)?;\n                // a hidden set's",
                "                // a hidden set's",
            )
        ],
        sdk("pay::zpool_tax_fit_block_read"),
        "FAILED",
    ),
]
