# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Whether a taxed payment from the pool fits (Task P14): its form's price, what the receivers' accounts hold, the retry after a
gateway's refusal for a limit."""

TASKS["P14"] = [
    (
        "the-link-left-out-of-the-price",
        [
            (
                TAX,
                '        if link { "link" } else { "no-link" },',
                '        if link && false { "link" } else { "no-link" },',
            )
        ],
        sdk("pay::zpool_tax_fit_payment_at_the_boundary"),
        "FAILED",
    ),
    (
        "a-legs-range-proof-left-out",
        [
            (
                "clients/scaas-sdk/src/confidential/zether_tax_fit.rs",
                "            None => 2_208 * (legs + n64) + 2_464 * n128,",
                "            None => 2_208 * (2 + n64) + 2_464 * n128,",
            )
        ],
        sdk("pay::zpool_tax_fit_cap_read"),
        "FAILED",
    ),
    (
        "the-links-column-left-out",
        [
            (
                TAX,
                "            + if k.read.auditor_link { LINK_COLUMN } else { 0 }\n",
                "            + if k.read.auditor_link { 0 } else { 0 }\n",
            )
        ],
        sdk("pay::zpool_tax_fit_cap_read"),
        "FAILED",
    ),
    (
        "the-form-alone",
        [
            (
                "clients/scaas-sdk/src/confidential/zether_tax.rs",
                "                .map(|u| r.occupied(&u))",
                "                .map(|u| r.occupied(&u).and(None))",
            )
        ],
        sdk("pay::zpool_tax_fit_payment_at_the_boundary"),
        "FAILED",
    ),
    (
        "a-limits-refusal-is-no-news",
        [
            (
                "clients/scaas-sdk/src/confidential/zether_tax_read.rs",
                "    why.contains(LIMIT)\n",
                "    (false && why.contains(LIMIT))\n",
            )
        ],
        sdk("pay::zpool_tax_fit_retry_after_rollover"),
        "FAILED",
    ),
]
