# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The taxed pool payment in ua-rs (Tasks P10, P11): a leg's key against its UA, the class never picked, and each reader's own leg."""

STATE = "clients/zether-prover/src/state.rs"
RECOVER = "clients/ua-rs/src/wallet/pool/recover.rs"
PAGES = ua("zpool_tax_read", "zpool_tax_recovery_pages_only")

TASKS["PD"] = [
    (
        "leg-key-not-its-uas",
        [
            (
                "clients/ua-rs/src/facade/zether_tax.rs",
                "named(&ua, y).ok_or(TaxRefusal::RecipientKeyMismatch.into())",
                "point(y).map_err(Into::into)",
            )
        ],
        ua("zpool_tax_build", "zpool_tax_envelope_kem_record_checked"),
        "FAILED",
    ),
    (
        "first-class-taken",
        [("clients/ua-rs/src/tax.rs", "(None, [id], StatedTax::Rate(_)", "(None, [id, ..], StatedTax::Rate(_)")],
        ua("zpool_tax_build", "ztax_invoice_class_match"),
        "FAILED",
    ),
    (
        "sum-shown-as-the-leg",  # the kind-3 fallback extended to a leg without its key
        [
            (
                RECOVER,
                "                Some(k) => hidden_value(k, p, \"/amount\")?,\n                None => PoolAmount::Unknown,",
                "                Some(k) => hidden_value(k, p, \"/amount\")?,\n                None => PoolAmount::Value(555),",
            )
        ],
        PAGES,
        "FAILED",
    ),
    (
        "one-copy-for-every-leg",
        [(STATE, 'out["copies"] = t.legs.iter().map(copy)', 'out["copies"] = t.legs.iter().take(1).map(copy)')],
        ua("zpool_tax_read", "zpool_tax_auditor_reads_every_leg"),
        "FAILED",
    ),
    (
        "every-receiver-given-the-net",
        [(STATE, "            let [c, d, ..] = t.leg.and_then(|j| t.legs.get(j))", "            let [c, d, ..] = t.leg.and_then(|_| t.legs.first())")],
        PAGES,
        "FAILED",
    ),
    (
        "credit-record-not-the-tax-records",
        [(STATE, "        if ua_of::<B>(&key) != *ua || (l[3] != o) != on(2) {", "        if (l[3] != o) != on(2) {")],
        ua("zpool_tax_read", "zpool_tax_words_refused"),
        "FAILED",
    ),
]
