# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The taxed payment in ua-rs (Tasks Z17 to Z19): the record an envelope is sealed under, the version it names, the entry a credit's
index names, the seller's check, whose invoice a key signs."""

READ = "clients/ua-rs/src/facade/tax_read.rs"

TASKS["ZD"] = [
    (
        "kem-record-not-checked",
        [(READ, "if r.kind == MSIG || !cache.checked(&entry) {", "if false {")],
        ua("ztax_build", "ztax_envelope_kem_record_checked"),
        "FAILED",
    ),
    (
        "another-version-than-the-latest",
        [(READ, "if r.version != latest || !hashed", "if !hashed")],
        ua("ztax_build", "ztax_envelope_latest_version"),
        "a record that names another version",
    ),
    (
        "another-payments-entry",
        [(f"{ZP}/src/state.rs", "    if e.entry_ref != *entry_ref || e.single ||", "    if e.single ||")],
        ua("ztax_read", "ztax_read_words_refused"),
        "another payment's entry",
    ),
    (
        "class-taken-from-the-invoice",
        [("clients/ua-rs/src/facade/zether_tax.rs", "class: self.credit.tax_class == i.class,", "class: true,")],
        ua("ztax_read", "ztax_seller_checks_class"),
        "FAILED",
    ),
    (
        "another-payees-invoice-signed",
        [("clients/ua-rs/src/facade/pay_request.rs", "if request != shown || request.to != self.ua() {", "if request != shown {")],
        ua("ztax_invoice", "ztax_invoice_signature_wallet_only"),
        "FAILED",
    ),
]
