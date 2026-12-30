# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 20 Step 0 (the signed invoice asks, and where an answer that holds a salt goes). `review-prints-the-salt-unasked` is lane C's
# own beside the plan's six: the review and the build's confirm mask it in one function (Task 19 keeps its three at the review).
_I = cli_test("invoice_goes_to_an_owner_only_file")
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"
TASKS["20-0"] = [
    (
        "invoice-signs-before-the-answer",
        [
            (
                _CALLS,
                "(r: ZetherTaxInvoiceRequest) @sign => {\n        cx.confirm(json!({\"invoice\": r,",
                "(r: ZetherTaxInvoiceRequest) @sign => {\n        let v = js(sdk(cx)?.confidential().zether_tax_invoice(r.clone()).await?);\n"
                "        if let Out::Json(v) = &v {\n            eprintln!(\"{v}\");\n        }\n"
                "        cx.confirm(json!({\"invoice\": r,",
            )
        ],
        cli_test("signed_invoice_asks_first"),
        "an invoice before the answer",
    ),
    (
        "invoice-file-0644",
        [(_CONFIG, "OpenOptionsExt::mode(&mut o, 0o600)", "OpenOptionsExt::mode(&mut o, 0o644)")],
        _I,
        "right: 384",
    ),
    (
        "invoice-overwrites",
        [
            (_CONFIG, "o.write(true).create_new(true);", "o.write(true).create(true).truncate(true);"),
            (_CONFIG, "std::fs::symlink_metadata(path).is_ok()", "path.is_empty()"),
        ],
        _I,
        "an existing path",
    ),
    (
        "invoice-stdout-unasked",
        [(_CALLS, '("confidential zether-tax-invoice", true)', '("confidential zether-tax-invoice", false)')],
        _I,
        "zether-tax-invoice, no sink",
    ),
    (
        "credits-print-the-salt",
        [(_CALLS, '("confidential zether-tax-credits", true)', '("confidential zether-tax-credits", false)')],
        _I,
        "zether-tax-credits, no sink",
    ),
    (
        "sent-prints-the-salt",
        [(_CALLS, '("confidential zether-tax-sent", true)', '("confidential zether-tax-sent", false)')],
        _I,
        "zether-tax-sent, no sink",
    ),
    (
        "review-prints-the-salt-unasked",
        [(_MAIN, 'm.get("name").is_some_and(|n| n == "reference.salt")', 'm.get("name").is_some_and(|n| n == "no field")')],
        _I,
        "a review shows the salt unasked",
    ),
]
