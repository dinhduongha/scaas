# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A missing payment key is named, and looked for again while the payment has no operation.
_READ = f"{SDK}/src/confidential/zether_tax_read.rs"
_AGAIN = sdk_test("--lib confidential::zether_tax::tests::ztax_missing_payment_key_is_read_again", POOL)
_FROM_A_NOTE = sdk_test("--lib zpool_tax_missing_payment_key_is_read_again", POOL)
_IF = "    if unbuilt && !r.read.covers(ask) {\n"
_TAKE = "        now.take_keys(&build_read(sdk, chain, token, ask).await?)?;\n"

TASKS["nokey"] = [
    ("published-key-not-read-again", [(_READ, _IF, "    if false && unbuilt && !r.read.covers(ask) {\n")], _AGAIN, "other requests than the first read's"),
    ("read-again-beside-an-operation", [(_READ, _IF, "    if (unbuilt || true) && !r.read.covers(ask) {\n")], _AGAIN, "built: true"),
    (
        "read-again-beside-a-notes-operation",
        [(_READ, _IF, "    if (unbuilt || true) && !r.read.covers(ask) {\n")],
        _FROM_A_NOTE,
        "built: true",
    ),
    (
        "missing-version-covers",
        [(_READ, "to.all(|ua| self.kem_version(ua).is_some())", "to.all(|_| true)")],
        _AGAIN,
        "other requests than the first read's",
    ),
    (
        "payees-key-asked-alone",
        [(_READ, _TAKE, _TAKE.replace("token, ask)", "token, &Ask { also: vec![], ..ask.clone() })"))],
        _AGAIN,
        "other requests than the first read's",
    ),
    (
        "whole-new-read-taken",
        [(_READ, _TAKE, "        now = build_read(sdk, chain, token, ask).await?;\n")],
        _FROM_A_NOTE,
        # the later read's class and rate, taken beside its key
        "TAX_ABOVE_CAP",
    ),
    (
        "no-key-names-the-payee-always",
        [(f"{SDK}/src/confidential/zether_tax.rs", "SdkError::PayEnvelopeNoKey { ua: hex(ua) }", "SdkError::PayEnvelopeNoKey { ua: hex(&r.payee) }")],
        cli_test("a_missing_payment_key_names_its_account"),
        "whose: ",
    ),
]
