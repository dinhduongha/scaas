# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The auditor by sender in the SDK, Zether (docs/superpowers/plans/2026-12-24-auditor-by-sender.md, Task 6): the options and their
refusals before a proof, the decoys, the payment built again on its own nonce. The plan's mutant of a taxed payment's main payee
waits for the SDK's taxed payment; the recipients' comparison stands in for it."""

PAY = f"{SDK}/src/confidential/zether.rs"
OPTIONS = sdk("zether_auditor_named_by_the_sender")
MULTI = sdk("zether_multi_one_transfer_per_auditor")

TASKS["T6"] = [
    ("flag-not-checked-before-the-proof", [(PAY, "    if !holds {\n", "    if false {\n")], OPTIONS, "FAILED"),
    (
        "default-flag-1",
        [(PAY, "                if p.check > 2 {\n", "                p.check = p.check.max(1);\n                if p.check > 2 {\n")],
        OPTIONS,
        "FAILED",
    ),
    (
        "fresh-nonce-after-spent",
        [(f"{SDK}/src/op/rebuild.rs", "Greater => Err(ended(sdk, &self.group).await?),", "Greater => Ok(()),")],
        sdk("zether_payment_rebuilt_on_its_nonce_only"),
        "FAILED",
    ),
    ("recipients-of-two-auditors", [(PAY, "            if !all(n, to)? {\n", "            if false {\n")], MULTI, "FAILED"),
    (
        "decoys-of-another-auditor",
        [(PAY, "                            if p.check == 2 {\n", "                            if false {\n")],
        MULTI,
        "FAILED",
    ),
    (
        "key-not-the-listed-uas",
        [(f"{SDK}/src/confidential/read.rs", ".filter(|y| ua_of(y).as_ref() == Some(ua))", ".filter(|_| true)")],
        OPTIONS,
        "FAILED",
    ),
]
