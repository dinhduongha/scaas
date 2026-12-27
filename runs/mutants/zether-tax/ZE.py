# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The taxed payment in the SDK (Tasks Z20 to Z22): who serves the build read, what the person confirmed, when it is read again, one
payment on one nonce, the chain's two limits."""

TAX = f"{SDK}/src/confidential/zether_tax.rs"
READ_ = f"{SDK}/src/confidential/zether_tax_read.rs"


def lib(name):
    return sdk(f"confidential::zether_tax::tests::{name}", "--lib")


TASKS["ZE"] = [
    (
        "one-discovered-node-serves",
        [(f"{SDK}/src/confidential/tax_shared.rs", ".read_at_block(block, Purpose::FeedsDecryption, f)", ".read_at_block(block, Purpose::Plain, f)")],
        lib("ztax_recipient_state_read_rule"),
        "FAILED",
    ),
    (
        "proven-without-the-word",
        [(TAX, "    if p.confirm != confirm {\n", "    if false {\n")],
        lib("ztax_shown_then_built"),
        "FAILED",
    ),
    (
        "rebuilt-from-the-old-record",
        [(READ_, "        if r.refused(rows).is_some() || !r.read.covers(ask) || !known {", "        if !r.read.covers(ask) || !known {")],
        lib("ztax_pending_record_reused"),
        "FAILED",
    ),
    (
        "any-rejected-proof-is-news",
        [(READ_, "(names(why, REJECTED) && (!row.may_land() || holds(row, b)))", "names(why, REJECTED)")],
        lib("ztax_proof_rejected_reads_once"),
        "FAILED",
    ),
    (
        "proven-again-after-an-unchanged-read",
        [(READ_, "            true => refused.or(r.stands),", "            true => refused.and(None),")],
        lib("ztax_proof_rejected_reads_once"),
        "FAILED",
    ),
    # no second payment: the tag is over the nonce, so without the guard the answer is `Argument`. A taxed payment's record looks at
    # the chain first; the plain one, whose row does not say yet that the nonce is spent, shows the guard
    (
        "spent-nonce-answered-as-another-payment",
        [(f"{SDK}/src/op/rebuild.rs", "        .await?;\n    Ok(\n", "        .await\n        .ok();\n    Ok(\n")],
        sdk("zether_payment_rebuilt_on_its_nonce_only"),
        "PaymentLanded",
    ),
    (
        "regular-gas-alone",
        [(f"{SDK}/src/tax/fit.rs", " && total <= block", " && total <= u64::MAX.max(block)")],
        lib("ztax_fit_payment_at_the_boundary"),
        "FAILED",
    ),
]
