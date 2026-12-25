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
        [(READ_, ".read_at_block(block, Purpose::FeedsDecryption, f)", ".read_at_block(block, Purpose::Plain, f)")],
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
        [(READ_, "(names(why, REJECTED) && holds())", "names(why, REJECTED)")],
        lib("ztax_proof_rejected_reads_once"),
        "FAILED",
    ),
    (
        "proven-again-after-an-unchanged-read",
        [(READ_, "            r.stands = Some(why);\n", "            let _ = why;\n")],
        lib("ztax_proof_rejected_reads_once"),
        "FAILED",
    ),
    (
        "a-second-payment-on-a-fresh-nonce",
        [(TAX, "        x.unspent(nonce)?;\n", "        let _ = x.unspent(nonce);\n")],
        lib("ztax_one_payment_once"),
        "FAILED",
    ),
    (
        "regular-gas-alone",
        [(f"{SDK}/src/confidential/zether_tax_fit.rs", " && c.1 <= l.block", "")],
        lib("ztax_fit_payment_at_the_boundary"),
        "FAILED",
    ),
]
