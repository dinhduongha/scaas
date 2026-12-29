# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The auditor by sender, the prover (docs/superpowers/plans/2026-12-24-auditor-by-sender.md, Task 2): the direct binding, the
named auditor against its key, the gas column, the record's two words, the name a payment over words needs."""

API = f"{ZP}/src/api.rs"
STATE = f"{ZP}/src/state.rs"
NAMED_T = "--test auditor_named"
STATE_T = "--test state"

TASKS["ABSP"] = [
    (
        "direct-binding-left-0",
        [(API, "    if h.binding == Binding::Direct {\n        h.binding = Binding::Unwrap(a.binding());\n    }", "")],
        zp(NAMED_T, "a_direct_payment_binds_its_auditor_and_flag"),
        "FAILED",
    ),
    (
        "another-keys-ua-accepted",
        [(API, "if a.ua != ua_of::<C>(y_aud) {", "if false {")],
        zp(NAMED_T, "an_auditor_the_token_would_refuse_is_refused_first"),
        "FAILED",
    ),
    (
        "direct-gas-column",
        [(f"{ZP}/src/zether.rs", "Binding::Unwrap(_) => !pool,", "Binding::Unwrap(_) => false,")],
        zp(NAMED_T, "a_named_auditor_takes_the_relayed_gas_column"),
        "FAILED",
    ),
    (
        "nobody-or-two-named",
        [(STATE, "} else if shared == listed {", "} else if false {")],
        zp(STATE_T, "a_listed_auditor_reads_the_entries_recorded_to_it"),
        "FAILED",
    ),
    (
        "listed-key-not-the-recorded-ua",
        [(STATE, "if ua_of::<B>(&y) != ua {", "if false {")],
        zp(STATE_T, "a_listed_auditor_reads_the_entries_recorded_to_it"),
        "FAILED",
    ),
    (
        "words-payment-without-a-name",
        [(STATE, 'opt_fixed::<32>(v, "auditorUA")? == [0; 32]', "false")],
        zp(STATE_T, "a_debit_with_the_copy_names_its_auditor"),
        "FAILED",
    ),
    (
        "nameless-copy-accepted",  # ZT2-01: a key beside the UA 0
        [(API, "if a.ua != ua_of::<C>(y_aud) {", "if a.ua != [0; 32] && a.ua != ua_of::<C>(y_aud) {")],
        zp(NAMED_T, "an_auditor_the_token_would_refuse_is_refused_first"),
        "FAILED",
    ),
]
