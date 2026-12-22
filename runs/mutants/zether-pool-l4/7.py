# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (scan, notes, recovery; ZAP-0056, ZAP-0077, ZAP-0078): each mutant breaks one property of the scan's reads,
# its records or its note states and is killed by the assertion that names it.
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_RT = "--lib confidential::pool_read::tests"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_NT = "--lib confidential::pool_notes::tests"
TASKS["7"] = [
    (
        "read-deposits-only-chain-derived",
        [(_R, "        if mode != CHAIN_DERIVED {\n            for i in span(at, from.deposit,",
          "        if mode == CHAIN_DERIVED {\n            for i in span(at, from.deposit,")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "whole pages from position 0",
    ),
    (
        "read-spends-from-zero",
        [(_R, "            from.spend,\n", "            0,\n")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "assertion failed: q.deposits.is_empty() && q.spends.is_empty()",
    ),
    (
        "read-deposit-depositor-as-ref",
        [(_R, 'let d = w(slot_of("deposits[V].depositor", &label)', 'let d = w(slot_of("deposits[V].ref", &label)')],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "whole pages from position 0",
    ),
    (
        "scan-checkpoint-ignored",
        [(_N, "newest.as_slice()", "&[]")],
        sdk_test(f"{_NT}::scan_recovers_the_fixture_notes", POOL),
        "a delivery's code read again",
    ),
    (
        "scan-received-version-dropped",
        [(_N, "kem_version: received,", "kem_version: None,")],
        sdk_test(f"{_NT}::scan_recovers_the_fixture_notes", POOL),
        "assertion `left == right` failed",
    ),
    (
        "read-transfers-of-own-deposits-only",
        [(_R, "let t = if source == u64::from(HIDDEN) {", "let t = if source == u64::from(HIDDEN) && Some(d) == p.ua {")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages_of_hidden_records", POOL),
        "every hidden deposit's transfer and every credit",
    ),
    (
        "read-credits-skipped",
        [(_R, "let credit = if rec[31] == KIND_CREDIT {", "let credit = if rec[31] == KIND_CREDIT && p.ua.is_some() {")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages_of_hidden_records", POOL),
        "every hidden deposit's transfer and every credit",
    ),
    (
        "account-other-depositor",
        [(_N, "d.source == HIDDEN && d.depositor == *ua", "d.source == HIDDEN")],
        sdk_test(f"{_NT}::own_hidden_deposit_value_from_the_zether_account", POOL),
        "called `Result::unwrap()` on an `Err` value",
    ),
    (
        "account-credit-of-another",
        [(_N, "s.credit.as_ref().filter(|c| c.leads_with(y))", "s.credit.as_ref()")],
        sdk_test(f"{_NT}::own_hidden_deposit_value_from_the_zether_account", POOL),
        "called `Result::unwrap()` on an `Err` value",
    ),
    (
        "account-ua-unchecked",
        [(_N, "key.as_ref().is_some_and(|k| k.ua() != ua)", "false")],
        sdk_test(f"{_NT}::received_hidden_credits_from_the_slots", POOL),
        "assertion failed: matches!(scan(&s, &r, &[1]).await, Err(SdkError::Argument))",
    ),
    (
        "account-late-resumes",
        [(_N, "c.account || key.is_none()", "true")],
        sdk_test(f"{_NT}::account_named_later_reads_from_zero", POOL),
        "the account's amounts missed",
    ),
    (
        "account-mark-kept",
        [(_N, "account: key.is_some(),", "account: true,")],
        sdk_test(f"{_NT}::account_named_later_reads_from_zero", POOL),
        "the account's amounts missed",
    ),
]
