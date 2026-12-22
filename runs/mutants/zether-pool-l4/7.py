# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (scan, notes, recovery; ZAP-0056, ZAP-0077, ZAP-0078): each mutant breaks one property of the scan's reads,
# its records or its note states and is killed by the assertion that names it.
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_RT = "--lib confidential::pool_read::tests"
TASKS["7"] = [
    (
        "read-deposits-only-chain-derived",
        [(_R, "        if mode != CHAIN_DERIVED {\n            for i in span(at, from.deposit,",
          "        if mode == CHAIN_DERIVED {\n            for i in span(at, from.deposit,")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "the history has both",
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
]
