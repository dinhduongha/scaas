# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the pool's reads and their request trace; ZAP-0056): each mutant breaks one property of the reads and is
# killed by the trace, block or root assertion that names it.
_T4 = "--lib confidential::pool_read::tests"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_COUNTERS = '    let counters = w(ns("nextIndex").map_err(internal)?).await?;\n'
_LEAVES_END = '    let mut deliveries = vec![];\n'
TASKS["4"] = [
    (
        "read-views-not-words",
        [(_R, _COUNTERS, _COUNTERS + '    let _ = pool.call_at(at, p.token, alloy::primitives::Bytes::from(scaas_ua::keccak256(b"poolRoots()")[..4].to_vec())).await;\n')],
        sdk_test(f"{_T4}::pool_reads_are_whole_pages", POOL),
        "a pool read sent eth_call",
    ),
    (
        "read-latest-not-final",
        [(_R, "Kind::Final => final_block(&chain_profile),", "Kind::Final => BlockChoice::Latest,")],
        sdk_test(f"{_T4}::pool_reads_at_one_final_block", POOL),
        "a final read at the final block",
    ),
    (
        "read-root-unchecked",
        [(_R, "    if run.root != root || run.state.next != next_index {", "    if false && run.state.next != next_index {")],
        sdk_test(f"{_T4}::lying_node_refused", POOL),
        "an altered leaf page accepted",
    ),
    (
        "read-keyed-nullifier",
        [(_R, _LEAVES_END, '    if let Some(l) = leaves.first() {\n        let _ = pool.call_at(at, p.token, alloy::primitives::Bytes::from([&scaas_ua::keccak256(b"poolNullifier(bytes32)")[..4], &l[..]].concat())).await;\n    }\n' + _LEAVES_END)],
        sdk_test(f"{_T4}::pool_reads_are_whole_pages", POOL),
        "a pool read sent eth_call",
    ),
    (
        "read-plain-purpose",
        [(_R, ".read_at_block(block, PURPOSE, |at|", ".read_at_block(block, scaas_rpc::Purpose::Plain, |at|")],
        sdk_test(f"{_T4}::pool_reads_skip_discovered", POOL),
        "a discovered node served a pool read",
    ),
    (
        "head-association-unchecked",
        [(_R, "            if run.root != want {", "            if false {")],
        sdk_test(f"{_T4}::head_association_checked", POOL),
        "an altered association page accepted",
    ),
    (
        "head-epoch-ignored",
        [(_R, "let from = if epoch == u64::from(p.from.epoch) {", "let from = if epoch == epoch {")],
        sdk_test(f"{_T4}::head_epoch_rereads_from_zero", POOL),
        "the reread from position 0 after an exclusion",
    ),
]
