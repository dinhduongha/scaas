# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the pool's reads and their request trace; ZAP-0056): each mutant breaks one property of the reads and is
# killed by the trace, block or root assertion that names it.
_T4 = "--lib confidential::pool_read::tests"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_COUNTERS = '    let counters = w(ns("nextIndex").map_err(internal)?).await?;\n'
_LEAVES_END = '    let mut deliveries: Vec<(W, Vec<u8>)> = vec![];\n'
TASKS["4"] = [
    (
        "read-views-not-words",
        [(_R, _COUNTERS, _COUNTERS + '    let _ = pool.call_at(at, p.token, alloy::primitives::Bytes::from(scaas_ua::keccak256(b"poolRoots()")[..4].to_vec())).await;\n')],
        sdk_test(f"{_T4}::pool_reads_are_whole_pages", POOL),
        "a pool read sent eth_call",
    ),
    (
        "read-latest-not-final",
        [(_R, "(_, Kind::Final | Kind::Audit) => final_block(&chain_profile),", "(_, Kind::Final | Kind::Audit) => BlockChoice::Latest,")],
        sdk_test(f"{_T4}::pool_reads_at_one_final_block", POOL),
        "a final read at the final block",
    ),
    (
        "read-root-unchecked",
        [(_R, "&& (run.root != newest(&r.roots, field(&r.counters, \"rootCount\")?)?", "&& (false")],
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
        [(_R, ".read_at_block_from(block, PURPOSE, source, |at|", ".read_at_block_from(block, scaas_rpc::Purpose::Plain, source, |at|")],
        sdk_test(f"{_T4}::pool_reads_skip_discovered", POOL),
        "a discovered node served a pool read",
    ),
    (
        "head-association-unchecked",
        [(_R, "            if head.root != newest(&a.roots, field(&a.word, \"assocWindow\")?)? {", "            if false {")],
        sdk_test(f"{_T4}::head_association_checked", POOL),
        "an altered association page accepted",
    ),
    (
        "head-epoch-ignored",
        [(_R, "        Some(aw) if field(aw, \"assocEpoch\").map_err(internal)? == u64::from(from.epoch) => {", "        Some(_) if true => {")],
        sdk_test(f"{_T4}::head_epoch_rereads_from_zero", POOL),
        "the reread from position 0 after an exclusion",
    ),
]
