# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (the readers of chain-uids.json over a fixture with a declaring row): the tests green at once, each shown able to
# fail by its fixture's declaring row made malformed JSON in the field's position (or removed, where the test asserts the
# row is read). The Rust cases build under capped.
_R9 = f"{S}/test_pq_paths_readers.py"
_PQ_RS = '"fndsa1024": {"path": "solidity"}},"#;'
_BAD_RS = '"fndsa1024": {"path": "solidity"},"#;'
LOCAL_ONLY += ("9",)
TASKS["9"] = [
    ("py-fixture-malformed", [(_R9, '(text or json.dumps(PQ)) + ",", 1)', '(text or json.dumps(PQ))[:-1] + ",", 1)')],
     py("test_pq_paths_readers.py", "gen_chain_uid_same"), "JSONDecodeError"),
    ("py-fixture-malformed-migrate", [(_R9, '(text or json.dumps(PQ)) + ",", 1)', '(text or json.dumps(PQ))[:-1] + ",", 1)')],
     py("test_pq_paths_readers.py", "migrate_table_same"), "JSONDecodeError"),
    ("py-fixture-row-removed", [(_R9, '    return have.replace(AT, AT + \' "pqPaths": \' + (text or json.dumps(PQ)) + ",", 1)',
                                 "    return have")],
     py("test_pq_paths_readers.py", "fixture_is_read"), "KeyError: 'pqPaths'"),
    ("rpc-fixture-malformed", [("clients/scaas-rpc/tests/evm_chain_profiles.rs", _PQ_RS, _BAD_RS)],
     "cd clients/scaas-rpc && ../../scripts/capped cargo test --test evm_chain_profiles a_declaring_row_reads_as_committed",
     "a_declaring_row_reads_as_committed ... FAILED"),
    ("node-fixture-malformed", [("scaas-node/src/config.rs", _PQ_RS, _BAD_RS)],
     "cd scaas-node && ../scripts/capped cargo test --lib table_with_pq_paths_reads_as_committed",
     "table_with_pq_paths_reads_as_committed ... FAILED"),
]
