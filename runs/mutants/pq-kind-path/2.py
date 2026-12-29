# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 2 (the send sites, KP-23's list): each killed by test_send_sites.py's tree_matches_list.
_J = f"{S}/send_sites.json"
_T = f"{S}/test_send_sites.py"
_T2 = py("test_send_sites.py", "tree_matches_list")
TASKS["2"] = [
    (
        # one gated site deleted from the list: the scan finds it on no list
        "gated-site-deleted",
        [(_J, '''      "path": "smartcontracts/evm/script/pq_verifiers.py",
      "line": "took = [n(\\"eth_sendRawTransaction\\", [raw]) for n in nodes]",
      "count": 1,
      "list": "gated",
      "entry": "the chain step: deploy.sh evm, or script/pq_verifiers.py run alone",
      "test": "smartcontracts/evm/script/test_pq_verifiers.py::cli_alone_gated",
      "positive": "smartcontracts/evm/script/test_pq_verifiers.py::cli_alone_gated (the passing stub)"
    },
    {
''', "")],
        _T2,
        "on no list: smartcontracts/evm/script/pq_verifiers.py",
    ),
    (
        # a fabricated site added: a listed site that is gone
        "fabricated-site",
        [(_J, '''  "sites": [
''', '''  "sites": [
    {"path": "smartcontracts/scripts/deploy.sh", "line": "forge script X --broadcast", "count": 1, "list": "gated", "entry": "x"},
''')],
        _T2,
        "listed site gone: smartcontracts/scripts/deploy.sh",
    ),
    (
        # a creation moved to calls only
        "creation-on-calls-only",
        [(_J, '''      "line": ".send_transaction(TransactionRequest::default().with_deploy_code(code))",
      "count": 1,
      "list": "gated",
      "entry": "the verifier service's anvil harness (tests/anvil.rs)"''', '''      "line": ".send_transaction(TransactionRequest::default().with_deploy_code(code))",
      "count": 1,
      "list": "calls only",
      "reason": "x"''')],
        _T2,
        "on calls only, but the line creates a contract",
    ),
    (
        # one scan pattern removed: a known site falls out (named as gone)
        "pattern-removed",
        [(_T, '''    r"send_raw_transaction",
''', "")],
        _T2,
        "listed site gone: scaas-node/src/chain.rs",
    ),
]
