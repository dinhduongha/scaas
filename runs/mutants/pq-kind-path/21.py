# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21 (the review's fixes, scratchpad STATUS rows V-1 to V-8 and the P3 rows): one mutant per new check, each killed
# by its offline test.
_PV = f"{S}/pq_verifiers.py"
_FG = f"{S}/fork_live_gate.py"
_DB = f"{S}/deploybook.py"
TASKS["21"] = [
    (
        "v1-nodes-not-bound",
        [(_PV, "    if pair is None:\n        return nodes\n    on = []\n", "    if True:\n        return nodes\n    on = []\n")],
        py("test_pq_verifiers.py", "run_bound_to_gated_pair"),
        "in run_bound_to_gated_pair",
    ),
    (
        "v1-read-pair-unchecked",
        [(_PV, "    if pair is not None and (r[", "    if False and (r[")],
        py("test_pq_verifiers.py", "run_bound_to_gated_pair"),
        "in run_bound_to_gated_pair",
    ),
    (
        "v6-skip-argument-back",
        [(_PV, "    run(nodes, key, agree, pair=fork_gate(nodes, key, agree, chain, block0))",
          '    run(nodes, key, agree, pair=None if "--fork-gate-passed" in a else fork_gate(nodes, key, agree, chain, block0))')],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "v2-unidentified-votes",
        [(_FG, "                asked[i] = _unidentified\n", "                pass\n")],
        py("test_fork_live_gate.py", "unidentified_node_no_verdict"),
        "in unidentified_node_no_verdict",
    ),
    (
        "v3-null-code-is-none",
        [(_PV, '    return F.data(call("eth_getCode", [at, tag])) != "0x"\n',
          '    return call("eth_getCode", [at, tag]) not in ("0x", None)\n')],
        py("test_pq_verifiers.py", "code_read_strict"),
        "in code_read_strict",
    ),
    (
        "v4-invalid-probe-read-as-reading",
        [(_PV, "and answer(call, tag, cand, bad, gas) == 0", "and reading(call, tag, cand, bad, gas) == 0")],
        py("test_pq_verifiers.py", "present_wrapper_probe_exact"),
        "in present_wrapper_probe_exact",
    ),
    (
        "v7-row-repeat-unchecked",
        [(_DB, '    if "pqPaths" in getattr(r, "dups", ()):', '    if False:')],
        py("test_deploybook.py"),
        "FAIL pq_paths_checked",
    ),
]
