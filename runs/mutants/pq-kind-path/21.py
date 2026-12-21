# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21 (the review's fixes, scratchpad STATUS rows V-1 to V-8 and the P3 rows): one mutant per new check, each killed
# by its offline test.
_PV = f"{S}/pq_verifiers.py"
_FG = f"{S}/fork_live_gate.py"
_DB = f"{S}/deploybook.py"
_FC = f"{S}/forkcheck.py"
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
    (
        "p3-e2-kind-without-rows-passes",
        [(_PV, "        if {want for _, want, _ in rows} != {0, 1}:", "        if False:")],
        py("test_pq_verifiers.py", "declared_kind_without_rows"),
        "in declared_kind_without_rows",
    ),
    (
        "p3-a5-nan-delay",
        [(_FC, '    if d is None or not 0.0 <= d < float("inf"):', "    if d is None:")],
        py("test_forkcheck.py", "rate_limit_retried"),
        "FAIL rate_limit_retried",
    ),
    (
        "p3-a4-non-json-profile-dropped",
        [(_DB, '        raise BookError("PQ_PROFILE_JSON: the run-time profile is not a JSON object")',
          "        return None")],
        py("test_pq_verifiers.py", "profile_text_and_genesis_checked"),
        "in profile_text_and_genesis_checked",
    ),
    (
        "p3-d4-sender-genesis-unchecked",
        [(_DB, "    runtime_profile(p)\n    return p\n", '    pq_paths(p, "run-time profile")\n    return p\n')],
        py("test_pq_verifiers.py", "profile_text_and_genesis_checked"),
        "in profile_text_and_genesis_checked",
    ),
    (
        "v5-wrap-class-dropped",
        [("smartcontracts/vectors/ua/gen_pq_edge.mjs", '  "norm-wrap-i32",\n', "")],
        "cd smartcontracts/vectors/ua && node gen_pq_edge.mjs --check",
        "class norm-wrap-i32 not the generator's",
    ),
    (
        "v5-i32-row-not-wrapping",
        [("pqz-core/ffi/src/bin/fndsa-vectors.rs", '        ("norm-wrap-i32", 1u64 << 31),\n',
          '        ("norm-wrap-i32", (1u64 << 31) - 1),\n')],
        "cd pqz-core/ffi && ../../scripts/capped cargo run -j 2 --locked --release --features prove,hazmat --bin "
        "fndsa-vectors -- --check",
        "differs at row fndsa512-norm-wrap-i32",
    ),
    (
        "p3-f2-exact-q-written-above",
        [("pqz-core/ffi/src/bin/fndsa-vectors.rs", "    let w = (w & !(0x3fff << sh)) | (Q << sh);\n",
          "    let w = (w & !(0x3fff << sh)) | ((Q + 1) << sh);\n")],
        "cd pqz-core/ffi && ../../scripts/capped cargo run -j 2 --locked --release --features prove,hazmat --bin "
        "fndsa-vectors -- --check",
        "differs at row fndsa512-m32-pk-coeff-q-exact",
    ),
    (
        "p3-f2-z-side-ignored",
        [("smartcontracts/vectors/ua/gen_pq_edge.mjs", "s !== null && (side === 0 || m.zHolds(s, side * v))",
          "s !== null && (side === 0 || true)")],
        "cd smartcontracts/vectors/ua && node gen_pq_edge.mjs --check",
        "is not the generator's output",
    ),
    (
        "p3-a2-ci-anvil-cases-skipped",
        [(".github/workflows/ci.yml", 'do echo "## $t"; FORK_GATE_ANVIL=1 python3 "$t" || exit 1; done',
          'do echo "## $t"; python3 "$t" || exit 1; done')],
        "python3 -I smartcontracts/evm/script/test_send_sites.py ci_runs_anvil_cases",
        "AssertionError",
    ),
    (
        "p3-a7-runs-at-any-depth",
        [("smartcontracts/evm/script/test_send_sites.py",
          '        under = [c for c in dirs if path.startswith(c + "/")]\n',
          '        under = [c for c in path.split("/")[:-1] if c in dirs]\n')],
        "python3 -I smartcontracts/evm/script/test_send_sites.py refusals_each_way",
        "AssertionError",
    ),
    (
        "p3-a7-cast-publish-unscanned",
        [("smartcontracts/evm/script/test_send_sites.py", '    r"\\bcast publish\\b",\n', "")],
        "python3 -I smartcontracts/evm/script/test_send_sites.py refusals_each_way",
        "AssertionError",
    ),
    (
        "p3-d7-not-installed-checked",
        [("pqz-core/nethermind/chain/e2e.py", '    return dep.get(f"{name}_path") == "not installed"\n',
          '    return False\n')],
        "cd smartcontracts/evm && python3 -I script/test_entry_gates.py copy_pqkinds_skips_not_installed",
        "AssertionError",
    ),
    (
        "p3-s1-first-row-of-no-registry",
        [("clients/scaas-sdk/src/op/gas.rs", "            .max_by_key(|v| v.gas.saturating_add(v.margin))\n    })\n",
          "            .next()\n    })\n")],
        "cd clients/scaas-sdk && ../../scripts/capped cargo test -j 2 --locked --lib falcon_path_per_kind",
        "test result: FAILED",
    ),
    (
        "p3-s4-precompiled-for-unread",
        [("clients/scaas-sdk/src/op/gas.rs",
          "    Ok(crate::line::precompiled(&pool, chain_profile.registry.as_deref(), &kinds).await)\n",
          "    let _ = (pool, kinds);\n    Ok(crate::line::PQ_VERIFY.to_vec())\n")],
        "cd clients/scaas-sdk && ../../scripts/capped cargo test -j 2 --locked --lib",
        "test result: FAILED",
    ),
    (
        "p3-s2-profile-takes-the-row-path",
        [("clients/scaas-sdk/tests/evm_chain_profiles.rs", "        registry: None,\n",
          '        registry: row["pqPaths"]["mldsa65"]["address"].as_str().map(Into::into),\n')],
        "cd clients/scaas-sdk && ../../scripts/capped cargo test -j 2 --locked --test evm_chain_profiles a_declared_path",
        "test result: FAILED",
    ),
    (
        "p3-d4-forge-genesis-unchecked",
        [("smartcontracts/evm/script/DeployBase.sol",
          '        if (bytes(j).length != 0 && vm.keyExistsJson(j, ".genesisHash")) {\n',
          '        if (false) {\n')],
        "cd smartcontracts/evm && FOUNDRY_TEST=test/ua FOUNDRY_OUT=out/mutants-pkp ../../scripts/capped forge test "
        "--match-path test/ua/UADeploy.t.sol --match-test test_kp2_profile_genesis_in_forge",
        "[FAIL",
    ),
]

# V-8's harness gates: anvil, forge, cast and cargo on the machine (local only, as task 4's anvil rows); foundry's
# binaries on PATH from the caller's environment
_SDK = "cd clients/scaas-sdk && ../../scripts/capped cargo test -j 2 --test e2e fork_gate_refuses_osaka -- --ignored"
_VER = (
    "cd scaas-pqz-verifier && ../scripts/capped cargo test -j 2 --offline --locked --test anvil fork_gate_refuses_osaka"
    " -- --ignored"
)
LOCAL_ONLY += ("21a",)
TASKS["21a"] = [
    (
        "v8-sdk-harness-ungated",
        [("clients/scaas-sdk/tests/common/anvil.rs", "            fork_gate(&rpc)?;\n", "")],
        _SDK,
        "an anvil at osaka passed the gate",
    ),
    (
        "v8-verifier-harness-ungated",
        [("scaas-pqz-verifier/tests/anvil.rs", "    fork_gate::gate(&rpc, DEPLOYER_ADDRESS)?;\n", "")],
        _VER,
        "an anvil at osaka passed the gate",
    ),
    # review D-9: the plugin's ML-DSA precompiles over the edge rows, in the pinned SDK image (docker; needs ref/ and
    # pqz-core/ffi/target/release/libpqz_ffi.so, run-tests.sh's own prerequisites)
    (
        "d9-plugin-edge-row-flipped",
        [
            (
                "smartcontracts/vectors/ua/pq_precompile_edge.json",
                '   "id": "mldsa87-z-over-neg",\n   "kind": "mldsa87",\n   "class": "z-over-neg",\n   "expect": 0,',
                '   "id": "mldsa87-z-over-neg",\n   "kind": "mldsa87",\n   "class": "z-over-neg",\n   "expect": 1,',
            )
        ],
        "PQZ_TEST_FILTER=Name~Edge_rows_through_the_precompile scripts/capped pqz-core/nethermind/run-tests.sh",
        "Failed Edge_rows_through_the_precompile",
    ),
]
