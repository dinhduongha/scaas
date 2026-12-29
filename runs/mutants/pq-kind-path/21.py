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
        [(_PV, "        same = FG._same_chain(n, *pair)\n", "        same = True\n")],  # moved by R2-E-8
        py("test_pq_verifiers.py", "run_bound_to_gated_pair"),
        "in run_bound_to_gated_pair",
    ),
    (
        "v1-read-pair-unchecked",
        # both halves of the read's check (R1-E-7, R2-E-8 split it); one half each: 21b, 21c
        [
            (_PV, "        if cid != pair[0]:", "        if False:"),
            (_PV, "        if block0 != pair[1].lower():\n", "        if False:\n"),
        ],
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
          "        if (bytes(j).length != 0) {\n",  # moved by R1-D-11, whose row (21b) keeps the length
          "        if (false) {\n")],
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

# Task 21b: the re-review R1 rows (scratchpad STATUS "Re-review R1": R1-E-7, R1-2, R1-3, R1-A-9, R1-D-11, R1-S-6), one
# mutant per new check, each killed by its test
TASKS["21b"] = [
    (
        "r1-e7-node-pair-unchecked-in-read",
        [(_PV, "        if block0 != pair[1].lower():\n", "        if False:\n")],  # moved by R2-E-8 (the id half: 21c)
        py("test_pq_verifiers.py", "reidentified_before_every_send"),
        "in reidentified_before_every_send",
    ),
    (
        "r1-e7-e2e-pair-dropped",
        [(f"{S}/pqz/e2e.py", 'dict(os.environ, PQ_VERIFIERS="kinds"), PAIR[RPC])  # the gated pair\n',
          'dict(os.environ, PQ_VERIFIERS="kinds"))\n')],
        py("test_entry_gates.py", "e2e_sender_gated_once"),
        "in e2e_sender_gated_once",
    ),
    (
        "r1-2-send-to-whole-list",
        [(_PV, '        sent = send(on, pair, key, nonce, s[1], f"{s[0]} {s[2]}")\n',
          '        sent = send(nodes, pair, key, nonce, s[1], f"{s[0]} {s[2]}")\n')],  # moved by R2-E-8, R3-2
        py("test_pq_verifiers.py", "run_bound_to_gated_pair"),
        "in run_bound_to_gated_pair",
    ),
    (
        "r1-3-trailing-flag-read-absent",
        [(_PV, '        if o in a and (a.index(o) + 1 >= len(a) or a[a.index(o) + 1].startswith("--")):\n',
          "        if False:\n")],  # moved by R2-2
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r1-a9-deploy-sh-step-gates-again",
        [(_PV, "    run(nodes, key, agree, pair=(int(chain), block0.lower()))\n",
          "    run(nodes, key, agree, pair=fork_gate(nodes, key, agree, chain, block0))\n")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r1-a9-deploy-sh-runs-the-cli",
        [("smartcontracts/scripts/deploy.sh",
          "python3 -I -c 'import sys; sys.path.insert(0, \"script\"); import pq_verifiers as P; P.deploy_sh(sys.argv[1:])' ",
          "python3 -I script/pq_verifiers.py ")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r1-d11-genesis-not-required",
        [("smartcontracts/evm/script/DeployBase.sol",
          '                vm.keyExistsJson(j, ".genesisHash") && _isHash(bytes(vm.parseJsonString(j, ".genesisHash"))),\n',
          '                !vm.keyExistsJson(j, ".genesisHash") || bytes(vm.parseJsonString(j, ".genesisHash")).length == 66,\n')],
        "cd smartcontracts/evm && FOUNDRY_TEST=test/ua FOUNDRY_OUT=out/mutants-pkp ../../scripts/capped forge test "
        "--match-path test/ua/UADeploy.t.sol --match-test test_kp2_profile_genesis_in_forge",
        "[FAIL",
    ),
    (
        "p3-s6-precompiled-any-verifier",
        [("clients/scaas-sdk/src/line.rs", "            false => p != Address::ZERO,", "            false => true,")],
        "cd clients/scaas-sdk && ../../scripts/capped cargo test -j 2 --locked --test evm_chain_profiles a_declared_path",
        "test result: FAILED",
    ),
]

# Task 21c: the re-review R2 rows (scratchpad STATUS "Re-review R2": R2-E-8 the class, R2-E-9, R2-A-10, R2-1, R2-2), one
# mutant per new check, each killed by its test
TASKS["21c"] = [
    (
        "r2-e8-no-reidentify-before-send",
        [(_PV, '        for n in FG.recipients(nodes, *pair, say=lambda m: say(m.removeprefix("[fork-gate] "))):\n',
          "        for n in nodes:\n")],  # moved by R3-E-10
        py("test_pq_verifiers.py", "reidentified_before_every_send"),
        "in reidentified_before_every_send",
    ),
    (
        "r2-e8-read-id-not-at-once",
        [(_PV, "        if cid != pair[0]:  # review R2-E-8", "        if False:  # review R2-E-8")],
        py("test_pq_verifiers.py", "reidentified_before_every_send"),
        "in reidentified_before_every_send",
    ),
    (
        "r2-e8-same-chain-id-not-at-once",
        [
            (_FG, "    if cid != int(chain):\n        return False\n", ""),
            (_FG, "    return b0 == block0.lower()\n", "    return cid == int(chain) and b0 == block0.lower()\n"),
        ],
        py("test_fork_live_gate.py", "another_chain_refused"),
        "in another_chain_refused",
    ),
    (
        "r2-e8-unbound-run",
        [(_PV, '        raise SystemExit("[deploy] pq-verifiers FAIL FORK_GATE_CHAIN: the chain step has no gated pair; '
          'nothing sent")\n', "        return nodes\n")],
        py("test_pq_verifiers.py", "run_bound_to_gated_pair"),
        "in run_bound_to_gated_pair",
    ),
    (
        "r2-e9-e2e-pair-not-rechecked",
        [(f"{S}/pqz/e2e.py", "    if RPC in PAIR and PAIR[RPC] != (chain, block0.lower()):\n", "    if False:\n")],
        py("test_entry_gates.py", "e2e_run_pair_rechecked"),
        "in e2e_run_pair_rechecked",
    ),
    (
        "r2-a10-repeat-accepted",
        [(_PV, "        if a.count(o) > 1:\n", "        if False:\n")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r2-2-flag-taken-as-value",
        [(_PV, ' or a[a.index(o) + 1].startswith("--")):\n', "):\n")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r2-2-chain-not-decimal",
        [(_PV, "    if chain is not None and not (chain.isdecimal() and chain.isascii()):\n", "    if False:\n")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r2-2-block0-not-hash",
        [(_PV, '    if block0 is not None and not re.fullmatch(r"0x[0-9a-fA-F]{64}", block0):\n', "    if False:\n")],
        py("test_pq_verifiers.py", "cli_alone_gated"),
        "in cli_alone_gated",
    ),
    (
        "r2-1-new-importer",
        [(f"{S}/onchain/gas_rows.py", "import pq_verifiers as PV  # noqa: E402\n",
          "import pq_verifiers as PV  # noqa: E402\n\nif False:\n    PV.run([], 0)\n")],
        py("test_pq_verifiers.py", "step_callers_pinned"),
        "in step_callers_pinned",
    ),
]


# Task 21d: the re-review R3 rows (scratchpad STATUS "Re-review R3": R3-E-11, R3-E-10, R3-E-12 + R3-4, R3-2, R3-3, R3-5),
# one mutant per new check, each killed by its offline test
_DP = f"{S}/deploy_pqchatstore.py"
_E2E = f"{S}/pqz/e2e.py"
TASKS["21d"] = [
    (
        "r3-e11-store-sends-to-every-node",
        [(_DP, "for n in G.recipients(nodes, *pair, say=say)]\n", "for n in nodes]\n")],
        py("test_deploy_pqchatstore.py", "send_bound_to_the_gated_pair"),
        "FAIL send_bound_to_the_gated_pair",
    ),
    (
        "r3-e11-no-whole-list-first",
        [(_FG, "    if False in ids:\n", "    if False:\n")],
        py("test_deploy_pqchatstore.py", "send_bound_to_the_gated_pair"),
        "FAIL send_bound_to_the_gated_pair",
    ),
    (
        "r3-e10-recipient-not-reidentified",
        [(_FG, "        same = _same_chain(n, chain, block0) if ids[i] else None\n", "        same = ids[i]\n")],
        py("test_pq_verifiers.py", "each_recipient_identified_before_its_send"),
        "in each_recipient_identified_before_its_send",
    ),
    (
        "r3-e10-raw-send-retried",
        [(_FC, '            if e.code in RETRY_STATUS and method == "eth_sendRawTransaction":\n',
          "            if False:\n")],  # moved by R4-1
        py("test_forkcheck.py", "rate_limit_retried"),
        "FAIL rate_limit_retried",
    ),
    (
        "r3-2-receipt-from-every-node",
        [(_PV, '        r = first(sent, "eth_getTransactionReceipt", [h])\n',
          '        r = first(nodes, "eth_getTransactionReceipt", [h])\n')],
        py("test_pq_verifiers.py", "each_recipient_identified_before_its_send"),
        "in each_recipient_identified_before_its_send",
    ),
    (
        "r3-2-code-from-every-node",
        [(_PV, '        if first(sent, "eth_getCode", [s[2], "latest"])', '        if first(on, "eth_getCode", [s[2], "latest"])')],
        py("test_pq_verifiers.py", "each_recipient_identified_before_its_send"),
        "in each_recipient_identified_before_its_send",
    ),
    (
        "r3-5-left-out-silent",
        [(_PV, '            say(f"node {i + 1} left out: its identity read failed")\n', "            pass\n")],
        py("test_pq_verifiers.py", "each_recipient_identified_before_its_send"),
        "in each_recipient_identified_before_its_send",
    ),
    (
        "r3-5-left-out-of-send-silent",
        [(_FG, '            say(f"[fork-gate] node {i + 1} left out of the send: its identity read failed")\n',
          "            pass\n")],
        py("test_pq_verifiers.py", "each_recipient_identified_before_its_send"),
        "in each_recipient_identified_before_its_send",
    ),
    (
        "r3-e12-raw-send-unchecked",
        [(_E2E, "        if raw and not on_gated_pair():", "        if False:")],
        py("test_entry_gates.py", "e2e_send_reidentified"),
        "in e2e_send_reidentified",
    ),
    (
        "r3-e12-first-attempt-only",
        [(_E2E, "        if raw and not on_gated_pair():", "        if raw and attempt == 0 and not on_gated_pair():")],
        py("test_entry_gates.py", "e2e_send_reidentified"),
        "in e2e_send_reidentified",
    ),
    (
        "r3-3-ctx-ignored-at-gate",
        [(_E2E, "        if CTX[0] is not None and CTX != [", "        if False and CTX != [")],
        py("test_entry_gates.py", "e2e_gate_checks_ctx"),
        "in e2e_gate_checks_ctx",
    ),
]

# Task 21e: the re-review R4 rows (scratchpad STATUS "Re-review R4": R4-1, R4-2, R4-3), one mutant per new check and the
# two R3-A-11 checks R4-3 names (onpair before each batch, export CHAIN_UID), each killed by its test. The deploy.sh rows run
# deploy_sh_batch_switch on local anvils (FORK_GATE_ANVIL=1, foundry on PATH, under capped: local only)
_DSHX = "smartcontracts/scripts/deploy.sh"
_SW = f"cd {EVM} && FORK_GATE_ANVIL=1 ../../scripts/capped python3 -I script/test_fork_live_gate.py deploy_sh_batch_switch"
_RT = py("test_fork_live_gate.py", "send_retried_with_reidentification")
LOCAL_ONLY += ("21e",)
TASKS["21e"] = [
    (
        "r4-1-busy-send-not-retried",
        [(_FG, "            yield _retrying(n, i, chain, block0)\n", "            yield n\n")],
        _RT,
        "in send_retried_with_reidentification",
    ),
    (
        "r4-1-retry-not-reidentified",
        [(_FG, '            F._sleep(F._retry_delay(e.get("retry_after"), attempt))\n            same = _same_chain(n, chain, block0)\n',
          '            F._sleep(F._retry_delay(e.get("retry_after"), attempt))\n            same = True\n')],
        _RT,
        "in send_retried_with_reidentification",
    ),
    (
        "r4-1-unidentified-retried",
        [(_FG, "            if same is None:\n                break\n            a = n(method, params)\n",
          "            a = n(method, params)\n")],
        _RT,
        "in send_retried_with_reidentification",
    ),
    (
        "r4-1-retry-after-ignored",
        [(_FG, 'F._retry_delay(e.get("retry_after"), attempt)', "F._retry_delay(None, attempt)")],
        _RT,
        "in send_retried_with_reidentification",
    ),
    (
        "r4-1-retries-unbounded",
        [(_FG, "        for attempt in range(F.RETRIES):\n", "        for attempt in range(F.RETRIES + 1):\n")],
        _RT,
        "in send_retried_with_reidentification",
    ),
    (
        "r4-1-busy-unmarked",
        [(_FC, "                return {\"error\": dict(err, busy=True, retry_after=e.headers.get(\"Retry-After\"))}\n",
          "                return {\"error\": err}\n")],
        py("test_forkcheck.py", "rate_limit_retried"),
        "FAIL rate_limit_retried",
    ),
    (
        "r4-2-read-failure-named-chain",
        [(_DSHX, '            if [ -z "$c" ] || [ -z "$g" ]; then\n', "            if false; then\n")],
        _SW,
        "in deploy_sh_batch_switch",
    ),
    (
        "r4-3-onpair-dropped",
        [(_DSHX, '            onpair "batch $k/$NB"\n', "            :\n")],
        _SW,
        "in deploy_sh_batch_switch",
    ),
    (
        "r4-3-chain-uid-not-exported",
        [(_DSHX, '        export CHAIN_UID="$UID0"\n', "        :\n")],
        _SW,
        "in deploy_sh_batch_switch",
    ),
]
