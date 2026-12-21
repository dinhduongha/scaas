# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the gate in deploy.sh, the chain step run alone, deploy_pqchatstore.py): deploy.sh's rows killed by
# test_fork_live_gate.py deploy_sh_cases on local anvils (FORK_GATE_ANVIL=1, under capped: local only), the others by the
# stub cases of test_pq_verifiers.py, test_deploy_pqchatstore.py and test_send_sites.py.
_D = "smartcontracts/scripts/deploy.sh"
_PV = f"{S}/pq_verifiers.py"
_CS = f"{S}/deploy_pqchatstore.py"
_DSH = f"cd {EVM} && FORK_GATE_ANVIL=1 ../../scripts/capped python3 -I script/test_fork_live_gate.py deploy_sh_cases"
_GATE = '''        python3 -I script/fork_live_gate.py "${TX_CAP_NODES:-$NET}" --from "$S" ${RPC_AGREE:+--rpc-agree} --chain "$C" --block0 "$G0" || exit 1
'''
_BUILD = '''        PRB="$(mktemp)"
        "${RF[@]}" build script/UAPrecompileProbe.sol >"$PRB" 2>&1 || {'''
LOCAL_ONLY += ("4",)
TASKS["4"] = [
    ("deploy-sh-evm-gate-removed", [(_D, _GATE, "")], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-evm-gate-after-chain-step", [
        (_D, _GATE, ""),
        (_D, '''        say "simulate start chain $C $K"
''', '''        python3 -I script/fork_live_gate.py "${TX_CAP_NODES:-$NET}" --from "$S" --chain "$C" --block0 "$G0" || exit 1
        say "simulate start chain $C $K"
'''),
    ], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-gate-off-in-ua-gen-book", [
        (_D, _GATE, '''        [ -n "${UA_GEN_BOOK:-}" ] || python3 -I script/fork_live_gate.py "${TX_CAP_NODES:-$NET}" --from "$S" ${RPC_AGREE:+--rpc-agree} --chain "$C" --block0 "$G0" || exit 1
'''),
    ], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-hedera-gate-removed", [
        (_D, '''        python3 -I script/fork_live_gate.py "$NET" --from "$S" --chain "$(cast chain-id --rpc-url "$NET")" \\
            --block0 "$(cast block 0 --field hash --rpc-url "$NET")" || exit 1
''', ""),
    ], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-gate-before-set-gate", [
        (_D, _GATE, ""),
        (_D, '''        python3 -I script/forkcheck.py set-gate "$K" || exit 1
''', '''        python3 -I script/fork_live_gate.py "${TX_CAP_NODES:-$NET}" --from "$S" --chain "$C" --block0 "$G0" || exit 1
        python3 -I script/forkcheck.py set-gate "$K" || exit 1
'''),
    ], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-local-exemption", [
        (_D, _GATE, '''        [[ "$K" =~ ^(scaas-testnet|local-.*-testnet)$ ]] || python3 -I script/fork_live_gate.py "${TX_CAP_NODES:-$NET}" --from "$S" ${RPC_AGREE:+--rpc-agree} --chain "$C" --block0 "$G0" || exit 1
'''),
    ], _DSH, "in deploy_sh_cases"),
    ("deploy-sh-probe-build-removed", [
        (_D, _BUILD, '''        PRB="$(mktemp)"
        true >"$PRB" 2>&1 || {'''),
    ], _DSH, "in deploy_sh_cases"),
    ("pq-verifiers-cli-gate-removed", [(_PV, '''    if "--fork-gate-passed" not in argv[1:]:
        fork_gate(nodes, key, agree)''', '''    if False:
        fork_gate(nodes, key, agree)''')], py("test_pq_verifiers.py", "cli_alone_gated"), "in cli_alone_gated"),
    ("gate-passed-flag-elsewhere", [(f"{S}/onchain/mldsaalt.sh",
        'PQ_VERIFIERS=kinds python3 -I script/pq_verifiers.py "$RPC" 2>>"$L")',
        'PQ_VERIFIERS=kinds python3 -I script/pq_verifiers.py "$RPC" --fork-gate-passed 2>>"$L")')],
     py("test_send_sites.py", "gate_passed_only_by_deploy_sh"), "in gate_passed_only_by_deploy_sh"),
    ("chatstore-local-cancun", [(_CS, 'LOCAL_FORK = "amsterdam"', 'LOCAL_FORK = "cancun"')],
     py("test_deploy_pqchatstore.py", "local_runs_amsterdam"), "FAIL local_runs_amsterdam"),
    ("chatstore-fork-refusal-removed", [(_CS, "        f.set_gate(key, chain_profiles or EVM)", "        pass")],
     py("test_deploy_pqchatstore.py", "fork_gates_run_before_the_send"), "FAIL fork_gates_run_before_the_send"),
    ("chatstore-local-exemption", [(_CS, "        say((live or live_gate)(nodes, sign.address(), out, header))",
        '        say("exempt") if re.fullmatch(r"scaas-testnet|local(-[a-z0-9-]+)?-testnet", key) else say(\n'
        "            (live or live_gate)(nodes, sign.address(), out, header)\n        )")],
     py("test_deploy_pqchatstore.py", "fork_gate_on_the_stub"), "FAIL fork_gate_on_the_stub"),
]
