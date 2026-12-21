# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (the gate in script/pqz/, script/onchain/ and the copy's e2e): the Python entries' rows killed by
# test_entry_gates.py's stub cases; the shell entries' by its anvil cases (FORK_GATE_ANVIL=1, under capped: local only).
_E = f"{S}/pqz/e2e.py"
_O = f"{S}/onchain"
_CE = "pqz-core/nethermind/chain/e2e.py"
_SH = f"cd {EVM} && FORK_GATE_ANVIL=1 ../../scripts/capped python3 -I script/test_entry_gates.py shell_entries_on_anvil"
_GATE = 'python3 -I script/fork_live_gate.py "$RPC" --from "$SENDER" --out '


def _shell(name, out):
    line = f"{_GATE}{out} || exit 1\n"
    return (f"{name}-gate-removed", [(f"{_O}/{name}.sh", line, "")], _SH, "in shell_entries_on_anvil")


LOCAL_ONLY += ("5",)
TASKS["5"] = [
    (
        "e2e-run-gate-removed",
        [(_E, "    fork_gate(address(kd))\n", "")],
        py("test_entry_gates.py", "e2e_run_gated"),
        "in e2e_run_gated",
    ),
    (
        "e2e-sender-gate-removed",
        [(_E, "        fork_gate(self.addr)\n", "")],
        py("test_entry_gates.py", "e2e_sender_gated_once"),
        "in e2e_sender_gated_once",
    ),
    (
        "e2e-gate-per-sender",
        [(_E, "    GATED.append(RPC)\n", "")],
        py("test_entry_gates.py", "e2e_sender_gated_once"),
        "in e2e_sender_gated_once",
    ),
    (
        "mldsa-on-gate-removed",
        [(f"{_O}/mldsa_on.py", '    E.fork_gate(E.address(int(os.environ["ONCHAIN_K1"], 16)))', "    pass")],
        py("test_entry_gates.py", "mldsa_on_gated"),
        "in mldsa_on_gated",
    ),
    (
        "copy-e2e-gate-removed",
        [(_CE, "        fork_gate(self.addr)\n", "")],
        py("test_entry_gates.py", "copy_e2e_gated"),
        "in copy_e2e_gated",
    ),
    # the spec's last mutant: a site moved from gated to no deploy target without its gate (its per-sender case red)
    (
        "sched-moved-ungated",
        [
            (f"{_O}/sched.py", "    E.fork_gate(frm)  # KP-23", "    pass  # KP-23"),
            (
                f"{S}/send_sites.json",
                """      "path": "smartcontracts/evm/script/onchain/sched.py",
      "line": "hs.append((g, a, v, E.rpc(\\"eth_sendRawTransaction\\", [\\"0x\\" + raw.hex()])))",
      "count": 1,
      "list": "gated",""",
                """      "path": "smartcontracts/evm/script/onchain/sched.py",
      "line": "hs.append((g, a, v, E.rpc(\\"eth_sendRawTransaction\\", [\\"0x\\" + raw.hex()])))",
      "count": 1,
      "list": "no deploy target",
      "reason": "moved",""",
            ),
        ],
        py("test_entry_gates.py", "sched_fund_gated"),
        "in sched_fund_gated",
    ),
    _shell("run", '"out/onchain-$lg"'),
    _shell("zether", "out/onchain-zether"),
    _shell("zetherpool", "out/onchain-zether"),
    _shell("pqzkeys", "out/onchain-pqzkeys"),
    _shell("wraplimits", "out/onchain-wraplimits"),
    _shell("rescue", "out/onchain-rescue"),
    # one entry's gate on another node variable: its amsterdam positive turns red
    (
        "zether-gate-other-node",
        [
            (
                f"{_O}/zether.sh",
                f"{_GATE}out/onchain-zether",
                _GATE.replace('"$RPC"', '"${FORK_RPC:-}"') + "out/onchain-zether",
            )
        ],
        _SH,
        "in shell_entries_on_anvil",
    ),
]
