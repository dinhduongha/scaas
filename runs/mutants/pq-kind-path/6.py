# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (the gate in the harnesses on an anvil of their own): a harness's gate call removed (the send-site rule still
# holds, so the harness's refusal case at osaka is what kills it; local: anvil, forge, cargo under capped); the
# "every gated site names a test" rule removed (test_send_sites.py's own refusals).
_CAP = "../scripts/capped"
LOCAL_ONLY += ("6",)
TASKS["6"] = [
    ("hedera-gate-removed", [("scaas-node/tests/e2e_hedera.rs", "    fork_gate::gate(&rpc, DEPLOYER_ADDRESS)?;\n", "")],
     f"cd scaas-node && {_CAP} cargo test --test e2e_hedera fork_gate_refuses_osaka -- --ignored",
     "an anvil at osaka passed the gate"),
    ("pqvault-gate-removed", [("clients/pqvault-core/tests/e2e.rs", "            fork_gate(&rpc)?;\n", "")],
     f"cd clients/pqvault-core && ../../scripts/capped cargo test --test e2e fork_gate_refuses_osaka -- --ignored",
     "an anvil at osaka passed the gate"),
    ("names-a-test-rule-removed", [(f"{S}/test_send_sites.py", "    bad = []\n    for e in book[\"sites\"]:\n        if e.get(\"list\") != \"gated\" or e[\"path\"] in elsewhere:",
                                    "    bad = []\n    for e in []:\n        if e.get(\"list\") != \"gated\" or e[\"path\"] in elsewhere:")],
     py("test_send_sites.py", "gated_sites_name_a_test"), "in gated_sites_name_a_test"),
]
