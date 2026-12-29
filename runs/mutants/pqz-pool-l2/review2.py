# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's fixes (review round 2, 2026-12-18): one per new check, named by the finding's id. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling. The node, client and Python rows are the list
`review2`, the contract rows `review2c` (forge lanes and cargo do not mix in one run)."""

PQZ = "scaas-node/src/pqz.rs"
GW = "scaas-node/src/gateway.rs"
EVM_JS = "clients/clientkeys/src/evm.js"
VIEW = '''        "UAPqzPoolDepositHidden" => (
            format!(
                "poolDepositHiddenStatement({},{},{},bytes32)",'''
SINK = '''    if (!same(toUA, POOL_SINK)) refuse('''
JS_T = "the pool's hidden deposit: to the sink"
KV = "node --test clients/clientkeys/test/pqz-versions.test.js"


def n(name, f, old, new, test):
    return (name, [(f, old, new)], node(test), test)


def js(name, old, new):
    return (name, [(EVM_JS, old, new)], KV, JS_T)


MUTANTS = [
    n("c1-no-view", PQZ, VIEW, VIEW.replace("DepositHidden", "Nowhere", 1), "pqz::tests::views_are_the_contracts"),
    n(
        "c1-no-view-on-the-lane",
        PQZ,
        VIEW,
        VIEW.replace("DepositHidden", "Nowhere", 1),
        "submit::tests::every_debit_row_is_filled_on_an_offchain_token",
    ),
    n(
        "c1-view-of-op-1",
        PQZ,
        "poolDepositHiddenStatement({},{},{},bytes32)",
        "poolDepositStatement({},{},{},bytes32)",
        "pqz::tests::views_are_the_contracts",
    ),
    n(
        "c2-pqz-open",
        GW,
        'matches!(kind, "pqz" | "zether")',
        'matches!(kind, "zether")',
        "gateway::tests::op_door_refuses_a_pool_entry_without_an_envelope",
    ),
    n(
        "c2-zether-open",
        GW,
        'matches!(kind, "pqz" | "zether")',
        'matches!(kind, "pqz")',
        "gateway::tests::op_door_refuses_a_pool_entry_without_an_envelope",
    ),
    n(
        "c2-signed-debits-too",
        GW,
        ".is_some_and(|r| !r.typed)\n}",
        ".is_some()\n}",
        "gateway::tests::op_door_refuses_a_pool_entry_without_an_envelope",
    ),
    js("c4-migration-again", '  UAPqzPoolDepositHidden: "poolDeposit",', '  UAPqzPoolDepositHidden: "single",'),
    js("c4-any-payee", SINK, SINK.replace("!same(toUA, POOL_SINK)", "false")),
    js("c4-stale-deposit", "    if (v === cur) return { ...debit, kind: \"poolDeposit\"", "    return { ...debit, kind: \"poolDeposit\""),
    (
        "d2-label-once",
        [("pqz-core/nethermind/pool_ceilings.py", "(LABEL, LABEL, ASSOC_LEAF)", "(LABEL, ASSOC_LEAF)")],
        "python3 -I pqz-core/nethermind/test_pool_ceilings.py PoolCeilings.test_solidity_hashes_in_execution",
        "test_solidity_hashes_in_execution",
    ),
]
