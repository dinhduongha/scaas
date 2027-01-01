# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of `GET /v1/gateway` (NODE-GW-0005, docs/node/gateway.md): each check of what a node announces taken back, one at a time.
runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2027-01-01-node-gateway-announce-mutants.txt (full output in the git-ignored
.log).
Usage: python3 runs/2027-01-01-node-gateway-announce-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

WHOLE = "gateway::tests::the_gateway_announces_what_it_serves"
BOUND = "gateway::tests::an_unbound_chain_is_not_announced"
AUTH = "gateway::tests::the_announce_keeps_the_gateways_auth"
DOOR = "gateway::ops_tests::a_family_chain_is_announced_by_its_door"
VENUE = "dex::venue::tests::a_venue_is_announced"
SOROBAN = "adapters::soroban::tests::soroban_ops_chain_uid_is_the_checked_networks_word"


def m(name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [("scaas-node/src/" + file, old, new)], run, test.split("::")[-1])


G = "gateway.rs"
MUTANTS = [
    m(
        "unread-chain-announced",
        G,
        "    let uid = c.chain.uid().await.ok()?;\n",
        "    let uid = c.chain.uid().await.unwrap_or_default();\n",
        BOUND,
    ),
    m(
        "private-pair-announced",
        G,
        "    crate::config::check_resolved_pair(key, id, uid).ok()?;\n",
        "",
        BOUND,
    ),
    m(
        "venue-route-always",
        G,
        "    if c.dex.is_some() {\n        routes.push",
        "    if true {\n        routes.push",
        WHOLE,
    ),
    m(
        "venue-route-never",
        G,
        "    if c.dex.is_some() {\n        routes.push",
        "    if false {\n        routes.push",
        VENUE,
    ),
    m("breaker-not-read", G, ".open(now()).is_some(),\n        None", ".open(now()).is_none(),\n        None", WHOLE),
    m(
        "fee-recipient-left-out",
        G,
        "    if let Some(to) = c.fee_recipient {\n        out",
        "    if let Some(to) = None::<Address> {\n        out",
        WHOLE,
    ),
    m("validity-not-named", G, '    out["max_valid_for_secs"] =', '    out["max_valid"] =', DOOR),
    m(
        "family-without-a-door-announced",
        G,
        "c.adapter.ops_chain_uid().await.ok()??;",
        "c.adapter.ops_chain_uid().await.ok()?.unwrap_or_default();",
        DOOR,
    ),
    m(
        "unread-family-announced",
        G,
        "c.adapter.ops_chain_uid().await.ok()??;",
        "c.adapter.ops_chain_uid().await.unwrap_or(Some(B256::ZERO))?;",
        DOOR,
    ),
    m(
        "auth-skipped",
        "gwauth.rs",
        'if req.uri().path() == "/healthz" {',
        'if req.uri().path() == "/healthz" || req.uri().path() == "/v1/gateway" {',
        AUTH,
    ),
    m(
        "soroban-word-of-the-configuration",
        "adapters/soroban.rs",
        "            self.net.latest_ledger(0).await?;\n        }\n        Ok(Some(",
        "        }\n        Ok(Some(",
        SOROBAN,
    ),
    m(
        "soroban-word-read-each-time",
        "adapters/soroban.rs",
        "if self.net.client.pool().identity_of(0) != Some(true) {",
        "if true {",
        SOROBAN,
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-gateway-announce", MUTANTS, prefix="2027-01-01")
