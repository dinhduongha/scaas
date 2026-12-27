# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the state an EVM read names (NODE-LANE-0009, docs/node/submit-lanes.md): a mark, a view and the venue's evidence at the
latest block, a simulation at the pending one, and the hold of a refused job whose mark is used in the pool. Each rule taken back, one at
a time. runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2026-12-27-node-pool-state-mutants.txt (full output in the
git-ignored .log).
Usage: python3 runs/2026-12-27-node-pool-state-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

STUCK = "submit::tests::a_stuck_transaction_is_not_taken_for_a_landing"
HELD = "submit::tests::a_refused_job_whose_mark_is_used_in_the_pool_is_held"
STATE = "chain::tests::a_mark_and_a_view_are_read_at_the_latest_block"
BLAME = "dex::venue::tests::outside_legs_are_blamed_only_on_their_own_evidence"
HOSTILE = "dex::venue::tests::a_hostile_1271_maker_at_the_best_price_never_blocks_a_taker"
CANCEL = "dex::venue::tests::cancel_all_signs_the_ua_invalidate"
SELLER = "dex::venue::tests::a_derived_seller_is_authorized_by_its_registry"


def m(name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [("scaas-node/src/" + file, old, new)], run, test.split("::")[-1])


V = "dex/venue.rs"
MUTANTS = [
    m(
        "pool-state-unread-as-unused",
        "chain.rs",
        "            .bounded(m.at, data, NONCE_GAS, BlockNumberOrTag::Pending)\n            .await\n",
        "            .bounded(m.at, data, NONCE_GAS, BlockNumberOrTag::Pending)\n            .await\n            .or(Ok(Bytes::from(vec![0; 32])))\n",
        STATE,
    ),
    m(
        "mark-read-in-the-pool",
        "chain.rs",
        ".bounded(to, data, NONCE_GAS, BlockNumberOrTag::Latest)",
        ".bounded(to, data, NONCE_GAS, BlockNumberOrTag::Pending)",
        STUCK,
    ),
    m("read-names-no-block", "chain.rs", "match p.call(tx).block(at.into()).await", "match p.call(tx).await", STUCK),
    m(
        "view-read-in-the-pool",
        "chain.rs",
        "                VIEW_GAS,\n                BlockNumberOrTag::Latest,",
        "                VIEW_GAS,\n                BlockNumberOrTag::Pending,",
        STATE,
    ),
    m(
        "statement-read-in-the-pool",
        "chain.rs",
        "self.call_tx(tx, BlockNumberOrTag::Latest).await",
        "self.call_tx(tx, BlockNumberOrTag::Pending).await",
        STATE,
    ),
    m(
        "sized-at-the-latest-block",
        "chain.rs",
        "                .with_gas_limit(gas),\n            BlockNumberOrTag::Pending,",
        "                .with_gas_limit(gas),\n            BlockNumberOrTag::Latest,",
        STATE,
    ),
    m(
        "pool-use-not-asked",
        "guard.rs",
        "            Ok(false) => continue,\n            Ok(true)",
        "            Ok(_) => continue,\n            Ok(true)",
        HELD,
    ),
    m(
        "pool-hold-past-the-deadline",
        "guard.rs",
        "        if w.envelope_until < crate::submit::now() {\n            return Some(Box::pin",
        "        if false {\n            return Some(Box::pin",
        HELD,
    ),
    m(
        "refused-simulation-not-held",
        "guard.rs",
        "if let Some(v) = waits(chain, w, &reason, sent).await {",
        "if let Some(v) = waits(chain, w, &reason, sent).await.filter(|_| false) {",
        HELD,
    ),
    m(
        "own-refusal-not-held",
        "submit.rs",
        "Some(&self.sent_before(w)))\n                .await\n",
        "Some(&self.sent_before(w)))\n                .await\n                .filter(|_| false)\n",
        HELD,
    ),
    m(
        "fault-read-in-the-pool",
        V,
        "match p.call(tx).latest().await {\n                        Ok(_) => Ok(None),\n                        Err(e) => match e.as",
        "match p.call(tx).await {\n                        Ok(_) => Ok(None),\n                        Err(e) => match e.as",
        BLAME,
    ),
    m(
        "leg-fault-read-in-the-pool",
        V,
        "match p.call(tx).latest().await {\n                            Ok(_) => Ok(None),\n                            Err(e) => match classify",
        "match p.call(tx).await {\n                            Ok(_) => Ok(None),\n                            Err(e) => match classify",
        BLAME,
    ),
    m(
        "contract-signature-read-in-the-pool",
        V,
        "match p.call(tx).latest().await {\n                        Ok(out)",
        "match p.call(tx).await {\n                        Ok(out)",
        HOSTILE,
    ),
    m(
        "authorization-read-in-the-pool",
        V,
        "call.abi_encode(), BlockNumberOrTag::Latest)",
        "call.abi_encode(), BlockNumberOrTag::Pending)",
        SELLER,
    ),
    m(
        "invalidation-read-in-the-pool",
        V,
        "                call.clone(),\n                BlockNumberOrTag::Latest,",
        "                call.clone(),\n                BlockNumberOrTag::Pending,",
        CANCEL,
    ),
    m(
        "settlement-simulated-at-the-latest-block",
        V,
        "mtxSettleCall { s: s.clone() }.abi_encode(),\n                BlockNumberOrTag::Pending,",
        "mtxSettleCall { s: s.clone() }.abi_encode(),\n                BlockNumberOrTag::Latest,",
        HOSTILE,
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-pool-state", MUTANTS, prefix="2026-12-27")
