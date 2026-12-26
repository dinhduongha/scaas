# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the pool store migration (NODE-STO-0011, plan SH-2) on branch node-pool-store: runs/mutants_lib.py on
scripts/mutant_guard.py; record runs/2026-12-26-node-pool-store-mutants.txt (full output in the git-ignored .log).
Usage: python3 runs/2026-12-26-node-pool-store-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SQL = "scaas-node/migrations/sqlite/0004_pool.sql"
DB = "scaas-node/src/store/sqlite.rs"

# up to the end of the first of the two inserts
REST = ".bind(&j.lane_hint).bind(&j.bus_scope).bind(j.private_window_secs).bind(now).bind(now)\n            .execute(&mut *tx).await;"


def m(name, file, old, new, test):
    # a changed migration is seen by the macro only when its crate is built again
    run = f"cd scaas-node && touch src/store/sqlite.rs && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [(file, old, new)], run, test)


MUTANTS = [
    m(
        "bound-as-signed-integer",
        DB,
        ".bind(j.valid_until_block.map(|b| b.to_vec()))" + REST,
        ".bind(j.valid_until_block.map(|b| [vec![if b[24] > 127 { 255 } else { 0 }; 24], b[24..].to_vec()].concat()))"
        + REST,
        "block_bound_2_pow_63_and_above_2_pow_64_stored_and_compared",
    ),
    m(
        "claim-key-without-class",
        SQL,
        "PRIMARY KEY (chain_key, token, class, claim_key)",
        "PRIMARY KEY (chain_key, token, claim_key)",
        "claim_second_insert_refused_by_constraint",
    ),
    m(
        "nonce-tx-key-without-hash",
        SQL,
        "PRIMARY KEY (chain_key, lane_label, outer_nonce, tx_hash)",
        "PRIMARY KEY (chain_key, lane_label, outer_nonce)",
        "nonce_tx_rows_keep_every_hash_and_kind",
    ),
    m(
        "nonce-tx-epoch-of-the-open",
        DB,
        "(SELECT CAST(value AS INTEGER) FROM meta WHERE name = 'restore_epoch')",
        "0",
        "nonce_tx_rows_keep_every_hash_and_kind",
    ),
    m(
        "migration-loses-the-queue-time",
        SQL,
        "created_at, updated_at FROM job;",
        "created_at, created_at FROM job;",
        "migration_on_a_populated_store_keeps_rows",
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-pool-store", MUTANTS, prefix="2026-12-26")
