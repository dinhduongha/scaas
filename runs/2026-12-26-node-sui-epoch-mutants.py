# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the epoch a Sui lane transaction is signed for (NET-SUI-0010, docs/networks/sui.md) on branch node-sui-epoch: each
rule taken back, one at a time. runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2026-12-26-node-sui-epoch-mutants.txt
(full output in the git-ignored .log).
Usage: python3 runs/2026-12-26-node-sui-epoch-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

F = "scaas-node/src/adapters/sui.rs"
BYTES = "pay_tx_bytes_vector"
ENDED = "a_transaction_whose_epoch_ended_frees_its_coin_and_its_job"
RESTART = "a_job_whose_transactions_epoch_ended_is_queued_at_the_restart"
COIN = "an_ended_transaction_never_ran_only_while_its_coin_stands"
OTHER = "another_endpoints_epoch_ends_no_transaction"
UNREAD = "an_ended_unreadable_jobs_coin_stays_reserved"


def m(name, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- sui::tests::{test}"
    return (name, [(F, old, new)], run, test)


MUTANTS = [
    m("expiration-of-another-form", "    o.push(1); // Transaction", "    o.push(2); // Transaction", BYTES),
    m("epoch-big-endian", "&expires.to_le_bytes());\n    o\n", "&expires.to_be_bytes());\n    o\n", BYTES),
    m("valid-in-the-current-epoch-only", "expires.saturating_add(1);", "expires.saturating_add(0);", ENDED),
    m(
        "ended-an-epoch-early",
        "Some(e) if self.epoch(true).await? > e => Some(p),",
        "Some(e) if self.epoch(true).await? >= e => Some(p),",
        ENDED,
    ),
    m(
        "never-ended",
        "Some(e) if self.epoch(true).await? > e => Some(p),",
        "Some(e) if e == u64::MAX => Some(p),",
        ENDED,
    ),
    m(
        "an-earlier-builds-taken-as-ended",
        "match p.expires {",
        "match p.expires.or(Some(0)) {",
        ENDED,
    ),
    m(
        "status-not-asked-again",
        "st = self.status_once(tx_id).await;",
        "st = Ok(TxStatus::Unknown);",
        ENDED,
    ),
    m(
        "epoch-of-any-endpoint",
        "Some(e) if self.epoch(true).await? > e => Some(p),",
        "Some(e) if self.epoch(false).await? > e => Some(p),",
        OTHER,
    ),
    m("coin-not-asked", ".await?.0 == Some(p.gas_version)", ".await.is_ok()", COIN),
    m("coin-behind-taken-as-standing", ".await?.0 == Some(p.gas_version)", ".await?.0 <= Some(p.gas_version)", COIN),
    m(
        "coin-asked-before-the-transaction",
        "                st = self.status_once(tx_id).await;\n                if matches!(st, Ok(TxStatus::Unknown))\n"
        "                    && self.coin_version(&p.gas).await?.0 == Some(p.gas_version)\n",
        "                let v = self.coin_version(&p.gas).await?.0;\n                st = self.status_once(tx_id).await;\n"
        "                if matches!(st, Ok(TxStatus::Unknown)) && v == Some(p.gas_version)\n",
        COIN,
    ),
    m(
        "ended-one-gone-from-the-record-at-the-start",
        "if !building() {\n                        live",
        "if false {\n                        live",
        RESTART,
    ),
    m(
        "ended-one-kept-by-the-build",
        "if !building() {\n                        live",
        "if true {\n                        live",
        ENDED,
    ),
    m("epoch-not-journaled", 'expires: built.meta["expires"].as_u64(),', "expires: None,", RESTART),
    m(
        "unread-limit-the-end-of-this-epoch",
        "Ok((self.epoch(true).await?, 2))",
        "Ok((self.epoch(true).await?, 1))",
        UNREAD,
    ),
    m("unread-limit-an-epoch-longer", "Ok((self.epoch(true).await?, 2))", "Ok((self.epoch(true).await?, 9))", UNREAD),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-sui-epoch", MUTANTS, prefix="2026-12-26")
