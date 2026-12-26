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
        "Some(e) => self.epoch(true).await? > e,",
        "Some(e) => self.epoch(true).await? >= e,",
        ENDED,
    ),
    m("never-ended", "Some(e) => self.epoch(true).await? > e,", "Some(_) => false,", ENDED),
    m(
        "an-earlier-builds-taken-as-ended",
        "                    None => false,\n",
        "                    None => true,\n",
        ENDED,
    ),
    m(
        "status-not-asked-again",
        "st = match self.status_once(tx_id).await {",
        "st = match Ok(TxStatus::Unknown) {",
        ENDED,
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

if __name__ == "__main__":
    main("node-sui-epoch", MUTANTS, prefix="2026-12-26")
