# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The stores that wait for the user (CLI-PQC-0006 #store-confirmed points 2 and 4; scaas-tui plan S9's first slice; review
B-12): a mutant of each check, the scaas-sdk plan's `mutants_lib` with this crate's record:
  python3 clients/pqchat-core/runs/2026-12-31-pqchat-stores-waiting-mutants.py check | run [name...]
Each test command goes through scripts/capped, foreground (mutant_guard's deadline and restore)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

R = "clients/pqchat-core/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-31-pqchat-"
L.RUNS = R
L.NOT_CODE = [f":!{R}/*-mutants.txt", f":!{R}/2026-11-17-pqchat-core-summary.txt"]

ST = "clients/pqchat-core/src/stores.rs"
T = "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --test "
FLAT = T + "stores the_stores_that_wait_are_confirmed_as_shown"
SIGHT = T + "stores a_store_added_out_of_sight_says_so"
ONCE = T + "stores who_added_a_store_is_asked_once"
LONG = T + "stores a_store_added_long_ago_says_so"
TOLD = T + "stores a_store_added_to_an_empty_list_is_told"
TREE = T + "tree_scenarios --features vectors a_tree_session_names_who_added_a_store"

MUTANTS = [
    (
        "the confirmation takes the latest list, not the one shown",
        [
            (
                ST,
                "        if now.len() != shown.len() || !now.iter().zip(shown).all(same) {\n",
                "        if false && (now.len() != shown.len() || !now.iter().zip(shown).all(same)) {\n",
            )
        ],
        FLAT,
    ),
    (
        "every author an admin",
        [
            (
                ST,
                "        Some(parent) if parent.epoch + 1 == at.epoch => parent.admins.contains(&at.author),\n",
                "        Some(parent) if parent.epoch + 1 == at.epoch => true,\n",
            )
        ],
        FLAT,
    ),
    (
        "the author left out",
        [
            (
                ST,
                "        author: at.author.clone(),\n        by_admin,\n",
                "        author: String::new(),\n        by_admin,\n",
            )
        ],
        FLAT,
    ),
    (
        "the newest epoch named, not the one that added the store",
        [
            (
                ST,
                "    let n = steps.iter().take_while(|x| x.stores.contains(e)).count();\n",
                "    let n = steps.iter().take(1).count();\n",
            )
        ],
        FLAT,
    ),
    (
        "a waiting store asked for its count to draw the list",
        [
            (
                ST,
                "        let added = match tree {\n",
                "        for (_, e) in &waiting {\n            if let StoreEntry::Chain { contract, .. } = e {\n"
                '                let a = serde_json::json!({"sessionId": s.session_id});\n'
                '                let _ = self.net.read(&s.chain, contract, "IPqChat.storedCount", a).await;\n'
                "            }\n        }\n        let added = match tree {\n",
            )
        ],
        FLAT,
    ),
    (
        "B-12: silent when no store was confirmed",
        [
            (
                ST,
                "        let first = p.confirmed.is_empty() && !p.listed;\n",
                "        let first = p.confirmed.is_empty();\n",
            )
        ],
        TOLD,
    ),
    (
        "the acceptance's yes kept for a store listed later",
        [
            (
                ST,
                "            let later = p.listed || !p.confirmed.is_empty();\n",
                "            let later = !p.confirmed.is_empty();\n",
            )
        ],
        TOLD,
    ),
    (
        "an epoch that cannot be read taken for a member's change",
        [(ST, "        _ => return StoreAdded::Unknown,\n", "        _ => false,\n")],
        SIGHT,
    ),
    (
        "a store added long ago taken for a member's change",
        [(ST, "        _ => return StoreAdded::Unknown,\n", "        _ => false,\n")],
        LONG,
    ),
    (
        "the search one epoch short",
        [(ST, "            && steps.len() <= ADDED_MAX\n", "            && steps.len() < ADDED_MAX\n")],
        LONG,
    ),
    (
        "a tree epoch's gap taken for a member's change",
        [(ST, "        _ => return StoreAdded::Unknown,\n", "        _ => false,\n")],
        TREE,
    ),
    (
        "a store nobody can be named for left out of the list",
        [
            (
                ST,
                "                    entry,\n                }\n            })\n            .collect())\n",
                "                    entry,\n                }\n            })\n"
                "            .filter(|w| w.added != StoreAdded::Unknown)\n            .collect())\n",
            )
        ],
        SIGHT,
    ),
    (
        "not known given as an empty author",
        [
            (
                ST,
                "        _ => return StoreAdded::Unknown,\n",
                "        _ => return StoreAdded::By { epoch: at.epoch, author: String::new(), by_admin: false },\n",
            )
        ],
        SIGHT,
    ),
    (
        "the search going on past a gap",
        [
            (ST, "        .map_while(|e| {\n", "        .filter_map(|e| {\n"),
            (ST, "        Some(parent) if parent.epoch + 1 == at.epoch =>", "        Some(parent) =>"),
        ],
        TREE,
    ),
    (
        "a tree epoch's flagged info believed",
        [(ST, ".filter(|_| !e.flagged)", ".filter(|_| true)")],
        TREE,
    ),
    # the fix of the S9 review (A-1)
    (
        "A-1: who added a store asked at every open",
        [(ST, "                all.insert(ep.epoch.session_id.clone(), found);\n", "                drop(found);\n")],
        ONCE,
    ),
    (
        "A-1: a failed read kept as not known",
        [(ST, "                if whole || a != StoreAdded::Unknown {\n", "                {\n")],
        SIGHT,
    ),
    (
        "A-1: not known asked again though nothing more can be read",
        [(ST, "                if whole || a != StoreAdded::Unknown {\n", "                if a != StoreAdded::Unknown {\n")],
        ONCE,
    ),
    (
        "A-1: an earlier epoch's answer taken",
        [(ST, ".filter(|a| a.epoch == *id && a.ua == ua)", ".filter(|a| a.ua == ua)")],
        ONCE,
    ),
    (
        "A-1: another UA's answer taken",
        [(ST, ".filter(|a| a.epoch == *id && a.ua == ua)", ".filter(|a| a.epoch == *id)")],
        ONCE,
    ),
    (
        "A-1: an answer put back while locked",
        [(ST, "            if !self.is_locked() {\n                all", "            {\n                all")],
        ONCE,
    ),
    (
        "A-1: the answers kept over a lock",
        [("clients/pqchat-core/src/message.rs", "        self.added\n            .lock()\n            .unwrap_or_else(std::sync::PoisonError::into_inner)\n            .clear();\n", "")],
        ONCE,
    ),
]

if __name__ == "__main__":
    L.main("stores-waiting", MUTANTS)
