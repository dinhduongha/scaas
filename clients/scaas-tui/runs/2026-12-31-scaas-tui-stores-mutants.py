# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The stores that wait on a PqChat session's pane (CLI-TUI-0031's Change of 2026-12-31; scaas-tui plan S9's first slice) and
C-12 of the review of that day: a mutant of each check. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-31-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

S = "clients/scaas-tui/src/"
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features admin,pqvault,pqchat,test-hooks --test "
FLAT = T + "sessions a_store_a_later_epoch_adds_waits_for_the_user"
PANE = T + "chat the_stores_that_wait_are_reviewed_on_the_pane"
WORDS = T + "chat a_members_words_for_a_store_are_quoted_and_cut"
READ = "        let kept = match self.pq.stores_waiting(s, me, tree).await {\n"

MUTANTS = [
    (
        "confirmed at open",
        [
            (
                S + "topics.rs",
                "        let o = self.pq.open_session(s, me).await.map_err(c)?;\n        let mut t",
                "        let o = self.pq.open_session(s, me).await.map_err(c)?;\n"
                "        let _ = self.pq.confirm_stores(&o.epoch).await;\n        let mut t",
            )
        ],
        FLAT,
    ),
    (
        "Esc confirming",
        [
            (
                S + "app.rs",
                "            Action::Back => return self.back_to_form(None),\n",
                '            #[cfg(feature = "pqchat")]\n'
                "            Action::Back if self.review().is_some_and(Review::local) => {\n"
                "                let x = self.review().and_then(|r| r.stores.clone());\n"
                "                self.close_review();\n"
                "                return x.map(|x| Cmd::ChatStores { s: x.session, read: x.waits.read }).into_iter().collect();\n"
                "            }\n"
                "            Action::Back => return self.back_to_form(None),\n",
            )
        ],
        PANE,
    ),
    (
        "the review confirming a store it did not list",
        [
            (
                S + "topics.rs",
                "all.get(session).filter(|(n, _)| *n == read).cloned()",
                "all.get(session).cloned()",
            )
        ],
        "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features admin,pqvault,pqchat,test-hooks "
        "--test sessions a_confirmation_is_of_the_list_it_drew",
    ),
    (
        "a fetch from the waiting store to draw the review",
        [
            (
                S + "topics.rs",
                READ,
                "        if let Ok(o) = self.pq.open_session(s, me).await {\n"
                "            let i: Option<Info> = self.pq.info(&o.epoch).ok().and_then(|h| h.with(|b| serde_json::from_slice(b)).ok());\n"
                "            for x in i.iter().flat_map(|i| &i.stores) {\n"
                "                if let StoreEntry::Chain { contract, .. } = x {\n"
                "                    let at = At { chain: s.chain.clone(), instance: contract.clone() };\n"
                '                    let _ = self.pq.topic(&at, "0x00").await;\n'
                "                }\n            }\n        }\n" + READ,
            )
        ],
        FLAT,
    ),
    (
        "an unknown origin drawn as a non-admin's change",
        [
            (
                S + "ui/chat.rs",
                '            StoreAdded::Unknown => put(&mut doc, "  ".into(), WHO_ADDED, look, w),\n',
                '            StoreAdded::Unknown => put(&mut doc, "  ".into(), NOT_ADMIN, look, w),\n',
            )
        ],
        PANE,
    ),
    (
        "the flag of a member who was no admin left out",
        [(S + "ui/chat.rs", "                if !by_admin {\n", "                if false && !by_admin {\n")],
        PANE,
    ),
    (
        "a store kind this build does not use without the word on sending",
        [(S + "ui/chat.rs", "        if sees == UNUSED_KIND {\n", "        if false && sees == UNUSED_KIND {\n")],
        PANE,
    ),
    (
        "a changed list confirmed on lines not seen",
        [(S + "app/chat.rs", "        r.void();\n", "")],
        PANE,
    ),
    (
        "the gas not asked after a chain store",
        [
            (
                S + "app/chat.rs",
                "        if r == Ok(true) && open && !ended {\n",
                "        if false && r == Ok(true) && open && !ended {\n",
            )
        ],
        PANE,
    ),
    (
        "C-12: the rows of an answer not capped",
        [(S + "vm/dex.rs", "    v.truncate(ROWS_MAX);\n", "")],
        T + "dex a_long_answer_is_capped_and_said",
    ),
    # the fixes of the S9 review (C-1, C-2)
    (
        "C-1: a review that waits for its list holding the dialog",
        [(S + "app.rs", "r.busy && !(a == Action::Back && r.waits_for_list())", "r.busy")],
        PANE,
    ),
    (
        "C-1: Esc taken while the confirm runs",
        [(S + "app.rs", "r.busy && !(a == Action::Back && r.waits_for_list())", "r.busy && a != Action::Back")],
        PANE,
    ),
    (
        "C-2: a host's length not bounded",
        [(S + "ui/chat.rs", "t.chars().take(PLACE_MAX).collect()", "t.chars().collect()")],
        WORDS,
    ),
    (
        "C-2: a quote in a host ending its quotes",
        [(S + "ui/chat.rs", "cut.replace('\"', \"'\")", "cut")],
        WORDS,
    ),
    (
        "C-2: a host not quoted",
        [(S + "ui/chat.rs", 'format!("a Matrix room at {}", theirs(&s.place))', 'format!("a Matrix room at {}", s.place)')],
        WORDS,
    ),
    (
        "C-2: an unserved chain's id not quoted",
        [(S + "ui/chat.rs", "            theirs(&s.place)\n", "            s.place\n")],
        WORDS,
    ),
    (
        "C-2: the flag after the member's words",
        [
            (S + "ui/chat.rs", "{}epoch {epoch} added a store that is not used until you confirm it: {what}", "epoch {epoch} added a store that is not used until you confirm it: {what}{}"),
        ],
        WORDS,
    ),
]

if __name__ == "__main__":
    L.main("stores", MUTANTS)
