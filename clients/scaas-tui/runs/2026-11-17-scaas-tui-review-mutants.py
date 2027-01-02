# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the scaas-tui review of 2026-12-31 (findings A-1 to A-8, B-1 to B-16, C-1 to C-13): each puts one reviewed
fault back, as near to the old code as it compiles. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

S = "clients/scaas-tui/src/"
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features admin,pqvault,pqchat,test-hooks --test "
Q = "cd clients/pqchat-core && ../../scripts/capped cargo test --locked --offline -j2 --test session "

# the selection kept by its index, as it was: a list read again moves another row under it
BY_INDEX = (
    S + "vm/chat.rs",
    "            .and_then(|was| rows.iter().position(|r| r.id() == was.id()))\n",
    "            .and_then(|_| None::<usize>)\n",
)

MUTANTS = [
    (
        "B-1 a session is the selected row's at Enter",
        [
            BY_INDEX,
            (
                S + "app/chat.rs",
                "        Target::Session(id) => c.session(id).cloned(),\n",
                "        Target::Session(_) => match c.row() {\n            Some(Row::PqChat(s)) => Some(s.clone()),\n            _ => None,\n        },\n",
            ),
        ],
        T + "chat a_session_is_accepted_by_its_id",
    ),
    (
        "B-1 a room is the selected row's at Enter",
        [
            BY_INDEX,
            (
                S + "app/chat.rs",
                "            Target::Room { id, .. } => Some(id.clone()),\n            _ => None,\n        };\n",
                "            Target::Room { .. } => match c.row() {\n                Some(Row::Matrix(m)) => Some(m.room_id.clone()),\n                _ => None,\n            },\n            _ => None,\n        };\n",
            ),
        ],
        T + "chat a_message_goes_to_the_room_its_form_named",
    ),
    (
        "B-1 an item gone is not refused",
        [
            (
                S + "app.rs",
                "        f.note = gone;\n        if gone.is_some() {\n            return vec![];\n        }\n        let seed = f.seed",
                "        f.note = gone;\n        let seed = f.seed",
            )
        ],
        T + "vault an_edit_is_of_the_item_its_form_named",
    ),
    (
        "B-2 a value over the field is cut",
        [
            (
                S + "app/vault.rs",
                '                if x.name != "payer" && !x.unchanged() {\n',
                '                if x.name != "payer" && (x.kept.is_some() || !x.unchanged()) {\n',
            )
        ],
        T + "vault a_long_value_is_never_cut",
    ),
    (
        "a second review's form given back empty",
        [
            (
                S + "app/vault.rs",
                "(rv.seed.clone(), rv.path.clone(), rv.form.take());",
                "(rv.seed.clone(), rv.path.clone(), rv.form.clone());",
            )
        ],
        T + "vault a_second_review_gives_the_form_back",
    ),
    (
        "A-1 the entropy stays at a seed's lock",
        [
            (
                S + "runner.rs",
                "                    drop_backup(&backups, &seed);\n                    on_heap(|| v.lock(seed)).await;\n",
                "                    on_heap(|| v.lock(seed)).await;\n",
            )
        ],
        T + "seeds entropy_gone_at_lock",
    ),
    (
        "A-1 the entropy stays at the lock of all",
        [(S + "runner.rs", "                    forget(&backups);\n", "")],
        T + "seeds entropy_gone_at_lock",
    ),
    (
        "A-2 the words left are not said",
        [
            (
                S + "app.rs",
                "            self.seeds.note = Some(Note::Said(WORDS_LEFT));\n        }\n    }\n\n    fn act_form",
                "        }\n    }\n\n    fn act_form",
            )
        ],
        T + "seeds the_words_are_said_to_be_shown_once",
    ),
    (
        "A-3 a control character is pasted",
        [(S + "app.rs", "                if s.contains(char::is_control) {\n", "                if false {\n")],
        T + "seeds a_pasted_newline_is_not_in_the_passphrase",
    ),
    (
        "A-3 the newline at the end is kept",
        [(S + "app.rs", "                s = s.strip_suffix('\\n').unwrap_or(s);\n", "")],
        T + "seeds a_pasted_newline_is_not_in_the_passphrase",
    ),
    (
        "A-5 a failed draw leaves without the lock",
        [
            (
                S + "lib.rs",
                "            cmds = app.quit();\n            continue;\n",
                "            return Err(io_refused(()));\n",
            )
        ],
        T + "pty draw_error_locks",
    ),
    (
        "A-7 Ctrl-Z is a key like another",
        [(S + "lib.rs", "if batch.iter().any(input::suspends) {", "if false && batch.iter().any(input::suspends) {")],
        T + "pty ctrl_z_locks",
    ),
    (
        "A-6 a late answer is taken",
        [(S + "app.rs", "            Msg::Asked(n, _) if n != self.asked => return vec![],\n", "")],
        T + "activity a_late_answer_opens_no_review",
    ),
    (
        "A-4 a relayed quote's zeros drawn as figures",
        [(S + "ui/review.rs", "if q.payer.is_some() { t } else { v(NO_TX) };", "if true { t } else { v(NO_TX) };")],
        T + "review a_relayed_quote_draws_no_zero_figures",
    ),
    (
        "A-4 the gas source not drawn",
        [
            (
                S + "ui/review.rs",
                '                out.extend(row("gas from", &v(&from), look, width));\n',
                "                let _ = from;\n",
            )
        ],
        T + "review a_relayed_quote_draws_no_zero_figures",
    ),
    (
        "A-8 the typed keys stay in the batch",
        [
            (
                S + "input/secret.rs",
                "            Event::Key(_) => *std::hint::black_box(e) = Event::FocusLost,\n",
                "",
            )
        ],
        T + "seeds typed_keys_wiped",
    ),
    (
        "C-6 one seed's good read ends another's failure",
        [
            (
                S + "vm/accounts.rs",
                "                self.marks_failed.remove(&seed);\n",
                "                self.marks_failed.clear();\n",
            )
        ],
        T + "accounts a_failed_mark_read_is_not_hidden_by_another_seeds",
    ),
    (
        "C-1 an unknown lane blocks its cancel",
        [
            (
                S + "vm/activity.rs",
                "                        None => !cancel,\n",
                "                        None => true,\n",
            )
        ],
        T + "activity an_unknown_lane_blocks_all_but_a_cancel",
    ),
    (
        "C-1 an unknown lane blocks nothing",
        [
            (
                S + "vm/activity.rs",
                "                        None => !cancel,\n",
                "                        None => false,\n",
            )
        ],
        T + "activity an_unknown_lane_blocks_all_but_a_cancel",
    ),
    (
        "C-1 a known busy lane lets a cancel through",
        [
            (
                S + "vm/activity.rs",
                "                        b => b.as_deref() == batch,\n",
                "                        b => !cancel && b.as_deref() == batch,\n",
            )
        ],
        T + "activity cancel_is_reviewed",
    ),
    (
        "C-1 the cancel's review does not say what it cancels",
        [
            (
                S + "app.rs",
                "                                shown.fields.extend(said);\n",
                "                                let _ = said;\n",
            )
        ],
        T + "activity an_unknown_lane_blocks_all_but_a_cancel",
    ),
    (
        "C-2 a nested lane is not read",
        [
            (
                S + "vm/activity.rs",
                '        (None, None) => (f("payment.from"), f("payment.batch")),\n',
                "        (None, None) => (None, None),\n",
            )
        ],
        T + "activity a_nested_lane_is_the_operations_lane",
    ),
    (
        "C-3 a balance is shown on every chain",
        [(S + "ui/confidential.rs", " && d.chain == chain", "")],
        T + "confidential a_balance_names_its_chain_and_part",
    ),
    (
        "C-3 one part's read takes another's place",
        [
            (
                S + "app.rs",
                "(x.family, &x.account, &x.chain, &x.token, &x.part)",
                "(x.family, &x.account, &x.chain, &x.token, &d.part)",
            )
        ],
        T + "confidential a_balance_names_its_chain_and_part",
    ),
    (
        "C-4 the confidential view does not scroll",
        [
            (
                S + "ui/confidential.rs",
                "usize::from(area.height), top, 0..0)",
                "usize::from(area.height), top.min(0), 0..0)",
            )
        ],
        T + "confidential every_balance_is_reached",
    ),
    (
        "C-7 another account's orders are taken",
        [(S + "app.rs", " && maker.is_none_or(|m| m == d.maker) =>", " && maker.is_none_or(|m| !m.is_empty()) =>")],
        T + "dex only_this_makers_orders_and_only_json",
    ),
    (
        "B-3 a live verification is replaced",
        [
            (
                S + "app/chat.rs",
                "                if c.sas.as_ref().is_some_and(|s| s.live() && s.flow != flow) =>\n",
                "                if c.sas.as_ref().is_some_and(|s| s.live() && s.flow == flow) =>\n",
            )
        ],
        T + "chat a_verification_is_never_replaced_and_ends",
    ),
    (
        "B-4 a failed read empties the list",
        [
            (
                S + "vm/chat.rs",
                "        if let Ok(l) = r {\n            (self.list, self.at) = (Some(l), at);\n        }\n",
                "        (self.list, self.at) = (r.ok(), at);\n",
            )
        ],
        T + "chat a_room_event_reads_no_chain_and_a_failed_read_keeps_the_list",
    ),
    (
        "B-4 a room's event reads the sessions",
        [
            (
                S + "app/chat.rs",
                "            Update::RoomsChanged | Update::Lagged => vec![Cmd::MatrixRooms],\n",
                "            Update::RoomsChanged | Update::Lagged => {\n                let (key, ua) = (c.key.clone(), c.ua.clone());\n                vec![Cmd::MatrixRooms, Cmd::ChatSessions { key, ua }]\n            }\n",
            )
        ],
        T + "chat a_room_event_reads_no_chain_and_a_failed_read_keeps_the_list",
    ),
    (
        "B-4 the time of the last read left out",
        [(S + "ui/chat.rs", "            utc(h.at)\n", "            utc(0)\n")],
        T + "chat a_room_event_reads_no_chain_and_a_failed_read_keeps_the_list",
    ),
    (
        "B-5 a client opened after the lock stays",
        [
            (
                S + "app/chat.rs",
                "                r.map(|_| Cmd::MatrixClose).into_iter().collect()\n",
                "                r.map(|_| Cmd::MatrixClose).into_iter().take(0).collect()\n",
            )
        ],
        T + "chat a_client_opened_after_the_lock_is_closed",
    ),
    (
        "B-6 a room does not scroll",
        [
            (
                S + "vm/chat.rs",
                "        self.top = at.start.saturating_add_signed(by);\n",
                "        self.top = at.start.saturating_add_signed(by.min(0));\n",
            )
        ],
        T + "chat a_long_room_is_read_whole",
    ),
    (
        "B-6 a session opens past its warning",
        [(S + "vm/chat.rs", "p.s.accepted && !p.warned()", "p.s.accepted")],
        T + "chat a_long_session_opens_on_its_warning",
    ),
    (
        "B-7 a message takes as many lines as it asks",
        [(S + "ui/chat.rs", "pub const LINES_MAX: usize = 120;", "pub const LINES_MAX: usize = 120_000;")],
        T + "chat one_message_takes_bounded_lines",
    ),
    (
        "B-8 a store not read is not said",
        [(S + "ui/chat.rs", "p.unread.iter().take(UNREAD_MAX)", "p.unread.iter().take(0)")],
        T + "chat a_store_not_read_is_said",
    ),
    (
        "B-8 the open drops the stores it skipped",
        [(S + "topics.rs", "        t.unread = unread(&o.skipped, &o.behind);\n", "")],
        T + "sessions an_open_says_the_store_it_did_not_read",
    ),
    (
        "B-9 a tree's Matrix store is not counted",
        [(S + "topics.rs", "        stores.iter().any(room),\n", "        stores.iter().any(room) && false,\n")],
        T + "sessions a_preview_counts_every_store",
    ),
    (
        "B-10 the position is the process's own count",
        [(S + "topics.rs", "                    b.sent = n;\n", "                    let _ = n;\n")],
        T + "sessions session_wraps_left_after_creation",
    ),
    (
        "B-10 the last wrap's final read dropped",
        [("clients/pqchat-core/src/session.rs", "        if n > 0 && !there(", "        if false && !there(")],
        Q + "wraps_landed_is_what_is_in_state",
    ),
    (
        "B-10 a wrap missing in the middle is passed over",
        [
            (
                "clients/pqchat-core/src/session.rs",
                "        {\n            n += 1;\n        }\n        if n > 0 && !there(",
                "            || (n > 0 && n + 1 < b.wraps.len())\n        {\n            n += 1;\n        }\n        if n > 0 && !there(",
            )
        ],
        Q + "wraps_landed_is_what_is_in_state",
    ),
    (
        "B-13 a message no store took is said sent",
        [
            (
                S + "app/chat.rs",
                "                        (_, _, 0) => NOT_SENT_PQ,\n                        _ => PART_SENT_PQ,\n",
                "                        _ => SENT_PQ,\n",
            )
        ],
        T + "chat a_message_no_store_took_is_not_said_sent",
    ),
]

if __name__ == "__main__":
    L.main("review", MUTANTS)
