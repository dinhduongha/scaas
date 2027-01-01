# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B2c (tree sessions, groupMode 1), one mutant per new check (the SDK plan's runner form:
clients/scaas-sdk/runs/mutants_lib.py): the compromise warning not drawn; a tree row offered a groupMode 0 rekey; an
accepted tree row opened without its state; pqchat-core's tree Add reading the key at version 0; a tree commit built
path-less (the anvil test, blocked on anvil 1.9.0 until the gas-8037 SDK: see the record). Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqchat --test chat "
P = "cd clients/pqchat-core && ../../scripts/capped cargo test --locked --offline -j2 --test reads "
S = "cd clients/pqchat-core && ../../scripts/capped cargo test --locked --offline -j2 --test stores "
G = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqchat,dev-chain-profiles,test-hooks --test group "
MUTANTS = [
    ("the compromise warning not drawn",
     [("clients/scaas-tui/src/ui/chat.rs", "    for x in &t.warnings {\n", "    for x in t.warnings.iter().take(0) {\n")],
     T + "tree_compromise_warning_drawn"),
    ("a tree row offered a groupMode 0 rekey",
     [("clients/scaas-tui/src/vm/chat.rs", "pub const TREE_OPS: [ChatOp; 6] = [\n    ChatOp::SessionCompose,\n",
       "pub const TREE_OPS: [ChatOp; 6] = [\n    ChatOp::SessionRekey,\n")],
     T + "tree_rows_offer_tree_actions_only"),
    ("an accepted tree row opened without its state",
     [("clients/scaas-tui/src/app/chat.rs", "                        (true, true) => vec![\n                            Cmd::ChatPreview {",
       "                        (true, true) if false => vec![\n                            Cmd::ChatPreview {")],
     T + "tree_compromise_warning_drawn"),
    ("the tree Add's key read at version 0",
     [("clients/pqchat-core/src/tree.rs", 'json!({"ua": ua, "version": v.to_string()}),',
       'json!({"ua": ua, "version": "0"}),')],
     P + "tree_add_reads_version_and_key"),
    ("a removed member's last epoch taken for the head",
     [("clients/scaas-tui/src/topics.rs", "    last.filter(|e| e.epoch == st.head).ok_or(", "    last.filter(|_| true).ok_or(")],
     G + "tree_session -- --ignored"),
    ("a removed member's session not known as ended",
     [("clients/scaas-tui/src/topics.rs", "    st.ended.map(|e| e.epoch).or(key_out)\n", "    key_out.filter(|_| false)\n")],
     G + "tree_session -- --ignored"),
    ("a member's exit under the head drawn as current",
     [("clients/scaas-tui/src/topics.rs", "    st.ended.map(|e| e.epoch).or(key_out)\n", "    key_out\n")],
     G + "tree_session -- --ignored"),
    ("an ended session's refusal named EpochIncomplete",
     [("clients/scaas-tui/src/topics.rs", "        Some(e) => c(PqChatError::SessionEnded(e)),\n", "        Some(_) => \"EpochIncomplete\",\n")],
     G + "tree_session -- --ignored"),
    ("an ended session drawn as followed",
     [("clients/scaas-tui/src/ui/chat.rs", ", ENDED for this device at epoch {n}:", ", followed, epoch {n}:")],
     T + "a_removed_members_session_is_ended_and_readable"),
    ("an ended session offered its writes",
     [("clients/scaas-tui/src/vm/chat.rs", "                        if p.ended().is_none() {\n", "                        if true {\n")],
     T + "a_removed_members_session_is_ended_and_readable"),
    ("a tree session's every open confirms its stores",
     [("clients/scaas-tui/src/topics.rs", "        pq.confirm_first_stores(&ep).await.map_err(c)?;\n",
       "        pq.confirm_stores(&ep).await.map_err(c)?;\n")],
     G + "tree_session -- --ignored"),
    ("a later open confirms the stores of a session",
     [("clients/pqchat-core/src/stores.rs", "        if p.confirmed.is_empty() && !p.listed {\n", "        if p.confirmed.is_empty() || p.listed {\n")],
     S + "the_gas_answer_never_confirms_a_store"),
    ("a first open confirms a list the preview did not show",
     [("clients/pqchat-core/src/stores.rs", "        if p.confirmed.is_empty() && !p.listed {\n", "        if p.confirmed.is_empty() {\n")],
     S + "a_first_open_after_a_preview_confirms_nothing"),
    ("a tree preview keeps no list for the acceptance",
     [("clients/scaas-tui/src/topics.rs", "            .stores_shown(&s.session_id, shown)\n", "            .stores_shown(&s.session_id, &shown[..0])\n")],
     G + "tree_session -- --ignored"),
    ("the gas asked for a store not confirmed",
     [("clients/pqchat-core/src/stores.rs", "s.on_chain() && p.confirmed.contains(s);\n", "s.on_chain();\n")],
     S + "the_gas_answer_never_confirms_a_store"),
]

if __name__ == "__main__":
    L.main("b2c", MUTANTS)
