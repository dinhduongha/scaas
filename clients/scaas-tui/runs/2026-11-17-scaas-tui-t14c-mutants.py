# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part C's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's seven
(draw a body raw; drop the inert filter from a title; show a ref as verified before `resolve_ref`; submit a post on a
paste's newline; skip the review of a vote; keep a draft after lock; select a reply by index) and the vault list's scroll
(the view drawn from its first line whatever the selection). Each must turn the named test red. "Skip the review of a vote"
drops a vote's prepared call past the review (no review is shown); "select a reply by index" keeps the selection as a row
number instead of an id. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqchat --test topics "
V = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqvault --test vault "
UI = "clients/scaas-tui/src/ui/topics.rs"
VM = "clients/scaas-tui/src/vm/topics.rs"
APP = "clients/scaas-tui/src/app.rs"
VAULT_UI = "clients/scaas-tui/src/ui/vault.rs"
MUTANTS = [
    ("draw a body raw",
     [(UI, "        put(doc, \" \".repeat(ind), l, look, w);\n",
       "        doc.push(Line::from(format!(\"{}{l}\", \" \".repeat(ind))));\n")],
     T + "body_is_inert"),
    ("drop the inert filter from a title",
     [(UI, "            put(doc, format!(\"{mark}topic \"), &x.name, look, w);\n",
       "            doc.push(Line::from(format!(\"{mark}topic {}\", x.name)));\n")],
     T + "body_is_inert"),
    ("show a ref as verified before resolve_ref",
     [(VM, ".unwrap_or(RefState::Unresolved),\n", ".unwrap_or(RefState::Verified),\n")],
     T + "ref_unverified_until_resolved"),
    ("submit a post on a paste's newline",
     [(APP, "        let full = f.field().is_some_and(|x| !x.paste(s));\n        f.note = full.then_some(FULL);\n        vec![]\n",
       "        let full = f.field().is_some_and(|x| !x.paste(s));\n        f.note = full.then_some(FULL);\n"
       "        if s.contains('\\n') {\n            return self.submit();\n        }\n        vec![]\n")],
     T + "compose_is_a_field"),
    ("skip the review of a vote",
     [(APP, "                            self.open_review(&seed, shown, path, Some(f))\n",
       "                            if matches!(f.kind, Kind::Op(ops::Op::Topics(crate::vm::topics::TopicOp::Vote(_)))) {\n"
       "                                return vec![];\n                            }\n"
       "                            self.open_review(&seed, shown, path, Some(f))\n")],
     T + "writes_reviewed"),
    ("keep a draft after lock",
     [(APP, "        if self.dialog.as_ref().and_then(Dialog::seed) == Some(seed) {\n",
       "        if false && self.dialog.as_ref().and_then(Dialog::seed) == Some(seed) {\n")],
     T + "topics_forgotten_at_lock"),
    ("select a reply by index",
     [(VM, "        st.sel = nodes.get(to).map(|n| n.id.clone());\n", "        st.sel = Some(to.to_string());\n"),
      (VM, "            .find(|n| Some(&n.id) == sel)\n",
       "            .nth(sel.and_then(|s| s.parse::<usize>().ok()).unwrap_or(0))\n")],
     T + "thread_depth"),
    ("draw the vault list from its first line",
     [(VAULT_UI, "    show(f, area, doc, v.top, follow(keep))\n", "    show(f, area, doc, 0, 0..0)\n")],
     V + "vault_list_scrolls"),
]

if __name__ == "__main__":
    L.main("t14c", MUTANTS)
