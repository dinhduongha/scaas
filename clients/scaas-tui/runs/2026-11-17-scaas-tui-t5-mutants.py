# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T5's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): each must turn the named
test red. Modes `run` and `check`. The first half's (review, confirm gate, quote, send and pay); the second half (activity,
busy lane, quit wait, resend, cancel) appends its own to MUTANTS."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
R = T + "--test review "
P = T + "--features test-hooks --test pty "
UR = "clients/scaas-tui/src/ui/review.rs"
VR = "clients/scaas-tui/src/vm/review.rs"
APP = "clients/scaas-tui/src/app.rs"
SEND = "clients/scaas-tui/src/vm/send.rs"
KEYS = "clients/scaas-tui/src/input/mod.rs"
# the second half changed the arm's body (`activity.state` returns whether `op resume`'s rows all came): the mutant's lines
# go before it, as they went before the call
OPSTATE = "            E::OpState { op, state } => {\n"
MUTANTS = [
    ("skip one review row",
     [(UR, "    for f in &p.fields {\n", "    for f in p.fields.iter().skip(1) {\n")],
     R + "review_shows_every_field"),
    ("keep a maximum instead of a line set",
     [(VR, "        (0..len).all(|i| self.seen.contains(&i))\n",
       "        len == 0 || self.seen.last().is_some_and(|m| m + 1 >= len)\n")],
     R + "confirm_needs_every_line"),
    ("enable confirm on open",
     [(VR, "        self.ready = if open { self.ready.or(Some(at)) } else { None };\n",
       "        let _ = open;\n        self.ready = self.ready.or(Some(at));\n")],
     R + "confirm_needs_every_line"),
    ("add jump-to-end",
     [(KEYS, "    b(&[Chord(K::Char('p'), NONE)], \"p\", Action::Path),\n",
       "    b(&[Chord(K::Char('p'), NONE)], \"p\", Action::Path),\n    b(&[Chord(K::End, NONE)], \"End\", Action::Last),\n"),
      (APP, "                v.extend([Action::Confirm, Action::Back, Action::Help]);\n",
       "                v.extend([Action::Last, Action::Confirm, Action::Back, Action::Help]);\n"),
      (APP, "            Action::PageDown => r.scroll(page, view),\n",
       "            Action::PageDown => r.scroll(page, view),\n            Action::Last => r.scroll(isize::MAX / 2, view),\n")],
     R + "confirm_needs_every_line"),
    ("skip the input drain",
     [(VR, "        self.since.is_none_or(|s| at < s)\n", "        false && self.since.is_none_or(|s| at < s)\n")],
     R + "typeahead_drained"),
    ("drop the settle interval",
     [(VR, "        self.ready.is_some_and(|t| at >= t + SETTLE)\n", "        self.ready.is_some_and(|t| at >= t)\n")],
     R + "settle_interval"),
    ("let a paste act as keys",
     [(APP, "                Term::Paste(s) if self.mode() == Mode::Field => {\n",
       "                Term::Paste(s) if s.contains(['\\r', '\\n']) => {\n"
       "                    let k: Vec<Term> = s\n"
       "                        .chars()\n"
       "                        .map(|c| match c {\n"
       "                            '\\r' | '\\n' => Term::Key(crossterm::event::KeyCode::Enter.into()),\n"
       "                            c => Term::Key(crossterm::event::KeyCode::Char(c).into()),\n"
       "                        })\n"
       "                        .collect();\n"
       "                    out.extend(self.input(&k, at));\n"
       "                }\n"
       "                Term::Paste(s) if self.mode() == Mode::Field => {\n")],
     P + "paste_never_confirms"),
    ("confirm on a repeat",
     [(VR, "        if repeat || burst || self.busy || self.prepared.opaque {\n",
       "        if burst || self.busy || self.prepared.opaque {\n"),
      (VR, "        if prev.is_some_and(|p| at.saturating_duration_since(p) < SETTLE) {\n",
       "        if repeat && prev.is_some_and(|p| at.saturating_duration_since(p) < SETTLE) {\n")],
     P + "repeat_never_confirms"),
    ("keep seen lines across a new quote",
     [(VR, "            self.seen.clear();\n", "")],
     R + "new_quote_voids_seen"),
    ("move focus on an event",
     [(APP, OPSTATE, OPSTATE + "                self.dialog = None;\n                self.screen = Screen::Activity;\n")],
     R + "events_never_move_focus"),
    ("drop the token rows",
     [(UR, "    for f in &p.fields {\n", "    for f in p.fields.iter().filter(|f| f.name != \"token\") {\n")],
     R + "token_standing_on_review"),
    ("strip a hidden character from a value",
     [(UR, "        let (name, display, value) = (v(&f.name), v(&f.display), v(&f.value));\n",
       "        let (name, display, value) = (v(&f.name), v(&f.display.replace('\\u{202E}', \"\")), v(&f.value));\n")],
     R + "hidden_characters_escaped"),
    ("draw a send failure as an error dialog (its code on the seed list's note, the list shown)",
     [(APP, OPSTATE, OPSTATE
       + "                if matches!(state, scaas_sdk::OpState::InFlight { detail: scaas_sdk::InFlight::GivenUpByEveryNode }) {\n"
       "                    self.seeds.note = Some(Note::Code(\"GivenUpByEveryNode\"));\n"
       "                    self.screen = Screen::Seeds;\n"
       "                }\n")],
     R + "send_failure_is_a_row"),
    ("fill a fee of 0 with a default",
     [(SEND, "        fee: needed(f, FEE)?,\n",
       "        fee: Some(needed(f, FEE)?).filter(|x| x != \"0\").unwrap_or_else(|| \"1000\".into()),\n")],
     R + "fee_zero_kept"),
    ("truncate the payer address",
     [(UR, "                .payer\n                .as_deref()\n",
       "                .payer\n                .as_deref()\n                .map(|p| p.get(..12).unwrap_or(p))\n")],
     R + "quote_shown_whole"),
    ("hide the caps on the quote",
     [(UR, "            out.extend(row(\"cap: cost\", &wei(&limits.max_cost), look, width));\n", "")],
     R + "quote_shown_whole"),
]

# the second half: activity, busy lane, quit wait, resend, cancel
A = T + "--test activity "
VA = "clients/scaas-tui/src/vm/activity.rs"
MUTANTS += [
    ("select by index",
     [(VA, "            self.rows.insert(at, r);\n",
       "            let i = self.rows.iter().position(|x| Some(&x.op) == self.selected.as_ref());\n"
       "            self.rows.insert(at, r);\n"
       "            self.selected = i.and_then(|i| self.rows.get(i)).map(|x| x.op.clone());\n")],
     A + "selection_by_id"),
    ("allow a second operation on a busy lane",
     [(VA, "                let lane = (r.from.is_empty() || same_id(&r.from, from))\n",
       "                let lane = false && (r.from.is_empty() || same_id(&r.from, from))\n")],
     A + "busy_lane_blocked"),
    ("quit without waiting for sent",
     [(APP, "        if self.waits() == 0 {\n            return vec![Cmd::Exit(Exit::Quit)];\n        }\n        self.quitting",
       "        if true {\n            return vec![Cmd::Exit(Exit::Quit)];\n        }\n        self.quitting")],
     P + "quit_waits_for_sent"),
    ("draw TxFinalFailed as failed",
     [(VA, "            InFlight::TxFinalFailed => \"in flight: its transaction reverted, it may still land\",\n",
       "            InFlight::TxFinalFailed => \"failed\",\n")],
     A + "in_flight_never_an_end"),
    ("resend on a timer",
     [(APP, "        out.extend(self.quit_check(Some(now)));\n        out\n",
       "        if let Some(op) = self.activity.selected.clone() {\n            out.extend(self.resend(op));\n        }\n"
       "        out.extend(self.quit_check(Some(now)));\n        out\n")],
     A + "nothing_without_a_key"),
    ("cancel without review (submitted on its quote)",
     [(APP, "                    Ok(q) => {\n                        // CLI-TUI-13: a self-relay's payer is shown with its balance, read now\n",
       "                    Ok(q) if rv.form.as_ref().is_some_and(|f| f.kind == Kind::Cancel) => {\n"
       "                        rv.busy = true;\n"
       "                        return vec![Cmd::OpSubmit {\n"
       "                            id: rv.prepared.id.clone(),\n"
       "                            quote: Box::new(q),\n"
       "                        }];\n"
       "                    }\n"
       "                    Ok(q) => {\n                        // CLI-TUI-13: a self-relay's payer is shown with its balance, read now\n")],
     A + "cancel_is_reviewed"),
]

if __name__ == "__main__":
    L.main("t5", MUTANTS)
