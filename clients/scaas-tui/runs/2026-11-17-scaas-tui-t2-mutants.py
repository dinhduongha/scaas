# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T2's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): each must turn the named
test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j1 "
MUTANTS = [
    ("footer drops a key", [("clients/scaas-tui/src/ui/layout.rs", "    for a in actions {\n",
                             "    for a in actions.iter().filter(|a| **a != Action::LockAll) {\n")],
     T + "--test render footer_lists_the_keys"),
    ("a state coloured without its word", [("clients/scaas-tui/src/ui/seeds.rs",
                                            "                spans.push(Span::styled(\n                    m.word(),\n",
                                            "                spans.push(Span::styled(\n"
                                            "                    if look.colour { \" \" } else { m.word() },\n")],
     T + "--test render no_colour_only_meaning"),
    ("a mismatching golden passes", [("clients/scaas-tui/tests/support/golden.rs",
                                      "        Ok(golden) if golden == actual => Ok(()),\n",
                                      "        Ok(_) => Ok(()),\n")],
     T + "--test render bless_is_explicit"),
    ("Ctrl-S bound", [("clients/scaas-tui/src/input/mod.rs",
                       "    b(&[Chord(K::Char('L'), NONE)], \"L\", Action::LockAll),\n",
                       "    b(&[Chord(K::Char('L'), NONE)], \"L\", Action::LockAll),\n"
                       "    b(&[Chord(K::Char('s'), CTRL)], \"^S\", Action::LockAll),\n")],
     T + "--test keymap never_bound"),
]

if __name__ == "__main__":
    L.main("t2", MUTANTS)
