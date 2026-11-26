# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T7's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's two (the two
registration steps under one confirm, a hex calldata field) and one per entry family judged a real risk (a token-kind field
dropped from its request, a mandate field read from another, the smart account's key index dropped), the payer's balance not
voiding what was seen, a native send's ends worded as a relayed one's; each must turn the named test red. Modes `run` and
`check`."""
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
AP = "clients/scaas-tui/src/app.rs"
OP = "clients/scaas-tui/src/vm/ops.rs"
AC = "clients/scaas-tui/src/vm/activity.rs"
MUTANTS = [
    ("merge the two registration steps under one confirm",
     [(AP, "        self.writes += 1;\n        vec![c]\n    }\n",
       "        let more: Vec<Cmd> = self.review().map_or(vec![], |r| {\n"
       "            r.then.iter().filter_map(|s| Some(Cmd::OpSubmit { id: s.id.clone(), quote: Box::new(r.quote.clone()?) })).collect()\n"
       "        });\n        self.writes += 1;\n        let mut v = vec![c];\n        v.extend(more);\n        v\n    }\n")],
     R + "register_pq_split"),
    ("add a hex calldata field",
     [(OP, "            Op::Execute => (&[WALLET, CALL_TOKEN, CALL_TO, CALL_AMOUNT, LANE], true),\n",
       "            Op::Execute => (&[WALLET, CALL_TOKEN, CALL_TO, CALL_AMOUNT, \"data\", LANE], true),\n")],
     R + "execute_decoded_only"),
    ("drop a token-kind field (UAUnwrap's minOut read from wrapped)",
     [(OP, "                recipient: s(RECEIVER)?,\n                min_out: s(MIN_OUT)?\n            }\n        ),\n        Op::UnwrapLeg",
       "                recipient: s(RECEIVER)?,\n                min_out: s(WRAPPED)?\n            }\n        ),\n        Op::UnwrapLeg")],
     R + "review_complete_unwrap"),
    ("a mandate field read from another (maxPerPeriod from maxPerPayment)",
     [(OP, "                max_per_period: s(MAX_PERIOD)?,\n", "                max_per_period: s(MAX_PAY)?,\n")],
     R + "review_complete_set_mandate"),
    ("drop the smart account's key index",
     [(OP, "            key_index: optional(f, KEY_INDEX),\n", "            key_index: None,\n")],
     R + "review_complete_smart_add_key"),
    ("the payer's balance does not void what was seen",
     [(AP, "                        rv.redrawn();\n", "")],
     R + "payer_row"),
    ("a native send's ends worded as a relayed operation's",
     [(AC, "    let own = !r.entry.is_empty() && !r.entry.starts_with(\"mtx\");\n", "    let own = false;\n")],
     R + "native_send_ends"),
]

if __name__ == "__main__":
    L.main("t7", MUTANTS)
