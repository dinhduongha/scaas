# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B1: topic writes on `pqchat-core`'s confirm API (CLI-PQC-21), one mutant per new check (the SDK
plan's runner form: clients/scaas-sdk/runs/mutants_lib.py). A paid topic write sent although `Confirmed::within_review()`
is false; the payer's path used without the user choosing it on the review. The Matrix part's mutants (a recovery key
drawn, a room body drawn raw, a Matrix room offered a PqChat action, typing turned on, the client not closed at lock) join
this runner when its feature `matrix` builds (ua-rs's serde_json pin, branch `serde-json-pin`). Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
MUTANTS = [
    ("a paid topic write sent although within_review() is false",
     [("clients/scaas-tui/src/topics.rs",
       "            Ok(Sent::Call(call)) if k.within_review(&call) => Next::Send(call),\n",
       "            Ok(Sent::Call(call)) if true || k.within_review(&call) => Next::Send(call),\n")],
     T + "--features pqchat --test topics topic_writes_confirmed"),
    ("the payer's path used without the user choosing it",
     [("clients/scaas-tui/src/app/topics.rs",
       "        _ => Path::Relayed,\n",
       "        _ => match send::payer(f, ctx) {\n"
       "            Ok(Some(p)) => Path::Payer(p),\n"
       "            _ => Path::Relayed,\n"
       "        },\n")],
     T + "--features pqchat --test topics writes_reviewed"),
]

if __name__ == "__main__":
    L.main("b1", MUTANTS)
