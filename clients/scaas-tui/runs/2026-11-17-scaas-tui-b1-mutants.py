# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B1: topic writes on `pqchat-core`'s confirm API (CLI-PQC-21), one mutant per new check (the SDK
plan's runner form: clients/scaas-sdk/runs/mutants_lib.py). A paid topic write sent although `Confirmed::within_review()`
is false; the payer's path used without the user choosing it on the review. The Matrix client's: a recovery key drawn (its
field not secret), a room body drawn raw, a Matrix room offered a PqChat action, typing turned on at the open, the client not
closed at the Runner's lock. Modes `run` and `check`."""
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
    ("a recovery key drawn",
     [("clients/scaas-tui/src/vm/chat.rs", "            ChatOp::Recover => vec![(RECOVERY_KEY, true)],\n",
       "            ChatOp::Recover => vec![(RECOVERY_KEY, false)],\n")],
     T + "--features pqchat,test-hooks --test chat recovery_key_never_drawn"),
    ("a room body drawn raw",
     [("clients/scaas-tui/src/ui/chat.rs", "                put(doc, \"    \".into(), l, look, w);\n",
       "                doc.push(Line::from(format!(\"    {l}\")));\n")],
     T + "--features pqchat,test-hooks --test chat room_body_inert"),
    ("a Matrix room offered a PqChat action",
     [("clients/scaas-tui/src/vm/chat.rs", "        Row::Matrix(_) => vec![ChatOp::Compose],\n",
       "        Row::Matrix(_) => vec![ChatOp::Compose, ChatOp::SessionAccept],\n")],
     T + "--features pqchat,test-hooks --test chat row_kinds_never_mixed"),
    ("typing turned on",
     [("clients/scaas-tui/src/matrix.rs", "        client.start_sync();\n",
       "        client.start_sync();\n        let _ = client.set_typing(true).await;\n")],
     T + "--features pqchat,test-hooks --test chat runner_opens_and_closes_the_client"),
    ("the client not closed at the Runner's lock",
     [("clients/scaas-tui/src/runner.rs",
       "            let pq = self.topics.as_ref().map(|t| t.pq.clone());\n            m.close(pq.as_deref()).await;\n",
       "            let _ = (m, self.topics.as_ref());\n")],
     T + "--features pqchat,test-hooks --test chat runner_opens_and_closes_the_client"),
]

if __name__ == "__main__":
    L.main("b1", MUTANTS)
