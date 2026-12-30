# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The user profile (plan T15; CLI-UPR-0002, CLI-UPR-0016, CLI-UPR-0029): a hidden one's name drawn once open; the chat's
answers left in a store in memory; the lock not reaching the Matrix client; the action's lock not waiting for the signed rows;
a secret made without a passphrase; a migrated one's seeds not shown before they are sealed. Each must turn the named test red.
Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
C = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features "
R = C + "test-hooks --test user_profile "
H = C + "pqchat,test-hooks --test user_profile the_chat_lives_in_the_user_profile"
VM = "clients/scaas-tui/src/vm/user_profile.rs"
AP = "clients/scaas-tui/src/app/user_profile.rs"
SE = "clients/scaas-tui/src/vm/seeds.rs"
LP = "clients/scaas-tui/src/user_profile.rs"
MUTANTS = [
    ("a hidden user profile's name drawn in its prompt",
     [(SE, "            Field::secret(\"profile name\"),\n", "            Field::text(\"profile name\", 64),\n")],
     R + "a_hidden_name_is_never_drawn"),
    ("the chat's answers in a store in memory",
     [(LP, "    let store = Arc::new(pqchat_core::profile_store::ProfileStore::new(part));\n",
       "    let _ = part;\n    let store = Arc::new(pqchat_core::MemoryStore::new());\n")],
     H),
    ("the lock does not reach the Matrix client",
     [(LP, "async move { m.close(Some(t.pq.as_ref())).await }", "async move { drop((m, t)) }")],
     H),
    ("the lock does not wait for the signed rows",
     [(AP, "        self.leave(Exit::Switch)\n", "        vec![Cmd::Exit(Exit::Switch)]\n")],
     R + "the_lock_waits_as_a_quit"),
    ("a secret made before a passphrase",
     [(AP, "match self.user_profile.unprotected() {", "match false && self.user_profile.unprotected() {")],
     R + "the_first_secret_asks_a_passphrase"),
    ("a migrated one's seeds not shown before they are sealed",
     [(AP, "            f.shown.extend(labels.iter().cloned());\n", "            let _ = labels;\n")],
     R + "a_migrated_one_is_sealed_first"),
    ("a name no user profile has opens the first",
     [(VM, "                            None => \"ProfileUnknown\",\n", "                            None => return Next::Open,\n")],
     R + "the_start_picks"),
]

if __name__ == "__main__":
    L.main("profile", MUTANTS)
