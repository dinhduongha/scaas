# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W2 mutants: the closers of `UserProfile::on_lock` (run at lock, before `Sdk::close` and the
stores close; at delete; at a drop without lock; refused after lock) and the per-profile Matrix directory (CLI-UPR-29,
CLI-PQC-20): python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w2-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

U = "clients/scaas-sdk/src/user_profile/mod.rs"
P = "clients/scaas-profile/src/profile.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
TS = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --test user_profile "
LOCK = "        self.run_closers().await;\n        let held = self.sdk.lock().await;\n"
MUTANTS = [
    ("the closers not run at lock",
     [(U, LOCK, "        let held = self.sdk.lock().await;\n")],
     TS + "w2_on_lock_closers_run_before_the_stores_close"),
    ("the closers run after Sdk::close and the store close",
     [(U, LOCK, "        let held = self.sdk.lock().await;\n"),
      (U, "        .await;\n        out\n    }\n", "        .await;\n        self.run_closers().await;\n        out\n    }\n")],
     TS + "w2_on_lock_closers_run_before_the_stores_close"),
    ("on_lock accepted after lock",
     [(U, "        self.open.core().live()?;\n        closers(&self.closers)\n            .as_mut()\n            .ok_or(SdkError::ProfileLocked)?\n",
       "        closers(&self.closers)\n            .get_or_insert_with(Vec::new)\n")],
     TS + "w2_on_lock_closers_run_before_the_stores_close"),
    ("the closers dropped at a drop without lock",
     [(U, "                h.spawn(c);\n", "                drop((&h, c));\n")],
     TS + "w2_closer_runs_once_at_drop_and_delete"),
    ("the closers not run at delete",
     [(U, "        self.run_closers().await;\n        if let Some(s) = self.sdk.lock().await.as_ref() {\n            s.close().await;\n        }\n",
       "        if let Some(s) = self.sdk.lock().await.as_ref() {\n            s.close().await;\n        }\n")],
     TS + "w2_closer_runs_once_at_drop_and_delete"),
    # review D-7 (3)
    ("closers spawned, not awaited, at lock",
     [(U, "            if tokio::time::timeout(CLOSER_BOUND, task).await.is_err() {\n                abort.abort();\n            }\n",
       "            drop((task, abort));\n")],
     TS + "w2_switch_closes_before_the_next_open"),
    ("a new key at every matrix_store()",
     [(P, "                    Ok(32) => return self.matrix_dir(key),\n",
       "                    Ok(32) => {\n                        key.copy_from_slice(&random_vec(32)?);\n                        return self.matrix_dir(key);\n                    }\n")],
     TS + "w2_matrix_key_stable_per_profile_and_apart"),
    ("Sdk::close before the closers at delete",
     [(U, "        self.run_closers().await;\n        if let Some(s) = self.sdk.lock().await.as_ref() {\n            s.close().await;\n        }\n",
       "        if let Some(s) = self.sdk.lock().await.as_ref() {\n            s.close().await;\n        }\n        self.run_closers().await;\n")],
     TS + "d4_closer_registered_while_locking_is_refused"),
    ("one matrix/ directory for every profile",
     [(P, '        let dir = self.core.dir().join("matrix");\n', '        let dir = self.core.dir().join("..").join("matrix");\n')],
     TS + "w2_matrix_key_stable_per_profile_and_apart"),
]

if __name__ == "__main__":
    mutants_lib.main("w2", MUTANTS)
