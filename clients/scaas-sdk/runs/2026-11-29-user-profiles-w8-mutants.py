# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W8 mutants: one Matrix login, store and device per user profile (CLI-UPR-29), killed by the
Matrix e2e over Synapse in Docker (`matrix_per_profile_against_synapse`, `--memory 1g --cpus 1`, no container left):
python3 clients/scaas-sdk/runs/2026-11-29-user-profiles-w8-mutants.py check | run [name]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-29-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

P = "clients/scaas-profile/src/profile.rs"
U = "clients/scaas-sdk/src/user_profile/mod.rs"
E2E = ("cd clients/scaas-matrix && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --test e2e -- "
       "--ignored --test-threads 1 matrix_per_profile_against_synapse")
MUTANTS = [
    ("one matrix/ store shared by two profiles",
     [(P, '        let dir = self.core.dir().join("matrix");\n', '        let dir = self.core.dir().join("..").join("matrix");\n')],
     E2E, "matrix_per_profile_against_synapse"),
    ("the store key outside the profile's sealed store (made anew per open)",
     [(P, "                    Ok(32) => return self.matrix_dir(key),\n",
       "                    Ok(32) => {\n                        key.copy_from_slice(&random_vec(32)?);\n                        return self.matrix_dir(key);\n                    }\n")],
     E2E, "matrix_per_profile_against_synapse"),
    ("the client left open at a switch (the on_lock closer dropped)",
     [(U, "    pub async fn lock(self: Arc<Self>) -> Vec<String> {\n        self.run_closers().await;\n",
       "    pub async fn lock(self: Arc<Self>) -> Vec<String> {\n        drop(closers(&self.closers).take());\n")],
     E2E, "matrix_per_profile_against_synapse"),
]

if __name__ == "__main__":
    mutants_lib.main("w8", MUTANTS)
