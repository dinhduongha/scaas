# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles W1–W6 review round (task `rv`) mutants: each new check of a review row's fix, named by its STATUS id,
killed by its own named test, one at a time:
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-rv-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

MTX = "clients/scaas-matrix/src/lib.rs"
MTX_TR = "clients/scaas-matrix/src/transport.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
MTX_PROF = "cd clients/scaas-matrix && " + CAP + "--features testing --test profile "
MUTANTS = [
    # group 1, scaas-matrix (D-1 = F-6 = H-3, D-2, D-3, D-7 part 1)
    ("D-1: a transport call not holding the gate",
     [(MTX_TR, "        $s.0.client().map_err(|_| E)?.send($r).await.map_err(|_| E)\n",
       "        {\n            let c: matrix_sdk::Client = (*$s.0.client().map_err(|_| E)?).clone();\n"
       "            c.send($r).await.map_err(|_| E)\n        }\n")],
     MTX_PROF + "close_waits_for_a_call_in_flight"),
    ("D-1: close releases the lock before pause",
     [(MTX, "        drop(cipher);\n        if shut(client, &store_dir(&self.dir)).await {\n            lk(&self.inner.lock).take();\n        }\n",
       "        drop(cipher);\n        lk(&self.inner.lock).take();\n        shut(client, &store_dir(&self.dir)).await;\n")],
     MTX_PROF + "close_drops_the_client"),
    ("D-1: no pause at close",
     [(MTX, "    let _ = client.pause().await;\n    drop(client);\n", "    drop(client);\n")],
     MTX_PROF + "a_setup_task_past_its_bound_holds_no_store_file"),
    ("D-1: close not waiting for the store's files",
     [(MTX, "    drop(client);\n    settle(store).await\n}\n", "    drop(client);\n    let _ = store;\n    true\n}\n")],
     MTX_PROF + "close_leaves_no_store_file_in_use"),
    ("D-1: a refused restore returns before its probe store let go",
     [(MTX, "            Ok(x) => x,\n            Err(e) => {\n                settle(&store).await;\n                return Err(e);\n",
       "            Ok(x) => x,\n            Err(e) => {\n                return Err(e);\n")],
     MTX_PROF + "close_leaves_no_store_file_in_use"),
    ("D-3: close not waiting for the setup task",
     [(MTX, "    let _ = tokio::time::timeout(\n        E2EE_WAIT,\n        client.encryption().wait_for_e2ee_initialization_tasks(),\n    )\n    .await;\n", "")],
     MTX_PROF + "close_drops_the_client"),
    ("D-2: a failed login drops its wipe error",
     [(MTX, "                shut(client, &store).await;\n                remove_store(dir)?;\n                Err(e)\n",
       "                shut(client, &store).await;\n                let _ = remove_store(dir);\n                Err(e)\n")],
     MTX_PROF + "a_failed_login_reports_a_store_it_could_not_delete"),
    ("D-2: a failed login deletes the store before it is closed",
     [(MTX, "                shut(client, &store).await;\n                remove_store(dir)?;\n                Err(e)\n",
       "                remove_store(dir)?;\n                drop(client);\n                Err(e)\n")],
     MTX_PROF + "a_failed_login_reports_a_store_it_could_not_delete"),
    ("D-7: a store file beside the profile directory",
     [(MTX, "    let f = o\n        .open(dir.join(\"lock\"))\n",
       "    let _ = std::fs::write(dir.with_extension(\"shared\"), b\"x\");\n    let f = o\n        .open(dir.join(\"lock\"))\n")],
     MTX_PROF + "two_profiles_two_stores_no_shared_file"),
]

if __name__ == "__main__":
    mutants_lib.main("rv", MUTANTS)
