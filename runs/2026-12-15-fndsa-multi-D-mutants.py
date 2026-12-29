# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Owner decision 2026-12-16 "D": Task 20's plugin mutants (runs/2026-12-14-fndsa-multi-mutants.py, task t20) on the
one-shot path and in a session, for the wall time and the outcomes side by side; the session adds a no-op control (a
comment in the edited file: it must rebuild and survive) beside the known kill (the plugin's cap left at 512).
  python3 -I runs/2026-12-15-fndsa-multi-D-mutants.py run                                   task t20-plugin-old
  scripts/capped pqz-core/nethermind/test-session.sh run python3 -I runs/2026-12-15-fndsa-multi-D-mutants.py run
                                                                                             task t20-plugin-session"""

import importlib.util
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

spec = importlib.util.spec_from_file_location("fndsa_multi_mutants", Path(__file__).with_name("2026-12-14-fndsa-multi-mutants.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)  # its plugin_test() reads PQZ_TEST_SESSION at import

SESSION = bool(os.environ.get("PQZ_TEST_SESSION"))
MUTANTS = [m for m in runner.TASKS["t20"] if "pqz-core/nethermind/" in m[2] and ("run-tests.sh" in m[2] or "test-session.sh" in m[2])]
if SESSION:
    MUTANTS.append(
        (
            "control: a no-op edit (a comment in Hi) rebuilds and survives",
            [(runner.MULTI_CS, "    public static long Hi(int count) => ", "    public static long Hi(int count) /* no-op */ => ")],
            runner.plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
        )
    )

if __name__ == "__main__":
    main("t20-plugin-session" if SESSION else "t20-plugin-old", MUTANTS, prefix="2026-12-15-fndsa-multi-D")
