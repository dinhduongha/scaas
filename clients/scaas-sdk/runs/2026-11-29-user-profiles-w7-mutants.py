# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W7 mutants: the bindings of the profile API (plan W7), killed through the Python binding's smoke
test over the reference library (`bindings/lib.sh uniffi` rebuilds it with the mutant):
python3 clients/scaas-sdk/runs/2026-11-29-user-profiles-w7-mutants.py check | run [name]

The binding objects carry no logic of their own (`calls!` in src/profile_binding.rs: each call is the SDK's), so the plan's two
rows sit at the calls they bind: the open's unlock (no adapter exists: `ProfileUnlock` derives UniFFI's enum where the SDK
declares it) and the lock's close of the profile's `Sdk`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-29-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

UP = "clients/scaas-sdk/src/user_profile/mod.rs"
PY = "cd clients/scaas-sdk/bindings/python && bash ../lib.sh uniffi && python3 -I test_smoke.py Smoke.test_user_profiles"
MUTANTS = [
    ("ProfileUnlock::Platform opened as no unlock (the bound open)",
     [(UP, "            Some(ProfileUnlock::Platform) => {\n",
       "            Some(ProfileUnlock::Platform) if false => {\n")],
     PY, "test_user_profiles"),
    ("the bound lock not closing the Sdk",
     [(UP, "        if let Some(s) = held.as_ref() {\n            out = s.close().await;\n        }\n",
       "        let _ = held.as_ref();\n")],
     PY, "test_user_profiles"),
]

if __name__ == "__main__":
    mutants_lib.main("w7", MUTANTS)
