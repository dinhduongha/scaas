# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W5 mutants: the chain-profile rename's gate (spec §15, scripts/chain_profile_rename_check.py)
against its self-test: the exemptions, the scanned paths, the sections and the line-break rule each matter:
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w5-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

G = "scripts/chain_profile_rename_check.py"
T = "scripts/capped python3 -I scripts/test_chain_profile_rename_check.py"
MUTANTS = [
    ("the exemption list ignored",
     [(G, "    return any(p and fnmatch.fnmatch(path, g) and re.search(p, line) for g, p in EXEMPT)", "    return False")], T),
    ("one covered path left out of the scan", [(G, '    "clients/scaas-cli/",\n', "")], T),
    ("a path exempt as a whole scanned", [(G, "    return any(not p and fnmatch.fnmatch(path, g) for g, p in EXEMPT)",
                                           "    return False")], T),
    ("the user-profile sections scanned", [(G, "        if level is not None:\n            out.add(i)", "        pass")], T),
    ("a file of an old name passes", [(G, '            res.append(f"{path}:0: file name")', "            pass")], T),
]

if __name__ == "__main__":
    mutants_lib.main("w5", MUTANTS)
