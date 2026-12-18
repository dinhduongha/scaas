# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""One mutant, every reader (zether-pool L3 Task 26; S6 §6 "that list's reader in every signer that reads it"): runs
each reader command in turn (foreground, from the worktree root) and prints its output. Exit 0 when every reader
passed (the runner's baseline; on a mutant: survived). Exit 1 when every reader failed and each failing output holds
that reader's own text (when it names one), with the line "every reader red" (the runner: killed). Any other mix
(a reader green beside red ones, or red without its text): exit 3 without that line (the runner: killed elsewhere,
a survivor; on the baseline: refused), the readers named. A reader that passes having run no test
(scripts/mutant_guard.py ran_nothing) stops the run: exit 2.
Usage: python3 runs/2026-12-09-zether-pool-l3-all-red.py '<json [[name, command, text or null], ...]>'
UNAUDITED tooling."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import mutant_guard as G  # noqa: E402

readers = json.loads(sys.argv[1])
red, green = [], 0
for name, cmd, text in readers:
    print(f"[all-red] {name}: running", flush=True)
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    out = p.stdout + p.stderr
    print(out[-4000:], flush=True)
    if p.returncode == 0 and G.ran_nothing(out):
        print(f"[all-red] {name}: ran no test, nothing decided: {cmd}", flush=True)
        sys.exit(2)
    if p.returncode == 0:
        print(f"[all-red] {name}: GREEN", flush=True)
        green += 1
    elif text is not None and text not in out:
        print(f"[all-red] {name}: red without its text {text!r}", flush=True)
    else:
        print(f"[all-red] {name}: red", flush=True)
        red.append(name)
if len(red) == len(readers):
    print(f"[all-red] every reader red ({len(red)} of {len(readers)})")
    sys.exit(1)
if green == len(readers):
    print(f"[all-red] every reader green ({green})")
    sys.exit(0)
print(f"[all-red] {len(red)} of {len(readers)} readers red; not red: {[n for n, _, _ in readers if n not in red]}")
sys.exit(3)
