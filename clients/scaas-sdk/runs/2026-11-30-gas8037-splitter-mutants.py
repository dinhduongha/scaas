#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T3 (ARCH-POS-33): the SDK's commit splitter by the session's tree size is caught by a test. One mutant per
run, `cargo test --lib pqchat_tree::` (feature pqchat-records); every file restored byte for byte after it
(scripts/mutant_guard.py, ARCH-POS-23); a mutant that passes or does not compile is a finding (exit 1).
  python3 -I clients/scaas-sdk/runs/2026-11-30-gas8037-splitter-mutants.py [first last]   (from the worktree root)
  python3 -I clients/scaas-sdk/runs/2026-11-30-gas8037-splitter-mutants.py check"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard

T = "clients/scaas-sdk/src/pqchat_tree.rs"
CMD = (
    [os.path.abspath("scripts/capped"), "cargo", "test", "--locked", "--offline", "-j2"]
    + ["--features", "pqchat-records", "--lib", "pqchat_tree::"],
    "clients/scaas-sdk",
)
ENV = dict(os.environ, CARGO_INCREMENTAL="0")
M = [
    ("no cap in the loop", [(T, "    for n in 1..=s.adds.min(cap) {", "    for n in 1..=s.adds {")]),
    ("1,024 read as 512", [(T, "changes_max(leaves) as u64)", "changes_max(512) as u64)")]),
    ("the Removes not counted", [(T, "as u64).saturating_sub(s.removes());", "as u64);")]),
    ("no ML-DSA-87 cap at 512", [(T, "        cap.min(MLDSA87_ADDS_512)\n", "        cap\n")]),
    ("no refusal without room", [(T, "    if s.adds > 0 && cap == 0 {", "    if false && cap == 0 {")]),
]

guard.takes(("check",), span=len(M))
if sys.argv[1:] == ["check"]:
    for name, reps in M:
        for f, a, _ in reps:
            with open(f, encoding="utf-8") as h:
                assert h.read().count(a) == 1, (name, a)
    print(f"{len(M)} mutants, every replacement found once")
    raise SystemExit(0)
bad = 0
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (1, len(M))
guard.refuse_dirty([f for _, reps in M[lo - 1 : hi] for f, _, _ in reps], ".")
for n, (name, reps) in enumerate(M[lo - 1 : hi], lo):
    lim = guard.limit(CMD[0], cwd=CMD[1], env=ENV)
    files = sorted({f for f, _, _ in reps})
    saved = {}
    for f in files:
        with open(f, "rb") as h:
            saved[f] = h.read()
    new = {f: saved[f].decode("utf-8") for f in files}
    for f, a, b in reps:
        assert new[f].count(a) == 1, (name, a)
        new[f] = new[f].replace(a, b)
    try:
        for f, s in new.items():
            with open(f, "w", encoding="utf-8") as h:
                h.write(s)
        r = guard.run(CMD[0], lim, capture_output=True, text=True, cwd=CMD[1], env=ENV)
    finally:
        guard.restore(saved)
    out = r.stdout + r.stderr
    loaded = "error[" not in out and "could not compile" not in out
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.MULTILINE)))
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    print(
        f"{verdict} | M{n} {name} | pqchat_tree.rs | rc={r.returncode} | {len(failed)} failed: {', '.join(failed)}",
        flush=True,
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
