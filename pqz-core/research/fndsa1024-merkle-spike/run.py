#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Run the spike binary once per case, each in its own process, and keep the JSON lines (research only).

Usage: python3 run.py <label> agg|keys|big|common   (build first: scripts/capped cargo build --release --offline)
Writes results/<label>-<mode>.json: one row per case, the load average before and after each.
Times under load are indicative only; read them as ratios inside one run.
"""

import json
import os
import subprocess
import sys

X = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(X, "target", "release", "fndsa1024-merkle-spike")
CASES = {
    # degree 512 and 1024 interleaved, so a load change hits both
    "agg": [["agg", d, n] for n in (8, 64, 256, 1024) for d in ("9", "10")],
    "keys": [
        ["keys", "8", "8", "1"],
        ["keys", "64", "64", "1"],
        ["keys", "256", "256", "1"],
        ["keys", "1024", "1024", "1"],
        ["keys", "1000", "8", "125"],
    ],
    # the addendum (owner 2026-12-23): way (d) past k = 10, degree 1024 only
    # the addendum, item 4: the pinned common-salt mode beside per-record, degree 1024
    "common": [["aggc", "10", n] for n in ("8", "1024")],
    "big": [["agg", "10", "2048"], ["keys", "2048", "2048", "1"], ["agg", "10", "4096"], ["keys", "4096", "4096", "1"]],
}


def load():
    return os.getloadavg()[0]


def main():
    label, mode = sys.argv[1], sys.argv[2]
    rows = []
    out = os.path.join(X, "results", f"{label}-{mode}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    for case in CASES[mode]:
        case = [str(c) for c in case]
        before = load()
        print(f"[run] start {' '.join(case)} load {before:.1f}", flush=True)
        p = subprocess.run([BIN, *case], capture_output=True, text=True)
        if p.returncode != 0:
            print(f"[run] FAIL {' '.join(case)} rc {p.returncode}: {p.stderr[-400:]}", flush=True)
            rows.append({"case": case, "rc": p.returncode, "stderr_tail": p.stderr[-400:]})
            continue
        row = json.loads(p.stdout.strip().splitlines()[-1])
        row["load_before"], row["load_after"] = round(before, 1), round(load(), 1)
        rows.append(row)
        print(f"[run] ok {' '.join(case)} load {row['load_after']}", flush=True)
        json.dump(rows, open(out, "w"), indent=1)
    json.dump(rows, open(out, "w"), indent=1)


if __name__ == "__main__":
    main()
