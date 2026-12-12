#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Instructions retired by Aerie's verifier (valgrind callgrind; independent of load), research only.
Runs the x86-64-v3 bench binary that aerie_run.py --cpu x86-64-v3 builds, one rayon thread, per N, and reads the
inclusive count of verify_aggregate_impl (called 4 times per batch by the benchmark: pool, one thread, and the
two heap-metered passes). Run through scripts/capped, in the foreground:
  scripts/capped python3 pqz-core/research/agg-sig-spike/aerie_opcount.py N [N ...]
Writes results/aerie-opcount.json; the callgrind files stay in the git-ignored out/cg/.
"""

import glob
import json
import os
import re
import subprocess
import sys

X = os.path.dirname(os.path.abspath(__file__))
A = os.path.join(X, "deps", "aerie")
OUT = os.path.join(X, "out", "cg")


def main():
    exe = glob.glob(os.path.join(A, "target-x86-64-v3", "release", "build", "aerie-bench", "*", "out", "falcon-*"))
    exe = [e for e in exe if os.access(e, os.X_OK) and not e.endswith(".d")][0]
    os.makedirs(OUT, exist_ok=True)
    env = dict(os.environ, RAYON_NUM_THREADS="1", AERIE_HONEST_FIXTURE_DIR=os.path.join(A, "target", "honest-fixtures"))
    path = os.path.join(X, "results", "aerie-opcount.json")
    rows = json.load(open(path)) if os.path.exists(path) else []
    for n in sys.argv[1:]:
        print(f"[aerie-opcount] N={n} start", flush=True)
        cg = os.path.join(OUT, f"aerie-{n}.cg")
        p = subprocess.run(
            ["valgrind", "--tool=callgrind", f"--callgrind-out-file={cg}", exe, n],
            env=env,
            capture_output=True,
            text=True,
        )
        ann = subprocess.run(
            ["callgrind_annotate", "--inclusive=yes", "--tree=caller", cg], capture_output=True, text=True
        ).stdout
        tot = re.search(r"^\s*([\d,]+) \(\s*[\d.]+%\)\s+\*\s+\S*verify_aggregate_impl", ann, re.M)
        calls = re.findall(r"<\s+\S*verify_aggregate_impl\S* \((\d+)x\)", ann)
        head = next(ln.split("\t") for ln in p.stdout.splitlines() if ln.startswith("records\t"))
        data = [ln.split("\t") for ln in p.stdout.splitlines() if ln and ln[0].isdigit()][-1]
        r = dict(zip(head, data))
        ncalls = 4
        row = dict(
            records=int(n),
            envelope_bytes=int(r["envelope_bytes"]),
            verify_calls=ncalls,
            verify_ir_all_calls=int(tot.group(1).replace(",", "")) if tot else None,
            callees_seen=calls,
            returncode=p.returncode,
        )
        row["verify_ir"] = row["verify_ir_all_calls"] // ncalls if row["verify_ir_all_calls"] else None
        rows = [x for x in rows if x["records"] != int(n)] + [row]
        print(f"[aerie-opcount] N={n} verify {row['verify_ir']:,} instructions per call", flush=True)
        with open(path, "w") as f:
            json.dump(sorted(rows, key=lambda x: x["records"]), f, indent=1)
            f.write("\n")


if __name__ == "__main__":
    main()
