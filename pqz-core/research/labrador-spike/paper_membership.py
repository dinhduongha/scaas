# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Arm A baseline (research only, UNAUDITED): the toolkit paper's own Merkle membership proof (ePrint 2026/1289, Table 3;
# LaZer b958e24 python/succinct_zkp/benchmark_membership_proof.py) at a chosen tree height, one path, zk on or off.
# Runs upstream's benchmark function unchanged: its file is read up to its own driver loop and executed, nothing copied.
# Usage (through scripts/capped): python3 paper_membership.py <height> <zk 0|1> <reps>
# Prints one JSON line per rep: prove_s, verify_s (wall, perf_counter, as upstream measures them).
import json, os, sys, time

X = os.path.dirname(os.path.abspath(__file__))
Z = os.path.join(X, "lazer", "python", "succinct_zkp")
sys.path[:0] = [Z, os.path.dirname(Z)]
os.chdir(Z)
src = open("benchmark_membership_proof.py").read()
src = src[: src.index("\nheight_tree = 64")]
g = {"__name__": "paper_membership"}
exec(compile(src, "benchmark_membership_proof.py", "exec"), g)

height, zk, reps = int(sys.argv[1]), sys.argv[2] == "1", int(sys.argv[3])
import random

random.seed(0)
for i in range(reps):
    t_trace, t_prove, t_verify = g["benchmark_membership_proof"](height, 1, zk)
    print(
        json.dumps(
            {
                "height": height,
                "zk": zk,
                "rep": i,
                "prove_s": round(t_prove, 4),
                "verify_s": round(t_verify, 4),
                "load1": os.getloadavg()[0],
            }
        ),
        flush=True,
    )
