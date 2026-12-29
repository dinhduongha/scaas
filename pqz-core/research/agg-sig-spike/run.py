#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Run agg_bench.py (or orthus_agg for mode orthus-real / orthus-fixed, orthus_agg_portable for orthusp-real / orthusp-fixed;
mode real-portable / demo-portable loads LaBRADOR from portable-lib/; an N written 512@3 runs seed 3) over a list of (mode, falcon, N), one process each, in the foreground; write
results/<label>.json (one row per run) and results/<label>.csv. Run it through scripts/capped (3 GB for the
whole scope), e.g.:  scripts/capped python3 pqz-core/research/agg-sig-spike/run.py timed real:512:1,8,64,512
A row records the load average before and after, LaBRADOR's own proof-size estimate and the bench's RESULT line.
"""

import csv
import json
import os
import re
import subprocess
import sys
import time

X = os.path.dirname(os.path.abspath(__file__))


def main():
    label, specs = sys.argv[1], sys.argv[2:]
    rows = []
    for spec in specs:
        mode, falcon, ns = spec.split(":")
        for n in ns.split(","):
            load0 = os.getloadavg()
            t0 = time.time()
            print(f"[agg-run] {label}: {mode} falcon-{falcon} N={n} start (load {load0[0]:.2f})", flush=True)
            n, _, seed = n.partition("@")  # "512@3": N = 512, seed 3
            env = dict(os.environ)
            if mode.endswith("-portable"):  # real-portable / demo-portable: LaBRADOR from portable-lib/
                env["LD_LIBRARY_PATH"] = os.path.join(X, "portable-lib")
            cmd = [sys.executable, os.path.join(X, "agg_bench.py"), "--mode", mode.removesuffix("-portable")]
            cmd += ["--falcon", falcon, "--n", n] + (["--seed", seed] if seed else [])
            if mode.startswith("orthus"):  # orthus-real / orthus-fixed: the C driver, Falcon-512 only
                exe = "orthus_agg_portable" if mode.startswith("orthusp-") else "orthus_agg"  # orthusp-: portable build
                cmd = [os.path.join(X, exe), n, mode.split("-", 1)[1]]
            p = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
            )
            out = p.stdout + p.stderr
            with open(os.path.join(X, f"out-{label}-{mode}-{falcon}-{n}{'@' + seed if seed else ''}.log"), "w") as f:
                f.write(out)
            m = re.search(r"^RESULT (.*)$", out, re.M)
            kb = re.search(r"Estimated proof size: ([0-9.]+)KB", out)
            row = (
                json.loads(m.group(1))
                if m
                else {"mode": mode, "falcon": int(falcon), "n": int(n), "error": p.returncode}
            )
            if kb or "proof_kib_estimate" not in row:
                row["proof_kib_estimate"] = float(kb.group(1)) if kb else None
            row["errors"] = sorted(set(re.findall(r"^ERROR in (\w+\(\)[^\n]*)$", out, re.M)))
            row["lib"] = "portable" if mode.endswith("-portable") else "avx2-simde"
            row["exe"] = os.path.basename(cmd[1] if cmd[0] == sys.executable else cmd[0])
            row["load_before"] = [round(x, 2) for x in load0]
            row["load_after"] = [round(x, 2) for x in os.getloadavg()]
            row["wall_s"] = round(time.time() - t0, 1)
            rows.append(row)
            state = "ok" if m and row.get("verify_ok") else f"FAIL rc={p.returncode}"
            print(
                f"[agg-run] {label}: N={n} {state} prove {row.get('t_prove_s', 0):.2f} s verify "
                f"{row.get('t_verify_s', 0):.2f} s proof {row['proof_kib_estimate']} KiB rss "
                f"{row.get('max_rss_mib', 0):.0f} MiB",
                flush=True,
            )
    os.makedirs(os.path.join(X, "results"), exist_ok=True)
    with open(os.path.join(X, "results", f"{label}.json"), "w") as f:
        json.dump(rows, f, indent=1)
        f.write("\n")
    keys = sorted({k for r in rows for k in r})
    with open(os.path.join(X, "results", f"{label}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
