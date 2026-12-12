#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Run Aerie's own Falcon benchmark (deps/aerie, github.com/a16z/aerie at the commit build.sh pins) at a list of batch
sizes and record its rows (research only). Run through scripts/capped, in the foreground:
  scripts/capped python3 pqz-core/research/agg-sig-spike/aerie_run.py <label> [--backend auto|scalar|avx2]
      [--degree 512|1024] [--threads T] [--cpu x86-64-v3] N [N ...]
Writes results/aerie-<label>.json and .csv: the benchmark's own TSV columns (prove_ms, verify_single_thread_ms,
verify_parallel_ms, envelope_bytes, ...) plus load before/after, backend, threads and the largest RSS of the run's processes (/usr/bin/time).
The benchmark generates FN-DSA (fn-dsa 0.3.0) signatures, verifies each natively, proves, and verifies the proof on
one thread and on the pool; it stops with an error if a proof does not verify.
"""

import argparse
import csv
import json
import os
import subprocess
import time

X = os.path.dirname(os.path.abspath(__file__))
A = os.path.join(X, "deps", "aerie")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--backend", default="auto")
    ap.add_argument("--degree", default="512")
    ap.add_argument("--threads", type=int, default=0, help="rayon threads; 0 = rayon's default")
    ap.add_argument("--cpu", default="", help="rustc target-cpu (e.g. x86-64-v3, Aerie's CI bench); own target dir")
    ap.add_argument("n", nargs="+")
    a = ap.parse_args()
    env = dict(os.environ, AERIE_SIMD_BACKEND=a.backend, RUSTUP_TOOLCHAIN=os.environ.get("RUSTUP_TOOLCHAIN", "1.100.1"))
    if a.cpu:
        env["RUSTFLAGS"] = f"-C target-cpu={a.cpu}"
        env["CARGO_TARGET_DIR"] = os.path.join(A, f"target-{a.cpu}")
    if a.threads:
        env["RAYON_NUM_THREADS"] = str(a.threads)
    rows = []
    for n in a.n:
        load0 = os.getloadavg()
        print(
            f"[aerie-run] {a.label}: falcon-{a.degree} N={n} backend={a.backend} start (load {load0[0]:.2f})",
            flush=True,
        )
        cmd = [
            "/usr/bin/time",
            "-f",
            "MAXRSS_KIB %M",
            "cargo",
            "bench",
            "--manifest-path",
            os.path.join(A, "Cargo.toml"),
            "--locked",
            "-q",
            "-p",
            "aerie-bench",
        ]
        cmd += ["--features", "falcon-bench,aerie-simd/backend-override", "--bench", "falcon", "--", n]
        cmd += [] if a.degree == "512" else ["--degree=1024"]
        t0 = time.time()
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        out = p.stdout + p.stderr
        with open(os.path.join(X, f"out-aerie-{a.label}-{a.degree}-{n}.log"), "w") as f:
            f.write(out)
        lines = p.stdout.splitlines()
        head = next((ln.split("\t") for ln in lines if ln.startswith("records\t")), None)
        meta = dict(ln[2:].split("\t", 1) for ln in lines if ln.startswith("# ") and "\t" in ln)
        data = [ln.split("\t") for ln in lines if head and ln and ln[0].isdigit()]
        row = dict(zip(head, data[-1])) if head and data else {"records": n, "error": p.returncode}
        row.update(
            label=a.label,
            degree=int(a.degree),
            backend=a.backend,
            target_cpu=a.cpu or "x86-64 (rustc default)",
            simd_backend=meta.get("simd_backend"),
            keccak_backend=meta.get("keccak_backend"),
            rayon_threads=meta.get("rayon_threads"),
            returncode=p.returncode,
            max_rss_mib=next(
                (round(int(ln.split()[1]) / 1024, 1) for ln in out.splitlines() if ln.startswith("MAXRSS_KIB")), None
            ),
            load_before=[round(x, 2) for x in load0],
            load_after=[round(x, 2) for x in os.getloadavg()],
            wall_s=round(time.time() - t0, 1),
        )
        rows.append(row)
        ok = "ok" if p.returncode == 0 and "verify_single_thread_ms" in row else "FAIL"
        print(
            f"[aerie-run] {a.label}: N={n} {ok} prove {row.get('prove_ms')} ms verify(1 thread) "
            f"{row.get('verify_single_thread_ms')} ms wire {row.get('envelope_bytes')} B",
            flush=True,
        )
    with open(os.path.join(X, "results", f"aerie-{a.label}.json"), "w") as f:
        json.dump(rows, f, indent=1)
        f.write("\n")
    keys = sorted({k for r in rows for k in r})
    with open(os.path.join(X, "results", f"aerie-{a.label}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
