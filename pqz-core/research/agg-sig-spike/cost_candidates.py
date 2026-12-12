#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""On-chain cost of one Falcon-512 aggregate per candidate proof system at N = 64, 512, 1,024, 10,000 (research only).
Usage: python3 cost_candidates.py  -> results/cost-candidates.md and .csv

For each candidate and N it takes a verify time (measured here, or published) and the aggregate's bytes, and prices:
- time basis: the PQZ precompile rule, 375,000 gas per ms of verify time (cost.py's pqz_gas);
- op-count basis: instructions retired by the verify (valgrind callgrind; Aerie's x86-64-v3 build, one thread) at the
  Falcon precompile's own rate, 17,616 gas per 222,930 instructions (one Falcon-512 verify in portable C,
  results/opcount-orthus-portable-16.txt; an AVX2 build of the aggregate retires fewer instructions per operation than
  portable C, so this favours the aggregate); only where a count exists;
- calldata: the aggregate's bytes (proof + 40-byte salt per signature, or one salt in common-salt mode) at 16 gas per
  byte, EIP-7623 floor applied;
- against N single Falcon-512 precompile verifies with their signatures: 28,336 gas each (cost.py's SINGLE).
"Relaxed chain": the aggregate total is the transaction cap the chain would need and the verify time the per-op time.
"""

import csv
import json
import os

from cost import CAP, SALT, SINGLE, calldata, pqz_gas

X = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(X, "results")
NS = (64, 512, 1024, 10_000)
FALCON_IR = 222_930  # one Falcon-512 verify (verify_raw + HashToPoint), portable C, opcount-orthus-portable-16.txt
FALCON_GAS = SINGLE["fndsa512"][0] - 64  # 17,616: the precompile's measured base for one verify
SINGLE_PER_SIG = SINGLE["fndsa512"][0] + 16 * SINGLE["fndsa512"][1]  # 28,336


def load(name):
    p = os.path.join(R, name)
    return json.load(open(p)) if os.path.exists(p) else []


def rows():
    out = []

    def add(cand, source, n, t_s=None, proof_b=None, ir=None, note="", salts=None):
        out.append(
            dict(
                candidate=cand,
                source=source,
                n=n,
                t_s=t_s,
                proof_b=proof_b,
                ir=ir,
                note=note,
                salts=n if salts is None else salts,
            )
        )

    # LaZer / LaBRADOR path: timed runs here (AVX-512 code through SIMDe on AVX2), real Falcon statement.
    timed = {r["n"]: r for r in load("timed.json") if r.get("mode") == "real" and r["falcon"] == 512}
    for n in NS:
        r = timed.get(n)
        if r:
            note = "" if r["verify_ok"] else "honest proof rejected in this run (completeness, see note)"
            add(
                "LaBRADOR (LaZer)",
                "measured here, timed",
                n,
                r["t_verify_labrador_s"],
                round(r["proof_kib_estimate"] * 1024),
                note=note,
            )
        elif n == 1024:
            add(
                "LaBRADOR (LaZer)",
                "not reachable here",
                n,
                note="Dachshund refuses: more than DCH_MAXPARTS = 150 witness parts",
            )
        elif n == 10_000:
            add(
                "LaBRADOR (LaZer)",
                "not reachable here",
                n,
                note="witness-part limit; prover memory about 1.17 GB per 512 signatures, so about 23 GB",
            )
    add("LaBRADOR (Dachshund)", "published native AVX-512 (ethresear.ch 22282)", 10_000, 2.65, 74_070)

    # Orthus: functional here (AVX2 through SIMDe), and native on one AVX-512 core (Aerie paper, Table 6).
    orth = {}
    for f in ("orthus-func.json", "orthus-func-big.json", "orthus-func-10k.json", "orthus-func-1024.json"):
        for r in load(f):
            if r.get("mode") == "real" and r.get("exe", "orthus_agg") == "orthus_agg":
                orth[r["n"]] = r
    for n in NS:
        r = orth.get(n)
        if r:
            add(
                "Orthus",
                "measured here, functional",
                n,
                r["t_verify_s"] + r["t_verify_preprocess_s"],
                round(r["proof_kib_estimate"] * 1024),
                note=f"load {r['load_before'][0]}",
            )
    add(
        "Orthus",
        "published, Ryzen 9 9900X AVX-512, 1 core (Aerie Table 6)",
        10_000,
        0.772 + (10_000 - 8192) / 8192 * 0.277,
        round(112.7 * 1024),
        note="interpolated between 8K (772 ms) and 16K (1,049 ms)",
    )

    # Aerie: functional here (Rust, AVX2 kernels), and published (Aerie Table 2, Apple M4 Max, one thread).
    for f, src in (
        ("aerie-func-v3.json", "measured here, x86-64-v3 (AVX2) build, functional"),
        ("aerie-func-v3-be.json", "measured here, x86-64-v3 (AVX2) build, functional (break-even points)"),
        ("aerie-func-v3-scalar.json", "measured here, x86-64-v3 build, scalar kernels, functional"),
        ("aerie-func-x86-64.json", "measured here, x86-64 baseline build, functional"),
    ):
        for r in load(f):
            if r.get("returncode") == 0 and (int(r["records"]) in NS or "-be" in f):
                n = int(r["records"])
                add(
                    "Aerie",
                    src,
                    n,
                    float(r["verify_single_thread_ms"]) / 1000,
                    int(r["envelope_bytes"]) - SALT * n,
                    note=f"load {r['load_before'][0]}",
                )
    for r in load("aerie-opcount.json"):
        n = int(r["records"])
        add(
            "Aerie",
            "instruction count here, x86-64-v3 build, one thread (callgrind)",
            n,
            None,
            int(r["envelope_bytes"]) - SALT * n,
            ir=int(r["verify_ir"]),
        )
    # Common-salt mode (one 40-byte salt for the batch; needs a fixed-target signer, an extra assumption): the same
    # proof without the per-record salts. Verify time taken equal to the per-record run's [derived, not measured].
    for r in load("aerie-func-v3.json"):
        n = int(r["records"])
        if r.get("returncode") == 0 and n in NS:
            add(
                "Aerie common-salt",
                "derived from the x86-64-v3 run (salts removed from calldata)",
                n,
                float(r["verify_single_thread_ms"]) / 1000,
                int(r["envelope_bytes"]) - SALT * n,
                salts=1,
            )
    add("Aerie common-salt", "published, Apple M4 Max, 1 thread (Aerie Table 2)", 10_000, 0.0290, 65 * 1024, salts=1)
    add("Aerie", "published, Apple M4 Max, 1 thread (Aerie Table 2)", 1024, 0.0055, 62 * 1024)
    add(
        "Aerie", "published, Apple M4 Max, 1 thread (Aerie Table 2)", 10_000, 0.0290, 65 * 1024, note="padded to 16,384"
    )
    add(
        "Aerie",
        "published, Ryzen 9 9900X AVX-512, 1 core (Aerie Table 6)",
        10_000,
        0.0235,
        round(64.9 * 1024),
        note="padded to 16,384",
    )
    return out


def main():
    table = []
    for r in rows():
        n = r["n"]
        if r["proof_b"] is None:
            table.append(dict(r, verdict="-"))
            continue
        agg_b = r["proof_b"] + SALT * r["salts"]
        single = n * SINGLE_PER_SIG
        o = dict(r, agg_bytes=agg_b, single_total=single)
        for basis, gas in (
            ("time", pqz_gas(r["t_s"]) if r["t_s"] is not None else None),
            ("ops", round(r["ir"] * FALCON_GAS / FALCON_IR) if r["ir"] else None),
        ):
            if gas is None:
                continue
            total = gas + calldata(agg_b, gas)
            o[f"{basis}_verify_gas"] = gas
            o[f"{basis}_total"] = total
            o[f"{basis}_per_sig"] = round(total / n)
            o[f"{basis}_ratio"] = round(total / single, 3)
            o[f"{basis}_fits_2_24"] = total <= CAP
        table.append(o)
    keys = sorted({k for t in table for k in t})
    with open(os.path.join(R, "cost-candidates.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(table)

    def g(v):
        return f"{v:,}" if isinstance(v, int) else ("-" if v is None else str(v))

    lines = [
        "| candidate | source | N | verify ms | aggregate B | basis | verify gas | total gas (= cap needed) | per sig "
        "| ratio to N singles | fits 2^24 | note |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for o in table:
        bases = [b for b in ("time", "ops") if f"{b}_total" in o] or [None]
        for b in bases:
            t = "-" if o["t_s"] is None else f"{o['t_s'] * 1000:,.1f}"
            if b is None:
                lines.append(
                    f"| {o['candidate']} | {o['source']} | {o['n']:,} | {t} | - | - | - | - | - | - | - | {o['note']} |"
                )
                continue
            lines.append(
                f"| {o['candidate']} | {o['source']} | {o['n']:,} | {t} | {g(o['agg_bytes'])} | {b} "
                f"| {g(o[b + '_verify_gas'])} | {g(o[b + '_total'])} | {g(o[b + '_per_sig'])} | {o[b + '_ratio']} "
                f"| {'yes' if o[b + '_fits_2_24'] else 'no'} | {o['note']} |"
            )
    lines.append(
        f"\nN single Falcon-512 precompile verifies: {SINGLE_PER_SIG:,} gas each with the signature's "
        f"calldata; at most {CAP // SINGLE_PER_SIG} fit one 2^24 transaction."
    )
    open(os.path.join(R, "cost-candidates.md"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
