#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""On-chain cost model of one LaBRADOR aggregate of N Falcon signatures against N single verifies (research only).
Usage: python3 cost.py results/<label>.json [more.json ...]  -> results/cost.csv and a Markdown table on stdout.

Rules applied (sources in README.md):
- verify gas under the PQZ precompile pricing rule: gas = 1000*ceil(6000*t_ms/t_ecMul/1000), t_ecMul = 0.016 ms;
- calldata: EIP-2028 16 gas per non-zero byte (every byte counted non-zero: an upper bound for proofs, salts and
  signatures); EIP-7623 floor 10 gas per token, 4 tokens per non-zero byte = 40 gas per byte, charged only when it
  exceeds 16 per byte plus execution;
- per-signature path: the Falcon precompile (FP-2) at a 32-byte message, its base taken from the measured but not
  installed calibration bases (17,616 / 38,616 gas), + 64 per message word; ML-DSA-44 / -65 at the genesis prices
  59,000 / 100,000 + 6 per word;
- the keys (SSTORE2 reads) and the 32-byte op digests cost the same on both paths and are left out;
- EIP-7825: one transaction at most 2^24 gas.
"""

import csv
import json
import math
import os
import sys

X = os.path.dirname(os.path.abspath(__file__))
T_ECMUL_MS = 0.016
CAP = 2**24
SALT = 40
SINGLE = {  # kind: (verify gas at a 32-byte message, signature bytes in calldata)
    "fndsa512": (17_616 + 64, 666),
    "fndsa1024": (38_616 + 64, 1_280),
    "mldsa44": (59_000 + 6, 2_420),
    "mldsa65": (100_000 + 6, 3_309),
}


def pqz_gas(t_s):
    return 1000 * math.ceil(6000 * (t_s * 1000) / T_ECMUL_MS / 1000)


def calldata(nbytes, exec_gas):
    std = 16 * nbytes + exec_gas
    floor = 40 * nbytes
    return max(std, floor) - exec_gas  # the part the bytes add, under EIP-7623


def rows_from(paths):
    rows = []
    for path, r in ((path, r) for path in paths for r in json.load(open(path))):
        if r.get("t_verify_s") and r.get("proof_kib_estimate") and r.get("mode") == "real":
            rows.append(
                dict(
                    source=("Orthus " if r.get("impl") == "orthus" else "")
                    + f"measured {os.path.basename(path)[:-5]}, "
                    + ("portable C" if "portable" in r.get("exe", "") else "AVX2 (SIMDe)")
                    + ("" if r["verify_ok"] else ", verify FAILED"),
                    falcon=r["falcon"],
                    n=r["n"],
                    # LaZer rows: LaBRADOR's part; Orthus rows: the verifier's own commitment to the public
                    # preprocessed vectors (keys, targets) plus ort_pack_verify
                    t_verify_s=r.get("t_verify_labrador_s") or r["t_verify_s"] + r.get("t_verify_preprocess_s", 0),
                    proof_b=round(r["proof_kib_estimate"] * 1024),
                    verify_ok=r["verify_ok"],
                    load=r.get("load_before", [None])[0],
                )
            )
    # Published native AVX-512 figure (ethresear.ch 22282, Falcon-512, 10,000 signatures, single thread, i5-11400H):
    rows.append(
        dict(
            source="published, native AVX-512 (ethresear.ch 22282)",
            falcon=512,
            n=10_000,
            t_verify_s=2.65,
            proof_b=74_070,
            verify_ok=True,
            load=None,
        )
    )
    # Not measured: Orthus at its claimed 9x over LaBRADOR (ePrint 2026/398 abstract, stated for 2^17 signatures,
    # [unverified] at 10,000), applied to the published native figure.
    rows.append(
        dict(
            source="hypothetical: published native / 9 (Orthus claim at 2^17, unverified at 10,000)",
            falcon=512,
            n=10_000,
            t_verify_s=2.65 / 9,
            proof_b=round(112.65 * 1024),
            verify_ok=True,
            load=None,
        )
    )
    return rows


def main():
    out = []
    for r in rows_from(sys.argv[1:]):
        n, kind = r["n"], f"fndsa{r['falcon']}"
        vgas = pqz_gas(r["t_verify_s"])
        agg_bytes = r["proof_b"] + SALT * n
        cd16, cd_floor = 16 * agg_bytes, 40 * agg_bytes
        agg_total = vgas + calldata(agg_bytes, vgas)
        single_gas, sig_b = SINGLE[kind]
        single_total = n * (single_gas + 16 * sig_b)
        # verify time at which the aggregate would cost what N single verifies cost
        t_even_ms = max(0.0, (single_total - 16 * agg_bytes) / (6000 / T_ECMUL_MS))
        out.append(
            dict(
                source=r["source"],
                load=r["load"],
                falcon=r["falcon"],
                n=n,
                verify_ok=r["verify_ok"],
                t_verify_ms=round(r["t_verify_s"] * 1000),
                verify_gas=vgas,
                proof_bytes=r["proof_b"],
                salt_bytes=SALT * n,
                calldata_gas_2028=cd16,
                calldata_gas_7623_floor=cd_floor,
                agg_total_gas=agg_total,
                agg_gas_per_sig=round(agg_total / n),
                fits_eip7825=agg_total <= CAP,
                single_total_gas=single_total,
                single_gas_per_sig=single_gas + 16 * sig_b,
                mldsa44_per_sig=SINGLE["mldsa44"][0] + 16 * SINGLE["mldsa44"][1],
                mldsa65_per_sig=SINGLE["mldsa65"][0] + 16 * SINGLE["mldsa65"][1],
                ratio_agg_over_single=round(agg_total / single_total, 1),
                break_even_verify_ms=round(t_even_ms, 2),
                speedup_needed=round(r["t_verify_s"] * 1000 / t_even_ms, 1) if t_even_ms else None,
            )
        )
    with open(os.path.join(X, "results", "cost.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    print(
        "| Falcon | N | source | load | verify ms | verify gas (PQZ rule) | proof + salts B | calldata gas 16/B (floor 40/B) "
        "| aggregate total | per sig | N single verifies (per sig) | ratio | fits 2^24 | verify ms for break-even |"
    )
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for o in out:
        print(
            f"| {o['falcon']} | {o['n']:,} | {o['source']} | {o['load'] if o['load'] is not None else '-'} | "
            f"{o['t_verify_ms']:,} | {o['verify_gas']:,} | "
            f"{o['proof_bytes'] + o['salt_bytes']:,} | {o['calldata_gas_2028']:,} ({o['calldata_gas_7623_floor']:,}) | "
            f"{o['agg_total_gas']:,} | {o['agg_gas_per_sig']:,} | {o['single_total_gas']:,} "
            f"({o['single_gas_per_sig']:,}) | {o['ratio_agg_over_single']} | {'yes' if o['fits_eip7825'] else 'no'} | "
            f"{o['break_even_verify_ms']} |"
        )
    # Calldata-only break-even (if verifying the aggregate were free): proof bytes / bytes saved per signature
    for kind in ("fndsa512", "fndsa1024"):
        g, sig_b = SINGLE[kind]
        for p in (74_070, 109_000):
            print(f"calldata-only break-even {kind}, proof {p:,} B: N >= {math.ceil(p / (sig_b - SALT)):,}")
        print(f"{kind}: at most {CAP // (g + 16 * sig_b):,} single verifies fit one 2^24 transaction")


if __name__ == "__main__":
    main()
