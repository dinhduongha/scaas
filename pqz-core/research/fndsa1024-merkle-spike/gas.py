#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Gas model of one `fndsa1024-multi` use, four ways to bring the keys (research only, nothing decided).

Usage: python3 gas.py [results/<label>-agg.json results/<label>-keys.json]  -> gas.json and Markdown on stdout.
Without the two files the placeholders below are used (they were the first table's).

Ways: (a) each key an SSTORE2 blob (CTR-UA-0077 as built for fndsa512-multi); (b) a Merkle root in state, keys and
a multiproof in calldata, checked in the EVM; (c) the same, checked in the precompile; (d) an Akita commitment
C_keys to the whole key table in state, opened inside the aggregate, no key in the input.

Every figure is an estimate from the schedule below, except those the repo measured (Task 21 / Task 23 of the
fndsa512-multi build, read from the spec and pq-zero-knowledge.md, not re-run here) and the spike's own sizes.
Prices: Amsterdam as spec §7 has them; charged = max(standard, EIP-7976 floor 15,000 + 64/B) as the repo's
`ragequitfit.py` `floor_of`; the EIP-7623 floor (21,000 + 40/B) is kept in gas.json.
"""

import json
import math
import os
import sys

X = os.path.dirname(os.path.abspath(__file__))
CAP = 2**24
PK = 1_793  # fndsa1024 key, 0x0A || h
SIG = 1_280  # padded signature
SALT = 40
# fndsa512-multi rows, calibrated (Task 23, pq-zero-knowledge.md CTR-PQZ-0053), k = 3..10; 375,000 gas per ms.
ROW512 = {3: 3_060_000, 4: 3_148_000, 5: 3_384_000, 6: 3_499_000, 7: 3_651_000, 8: 4_434_000, 9: 5_312_000,
          10: 6_344_000}
COPY_FUDGE = 3_542_775 / 3_460_608  # Task 21: the key copy measured against its estimate (512-degree)
BASE_CALL = 50_000  # spec §7's guess: the transaction's base and the call
COLD_ACCT, EXT_READ, SLOAD_COLD, LOOP = 3_000, 100, 2_100, 150
STATE_BYTE, NEW_SLOT = 1_530, 97_920
# The single verify: the SCaaS chains' FNDSA1024 precompile (0x...5caa0016), fndsa1024Gas 21,904 + 64 a message
# word, installed from the owner's calibration of 2026-12-13 (CTR-PQZ-0011, CTR-UA-0040's Change of 2026-12-08); a
# chain without it runs the Solidity verifier, measured 4,728,382 (CTR-UA-0040).
SINGLE_PRECOMPILE = 21_904 + 64
SINGLE_SOLIDITY = 4_728_382
HDR = 1 + 2 + 32  # op, count, message
CKEYS = 128  # the compressed Akita commitment payload (measured by the spike: `c_keys_bytes`)
NS = [8, 16, 64, 128, 256, 512, 1024]


def words(n):
    return (n + 31) // 32


def mem(nbytes):
    w = words(nbytes)
    return 3 * w + w * w // 512


def k_of(n):
    return max(3, math.ceil(math.log2(n)))


class Model:
    """The measured or placeholder inputs."""

    def __init__(self, agg=None, keys=None):
        self.source = "placeholders"
        self.ratio = {k: 1.5 for k in range(3, 11)}  # verify time, degree 1024 / degree 512
        self.proof = lambda n: 68_638 + SALT * n  # the degree-1024 frame, salts inside
        self.d_extra = lambda g: 20 * 2 * 16 + 32 + 4_096  # stage 4 + a fifth group
        self.d_verify_frac = lambda n: 0.0  # extra verify work of (d), as a fraction of (a)'s
        self.commit_ms_per_512row = None  # COMMIT_KEYS time over the 512-degree verify at 1,024
        if agg and keys:
            self.source = "measured (spike run): " + os.path.basename(agg) + ", " + os.path.basename(keys)
            a = [r for r in json.load(open(agg)) if "proof_bytes" in r]
            ks = [r for r in json.load(open(keys)) if "opening_bytes" in r]
            t = {(r["logn"], r["n"]): r for r in a}
            meas = sorted(n for (lg, n) in t if lg == 10 and (9, n) in t)
            near = lambda n: min(meas, key=lambda m: abs(math.log2(m) - math.log2(n)))
            self.ratio = {k: t[(10, near(2**k))]["verify_ms_min5"] / t[(9, near(2**k))]["verify_ms_min5"]
                          for k in range(3, 11)}
            # proof bytes: measured points, linear in N between them (salts are 40 B a record)
            pts = sorted((n, t[(10, n)]["proof_bytes"]) for n in meas)
            self.proof = lambda n: _interp(pts, n)
            kk = {r["g"]: r for r in ks if r["n"] == r["g"]}
            self.d_extra = lambda g: _gpick(kk, g, lambda r: r["stage4_bytes"] + r["opening_bytes"])
            self.d_verify_frac = lambda n: _gpick(kk, n, lambda r: r["verify_ms_min5"]) / t[(10, near(n))]["verify_ms_min5"]
            big = max(kk)
            self.commit_ms_per_512row = kk[big]["commit_ms"] / t[(9, near(1024))]["verify_ms_min5"]
            self.commit_g = big
            self.raw = {"ratio": self.ratio, "proof_points": pts, "keys": {g: {k: kk[g][k] for k in (
                "stage4_bytes", "opening_bytes", "commit_ms", "verify_ms_min5")} for g in kk}}


def _interp(pts, n):
    if n <= pts[0][0]:
        return pts[0][1] - SALT * (pts[0][0] - n)
    for (n0, b0), (n1, b1) in zip(pts, pts[1:]):
        if n <= n1:
            return round(b0 + (b1 - b0) * (n - n0) / (n1 - n0))
    return pts[-1][1] + SALT * (n - pts[-1][0])


def _gpick(kk, g, f):
    m = min(kk, key=lambda x: abs(math.log2(x) - math.log2(max(g, 8))))
    return f(kk[m])


def row_of(m, n, scale):
    k = k_of(n)
    return round(ROW512[k] * m.ratio[k] * scale) if k <= 10 else None


def blob_copy(n, g):
    per = COLD_ACCT + EXT_READ + 3 * words(PK + 1) + LOOP
    return round((per * n + math.ceil(g / 128) * 5_440) * COPY_FUDGE)


def merkle(n, g):
    """Multiproof siblings (upper bound n * (depth - log2 n)) and the EVM hashing gas [estimate]."""
    depth = math.ceil(math.log2(max(g, 2)))
    sib = 0 if n >= g else n * (depth - int(math.log2(n)))
    return sib, n * (30 + 6 * words(PK + 2) + LOOP) + (n + sib) * (30 + 12 + 200)


def use(m, way, n, g, scale=1.0):
    row = row_of(m, n, scale)
    proof = m.proof(n)
    bitmap = math.ceil(g / 8)
    parts = {"row": row}
    if way == "a":
        inp, cd = HDR + PK * n + proof, proof + bitmap
        parts["keys"] = blob_copy(n, g)
    elif way in "bc":
        sib, hgas = merkle(n, g)
        inp = HDR + PK * n + proof + (32 + 32 * sib + 2 * n if way == "c" else 0)
        cd = proof + PK * n + 32 * sib + 2 * n
        parts["keys"] = SLOAD_COLD + 3 * words(PK * n) + hgas  # (c): the same hashing, inside the precompile
    else:
        extra = m.d_extra(g)
        inp, cd = HDR + CKEYS + bitmap + proof + extra, proof + extra + bitmap
        parts["row"] = round(row * (1 + m.d_verify_frac(n))) if row else None
        parts["keys"] = 4 * SLOAD_COLD
    parts["len_term"] = 3 * words(inp)
    parts["memory"] = mem(inp)
    parts["calldata_std"] = 16 * cd
    parts["base_call"] = BASE_CALL
    std = sum(v for v in parts.values() if v)
    f7976, f7623 = 15_000 + 64 * cd, 21_000 + 40 * cd
    charged = max(std, f7976)
    return {"way": way, "n": n, "g": g, "scale": scale, "input_bytes": inp, "calldata_bytes": cd, "parts": parts,
            "standard": std, "floor7623": f7623, "floor7976": f7976, "charged": charged,
            "fits": charged <= CAP and k_of(n) <= 10}


def singles(n):
    cd = SIG * n
    per = COLD_ACCT + EXT_READ + 3 * words(PK + 1) + LOOP
    fl = 15_000 + 64 * cd
    return {"precompile": max(BASE_CALL + n * (SINGLE_PRECOMPILE + per) + 16 * cd, fl),
            "solidity": max(BASE_CALL + n * (SINGLE_SOLIDITY + per) + 16 * cd, fl)}


def forming(m, way, g):
    """Forming a group of g, and one replacement in it [estimates; (a)'s list figures measured by Task 21]."""
    pages = math.ceil(g / 128)
    list_state = sum((121 + 20 * min(128, g - 128 * p)) * STATE_BYTE + NEW_SLOT for p in range(pages)) + NEW_SLOT
    list_regular = pages * 900_000  # Task 21: 694,229 to 1,189,024 a 128-join call, local records
    if way in "bc":
        depth = math.ceil(math.log2(max(g, 2)))
        build = g * (30 + 6 * words(PK + 2) + COLD_ACCT + 3 * words(PK) + 5_000) + g * 242
        one = 21_000 + 2 * depth * (32 * 16 + 242) + COLD_ACCT + 3 * words(PK) + 5_000
        return {"form_state": NEW_SLOT, "form_regular": build, "change_state": 0, "change_regular": one}
    a = {"form_state": list_state, "form_regular": list_regular, "change_state": (121 + 20 * min(g, 128)) * STATE_BYTE,
         "change_regular": 618_873}
    if way == "a":
        return a
    # (d): the list of (a) stays (the contract needs every member key to recompute C_keys), plus COMMIT_KEYS: every
    # member key copied into its input, the input's memory, and its row (an Akita commit of 1,024 * g cells).
    inp = HDR + PK * g
    commit_row = None
    if m.commit_ms_per_512row is not None:
        commit_row = round(ROW512[10] * m.commit_ms_per_512row * (g * 1024) / (m.commit_g * 1024))
    call = blob_copy(g, g) + mem(inp) + 3 * words(inp) + BASE_CALL + (commit_row or 0)
    state = 4 * NEW_SLOT
    return {"form_state": a["form_state"] + state, "form_regular": a["form_regular"] + call,
            "change_state": a["change_state"], "change_regular": a["change_regular"] + call,
            "commit_keys_call": call, "commit_row": commit_row, "commit_keys_fits_2_24": call <= CAP}


def main():
    m = Model(*sys.argv[1:3]) if len(sys.argv) > 2 else Model()
    out = {"source": m.source, "rows": [], "singles": {n: singles(n) for n in NS}, "sensitivity": {}, "forming": {}}
    if hasattr(m, "raw"):
        out["inputs"] = m.raw
    for n in NS:
        for w in "abcd":
            out["rows"].append(use(m, w, n, n))
    for w in "abcd":
        out["rows"].append(use(m, w, 8, 1000))
    print(f"inputs: {m.source}. Placeholders unless measured: the verify ratio 1024/512, the proof size, stage 4 and"
          " the fifth group (the grouped opening).\n")
    print("| N (group) | (a) blobs | (b) Merkle, EVM | (c) Merkle, precompile | (d) C_keys | N singles, precompile |"
          " N singles, Solidity |")
    print("|---|---|---|---|---|---|---|")
    by = {(r["way"], r["n"], r["g"]): r for r in out["rows"]}
    for n, g in [(n, n) for n in NS] + [(8, 1000)]:
        cells = [f"{by[(w, n, g)]['charged'] / 1e6:.2f}{'' if by[(w, n, g)]['fits'] else ' over'}" for w in "abcd"]
        s = singles(n)
        print(f"| {n} ({g}) | " + " | ".join(cells) + f" | {s['precompile'] / 1e6:.2f} | {s['solidity'] / 1e6:.1f} |")
    print("\nLargest N under 2^24 and break-even N against single precompile verifies, at 0.5x / 1x / 2x the verify:")
    for w in "abcd":
        cells = []
        for scale in (0.5, 1.0, 2.0):
            fit = max([n for n in range(1, 1025) if use(m, w, n, n, scale)["fits"]] or [0])
            be = next((n for n in range(2, 1025) if use(m, w, n, n, scale)["charged"] <= singles(n)["precompile"]),
                      None)
            out["sensitivity"].setdefault(w, {})[scale] = {"max_n": fit, "break_even_precompile": be}
            cells.append(f"{fit} / {be}")
        print(f"- ({w}) " + "; ".join(cells))
    print("\nForming a group of G and one replacement (state, regular):")
    for g in (8, 64, 256, 1024):
        for w in "abd":
            f = forming(m, w, g)
            out["forming"].setdefault(w, {})[g] = f
        fa, fd = out["forming"]["a"][g], out["forming"]["d"][g]
        ua, ud = by[("a", g, g)]["charged"], by[("d", g, g)]["charged"]
        extra = fd["change_regular"] - fa["change_regular"]
        uses = math.ceil(extra / (ua - ud)) if ua > ud else None
        out["forming"]["d"][g]["uses_to_beat_a_per_change"] = uses
        print(f"- G {g}: (a) form {fa['form_state'] / 1e6:.2f} M state + {fa['form_regular'] / 1e6:.2f} M; "
              f"(d) form {fd['form_state'] / 1e6:.2f} M state + {fd['form_regular'] / 1e6:.2f} M, COMMIT_KEYS call "
              f"{fd['commit_keys_call'] / 1e6:.2f} M (row {fd['commit_row']}; fits 2^24: {fd['commit_keys_fits_2_24']});"
              f" use (a) {ua / 1e6:.2f} M vs (d) {ud / 1e6:.2f} M; (d) beats (a) after {uses} uses a change")
    json.dump(out, open(os.path.join(X, "gas.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
