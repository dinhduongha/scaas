#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Gas model of one `fndsa1024-multi` use, four ways to bring the keys (research only, nothing decided).

Usage: python3 gas.py [measured.json]  -> gas.json beside this file and Markdown tables on stdout.
measured.json (optional, from run.py) supplies the degree-1024 / degree-512 verify ratio and the proof bytes.

Ways: (a) each key an SSTORE2 blob (CTR-UA-0077 as built for fndsa512-multi); (b) a Merkle root in state, keys and
a multiproof in calldata, checked in the EVM; (c) the same, checked in the precompile; (d) an Akita commitment
C_keys to the whole key table in state, opened inside the aggregate, no key in the input.

Every figure is an estimate from the schedule below, except those named measured (Task 21 / Task 23 of the
fndsa512-multi build, read from the spec, not re-run here). Prices: Amsterdam as the repo's spec §7 has them.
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
# fndsa512-multi rows, calibrated (Task 23, pq-zero-knowledge.md), k = 3..10: they include parsing 897 B keys.
ROW512 = {3: 3_060_000, 4: 3_148_000, 5: 3_384_000, 6: 3_499_000, 7: 3_651_000, 8: 4_434_000, 9: 5_312_000,
          10: 6_344_000}
# Task 21 measured the key copy at 512-degree: 3,542,775 at 1,024 signers against its estimate 3,460,608.
COPY_FUDGE = 3_542_775 / 3_460_608
BASE_CALL = 50_000  # spec §7's guess: the transaction's base and the call
COLD_ACCT, EXT_READ, SLOAD_COLD, LOOP = 3_000, 100, 2_100, 150
STATE_BYTE, NEW_SLOT = 1_530, 97_920
SINGLE_PRECOMPILE = 21_904  # fndsa1024 precompile, SCaaS testnet price (accounts.md); no EIP defines one
SINGLE_SOLIDITY = 4_728_382  # measured, CTR-UA-0040
HDR = 1 + 2 + 32  # op, count, message
CKEYS = 128  # Akita compressed commitment payload (Akita book, commitment.md) [published]


def words(n):
    return (n + 31) // 32


def mem(nbytes):
    w = words(nbytes)
    return 3 * w + w * w // 512


def k_of(n):
    return max(3, math.ceil(math.log2(n)))


def floors(cd):
    return {"eip7623": 21_000 + 40 * cd, "eip7976": 15_000 + 64 * cd}


def blob_copy(n, g):
    per = COLD_ACCT + EXT_READ + 3 * words(PK + 1) + LOOP
    pages = math.ceil(g / 128)
    return round((per * n + pages * 5_440) * COPY_FUDGE)


def merkle(n, g):
    """Multiproof siblings and hashes for n leaves of g (upper bound: n * (depth - log2 n))."""
    depth = math.ceil(math.log2(max(g, 2)))
    sib = 0 if n >= g else n * (depth - int(math.log2(n)))
    leaf = n * (30 + 6 * words(PK + 2) + LOOP)  # keccak(index || key)
    nodes = (n + sib) * (30 + 6 * 2 + 200)  # an internal hash with its loop and stack work
    return sib, leaf + nodes


def use(way, n, g, ratio, proof, proof_d_extra):
    k = k_of(n)
    row = round(ROW512[min(k, 10)] * ratio) if k <= 10 else None
    salts = SALT * n
    parts = {"row": row}
    if way == "a":
        inp = HDR + PK * n + proof
        cd = salts + proof + math.ceil(g / 8)  # bitmap
        parts["keys"] = blob_copy(n, g)
    elif way in "bc":
        sib, hgas = merkle(n, g)
        inp = HDR + PK * n + proof + (32 + 32 * sib + 2 * n if way == "c" else 0)
        cd = salts + proof + PK * n + 32 * sib + 2 * n
        parts["keys"] = SLOAD_COLD + 3 * words(PK * n) + (hgas if way == "b" else 0)
        if way == "c":  # the precompile hashes them: priced by its own row, not modelled; the hash work as EVM gas
            parts["row_hash_extra_est"] = hgas
    else:  # d
        inp = HDR + CKEYS + math.ceil(g / 8) + proof + proof_d_extra
        cd = salts + proof + proof_d_extra + math.ceil(g / 8)
        parts["keys"] = 4 * SLOAD_COLD
    inp += salts
    parts["len_term"] = 3 * words(inp)
    parts["memory"] = mem(inp)
    parts["calldata_std"] = 16 * cd
    parts["base_call"] = BASE_CALL
    std = sum(v for v in parts.values() if v)
    f = floors(cd)
    charged = max(std, f["eip7976"])
    return {"way": way, "n": n, "g": g, "k": k, "input_bytes": inp, "calldata_bytes": cd, "parts": parts,
            "standard": std, "floor7623": f["eip7623"], "floor7976": f["eip7976"], "charged_7976": charged,
            "fits_2_24": charged <= CAP and k <= 10}


def singles(n):
    cd = SIG * n
    per = COLD_ACCT + EXT_READ + 3 * words(PK + 1) + LOOP
    std_p = BASE_CALL + n * (SINGLE_PRECOMPILE + per) + 16 * cd
    std_s = BASE_CALL + n * (SINGLE_SOLIDITY + per) + 16 * cd
    fl = 15_000 + 64 * cd
    return {"precompile": max(std_p, fl), "solidity": max(std_s, fl)}


def change(way, g):
    """One membership change of one member (a replacement) in a full group of g [estimate]."""
    page_state = (121 + 20 * min(g, 128)) * STATE_BYTE
    if way == "a":
        return {"state": page_state, "regular": 618_873 if g >= 128 else 74_000}  # Task 21 measured (512-degree)
    if way in "bc":
        depth = math.ceil(math.log2(max(g, 2)))
        return {"state": 0, "regular": 21_000 + 2 * depth * (32 * 16 + 242) + 2 * (30 + 6 * words(PK + 2))
                + COLD_ACCT + 3 * words(PK) + 5_000}
    # d: the pages of (a) stay (the contract needs the member keys to recompute C_keys), plus a COMMIT_KEYS call
    # with every member key copied in: its row is unknown (an Akita commit of 1,024 * g cells).
    return {"state": page_state + 0, "regular": 618_873 + blob_copy(g, g) + mem(PK * g) + 4 * 2_900,
            "commit_row": "unmeasured"}


def main():
    ratio, proof, src = 1.5, 68_438 + 200, "estimate"
    if len(sys.argv) > 1:
        m = json.load(open(sys.argv[1]))
        ratio, proof, src = m["verify_ratio_1024_512"], m["proof_bytes_1024_max"], "measured " + sys.argv[1]
    d_extra = 20 * 2 * 16 + 16 + 4_096  # stage-4 rounds at G=1024 (2 K elements of 16 B) + a fifth group [estimate]
    ns = [8, 16, 64, 128, 256, 512, 1024]
    out = {"ratio": ratio, "proof": proof, "proof_d_extra": d_extra, "source": src, "rows": [], "singles": {},
           "changes": {}}
    for n in ns:
        out["singles"][n] = singles(n)
        for w in "abcd":
            out["rows"].append(use(w, n, n, ratio, proof, d_extra))
    for w in "abcd":
        out["rows"].append(use(w, 8, 1000, ratio, proof, d_extra))
        out["changes"][w] = change(w, 1024)
    json.dump(out, open(os.path.join(X, "gas.json"), "w"), indent=1)
    print(f"ratio {ratio}, proof {proof} B ({src}); charged = max(standard, EIP-7976 floor); M = million gas\n")
    print("| N (group) | (a) blobs | (b) Merkle, EVM | (c) Merkle, precompile | (d) C_keys | N singles, precompile |"
          " N singles, Solidity |")
    print("|---|---|---|---|---|---|---|")
    by = {(r["way"], r["n"], r["g"]): r for r in out["rows"]}
    for n, g in [(n, n) for n in ns] + [(8, 1000)]:
        cells = []
        for w in "abcd":
            r = by[(w, n, g)]
            cells.append(f"{r['charged_7976'] / 1e6:.2f}{'' if r['fits_2_24'] else ' (over)'}")
        s = out["singles"][n] if g == n else singles(n)
        print(f"| {n} ({g}) | " + " | ".join(cells) + f" | {s['precompile'] / 1e6:.2f} | {s['solidity'] / 1e6:.1f} |")
    print("\nLargest N that fits 2^24 (k <= 10) and break-even against N single precompile verifies:")
    for w in "abcd":
        fit = max([n for n in range(1, 1025) if use(w, n, n, ratio, proof, d_extra)["fits_2_24"]] or [0])
        be = next((n for n in range(2, 1025) if use(w, n, n, ratio, proof, d_extra)["charged_7976"]
                   <= singles(n)["precompile"]), None)
        out.setdefault("max_n", {})[w] = fit
        out.setdefault("break_even_precompile", {})[w] = be
        print(f"- ({w}) largest N {fit}, break-even N {be}")
    json.dump(out, open(os.path.join(X, "gas.json"), "w"), indent=1)
    print("\nOne membership change (replace one member, full group of 1,024):")
    for w, c in out["changes"].items():
        print(f"- ({w}) {c}")


if __name__ == "__main__":
    main()
