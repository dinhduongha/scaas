# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""FP-10's price checker (fndsa-precompile FP-10, FP-13 (h); the Merkle hash plan's Task 11a). Stdlib only. Run with
python3 -I.

    pq_price.py <pass-1-pq.json> <pass-2-pq.json> <prices.json>

Reads the two calibration passes' PQ verify outputs (Calibrate --pq or a full run: <label>-pq.json, each row's id, kind,
class, msgLen and gas, its p99 as gas against the t_ecMul reference, D6) and writes the price table add-schedule.py
--fndsa512 / --fndsa1024 reads: one positive integer per kind (fndsa512, fndsa1024; mldsa44, mldsa65, mldsa87 where the
passes hold ML-DSA rows), keyed by its name, for every set's schedule alike. Per kind:
    base = the smallest base covering every row of both passes against FP-2's charge at that row's exact length,
           base + 6 * ceil(msgLen / 32)
    slope: per kind, row class (timed-valid, timed-late) and pass, the least-squares slope of gas over message words on
           the rows of at least 1 KiB must not exceed 6 per word; a larger slope is a shortfall, reported with the rows
Refused before anything is written (exit 1): not exactly two passes, a kind in one pass and not the other, a missing
class, a fitted class with fewer than two distinct qualifying word counts, a non-finite gas or fit, a shortfall, a base
not above zero."""

import json
import math
import sys

FALCON = ("fndsa512", "fndsa1024")
CLASSES = ("timed-valid", "timed-late")
WORD = 6  # FP-2's charge per message word
MIN_FIT = 1024  # FP-10: the slope is fitted on the rows of at least 1 KiB


class Refused(Exception):
    pass


def words(n):
    return (n + 31) // 32


def slope(points):
    """the least-squares slope of y over x"""
    n = len(points)
    mx = sum(x for x, _ in points) / n
    my = sum(y for _, y in points) / n
    den = sum((x - mx) ** 2 for x, _ in points)
    return sum((x - mx) * (y - my) for x, y in points) / den if den else math.nan


def price(passes):
    """{kind: base} over the passes, or Refused"""
    if len(passes) != 2:
        raise Refused(f"{len(passes)} passes: FP-10 takes two passes")
    kinds = [sorted({r["kind"] for r in p["rows"]}) for p in passes]
    if kinds[0] != kinds[1]:
        raise Refused(f"the passes hold different kinds: {kinds[0]} / {kinds[1]}")
    missing = [k for k in FALCON if k not in kinds[0]]
    if missing:
        raise Refused(f"no rows of {', '.join(missing)}")
    for i, p in enumerate(passes, 1):
        for r in p["rows"]:
            if not math.isfinite(r["gas"]):
                raise Refused(f"pass {i} {r['id']}: gas {r['gas']} not finite")
    table = {}
    for k in kinds[0]:
        for i, p in enumerate(passes, 1):
            for c in CLASSES:
                rows = [r for r in p["rows"] if r["kind"] == k and r["class"] == c]
                if not rows:
                    raise Refused(f"pass {i} {k} {c}: no rows")
                fit = [(words(r["msgLen"]), r["gas"]) for r in rows if r["msgLen"] >= MIN_FIT]
                if len({x for x, _ in fit}) < 2:
                    raise Refused(f"pass {i} {k} {c}: fewer than two distinct word counts at >= {MIN_FIT} B")
                s = slope(fit)
                if not math.isfinite(s):
                    raise Refused(f"pass {i} {k} {c}: the fit is not finite ({s})")
                if s > WORD:
                    rs = "; ".join(f"{r['id']} {r['msgLen']} B gas {r['gas']}" for r in rows if r["msgLen"] >= MIN_FIT)
                    raise Refused(f"shortfall: slope {s:.3f} > {WORD} per word on {k} {c} (pass {i}): {rs}")
        base = max(r["gas"] - WORD * words(r["msgLen"]) for p in passes for r in p["rows"] if r["kind"] == k)
        base = math.ceil(base)
        if base <= 0:
            raise Refused(f"{k}: base {base} not above zero")
        table[k] = base
    return table


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    passes = []
    for f in argv[1:3]:
        with open(f) as h:
            passes.append(json.load(h))
    try:
        t = price(passes)
    except Refused as e:
        print(f"pq_price: REFUSED, no price written: {e}")
        return 1
    with open(argv[3], "w") as f:
        json.dump(t, f, indent=1)
        f.write("\n")
    print(f"pq_price: {argv[3]}: " + ", ".join(f"{k} {v:,}" for k, v in t.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
