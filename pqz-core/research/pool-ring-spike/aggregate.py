# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The `ops` timing logs of the spike, repeated batches merged: per row and metric the median over the repeats of the
p50 and of the p99 (each repeat 30 calls after 3 warm ones, started only below a 1-minute load of 6), and the entry gas
of gas.py at the merged p99. Research, UNAUDITED. Stdlib only.
    python3 -I aggregate.py <log dir> <set> [summary]   reads ops-r*-<row>.log; prints markdown"""

import os
import re
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gas

LINE = re.compile(r"^\s+(.+?)\s+p50\s+([\d.]+) ms\s+p99\s+([\d.]+) ms")


def read(path):
    with open(path) as fh:
        return fh.read()


def parse(path):
    out, sec = {}, ""
    with open(path) as fh:
        lines = fh.read().splitlines(keepends=True)
    for line in lines:
        if line.startswith("    "):
            m = LINE.match(line)
            if m:
                out[f"{sec} / {m[1]}"] = (float(m[2]), float(m[3]))
        elif line.startswith("  ") and not LINE.match(line):
            sec = line.strip()
        else:
            m = LINE.match(line)
            if m:
                out[m[1]] = (float(m[2]), float(m[3]))
    return out


def merged_rows(d):
    rows = {}
    for f in sorted(os.listdir(d)):
        m = re.match(r"ops-r\d+-(.+)\.log$", f)
        if m and "SUMMARY" in read(os.path.join(d, f)):
            rows.setdefault(m[1].replace("_", " "), []).append(parse(os.path.join(d, f)))
    out = {}
    for name, reps in rows.items():
        keys = [k for k in reps[0] if all(k in r for r in reps)]
        out[name] = (len(reps), {k: tuple(statistics.median([r[k][i] for r in reps]) for i in (0, 1)) for k in keys})
    return out


T, C, X = "today (crate comb, copied verifier) / ", "C: RecSkip comb / ", "C + verify options: Csr + BEST / "
OP = {
    "NOTE-IN": 8,
    "WITHDRAW": 9,
    "WITHDRAW-COMMIT": 9,
    "WITHDRAW-HIDDEN": 10,
    "NOTE-OUT": 11,
    "RAGEQUIT-HID": 12,
    "RAGEQUIT-PUB": 12,
    "LINK": 14,
}


def summary(rows, s):
    """two tables per row: the stages today, and the verify with C / C + options against the row's budget"""
    f = lambda x: f"{x[0]:.1f} / {x[1]:.1f}"
    t1 = [
        (
            "| Op, row | build (gone with the cache) | comb today | of which ring | columns | Merkle + head | verify today"
            " | comb RecSkip / Csr |"
        ),
        "|---|---|---|---|---|---|---|---|",
    ]
    t2 = [
        (
            "| Op, row | verify, C (RecSkip) | verify, C + Csr + options | speed-up p50 | budget to 2^24 / with 1 M margin"
            " | entry at C + options p99 | vs 2^24 |"
        ),
        "|---|---|---|---|---|---|---|",
    ]
    for name in sorted(rows, key=lambda n: (OP[n.split()[0]], n.split()[2] != "p2", n)):
        _, g = rows[name]
        rel, flags, matrix = name.split()
        r = gas.row(s, rel, flags, matrix)
        base, floor = 15_000 + 16 * r["calldata"] + r["execution"], 15_000 + 64 * r["calldata"]
        cap, mar = (gas.CAP - base) / gas.PER_MS, (gas.CAP - gas.MARGIN - base) / gas.PER_MS
        ct, nr, rs = g["comb today (crate B::comb)"], g["comb without the ring blocks"], g.get("comb RecSkip")
        ring = f"{ct[0] - nr[0]:.1f}" if rs else "none"
        mh = tuple(g[T + "Merkle"][i] + g[T + "head"][i] for i in (0, 1))
        vt, vc, vx = g[T + "verify (whole)"], g[C + "verify (whole)"], g[X + "verify (whole)"]
        e = gas.entry(r, vx[1])[0]
        fit = (
            "fits, margin kept"
            if e <= gas.CAP - gas.MARGIN
            else "fits 2^24, not the margin"
            if e <= gas.CAP
            else "over"
        )
        lab = f"{OP[rel]} {name}"
        t1.append(
            f"| {lab} | {f(g['build (rel::build; gone under B)'])} | {f(ct)} | {ring} | {f(g[T + 'columns'])} |"
            f" {f(mh)} | {f(vt)} | {(f(rs) + ' / ') if rs else '- / '}{f(g['comb Csr'])} |"
        )
        t2.append(
            f"| {lab} | {f(vc)} | {f(vx)} | {vt[0] / vx[0]:.1f}x | {cap:.1f} / "
            f"{f'{mar:.1f}' if floor <= gas.CAP - gas.MARGIN else 'floor above'} ms | {e / 1e6:.2f} M |"
            f" {(e - gas.CAP) / 1e6:+.2f} M: {fit} |"
        )
    return "\n".join(t1) + "\n\n" + "\n".join(t2)


def main(d, s, mode="detail"):
    rows = merged_rows(d)
    if mode == "summary":
        print(summary(rows, s))
        return
    for name, (n, merged) in rows.items():
        rel, flags, matrix = name.split()
        print(f"\n### {name} ({n} repeats)\n\n| Metric | p50 ms | p99 ms |\n|---|---|---|")
        for k, (a, z) in merged.items():
            print(f"| {k} | {a:.2f} | {z:.2f} |")
        r = gas.row(s, rel, flags, matrix)
        for label in [T, C, "C + verify options: RecSkip + BEST / ", X]:
            ms = merged[f"{label}verify (whole)"][1]
            e, _, fl = gas.entry(r, ms)
            print(f"| entry at p99, {label[:-3]} | {ms:.2f} ms | {e:,} ({e - gas.CAP:+,} vs 2^24; floor {fl:,}) |")


if __name__ == "__main__":
    main(*sys.argv[1:])
