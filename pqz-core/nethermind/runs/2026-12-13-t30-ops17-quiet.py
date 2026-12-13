# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 30: ops 1 to 7 at n2304-kmax4096 over the quiet-host passes 3 and 4 (CTR-PQZ-0011 #calibration-passes),
against the genesis price of chain/engine-pqz.json; the raise each row needs under #calibration-raise (a figure, the
max over passes 3 and 4, above the price raises the price to the figure). Passes 1 and 2 (run record §6) are printed
as information. Stdlib only; python3 -I. Prints the markdown table of the run record §12; nothing is written."""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PRICE = os.path.join(HERE, "..", "chain", "engine-pqz.json")
LAB = "2026-12-13-calib-l1final-n2304-kmax4096-pass{}-ops1234567"


def key(r):
    return (r["op"], r["id"], r["stmtLen"], r.get("legs"), r.get("auditorOn"))


def kstr(k):
    return f"| {k[0]} | {k[1][2:10]} | {k[2]}" + (f" [{k[3]}, {k[4]}]" if k[3] is not None else "")


def sched(path):
    with open(path) as f:
        return json.load(f)["schedules"][0]


def quiet(p):
    """(start load, slots at start, at end, discarded) from step.sh's line in the pass output"""
    t = open(os.path.join(HERE, LAB.format(p) + ".txt")).read()
    m = re.search(
        r"^# quiet .*start 1-minute load (\S+); capped slots held at the start: (\w+); at the end: (.*)$", t, re.M
    )
    return m.groups() + (bool(re.search(r"^# DISCARDED:", t, re.M)),)


def main():
    e = {p: sched(os.path.join(HERE, LAB.format(p) + "-engine-pqz.json")) for p in (1, 2, 3, 4)}
    g = {p: {key(r): r["gas"] for r in e[p]["pqz"]} for p in e}
    pf = sched(PRICE)
    price = {key(r): r["gas"] for r in pf["pqz"]}
    assert all(g[p].keys() == price.keys() for p in g), "a pass's rows differ from the price rows"
    for p in (3, 4):
        load, a, b, disc = quiet(p)
        assert not disc, f"pass {p} is discarded: rerun it"
        print(f"pass {p}: start 1-minute load {load}; capped slots held at the start: {a}; at the end: {b}")
    print("\n| op | id | stmtLen [legs, auditorOn] | pass 1 | pass 2 | pass 3 | pass 4 | max 3-4 | price | new |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    above = 0
    for k in sorted(price):
        c = max(g[3][k], g[4][k])
        above += c > price[k]
        cells = " | ".join(f"{g[p][k]:,}" for p in (1, 2, 3, 4))
        print(f"{kstr(k)} | {cells} | {c:,} | {price[k]:,} | {f'**{c:,}**' if c > price[k] else '-'} |")
    new = {k: max(price[k], g[3][k], g[4][k]) for k in price}
    lo = min(new, key=new.get)
    print(
        f"\nrows above their price: {above} of {len(price)}; selftestGas (the smallest row of the raised schedule, "
        f"D6): {pf['selftestGas']:,} -> {new[lo]:,} ({kstr(lo)[2:].replace(' | ', ' ')})"
    )


if __name__ == "__main__":
    sys.exit(main())
