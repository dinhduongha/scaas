# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""FP-10's price checker (fndsa-precompile FP-10, revision 10, owner 2026-12-09; the Merkle hash plan's Task 11a).
Stdlib only. Run with python3 -I.

    pq_price.py <pass-1-pq.json> <pass-2-pq.json> [<pass-n-pq.json> ...] <prices.json>

Reads every pass of the calibration (Calibrate --pq or a full run: <label>-pq.json, its `pass` id and each row's id,
kind, class, msgLen and gas, its p99 as gas against the t_ecMul reference, D6) and writes the price table
add-schedule.py --fndsa512 / --fndsa1024 reads: one integer per priced kind, keyed by its name, for every set's schedule
alike. ML-DSA figures go to the owner, never into a schedule. Per kind:
    base = ceil(max(gas - w * ceil(msgLen / 32))) over every row of every pass, w = 64 for a Falcon degree, 6 for an
           ML-DSA level (FP-2): the smallest base whose charge covers every row at its own length
The whole input is refused, nothing written (exit 1): fewer than two passes, passes holding different kinds, a file that
cannot be read (not JSON, or not an object with a list of rows of known kinds, each with a class and a finite number
for msgLen), two passes with the same `pass` id or a pass without one, an output path that exists (the table goes to
a new path; a forgotten output argument would otherwise overwrite the last pass). Per kind, withheld (no price;
printed with its reason and rows, for the owner) and every other kind priced: no 65,536-byte row in each class in every pass, or a gas
figure that is not a finite number. The table holds the priced kinds only ("no kind priced" when it is empty)."""

import json
import math
import sys

FALCON = ("fndsa512", "fndsa1024")
CLASSES = ("timed-valid", "timed-late")
WORD = {"fndsa512": 64, "fndsa1024": 64, "mldsa44": 6, "mldsa65": 6, "mldsa87": 6}  # FP-2's charge per message word
LONG = 65536  # FP-7: the long row, one per kind and class


class Refused(Exception):
    pass


def words(n):
    """ceil(n / 32) as an integer, for any finite n (FP-10)"""
    return (math.ceil(n) + 31) // 32


def finite(g):
    """a finite number (a bool, a string, null or an integer too large for a float is not)"""
    try:
        return type(g) in (int, float) and math.isfinite(g)
    except OverflowError:
        return False


def shape(p):
    """a pass's shape, or the reason it cannot be read: an object with a list of rows, each an object whose kind is one
    of WORD's, with a class and a msgLen that is a finite number"""
    if not isinstance(p, dict) or not isinstance(p.get("rows"), list):
        return "not an object with a list of rows"
    for r in p["rows"]:
        if not isinstance(r, dict) or not isinstance(r.get("kind"), str) or r["kind"] not in WORD:
            return f"a row not an object of a known kind: {str(r)[:80]}"
        if "class" not in r:
            return f"{r.get('id')}: no class"
        if not finite(r.get("msgLen")):
            return f"{r.get('id')}: msgLen {str(r.get('msgLen'))[:40]}"
    return None


def base(rows, w):
    """the largest gas - w * words over the rows, rounded up (w * words is an integer, so each gas is rounded up first:
    integer arithmetic, no float overflow)"""
    return max(math.ceil(r["gas"]) - w * words(r["msgLen"]) for r in rows)


def price(passes):
    """({kind: base}, {kind: (reason, [(pass id, row)])}) over the passes, or Refused (the whole input)"""
    if len(passes) < 2:
        raise Refused(f"{len(passes)} pass: FP-10 takes two or more passes")
    ids = [p.get("pass") for p in passes]
    if any(i in (None, "") for i in ids):
        raise Refused("a pass without a pass id")
    for i in ids:
        if ids.count(i) > 1:
            raise Refused(f"the pass id {i} twice")
    kinds = [sorted({r["kind"] for r in p["rows"]}) for p in passes]
    if any(k != kinds[0] for k in kinds):
        raise Refused(f"the passes hold different kinds: {' / '.join(map(str, kinds))}")
    table, withheld = {}, {}
    for k in kinds[0]:
        rows = [(p["pass"], r) for p in passes for r in p["rows"] if r["kind"] == k]
        missing = [
            f"{p['pass']} {c}"
            for p in passes
            for c in CLASSES
            if not any(r["kind"] == k and r["class"] == c and r["msgLen"] == LONG for r in p["rows"])
        ]
        bad = [f"{i} {r.get('id')} gas {str(r.get('gas'))[:40]}" for i, r in rows if not finite(r.get("gas"))]
        if missing:
            withheld[k] = (f"no {LONG:,} B row in {', '.join(missing)}", rows)
        elif bad:
            withheld[k] = (f"gas not finite: {', '.join(bad)}", rows)
        else:
            table[k] = base([r for _, r in rows], WORD[k])
    return table, withheld


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        passes = []
        for f in argv[1:-1]:
            try:
                with open(f) as h:
                    p = json.load(h)
            except (OSError, ValueError) as e:
                raise Refused(f"{f} cannot be read: {e}")
            why = shape(p)
            if why:
                raise Refused(f"{f} cannot be read: {why}")
            passes.append(p)
        table, withheld = price(passes)
        try:  # the exclusive create refuses any existing entry, a dangling symlink included
            out = open(argv[-1], "x")
        except FileExistsError:
            raise Refused(f"{argv[-1]} exists: the table goes to a new path (the output path forgotten?)")
        except IsADirectoryError:  # an existing directory or a new name, either spelled with a trailing slash
            raise Refused(f"{argv[-1]} is a directory or a path ending in /; give a new file name")
    except Refused as e:
        print(f"pq_price: REFUSED, no price written: {e}")
        return 1
    with out as f:
        json.dump(table, f, indent=1)
        f.write("\n")
    print(f"pq_price: {argv[-1]}: " + (", ".join(f"{k} {v:,}" for k, v in table.items()) or "no kind priced"))
    for k, (why, rows) in withheld.items():
        print(f"pq_price: WITHHELD {k} (no price, to the owner): {why}")
        for i, r in rows:
            print(f"  {i} {r.get('id')} {r['msgLen']} B gas {str(r.get('gas'))[:40]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
