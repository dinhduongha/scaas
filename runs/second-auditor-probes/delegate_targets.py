# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Every DELEGATECALL of a built contract and every value its target can take: an abstract stack walk over the whole control flow.

Run in the evm directory after a forge build: delegate_targets.py <source file without .sol>:<contract> [...]
Prints each site with more than one possible target; rc 1 if a target is no linked library's constant, or if a jump or the walk's
limit left something unread. A value the walk does not model is "?", which is no constant. Probe, UNAUDITED.
"""

import json
import re
import sys


def load(f, n):
    j = json.load(open(f"out/{f}.sol/{n}.json"))
    o = j["deployedBytecode"]["object"][2:]
    names = {}
    for x in j["deployedBytecode"]["linkReferences"].values():
        for k, v in x.items():
            for r in v:
                names[r["start"]] = k
    return bytes.fromhex(re.sub("__\\$.{34}\\$__", "00" * 20, o)), names


POP = {
    **{
        o: 2
        for o in list(range(1, 8))
        + [0xA, 0xB]
        + list(range(0x10, 0x15))
        + [0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D, 0x20]
    },
    8: 3,
    9: 3,
    0x15: 1,
    0x19: 1,
    0x1E: 1,
    0x31: 1,
    0x35: 1,
    0x37: 3,
    0x39: 3,
    0x3B: 1,
    0x3C: 4,
    0x3E: 3,
    0x3F: 1,
    0x40: 1,
    0x49: 1,
    0x50: 1,
    0x51: 1,
    0x52: 2,
    0x53: 2,
    0x54: 1,
    0x55: 2,
    0x56: 1,
    0x57: 2,
    0x5C: 1,
    0x5D: 2,
    0x5E: 3,
    0xF0: 3,
    0xF1: 7,
    0xF4: 6,
    0xF5: 4,
    0xFA: 6,
    0xA0: 2,
    0xA1: 3,
    0xA2: 4,
    0xA3: 5,
    0xA4: 6,
}
PUSHES = set(
    list(range(1, 0xC))
    + list(range(0x10, 0x1F))
    + [0x20]
    + list(range(0x30, 0x37))
    + [0x38, 0x3A, 0x3B, 0x3D, 0x3F]
    + list(range(0x40, 0x4B))
    + [0x51, 0x54, 0x58, 0x59, 0x5A, 0x5C, 0xF0, 0xF1, 0xF4, 0xF5, 0xFA]
)


def run(f, n):
    c, names = load(f, n)
    end = len(c)
    dest = set()
    i = 0
    while i < end:
        if c[i] == 0x5B:
            dest.add(i)
        i += c[i] - 0x5E if 0x60 <= c[i] <= 0x7F else 1
    out = {}
    seen = set()
    work = [(0, ())]
    bad = 0
    while work:
        pc, st = work.pop()
        if (pc, st) in seen:
            continue
        seen.add((pc, st))
        s = list(st)
        if len(seen) > 3_000_000:
            raise SystemExit("state limit: not read to its end")
        while pc < end:
            o = c[pc]
            if 0x5F <= o <= 0x7F:
                k = o - 0x5F
                v = c[pc + 1 : pc + 1 + k]
                if k == 20:
                    s.append(("L", names.get(pc + 1, "0x" + v.hex()), pc))
                else:
                    x = int.from_bytes(v, "big")
                    s.append(("J", x) if x in dest else ("N", x))
                pc += k + 1
                continue
            if 0x80 <= o <= 0x8F:
                s.append(s[-(o - 0x7F)])
                pc += 1
                continue
            if 0x90 <= o <= 0x9F:
                d = o - 0x8F
                s[-1], s[-1 - d] = s[-1 - d], s[-1]
                pc += 1
                continue
            if o in (0, 0xF3, 0xFD, 0xFE, 0xFF):
                break
            if o == 0x5B:
                pc += 1
                key = (pc, tuple(s))
                if key in seen:
                    break
                seen.add(key)
                continue
            if o == 0xF4:
                out.setdefault(pc, set()).add(s[-2])
            if o == 0x56:
                t = s.pop()
                if t[0] != "J":
                    bad += 1
                    break
                pc = t[1]
                continue
            if o == 0x57:
                t = s.pop()
                s.pop()
                if t[0] != "J":
                    bad += 1
                    break
                work.append((t[1], tuple(s)))
                pc += 1
                continue
            # a mask of an address (AND with 2^160-1) keeps the constant
            if o == 0x16 and any(a[0] == "L" for a in s[-2:]) and any(a in (("N", 2**160 - 1),) for a in s[-2:]):
                a = [a for a in s[-2:] if a[0] == "L"][0]
                s[-2:] = [a]
                pc += 1
                continue
            k = POP.get(o, 0)
            if k:
                del s[-k:]
            if o in PUSHES:
                s.append(("?",))
            pc += 1
    return out, bad, len(seen)


if __name__ == "__main__":
    rc = 0
    for a in sys.argv[1:]:
        f, n = a.split(":")
        out, bad, k = run(f, n)
        print(f"{n}: {len(out)} sites, {bad} unresolved jumps, {k} states")
        rc |= bad > 0
        for pc, t in sorted(out.items()):
            free = any(x[0] != "L" or x[1].startswith("0x") for x in t)
            rc |= free
            if free or len(t) > 1:
                print(
                    " ",
                    hex(pc),
                    "NOT A LINKED CONSTANT" if free else "",
                    sorted((x[1], hex(x[2])) for x in t if x[0] == "L"),
                )
    sys.exit(rc)
