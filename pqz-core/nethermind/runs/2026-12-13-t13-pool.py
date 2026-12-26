# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 13 (the L0/L1 plan's Task 30 Step 2): the run of 2026-12-13's pool figures, by the rule
over passes of CTR-PQZ-0011 (#calibration-passes), applied by this script. Stdlib only; python3 -I. Times nothing.

    2026-12-13-t13-pool.py           write the three outputs below and print the per-shape check
    2026-12-13-t13-pool.py --check   recompute; exit 1 when a written file differs, a figure is not the record's or a shape is over its figure

Per pool set, the timed passes of ops 8 to 15 (`calib-l1final-<set>-pass{1,2}-ops89101112131415-engine-pqz.json`; at
n2304-kmax4096 also the l1p95 `--pool-rows` passes from 3 on, less passes 5 and 6, discarded by the owner 2026-12-13 as
not timed on a quiet host, and any pass whose output holds a "# DISCARDED:" line):
- each pool proof row (ops 8 .. 12, 14): the largest gas over its passes; a row of 2026-12-13-t30-noisy.json (the two rows
  over a ceiling, the noisy-pass test) takes that file's figure, after its passes' gas is checked against the outputs;
- op 11 at n2304-kmax4096 also over the two quiet passes of 2026-12-26, which timed its rows as controls (LATER;
  CTR-PQZ-0011 #op11-raise);
- each of op 13's four prices: the largest over the set's passes;
- poolSelftestGas: the smallest gas of the merged pool rows (controller call 39).
Writes 2026-12-13-t13-pool-<set>-engine-pqz.json (one schedule: the rows, poolSelftestGas and the four op 13 prices; the
calibration output add-schedule.py reads) and ../pool-prices.json (op 13's four prices per set, pool_ceilings.py's
input). Then, against pool_ceilings.compute() over those prices, each key's price against every eligible shape of the
figure sets (PQP-0053): over a figure, unresolved, and each merged shape's headroom under 2^24 (§18 Q7). A ragequit per
depositor kind (owner 2026-12-13): the public ragequit must fit for every single key; a hidden ragequit's kind over its
figure is refused by the SDK fit check (AnonExitUnfit) and exits by the public ragequit; an msig at its registered w: the
public ragequit over 2^24 is over, over its figure only inside the owner's accepted band (MSIG_PUB_BAND)."""

import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NM = os.path.dirname(HERE)
sys.path.insert(0, NM)
import pool_ceilings as P  # noqa: E402

DAY = "2026-12-13"
SETS = ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
DISCARDED = {("n2304-kmax4096", 5), ("n2304-kmax4096", 6)}  # owner 2026-12-13: host not quiet (CTR-PQZ-0011)
# later quiet passes that timed pool rows as controls: {set: (their outputs, the ops read)}; op 13's prices are not read
LATER = {
    "n2304-kmax4096": (
        [
            f"2026-12-26-calib-taxcal-n2304-kmax4096-pass{p}-{step}-engine-pqz.json"
            for p in (1, 2)
            for step in ("mds", "p2")
        ],
        (11,),
    )
}
FIELDS = list(P.MERKLE_FIELD.values())
NOISY = os.path.join(HERE, f"{DAY}-t30-noisy.json")
PRICES = os.path.join(NM, "pool-prices.json")
POOL_OPS = (8, 9, 10, 11, 12, 14)
# the run record's figures (2026-12-13-t30-calib.md §3, §5, §11; CTR-PQZ-0011's table), which a recomputation must give
RECORD = {
    "n2304-kmax4096": {"op13": (78_000, 90_000, 71_000, 87_000), "poolSelftestGas": 2_439_000},
    "n2048-kmax1024": {"op13": (63_000, 64_000, 50_000, 64_000)},
    "n2560-kmax16384": {"op13": (74_000, 85_000, 56_000, 63_000)},
}
# owner 2026-12-13: the msig worst cases w register admits whose public ragequit is over its figure but under 2^24; owner
# 2026-12-19: moved to what the measured work gives, its start 10,119,901 -> 9,621,129 (the dearest shape's, R2-7's work).
# Empty since R2-12 (2026-12-20): with PQZ_DEBIT_RETENTION_GAS register admits w <= 9,274,679 at n2304-kmax4096, below
# every public shape's start, so no registrable msig is over its figure (the band was 9,621,129 .. 10,195,070)
MSIG_PUB_BAND = {}
RECORD_ROWS = {
    ("n2304-kmax4096", 9, "0217a990", 648): 10_654_000,
    ("n2304-kmax4096", 10, "0217a990", 55_992): 10_327_000,
    ("n2304-kmax4096", 11, "0217a990", 55_856): 6_390_000,  # 2026-12-26, #op11-raise (5,541,000 before)
    ("n2304-kmax4096", 11, "1ac4d8e7", 55_856): 5_900_000,  # the passes of 2026-12-26 lie under it
}


def out_path(s):
    return os.path.join(HERE, f"{DAY}-t13-pool-{s}-engine-pqz.json")


def passes(s):
    """{pass number: (schedule, output path)} of the set's non-discarded pool passes"""
    files = glob.glob(os.path.join(HERE, f"{DAY}-calib-l1final-{s}-pass[12]-ops89101112131415-engine-pqz.json"))
    files += glob.glob(os.path.join(HERE, f"{DAY}-calib-l1p95-{s}-pass*-ops*-engine-pqz.json"))
    out = {}
    for f in files:
        n = int(f.split("-pass")[1].split("-")[0])
        with open(f.removesuffix("-engine-pqz.json") + ".txt") as t:
            if (s, n) in DISCARDED or "# DISCARDED:" in t.read():
                continue
        if n in out:
            sys.exit(f"{s}: pass {n} twice")
        with open(f) as h:
            cs = json.load(h)["schedules"]
        if len(cs) != 1:
            sys.exit(f"{f}: {len(cs)} schedules")
        out[n] = (cs[0], f)
    return out


def key(r):
    return (r["op"], r["id"].lower(), r["stmtLen"])


def merge(s, noisy):
    ps = passes(s)
    if len(ps) < 2:
        sys.exit(f"{s}: {len(ps)} passes")
    full = {key(r) for r in ps[1][0]["pqz"]}
    if any(r["op"] not in POOL_OPS for r in ps[1][0]["pqz"]) or full != {key(r) for r in ps[2][0]["pqz"]}:
        sys.exit(f"{s}: passes 1 and 2 do not hold the same pool rows")
    gas, order = {}, [key(r) for r in ps[1][0]["pqz"]]
    for n, (sc, f) in sorted(ps.items()):
        for r in sc["pqz"]:
            if key(r) not in full:
                sys.exit(f"{f}: row {key(r)} not in pass 1")
            gas.setdefault(key(r), {})[n] = r["gas"]
    files, ops = LATER.get(s, ((), ()))
    for name in files:
        with open(os.path.join(HERE, name.removesuffix("-engine-pqz.json") + ".txt")) as t:
            text = t.read()
        if "\n# quiet (" not in text or "# DISCARDED:" in text:
            sys.exit(f"{name}: not a counted quiet pass")
        with open(os.path.join(HERE, name)) as h:
            seen = [r for r in json.load(h)["schedules"][0]["pqz"] if r["op"] in ops]
        if not seen or any(key(r) not in full for r in seen):
            sys.exit(f"{name}: no row of ops {ops}, or one pass 1 does not hold")
        for r in seen:
            gas[key(r)][name] = r["gas"]
    for name, v in noisy.items() if s == "n2304-kmax4096" else ():
        op, idp, stmt = name.split()[1:]
        k = next(k for k in full if k[0] == int(op) and k[1][2:10] == idp and k[2] == int(stmt))
        rec = {int(n): g for n, (_, g) in v["passes"].items()}
        if rec != gas[k]:
            sys.exit(f"{name}: the noisy file's passes {rec} are not the outputs' {gas[k]}")
        gas[k] = {"noisy": v["figure"]}
    rows = [{"op": k[0], "id": k[1], "stmtLen": k[2], "gas": max(gas[k].values())} for k in order]
    op13 = {f: max(sc[f] for sc, _ in ps.values()) for f in FIELDS}
    sched = {"timestamp": "0x0", "pqz": rows, "poolSelftestGas": min(r["gas"] for r in rows)} | op13
    return {"schedules": [sched]}, sorted(ps)


def dump(j):
    return json.dumps(j, indent=1) + "\n"


def shape_check(merged, prices):
    """the per-shape lines and the count of shapes over a figure (PQP-0053)"""
    j = P.compute(prices=prices)
    lines, over = [], 0
    for s in P.FIGURE_SETS:
        price = {key(r): r["gas"] for r in merged[s]["schedules"][0]["pqz"]}
        n, low, merged_rows, block, rq = {}, None, [], [], []
        for k in j["sets"][s]["keys"]:
            p = price[(k["op"], k["id"].lower(), k["stmtLen"])]
            for x in k["shapes"]:
                st = x["status"].split(":")[0]
                tag = f"{x['kind']} {st}"
                n[tag] = n.get(tag, 0) + 1
                where = f"{s} op {k['op']} {k['id'][2:10]} {k['stmtLen']} {x['variant']} {x['shape']} {x['kind']}"
                if "depositorKinds" in x:
                    line, bad = ragequit(s, x, p)
                    over += len(bad)
                    block += [f"  OVER {where}: {b}" for b in bad]
                    rq.append(f"    {where}: price {p:,}; {line}")
                if x["figure"] is None:
                    continue
                d = p - x["figure"]
                if d > 0:
                    over += 1
                    block.append(f"  OVER {where}: price {p:,} figure {x['figure']:,} over {d:,}")
                if low is None or -d < low[0]:
                    low = (-d, where)
                if x["variant"].startswith("WITHDRAW-HIDDEN"):
                    e = sum(i["gas"] for i in x["execution"]) + x["lengthCharge"]
                    regular = P.BASE + 16 * x["calldata"] + e + p
                    head = P.CAP - max(x["floor"], regular)
                    merged_rows.append(
                        f"    {where}: price {p:,} figure {x['figure']:,} floor {x['floor']:,} regular {regular:,} headroom {head:,}"
                    )
        lines += [f"{s}: {dict(sorted(n.items()))}; smallest margin {low[0]:,} ({low[1]})", *block]
        lines += [f"  merged hidden withdraw (op 10), headroom = 2^24 - max(floor, regular) at {s}:", *merged_rows]
        lines += [f"  ragequit (op 12) per depositor kind, margin = figure - price (2^24: + 1,000,000) at {s}:", *rq]
    return lines, over


def ragequit(s, x, p):
    """one ragequit shape per depositor kind at price p: (its line, its overs)"""
    pub = x["variant"].startswith("RAGEQUIT-PUB")
    fit, refused, bad = [], [], []
    for r in x["depositorKinds"]:
        m, who = r["figure"] - p, f"{r['kind']} {r['path']}"
        if m >= 0:
            fit.append(f"{who} {m:,}")
        elif pub:
            bad.append(f"{who}: price {p:,} figure {r['figure']:,} over {-m:,}")
        else:
            refused.append(f"{who} {m:,} (2^24 {m + 1_000_000:,})")
    wf = x["msig"]["figureBeforeAuth"] - p
    w24, reg = wf + 1_000_000, x["msig"]["registrableW"]
    ms = f"msig w <= {wf:,} under its figure, <= {w24:,} under 2^24, register admits <= {reg:,}"
    if pub and reg > w24:
        bad.append(f"msig: register admits w {reg:,}, over 2^24 above {w24:,}")
    elif pub and reg > wf:
        lo, hi = MSIG_PUB_BAND.get(s, (None, None))
        if lo is None or not lo <= wf + 1 <= reg <= hi:
            bad.append(f"msig: w {wf + 1:,} .. {reg:,} over its figure, outside the owner's accepted band")
        else:
            ms += f"; w {wf + 1:,} .. {reg:,} over its figure, under 2^24: accepted (owner 2026-12-13)"
    elif not pub and reg > wf:
        ms += f"; w above {wf:,} refused by the SDK fit check (AnonExitUnfit) -> public ragequit"
    line = "fits: " + ", ".join(fit)
    if refused:
        line += "; refused by the SDK fit check (AnonExitUnfit) -> public ragequit: " + ", ".join(refused)
    return line + "; " + ms, bad


def main(argv):
    with open(NOISY) as f:
        noisy = json.load(f)
    merged, used = {}, {}
    for s in SETS:
        merged[s], used[s] = merge(s, noisy)
    prices = {s: {f: merged[s]["schedules"][0][f] for f in FIELDS} for s in SETS}
    bad = []
    for s, r in RECORD.items():
        sc = merged[s]["schedules"][0]
        if tuple(sc[f] for f in FIELDS) != r["op13"]:
            bad.append(f"{s} op 13 {[sc[f] for f in FIELDS]} != the record's {list(r['op13'])}")
        if "poolSelftestGas" in r and sc["poolSelftestGas"] != r["poolSelftestGas"]:
            bad.append(f"{s} poolSelftestGas {sc['poolSelftestGas']} != {r['poolSelftestGas']}")
    for (s, op, idp, stmt), g in RECORD_ROWS.items():
        got = [
            r["gas"]
            for r in merged[s]["schedules"][0]["pqz"]
            if (r["op"], r["id"][2:10], r["stmtLen"]) == (op, idp, stmt)
        ]
        if got != [g]:
            bad.append(f"{s} op {op} {idp} {stmt}: {got} != the record's {g}")
    outs = {out_path(s): dump(merged[s]) for s in SETS} | {PRICES: dump(prices)}
    if argv[1:] == ["--check"]:
        for p, t in outs.items():
            if not os.path.isfile(p) or open(p).read() != t:
                bad.append(f"{os.path.relpath(p, NM)} differs (rerun without --check)")
    elif not bad:
        for p, t in outs.items():
            with open(p, "w") as f:
                f.write(t)
    for s in SETS:
        sc = merged[s]["schedules"][0]
        print(
            f"{s}: passes {used[s]}, {len(sc['pqz'])} rows, poolSelftestGas {sc['poolSelftestGas']:,}, "
            + ", ".join(f"{f} {sc[f]:,}" for f in FIELDS)
        )
    lines, over = shape_check(merged, prices)
    print("\n".join(lines))
    print(f"shapes over a figure: {over}")
    if over:
        bad.append(f"{over} shape(s) over a figure (PQP-0053): see the OVER lines")
    for b in bad:
        print("FAIL:", b)
    print("t13-pool:", "ok" if not bad else "FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
