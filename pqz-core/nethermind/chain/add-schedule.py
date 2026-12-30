#!/usr/bin/env python3
"""P6-ANON S8: add-schedule.py <chainspec.json> <calib-engine-pqz.json> <timestamp> <out.json> [--ops 7] [--id pqzl] [--selftest]
        [--pool] [--fndsa-multi]
    add-schedule.py --max-of-passes <out-engine-pqz.json> <pass1> <pass2> <pass3>

Path A on a chain that already has engine.Pqz (RUNBOOK "Two activation paths"): writes <out> = <chainspec> with one more
schedule at <timestamp> (decimal or 0x hex, after the last one): a copy of the last schedule whose rows of the given ops
(default 7) are taken from the calibration output <calib-engine-pqz.json> (its first schedule), every other row and
price unchanged. The timestamp must lie at least 5 minutes in the future (wall clock): a schedule that starts at a block
already made would re-price history and split a re-synced node from the chain. Refuses an earlier timestamp, a
chainspec without engine.Pqz, or any other difference. Prints the new rows (with the old price and the change when the
last schedule had the row). --id (Rust PQZL roll-out, 2026-10-19) also limits the replaced rows to one proof system:
pqzl, pqzh (the ids of the library's set: PQZ_SET, default n2304-kmax4096, from pqz-core/params/sets/<set>/set.json,
gen_set.py's) or a hex prefix of the proofSystemId; --selftest also sets selftestGas, to the new schedule's smallest op
1 .. 7 row (D6), after checking the calibration file's own (every other price stays). Refuses a calibration file with other than one schedule, one that lacks a row of the replaced ops
/ id that the last schedule has (that shape would become a miss), and a duplicate row (review W-F, 2026-10-19).
--mldsa87 (CTR-UA-0039, owner 2026-11-04) also sets the optional key mldsa87Gas, which activates MLDSA87 at 0x...5caa0014 from
that schedule on, to MLDSA87_GAS: calibrated 2026-11-15 (TODO 3zd, ../runs/2026-11-15-mldsa87-calib.txt). --mldsa (owner
2026-11-15) sets all three ML-DSA keys, each calibrated by the same passes (MLDSA65_GAS: owner 2026-11-15, TODO 3zg).
--fndsa512 <prices.json> and --fndsa1024 <prices.json> (fndsa-precompile FP-4) set the optional keys fndsa512Gas /
fndsa1024Gas, which activate FNDSA512 / FNDSA1024 at 0x...5caa0015 / 0016 from that schedule on, to the figure of the
price table (FP-10's output, Task 11a's pq_price.py: one positive integer gas figure per priced kind, keyed by its name,
fndsa512 and fndsa1024), never a literal or an estimate; a kind the table lacks (withheld by pq_price.py) is refused. fndsa-precompile FP-4 (the plugin's start-up rules, refused here
before anything is written): no schedule of the result drops a key an earlier one carries (PQ_KEY_DROPPED, the three
optional keys and fndsaMulti) or raises an activated price (PQ_PRICE_RAISED, the five ML-DSA / Falcon keys, each
fndsaMulti row and fndsaMultiSelftestGas; CTR-PQZ-0053), over the whole list; the
chainspec has no genesis allocation at a PQ precompile address (PQ_ALLOC_RESERVED, patch-chainspec.py's ADDR).
--pool (the Merkle hash plan's Task 13; PQP-0051, PQP-0054) sets the five pool scalar fields, poolSelftestGas and op 13's
four prices, each as the calibration file's first schedule holds it (a positive integer, else refused), as --selftest sets
selftestGas; poolSelftestGas must be the new schedule's smallest pool proof row (ops 8 .. 12, 14; controller call 39).
--fndsa-multi (plan 2026-12-13-fndsa-multi-l01 Task 14; CTR-PQZ-0053) sets fndsaMulti and fndsaMultiSelftestGas from the
calibration file's first schedule (Calibrate --fndsa-multi's output): exactly eight rows k 3 .. 10 each once, each gas
and the self-test price an integer in 1 .. 2^63 - 1 (the plugin's long, review CX-2), else refused; without --ops it imports no PQZ row (every row and price of the
last schedule kept). fndsaMulti[k=10] at 8,000,000, the test fixtures' placeholder (spec §9 item 21), is refused by name
(PQ_PLACEHOLDER_ROW, patch-chainspec.py's rule) in the chainspec read, the calibration file and the result, before
anything is written.
--max-of-passes (plan 2026-12-13-fndsa-multi-l01 Task 23; spec §9 items 15, 16's Change of 2026-12-16, 21) writes the
eight-row file --fndsa-multi reads from three Calibrate --fndsa-multi pass files: per k the highest gas of the three,
fndsaMultiSelftestGas the smallest of those rows; one pass file given twice, or an output that is one of them, is refused
(review B-3), and --fndsa-multi refuses a self-test price other than the smallest row (review B-2). Nothing is written,
and the numbers go to the owner, for a pass file missing (a pass that stopped wrote none), a pass file that is not one schedule of eight rows, a row[10] at or above
8,000,000 (the placeholder) or a row[10] below the smallest of the other seven rows (k 3 .. 9; equal passes).
add-schedule.py --check runs the self-check. Run with python3 -I."""

import copy
import importlib.util
import json
import os
import sys
import tempfile
import time

SET = os.environ.get("PQZ_SET", "n2304-kmax4096")
_SJ = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../params/sets", SET, "set.json")))
IDS = {
    k: "0x" + _SJ[f"{k}_id"] for k in ("pqzl", "pqzh") if f"{k}_id" in _SJ
}  # review R4-C3: the set's ids, not v3 / v1
KEY = lambda r: (r["op"], r["id"].lower(), r["stmtLen"], r.get("legs"), r.get("auditorOn"))
# CTR-UA-0039 Q4, TODO 3zd (owner 2026-11-15): Calibrate in the calib image, two passes 135,000 / 123,000, the larger
# (../runs/2026-11-15-mldsa87-calib.txt); the plugin's MlDsa.Calibrated87Gas. Was the PROVISIONAL estimate 102,000.
# Raised 135,000 -> 203,712, 59,000 -> 111,712, 100,000 -> 151,712 by CTR-PQZ-0011 calibration-raise (owner 2026-12-13;
# pq_price.py over the two passes of ../runs/2026-12-13-t30-pq-prices.json).
MLDSA87_GAS = 203_712
# owner 2026-11-15: ML-DSA-44 from the same passes, the higher (59,000 / 58,000; was 49,000, P6f 2026-10-15), the plugin's
# MlDsa.Calibrated44Gas. ML-DSA-65 likewise (TODO 3zg, owner 2026-11-15): 100,000 / 88,000, the higher (was 68,000), the
# plugin's MlDsa.Calibrated65Gas; with it the forge fixture caps of the 65 precompile path and debit_min_gas moved.
MLDSA44_GAS, MLDSA65_GAS = 111_712, 151_712
# fndsa-precompile FP-4: the five PQ verify prices under keep / no rise (the plugin's PqzSchedule.VerifyFields); the
# first two are required fields of every schedule (the plugin refuses a schedule without one when it parses it)
VERIFY = ("mldsa44Gas", "mldsa65Gas", "mldsa87Gas", "fndsa512Gas", "fndsa1024Gas")
# the five pool scalar fields (the plugin's PoolSelftestGas and MerkleFields) and the pool proof ops (PqzSchedule.IsPoolOp)
POOL = ("poolSelftestGas", "poolAppendMdsGas", "poolAppendP2Gas", "poolPathMdsGas", "poolPathP2Gas")
POOL_OPS = (8, 9, 10, 11, 12, 14, 17, 20, 21, 22)
# FNDSA_MULTI's rows (CTR-PQZ-0053, the plugin's FnDsaMultiPrecompile.MinK .. MaxK)
MULTI_K = range(3, 11)
_HERE = os.path.dirname(os.path.abspath(__file__))
_pc = importlib.util.spec_from_file_location("patch_chainspec", os.path.join(_HERE, "patch-chainspec.py"))
_pcm = importlib.util.module_from_spec(_pc)
_pc.loader.exec_module(_pcm)
RESERVED = _pcm.ADDR  # one list: patch-chainspec.py's, the plugin's PqzAddresses.Reserved


# the largest price the plugin reads (PqzSchedule's long fields, FnDsaMultiRow.Gas): above it the chainspec does not parse
# and no node starts (review CX-2)
GAS_MAX = 2**63 - 1


def multi_refusal(m, mst):
    """review B-3: fndsaMulti / fndsaMultiSelftestGas as the plugin's Validate takes them, the shape first (a list of
    eight objects of exactly k and gas, each an int, never a bool or a float), then the values (k 3 .. 10 each once, gas
    and the self-test price ints in 1 .. GAS_MAX, review CX-2): the refusal's text, or None"""
    if (
        type(m) is not list
        or len(m) != len(MULTI_K)
        or any(
            type(r) is not dict or set(r) != {"k", "gas"} or type(r["k"]) is not int or type(r["gas"]) is not int
            for r in m
        )
        or sorted(r["k"] for r in m) != list(MULTI_K)
        or any(not 0 < r["gas"] <= GAS_MAX for r in m)
        or type(mst) is not int
        or not 0 < mst <= GAS_MAX
    ):
        return f"fndsaMulti {m!r} / fndsaMultiSelftestGas {mst!r}: not eight rows k 3 .. 10 each once with a gas and a self-test price in 1 .. 2^63 - 1"
    return None


def kept_prices(s):
    """every price under keep and no rise, in the plugin's PqzSchedule.KeptPrices order: (the key a drop names, the figure
    a rise names, the price or None) for the five VERIFY keys, then fndsaMulti's eight rows and fndsaMultiSelftestGas
    (CTR-PQZ-0053, review B-1)"""
    rows = {r["k"]: r["gas"] for r in s.get("fndsaMulti") or []}
    return (
        [(k, k, s.get(k)) for k in VERIFY]
        + [("fndsaMulti", f"fndsaMulti[k={k}]", rows.get(k)) for k in MULTI_K]
        + [("fndsaMulti", "fndsaMultiSelftestGas", s.get("fndsaMultiSelftestGas"))]
    )


def schedule_rules(sch):
    """fndsa-precompile FP-4 and CTR-PQZ-0052 / 0053, as the plugin's CheckKeys: the first broken rule over the whole list
    (each schedule against the one before it), or None. Each schedule's own fndsaMulti and fndsaMultiSelftestGas, when it
    carries either, pass B-3's test first, as the plugin's Validate (re-review R1-1)."""
    for s in sch:
        m, mst = s.get("fndsaMulti"), s.get("fndsaMultiSelftestGas")
        why = (m, mst) != (None, None) and multi_refusal(m, mst)
        if why:
            return f"engine.Pqz schedule {s.get('timestamp')}: {why}"
    for a, b in zip(sch, sch[1:]):
        at = hex(int(str(b["timestamp"]), 0))
        for (key, name, old), (_, _, new) in zip(kept_prices(a), kept_prices(b)):
            if old is None:
                continue
            if new is None:
                return f"PQ_KEY_DROPPED {key} {at}: the schedule before carries it ({old})"
            if new > old:
                return f"PQ_PRICE_RAISED {name} {at} {old} {new}: a later price is at most the earlier one"
    return None


def fndsa_price(table, kind):
    """The price table's figure for <kind> (fndsa512 / fndsa1024): a positive integer, else refused; a kind the table lacks
    (one pq_price.py withheld, FP-10) refused by name."""
    t = json.load(open(table))
    if kind not in t:
        sys.exit(
            f"{table}: {kind} absent, the price table lacks it (withheld by pq_price.py, FP-10): no {kind}Gas written"
        )
    v = t[kind]
    if type(v) is not int or v <= 0:
        sys.exit(f"{table}: {kind} {v!r} is not a positive integer gas figure")
    return v


def max_of_passes(out, *passes):
    """--max-of-passes: the eight-row file from three pass files (the module docstring), or exit with the stop's text and
    nothing written"""
    if len(passes) != 3:
        sys.exit(f"--max-of-passes: {len(passes)} pass files, not 3")

    def same(a, b):  # one file: device and inode (a hard link too, review RR1-4); by path while one is missing
        try:
            return os.path.samefile(a, b)
        except OSError:
            return os.path.realpath(a) == os.path.realpath(b)

    pairs = [(passes[i], passes[j]) for i in range(3) for j in range(i + 1, 3)] + [(out, p) for p in passes]
    if any(same(a, b) for a, b in pairs):  # review B-3: three passes, the output none of them
        sys.exit(
            f"--max-of-passes: {out} {' '.join(passes)}: three distinct pass files and an output that is none of them"
        )
    rows = {}
    for p in passes:
        if not os.path.isfile(p):
            sys.exit(
                f"FNDSA_MULTI_STOP {p}: no pass file (a pass that stopped writes none): nothing written, to the owner"
            )
        css = json.load(open(p))["schedules"]
        if len(css) != 1 or (why := multi_refusal(css[0].get("fndsaMulti"), css[0].get("fndsaMultiSelftestGas"))):
            sys.exit(f"{p}: not one schedule of eight rows: {why if len(css) == 1 else len(css)}")
        for r in css[0]["fndsaMulti"]:
            rows[r["k"]] = max(rows.get(r["k"], 0), r["gas"])
    r10, low = rows[10], min(g for k, g in rows.items() if k != 10)
    if r10 >= _pcm.PLACEHOLDER:
        sys.exit(f"FNDSA_MULTI_STOP row[10] {r10}: at or above {_pcm.PLACEHOLDER}: nothing written, to the owner")
    if r10 < low:
        sys.exit(f"FNDSA_MULTI_STOP row[10] {r10}: below the smallest other row {low}: nothing written, to the owner")
    m = [{"k": k, "gas": rows[k]} for k in MULTI_K]
    with open(out, "w") as f:
        json.dump(
            {"schedules": [{"timestamp": "0x0", "fndsaMulti": m, "fndsaMultiSelftestGas": min(rows.values())}]},
            f,
            indent=2,
        )
    print(
        f"{out}: fndsaMulti {[r['gas'] for r in m]} selftest {min(rows.values())} (the highest of {len(passes)} passes)"
    )
    return m


def main(src, cal, ts, out, *flags):
    # --fndsa-multi without --ops replaces no PQZ row (Task 17: the default {7} would drop every op 7 row)
    ops = (
        {int(x) for x in flags[flags.index("--ops") + 1].split(",")}
        if "--ops" in flags
        else set()
        if "--fndsa-multi" in flags
        else {7}
    )
    idp = flags[flags.index("--id") + 1].lower() if "--id" in flags else "0x"
    if idp in ("pqzl", "pqzh") and idp not in IDS:
        sys.exit(f"--id {idp}: set {SET} has no {idp}")
    idp = IDS.get(idp, idp)
    if not idp.startswith("0x"):
        sys.exit(f"--id {idp}: pqzl, pqzh or a 0x prefix")
    pick = lambda r: r["op"] in ops and r["id"].lower().startswith(idp)
    g = json.load(open(src))
    sch = g.get("engine", {}).get("Pqz", {}).get("schedules")
    if not sch:
        sys.exit("no engine.Pqz in the chainspec (a first activation is patch-chainspec.py's)")
    for a in sorted({k.lower().removeprefix("0x") for k in g.get("accounts", {})} & set(RESERVED)):
        sys.exit(f"PQ_ALLOC_RESERVED 0x{a}: a genesis allocation at a PQ precompile address")
    if why := _pcm.placeholder("chainspec", sch):
        sys.exit(why)
    t = int(ts, 0)
    if t < time.time() + 300:
        sys.exit(f"timestamp {t} is not at least 5 minutes in the future (now {int(time.time())})")
    if t <= int(str(sch[-1]["timestamp"]), 0):
        sys.exit(f"timestamp {t} is not after the last schedule's {sch[-1]['timestamp']}")
    css = json.load(open(cal))["schedules"]
    if len(css) != 1:
        sys.exit(f"{cal} has {len(css)} schedules, not 1 (a calibration output)")
    cs = css[0]
    if why := _pcm.placeholder(cal, css):
        sys.exit(why)
    multi = "--fndsa-multi" in flags
    if multi:
        m, mst = cs.get("fndsaMulti"), cs.get("fndsaMultiSelftestGas")
        why = multi_refusal(m, mst)
        if why:
            sys.exit(f"{cal}: {why}")
    s = copy.deepcopy(sch[-1])
    s["timestamp"] = hex(t)
    old = {KEY(r): r["gas"] for r in s["pqz"]}
    # --fndsa-multi alone imports no PQZ row: the last schedule's rows and prices stay as they are
    new_rows = [r for r in cs["pqz"] if pick(r)] if "--ops" in flags or not multi else []
    if not new_rows and not multi:
        sys.exit(f"no rows of ops {sorted(ops)} id {idp} in {cal}")
    # review W-F (2026-10-19): a replaced row with no new row would be a miss from T on (…00 for every honest proof of
    # that shape), a duplicate key makes every node refuse to start; both are refused here
    dropped = {KEY(r) for r in s["pqz"] if pick(r)} - {KEY(r) for r in new_rows}
    if dropped:
        sys.exit(f"{cal} lacks {len(dropped)} row(s) the last schedule has: {sorted(dropped, key=str)}")
    s["pqz"] = [r for r in s["pqz"] if not pick(r)] + new_rows
    keys = [KEY(r) for r in s["pqz"]]
    if len(set(keys)) != len(keys):
        sys.exit(f"duplicate rows: {sorted({k for k in keys if keys.count(k) > 1}, key=str)}")
    if "--selftest" in flags:
        # D6: the smallest gas of the calibration's own PQZ rows; a pass that timed none has no price for op 6
        low = min((r["gas"] for r in cs["pqz"] if r["op"] <= 7), default=None)
        if low is None or cs.get("selftestGas") != low:
            sys.exit(f"{cal}: selftestGas {cs.get('selftestGas')} is not its smallest op 1 .. 7 row's gas ({low})")
        # the new schedule's own smallest op 1 .. 7 row, the rows kept from the last schedule included (re-review Y-3:
        # an import limited by --ops / --id may keep a cheaper row than the calibration's)
        s["selftestGas"] = min(r["gas"] for r in s["pqz"] if r["op"] <= 7)
    if "--pool" in flags:
        for k in POOL:
            v = cs.get(k)
            if type(v) is not int or v <= 0:
                sys.exit(f"{cal}: {k} {v!r} is not a positive integer")
            s[k] = v
        low = min((r["gas"] for r in s["pqz"] if r["op"] in POOL_OPS), default=None)
        if s["poolSelftestGas"] != low:
            sys.exit(
                f"{cal}: poolSelftestGas {s['poolSelftestGas']} is not the new schedule's smallest pool row's gas ({low})"
            )
    if "--mldsa87" in flags or "--mldsa" in flags:
        s["mldsa87Gas"] = MLDSA87_GAS
    if "--mldsa" in flags:
        s["mldsa44Gas"], s["mldsa65Gas"] = MLDSA44_GAS, MLDSA65_GAS
    if multi:
        s["fndsaMulti"], s["fndsaMultiSelftestGas"] = m, mst
    for kind in ("fndsa512", "fndsa1024"):
        if f"--{kind}" in flags:
            s[f"{kind}Gas"] = fndsa_price(flags[flags.index(f"--{kind}") + 1], kind)
    g2 = copy.deepcopy(g)
    g2["engine"]["Pqz"]["schedules"].append(s)
    broken = schedule_rules(g2["engine"]["Pqz"]["schedules"]) or _pcm.placeholder(
        "result", g2["engine"]["Pqz"]["schedules"]
    )
    if broken:
        sys.exit(broken)
    # a row nobody measured stays off every chain but the SCaaS testnet (patch-chainspec.py's rule), in the last schedule's
    # copy as in the calibration
    if int(str(g.get("params", {}).get("chainId", "0")), 0) != _pcm.TESTNET and (
        why := _pcm.provisional("result", [s])
    ):
        sys.exit(why)
    # review B-2 (CTR-PQZ-0053, owner 2026-12-16): OP_SELFTEST's price is the smallest row, as --max-of-passes writes it
    if multi and mst != min(r["gas"] for r in m):
        sys.exit(f"{cal}: fndsaMultiSelftestGas {mst} is not its smallest row's gas ({min(r['gas'] for r in m)})")
    rest = lambda x: (
        {k: v for k, v in x.items() if k != "engine"} | {"engine": {k: v for k, v in x["engine"].items() if k != "Pqz"}}
    )
    if rest(g2) != rest(g) or g2["engine"]["Pqz"]["schedules"][:-1] != sch:
        sys.exit("unexpected diff")
    json.dump(g2, open(out, "w"), indent=1)
    print(
        f"{out}: schedule {len(sch)} added at {t} = {hex(t)}: {len(s['pqz'])} rows ({len(new_rows)} new of ops {sorted(ops)}"
        f"{'' if idp == '0x' else f' id {idp[:10]}…'}), "
        f"selftest {s['selftestGas']}, mldsa44 {s['mldsa44Gas']}, mldsa65 {s['mldsa65Gas']}"
        + (f", mldsa87 {s['mldsa87Gas']} (calibrated 2026-11-15)" if "mldsa87Gas" in s else "")
        + "".join(f", {k[:-3]} {s[k]}" for k in ("fndsa512Gas", "fndsa1024Gas") if k in s)
        + "".join(f", {k} {s[k]}" for k in POOL if k in s)
        + (
            f", fndsaMulti {[r['gas'] for r in sorted(s['fndsaMulti'], key=lambda r: r['k'])]} selftest {s['fndsaMultiSelftestGas']}"
            if multi
            else ""
        )
    )
    for r in new_rows:
        shape = f" M {r.get('legs')} auditorOn {r.get('auditorOn')}" if r["op"] == 7 else ""
        was = old.get(KEY(r))
        delta = f" (was {was:,}, {100 * (r['gas'] - was) / was:+.1f} %)" if was else ""
        print(f"  op {r['op']} id {r['id'][:10]}… stmtLen {r['stmtLen']}{shape} gas {r['gas']:,}{delta}")
    return g2


def check():
    """--check: a chainspec with one PQZL and one PQZH row; --id pqzl replaces only the PQZL row. Its ML-DSA prices start at
    the figures --mldsa writes (no rise); the FP-4 refusals (a dropped optional key, a raised price of each of the five
    keys, an allocation at each Falcon address), each on its own; --fndsa512 / --fndsa1024 write the price table's
    figure (a fixture of FP-10's output)."""
    ids = IDS | {"pqzh": IDS.get("pqzh", "0x" + "11" * 32)}  # a set without PQZH: a stand-in second id
    row = lambda i, gas: {"op": 1, "id": ids[i], "stmtLen": 83072, "gas": gas}
    sched = {
        "timestamp": "0x0",
        "pqz": [row("pqzl", 5), row("pqzh", 4)],
        "selftestGas": 4,
        "mldsa44Gas": MLDSA44_GAS,
        "mldsa65Gas": MLDSA65_GAS,
    }
    later = lambda: str(int(time.time()) + 900)
    with tempfile.TemporaryDirectory() as d:
        src, cal, out, tab = (os.path.join(d, f) for f in ("g.json", "c.json", "o.json", "prices.json"))
        chainspec = lambda schedules, accounts=None: json.dump(
            {"params": {}, "engine": {"Pqz": {"schedules": schedules}}, "accounts": accounts or {}}, open(src, "w")
        )
        chainspec([sched])
        json.dump({"schedules": [dict(sched, pqz=[row("pqzl", 3), row("pqzh", 9)], selftestGas=3)]}, open(cal, "w"))
        json.dump({"fndsa512": 211, "fndsa1024": 223}, open(tab, "w"))  # fixture values, not prices
        g = main(src, cal, later(), out, "--ops", "1", "--id", "pqzl")
        assert [r["gas"] for r in g["engine"]["Pqz"]["schedules"][1]["pqz"]] == [4, 3], g
        assert g["engine"]["Pqz"]["schedules"][1]["pqz"][1]["id"] == IDS["pqzl"] == "0x" + _SJ["pqzl_id"], g
        g = main(src, cal, later(), out, "--ops", "1")
        assert sorted(r["gas"] for r in g["engine"]["Pqz"]["schedules"][1]["pqz"]) == [3, 9], g
        assert g["engine"]["Pqz"]["schedules"][1]["selftestGas"] == 4, g
        g = main(src, cal, later(), out, "--ops", "1", "--id", "pqzl", "--selftest")
        assert g["engine"]["Pqz"]["schedules"][1]["selftestGas"] == 3, g
        # re-review Y-3: only the PQZH row imported (9), the kept PQZL row (5) is the schedule's smallest, not the
        # calibration's 3
        g = main(src, cal, later(), out, "--ops", "1", "--id", "pqzh", "--selftest")
        assert g["engine"]["Pqz"]["schedules"][1]["selftestGas"] == 5, g
        assert not {"mldsa87Gas", "fndsa512Gas", "fndsa1024Gas"} & set(g["engine"]["Pqz"]["schedules"][1]), g
        g = main(src, cal, later(), out, "--ops", "1", "--mldsa87")
        s1 = g["engine"]["Pqz"]["schedules"][1]
        assert s1["mldsa87Gas"] == MLDSA87_GAS == 203_712, g
        assert (s1["mldsa44Gas"], s1["mldsa65Gas"]) == (MLDSA44_GAS, MLDSA65_GAS), g
        g = main(src, cal, later(), out, "--ops", "1", "--mldsa")
        s1 = g["engine"]["Pqz"]["schedules"][1]
        assert (
            (s1["mldsa44Gas"], s1["mldsa65Gas"], s1["mldsa87Gas"])
            == (MLDSA44_GAS, MLDSA65_GAS, MLDSA87_GAS)
            == (111_712, 151_712, 203_712)
        ), g
        g = main(src, cal, later(), out, "--ops", "1", "--fndsa512", tab, "--fndsa1024", tab)
        s1 = g["engine"]["Pqz"]["schedules"][1]
        assert (s1["fndsa512Gas"], s1["fndsa1024Gas"]) == (211, 223), "the price table's figures"
        g = main(src, cal, later(), out, "--ops", "1", "--fndsa512", tab)
        assert g["engine"]["Pqz"]["schedules"][1]["fndsa512Gas"] == 211, g
        assert "fndsa1024Gas" not in g["engine"]["Pqz"]["schedules"][1], g
        # a lower price is no rise
        chainspec([dict(sched, fndsa512Gas=212)])
        g = main(src, cal, later(), out, "--ops", "1", "--fndsa512", tab)
        assert g["engine"]["Pqz"]["schedules"][1]["fndsa512Gas"] == 211, g
        chainspec([sched])
        for bad in (["--id", "pqzq"], ["--ops", "2"]):
            try:
                main(src, cal, later(), out, *bad)
                raise AssertionError(bad)
            except SystemExit as e:
                assert e.code, bad

        def refused(name, want, *flags):
            try:
                main(
                    src, cal, later(), out, *(() if {"--ops", "--fndsa-multi"} & set(flags) else ("--ops", "1")), *flags
                )
                raise AssertionError(name)
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code.startswith(want), (name, e.code)
                print(f"  refused ({name}): {e.code}")

        # final review C-5: a pool-only pass (no op 1 .. 7 row) gives op 6 no price, absent or the old 2^63 - 1
        pool = {"op": 9, "id": ids["pqzl"], "stmtLen": 448, "gas": 7}
        for v in ({}, {"selftestGas": 2**63 - 1}):
            json.dump({"schedules": [{"pqz": [pool]} | v]}, open(cal, "w"))
            refused(f"a pool-only pass {v}", f"{cal}: selftestGas", "--ops", "9", "--selftest")
        json.dump({"schedules": [dict(sched, pqz=[row("pqzl", 3), row("pqzh", 9)], selftestGas=3)]}, open(cal, "w"))
        # fndsa-precompile FP-4: a dropped optional key, each on its own (an earlier schedule carries it, a later not)
        for k, v in (("mldsa87Gas", MLDSA87_GAS), ("fndsa512Gas", 211), ("fndsa1024Gas", 223)):
            chainspec([dict(sched, **{k: v}), dict(sched, timestamp="0x1")])
            refused(f"{k} dropped", f"PQ_KEY_DROPPED {k} 0x1:")
        # a raised price, each of the five on its own: the last schedule one below the figure the flag writes
        for k, flag, v in (
            ("mldsa44Gas", ["--mldsa"], MLDSA44_GAS),
            ("mldsa65Gas", ["--mldsa"], MLDSA65_GAS),
            ("mldsa87Gas", ["--mldsa87"], MLDSA87_GAS),
            ("fndsa512Gas", ["--fndsa512", tab], 211),
            ("fndsa1024Gas", ["--fndsa1024", tab], 223),
        ):
            base = dict(sched, mldsa87Gas=MLDSA87_GAS) if k != "mldsa87Gas" else dict(sched)
            chainspec([dict(base, **{k: v - 1})])
            refused(f"{k} raised", f"PQ_PRICE_RAISED {k} ", *flag)
        # an allocation at each Falcon address, with a first Falcon activation after genesis
        for a in ("000000000000000000000000000000005caa0015", "000000000000000000000000000000005caa0016"):
            chainspec([sched], {"0x" + a: {"balance": "0x1"}})
            refused(f"allocation at 0x{a[-4:]}", f"PQ_ALLOC_RESERVED 0x{a}", "--fndsa512", tab, "--fndsa1024", tab)
        chainspec([sched])
        for name, table in (("zero", {"fndsa512": 0}), ("missing", {}), ("not an integer", {"fndsa512": 211.0})):
            json.dump(table, open(tab, "w"))
            refused(f"price table {name}", f"{tab}: fndsa512 ", "--fndsa512", tab)
        # review W-F: a calibration file that lacks a replaced row, has a duplicate row or more than one schedule
        for name, cal_s in (
            ("dropped", [dict(sched, pqz=[row("pqzh", 9)])]),
            ("duplicate", [dict(sched, pqz=[row("pqzl", 3), row("pqzl", 7), row("pqzh", 9)])]),
            ("two schedules", [sched, dict(sched, timestamp="0x1")]),
        ):
            json.dump({"schedules": cal_s}, open(cal, "w"))
            try:
                main(src, cal, later(), out, "--ops", "1")
                raise AssertionError(name)
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code, name
                print(f"  refused ({name}): {e.code}")
        # --pool: the five pool scalar fields written as the calibration output holds them (fixture values, not prices),
        # none of them without the flag; a field absent or not a positive integer, and a poolSelftestGas that is not the
        # new schedule's smallest pool row, refused
        prow = lambda op, n, gas: {"op": op, "id": ids["pqzl"], "stmtLen": n, "gas": gas}
        five = dict(zip(POOL, (301, 307, 311, 313, 317)))
        pcal = lambda **k: json.dump(
            {"schedules": [dict(sched, pqz=[prow(8, 37424, 302), prow(9, 448, 301)], **(five | k))]}, open(cal, "w")
        )
        pcal()
        g = main(src, cal, later(), out, "--ops", "8,9", "--pool")
        s1 = g["engine"]["Pqz"]["schedules"][1]
        assert {k: s1[k] for k in POOL} == five, s1
        assert sorted(r["gas"] for r in s1["pqz"] if r["op"] in POOL_OPS) == [301, 302], s1
        g = main(src, cal, later(), out, "--ops", "8,9")
        assert not set(POOL) & set(g["engine"]["Pqz"]["schedules"][1]), g
        for k in POOL:
            for bad in (None, 0, 307.0):
                pcal(**{k: bad})
                if bad is None:
                    json.dump(
                        {
                            "schedules": [
                                dict(
                                    sched,
                                    pqz=[prow(8, 37424, 302), prow(9, 448, 301)],
                                    **{x: v for x, v in five.items() if x != k},
                                )
                            ]
                        },
                        open(cal, "w"),
                    )
                refused(f"--pool {k} {bad!r}", f"{cal}: {k} ", "--ops", "8,9", "--pool")
        pcal(poolSelftestGas=302)
        refused(
            "--pool poolSelftestGas not the smallest", f"{cal}: poolSelftestGas 302 is not", "--ops", "8,9", "--pool"
        )
        # --fndsa-multi (plan 2026-12-13-fndsa-multi-l01 Task 14): Calibrate --fndsa-multi's output (one schedule holding
        # exactly fndsaMulti and fndsaMultiSelftestGas; fixture values, not prices) goes into a new last schedule; every
        # earlier schedule and every price it inherits byte-identical; the new schedule's other keys are the last one's
        mrows = [{"k": k, "gas": 1000 + k} for k in range(3, 11)]
        mcal = lambda **k: json.dump(
            {"schedules": [{"timestamp": "0x0", "fndsaMulti": mrows, "fndsaMultiSelftestGas": 1003} | k]},
            open(cal, "w"),
        )
        # Task 17: the last schedule holds an op 7 row (the default --ops), which --fndsa-multi alone keeps
        op7 = dict(row("pqzl", 6), op=7, stmtLen=74752, legs=1, auditorOn=0)
        s7 = dict(sched, pqz=sched["pqz"] + [op7])
        chainspec([s7, dict(s7, timestamp="0x1", fndsa512Gas=211)])
        before = json.dumps(json.load(open(src))["engine"]["Pqz"]["schedules"])
        mcal()
        g = main(src, cal, later(), out, "--fndsa-multi")
        sch2 = g["engine"]["Pqz"]["schedules"]
        assert json.dumps(sch2[:-1]) == before, "the earlier schedules byte-identical"
        new = sch2[-1]
        assert (new["fndsaMulti"], new["fndsaMultiSelftestGas"]) == (mrows, 1003), new
        inherited = {k: v for k, v in new.items() if k not in ("timestamp", "fndsaMulti", "fndsaMultiSelftestGas")}
        assert json.dumps(inherited) == json.dumps({k: v for k, v in sch2[-2].items() if k != "timestamp"}), new
        for name, bad in (
            ("a missing row", dict(fndsaMulti=mrows[:-1])),
            ("a duplicate k", dict(fndsaMulti=mrows[:-1] + [mrows[0]])),
            # spec §9 item 16 (k = 10, owner 2026-12-15): eight rows or none
            ("the seven rows k 3 .. 9", dict(fndsaMulti=mrows[:-1])),
            # (the case "k 11" with gas 1 went: B-2's smallest-row rule refused it, not this one; at a valid price it is
            # this case)
            ("k 10 absent, k 11 beside k 9", dict(fndsaMulti=mrows[:-1] + [{"k": 11, "gas": 1011}])),
            ("gas 0", dict(fndsaMulti=[dict(mrows[0], gas=0)] + mrows[1:])),
            ("no self-test price", dict(fndsaMultiSelftestGas=None)),
            ("self-test price 0", dict(fndsaMultiSelftestGas=0)),
            # review B-3: the rows' shape checked before any row is read further
            ("a ninth row 'x'", dict(fndsaMulti=mrows + ["x"])),
            ("k 3.0", dict(fndsaMulti=[dict(mrows[0], k=3.0)] + mrows[1:])),
            ("k true", dict(fndsaMulti=[dict(mrows[0], k=True)] + mrows[1:])),
            ("gas 1.0", dict(fndsaMulti=[dict(mrows[0], gas=1.0)] + mrows[1:])),
            ("an extra key", dict(fndsaMulti=[dict(mrows[0], x=1)] + mrows[1:])),
            # review CX-2: a price the plugin's long cannot hold (2^63) is refused, a row and the self-test price
            ("gas 2^63", dict(fndsaMulti=[dict(mrows[-1], gas=2**63)] + mrows[:-1])),
            ("self-test price 2^63", dict(fndsaMultiSelftestGas=2**63)),
        ):
            mcal(**bad)
            if bad.get("fndsaMultiSelftestGas", 1) is None:
                json.dump({"schedules": [{"timestamp": "0x0", "fndsaMulti": mrows}]}, open(cal, "w"))
            # --fndsa-multi alone (refused() adds --ops 1, which would fail on the missing pqz rows instead)
            try:
                main(src, cal, later(), out, "--fndsa-multi")
                raise AssertionError(f"--fndsa-multi {name}")
            except SystemExit as e:
                # the rule's own text over the values the file holds (a prefix also took B-2's
                # `fndsaMultiSelftestGas … is not its smallest row's gas`, which let a gas-0 row through: CI round-end)
                c = json.load(open(cal))["schedules"][0]
                want = (
                    f"{cal}: fndsaMulti {c.get('fndsaMulti')!r} / fndsaMultiSelftestGas {c.get('fndsaMultiSelftestGas')!r}: "
                    "not eight rows k 3 .. 10 each once with a gas and a self-test price in 1 .. 2^63 - 1"
                )
                assert e.code == want, (name, e.code)
                # review CX-2: refused by the bound itself, not by a later rule (B-2's smallest row)
                assert "2^63" not in name or "1 .. 2^63 - 1" in e.code, (name, e.code)
                print(f"  refused (--fndsa-multi {name}): {e.code[:80]}")
        mcal()
        main(src, cal, later(), out, "--fndsa-multi")  # the full output (control)
        # review CX-2's control: 2^63 - 1, the plugin's long.MaxValue, at k = 10 installs
        mcal(fndsaMulti=mrows[:-1] + [dict(mrows[-1], gas=2**63 - 1)])
        g = main(src, cal, later(), out, "--fndsa-multi")
        assert g["engine"]["Pqz"]["schedules"][-1]["fndsaMulti"][-1]["gas"] == 2**63 - 1, g
        # review B-2 (CTR-PQZ-0053, owner 2026-12-16): the self-test price is the smallest row, below it and above it
        # refused before anything is written (a first activation: no rise does not apply); the control is the full output
        for mst in (1002, 1004):
            mcal(fndsaMultiSelftestGas=mst)
            open(out, "w").write("before")
            try:
                main(src, cal, later(), out, "--fndsa-multi")
                raise AssertionError(f"--fndsa-multi self-test price {mst}, the smallest row 1003")
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code.startswith(f"{cal}: fndsaMultiSelftestGas {mst} is not"), (
                    e.code
                )
                assert open(out).read() == "before", "the output written"
                print(f"  refused (--fndsa-multi self-test price {mst}): {e.code[:80]}")
        # spec §9 item 21 (plan Task 20): fndsaMulti[k=10] at 8,000,000 refused in the chainspec read and in the
        # calibration file, before anything is written (the output byte-identical); each beside its control at 7,999,999
        mk = lambda g10, d=0: [{"k": k, "gas": 1000 + k - d} for k in range(3, 10)] + [{"k": 10, "gas": g10 - d}]
        ms10 = lambda ts, g10, d=0: dict(sched, timestamp=ts, fndsaMulti=mk(g10, d), fndsaMultiSelftestGas=1003 - d)
        mark = _pcm.PLACEHOLDER
        cases = (
            # an append without a reset to a chainspec of chain id 22779 that already holds the mark
            ("an append to a 22779 chainspec holding the mark", lambda g10: ([ms10("0x0", g10)], mk(g10, 1))),
            # a calibration file whose k = 10 row is the mark
            ("a calibration file whose k = 10 row is the mark", lambda g10: ([sched], mk(g10))),
            # the mark in a schedule that is not the last
            (
                "the mark in a schedule that is not the last",
                lambda g10: ([ms10("0x0", g10), ms10("0x1", g10, 1)], mk(g10, 2)),
            ),
        )
        for name, case in cases:
            for g10, marked in ((mark - 1, False), (mark, True)):
                lst, rows = case(g10)
                json.dump(
                    {"params": {"chainId": hex(22779)}, "engine": {"Pqz": {"schedules": lst}}, "accounts": {}},
                    open(src, "w"),
                )
                mcal(fndsaMulti=rows, fndsaMultiSelftestGas=min(r["gas"] for r in rows))
                open(out, "w").write("before")
                try:
                    main(src, cal, later(), out, "--fndsa-multi")
                    assert not marked, f"placeholder written: {name}"
                    assert json.load(open(out))["engine"]["Pqz"]["schedules"][-1]["fndsaMulti"] == rows, name
                except SystemExit as e:
                    assert marked, (name, e.code)
                    assert isinstance(e.code, str) and e.code.startswith("PQ_PLACEHOLDER_ROW fndsaMulti[k=10] "), (
                        name,
                        e.code,
                    )
                    assert open(out).read() == "before", f"{name}: the output written"
                    print(f"  refused ({name}): {e.code[:72]}")
        # a row marked provisional in the last schedule: its copy is refused on any chain but 22779; the calibrated row that
        # replaces it carries no mark
        for cid, ops, stop in ((22779, "7", False), (22777, "7", True), (1337, "7", True), (22777, "1", False)):
            lst = [dict(sched, pqz=[row("pqzl", 1000) | {"provisional": "x"}, row("pqzl", 5) | {"op": 7}])]
            json.dump(
                {"params": {"chainId": hex(cid)}, "engine": {"Pqz": {"schedules": lst}}, "accounts": {}}, open(src, "w")
            )
            new = row("pqzl", 5) | {"op": 7} if ops == "7" else row("pqzl", 900)
            json.dump({"schedules": [dict(sched, pqz=[new])]}, open(cal, "w"))
            open(out, "w").write("before")
            try:
                g = main(src, cal, later(), out, "--ops", ops)
                assert not stop, f"a provisional row copied on chain {cid}"
                assert any("provisional" in r for r in g["engine"]["Pqz"]["schedules"][-1]["pqz"]) == (ops == "7"), g
            except SystemExit as e:
                assert stop and str(e.code).startswith("PQ_PROVISIONAL_ROW result"), (cid, e.code)
                assert open(out).read() == "before", "the output written"
                print(f"  refused (a provisional row, chain {cid}): {e.code[:72]}")
        chainspec([sched])
        mcal()
        # review B-1 (CTR-PQZ-0052, 0053): keep and no rise for fndsaMulti, on a hand-edited list (each schedule against
        # the one before it) and on a calibration output above the last schedule's rows
        ms = lambda ts, k=0, d=0, sd=0: dict(
            sched,
            timestamp=ts,
            fndsaMulti=[{"k": x, "gas": 1000 + x + (d if x == k else 0)} for x in MULTI_K],
            fndsaMultiSelftestGas=1003 + sd,
        )
        for name, lst in (
            ("kept", [ms("0x0"), ms("0x1")]),
            ("activation", [sched, ms("0x1")]),
            *((f"row {k} lowered", [ms("0x0"), ms("0x1", k, -1)]) for k in MULTI_K),
            ("self-test price lowered", [ms("0x0"), ms("0x1", sd=-1)]),
        ):
            assert schedule_rules(lst) is None, name  # the controls

        def broken(name, want, *lst):
            got = schedule_rules(list(lst))
            assert got and got.startswith(want), (name, got)

        broken("fndsaMulti dropped", "PQ_KEY_DROPPED fndsaMulti 0x1:", ms("0x0"), dict(sched, timestamp="0x1"))
        for k in MULTI_K:
            broken(
                f"row {k} raised",
                f"PQ_PRICE_RAISED fndsaMulti[k={k}] 0x1 {1000 + k} {1001 + k}:",
                ms("0x0"),
                ms("0x1", k, 1),
            )
        broken(
            "self-test price raised", "PQ_PRICE_RAISED fndsaMultiSelftestGas 0x1 1003 1004:", ms("0x0"), ms("0x1", sd=1)
        )
        broken(
            "the third dropped", "PQ_KEY_DROPPED fndsaMulti 0x2:", ms("0x0"), ms("0x1"), dict(sched, timestamp="0x2")
        )
        broken("the third raised", "PQ_PRICE_RAISED fndsaMulti[k=9] 0x2 ", ms("0x0"), ms("0x1"), ms("0x2", 9, 1))
        # re-review R1-1: the source list's own fndsaMulti rows pass B-3's test (as the plugin's Validate refuses them),
        # a named refusal, never a trace or a verdict on the last of two rows of one k
        rows = ms("0x0")["fndsaMulti"]
        for name, bad in (
            ("a row 'x'", dict(fndsaMulti=rows[1:] + ["x"])),
            ("gas '1'", dict(fndsaMulti=[dict(rows[0], gas="1")] + rows[1:])),
            ("a duplicate k, the first row higher", dict(fndsaMulti=[dict(rows[0], gas=2000)] + rows)),
            ("rows without a self-test price", dict(fndsaMultiSelftestGas=None)),
            ("a self-test price without rows", dict(fndsaMulti=None)),
        ):
            for at in (0, 1):
                lst = [ms("0x0"), ms("0x1")]
                lst[at] |= bad
                broken(f"{name} in schedule {at}", f"engine.Pqz schedule 0x{at}: fndsaMulti ", *lst)
        chainspec([ms("0x0") | dict(fndsaMulti=rows[1:] + ["x"])])
        refused("a hand-edited row 'x'", "engine.Pqz schedule 0x0: fndsaMulti ", "--fndsa-multi")
        # the same verdict before anything is written: a hand-edited chain spec, and a calibration output one above
        chainspec([ms("0x0"), dict(sched, timestamp="0x1")])
        json.dump({"schedules": [dict(sched, pqz=[row("pqzl", 3), row("pqzh", 9)], selftestGas=3)]}, open(cal, "w"))
        refused("a hand-edited list dropping fndsaMulti", "PQ_KEY_DROPPED fndsaMulti 0x1:")
        chainspec([ms("0x0")])
        mcal()
        main(src, cal, later(), out, "--fndsa-multi")  # equal to the last schedule's (control)
        for k in MULTI_K:
            mcal(fndsaMulti=ms("0x0", k, 1)["fndsaMulti"])
            refused(f"--fndsa-multi row {k} one above", f"PQ_PRICE_RAISED fndsaMulti[k={k}] ", "--fndsa-multi")
        mcal(fndsaMultiSelftestGas=1004)
        refused("--fndsa-multi self-test price one above", "PQ_PRICE_RAISED fndsaMultiSelftestGas ", "--fndsa-multi")
        mcal()
        chainspec([sched])
        json.dump({"schedules": [dict(sched, pqz=[row("pqzl", 3), row("pqzh", 9)], selftestGas=3)]}, open(cal, "w"))
        # a new shape (no row in the last schedule) is no drop: the op 7 roll-out of 2026-10-17 added its rows so
        json.dump(
            {"schedules": [dict(sched, pqz=[row("pqzl", 3), row("pqzh", 9), dict(row("pqzl", 8), op=2)])]},
            open(cal, "w"),
        )
        g = main(src, cal, later(), out, "--ops", "1,2")
        assert sorted(r["gas"] for r in g["engine"]["Pqz"]["schedules"][1]["pqz"]) == [3, 8, 9], g
        # --max-of-passes (plan Task 23 Step 3): made-up passes (fixture values, not prices); each row's highest in another
        # pass, row[10]'s in the second, so taking the lowest, the first or the last pass shows; a tie gives its figure.
        # The file it writes installs (--fndsa-multi); a stop writes nothing, so nothing installs.
        pas = [os.path.join(d, f"pass{i}.json") for i in (1, 2, 3)]
        eight = os.path.join(d, "eight.json")
        base = [3_060_000, 3_134_000, 3_384_000, 3_438_000, 3_651_000, 4_434_000, 5_312_000]  # k 3 .. 9

        def passes(r10s, d3=(0, -20_000, -40_000)):
            for f, r10, dd in zip(pas, r10s, d3):
                rr = [{"k": k, "gas": g + (dd if k != 4 else -dd)} for k, g in zip(MULTI_K, base)] + [
                    {"k": 10, "gas": r10}
                ]
                json.dump(
                    {
                        "schedules": [
                            {"timestamp": "0x0", "fndsaMulti": rr, "fndsaMultiSelftestGas": min(x["gas"] for x in rr)}
                        ]
                    },
                    open(f, "w"),
                )

        def combined(r10s, want, d3=(0, -20_000, -40_000)):
            passes(r10s, d3)
            open(eight, "w").write("before")
            try:
                m = max_of_passes(eight, *pas)
            except SystemExit as e:
                assert want and isinstance(e.code, str) and e.code.startswith(want), (r10s, e.code)
                assert open(eight).read() == "before", f"{r10s}: the file written"
                print(f"  stopped (--max-of-passes {r10s}): {e.code[:90]}")
                return None
            assert not want, (r10s, want)
            return m

        m = combined((6_100_000, 6_300_000, 6_200_000), None)
        assert [r["gas"] for r in m] == [3_060_000, 3_134_000 + 40_000] + base[2:] + [6_300_000], m
        chainspec([sched])
        g = main(src, eight, later(), out, "--fndsa-multi")
        assert g["engine"]["Pqz"]["schedules"][-1]["fndsaMulti"] == m, "the eight-row file installs"
        assert g["engine"]["Pqz"]["schedules"][-1]["fndsaMultiSelftestGas"] == 3_060_000, "the smallest row"
        m = combined((6_344_000,) * 3, None, (0, 0, 0))
        assert m[-1]["gas"] == 6_344_000 and [r["gas"] for r in m[:-1]] == base, "a tie: that figure"
        # the bounds: row[10] one step below the other rows' smallest (3,060,000) stops, equal installs; 8,000,000 stops,
        # 7,999,000 installs (and 8,001,000 stops); a missing pass file stops
        stop = "FNDSA_MULTI_STOP row[10] "
        combined((3_000_000, 3_059_000, 3_000_000), stop)
        assert combined((3_000_000, 3_060_000, 3_000_000), None)[-1]["gas"] == 3_060_000
        combined((7_000_000, 8_000_000, 7_000_000), stop)
        combined((7_000_000, 8_001_000, 7_000_000), stop)
        assert combined((7_000_000, 7_999_000, 7_000_000), None)[-1]["gas"] == 7_999_000
        main(src, eight, later(), out, "--fndsa-multi")  # 7,999,000 installs
        # review B-3: one pass file given twice, or the output among the passes, writes nothing (the passes unchanged)
        passes((6_100_000, 6_300_000, 6_200_000))
        # review RR1-4: a hard link is the same file under another name (realpath keeps it distinct)
        for f in pas:
            if os.path.exists(f + ".link"):
                os.remove(f + ".link")
        os.link(pas[0], pas[0] + ".link")
        os.link(pas[2], pas[2] + ".link")
        for name, args in (
            ("one pass file twice", (eight, pas[0], pas[0], pas[1])),
            ("the output a pass file", (pas[2], *pas)),
            ("one pass file twice, by a hard link", (eight, pas[0], pas[0] + ".link", pas[1])),
            ("the output a hard link of a pass file", (pas[2] + ".link", *pas)),
        ):
            before = [open(f).read() for f in pas]
            open(eight, "w").write("before")
            try:
                max_of_passes(*args)
                raise AssertionError(f"--max-of-passes {name}")
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code.startswith("--max-of-passes: "), (name, e.code)
                assert open(eight).read() == "before" and [open(f).read() for f in pas] == before, f"{name}: written"
                print(f"  stopped (--max-of-passes, {name}): {e.code[:80]}")
        # review CX-2: a pass whose k = 9 row is 2^63 (above the plugin's long) writes nothing; 2^63 - 1 is written
        for g9, refuse in ((2**63, True), (2**63 - 1, False)):
            passes((6_100_000, 6_300_000, 6_200_000))
            p2 = json.load(open(pas[1]))
            p2["schedules"][0]["fndsaMulti"][6]["gas"] = g9
            json.dump(p2, open(pas[1], "w"))
            open(eight, "w").write("before")
            try:
                m = max_of_passes(eight, *pas)
                assert not refuse and m[6]["gas"] == g9, (g9, m)
            except SystemExit as e:
                assert refuse and isinstance(e.code, str) and e.code.startswith(f"{pas[1]}: not one schedule"), e.code
                assert open(eight).read() == "before", "a pass at 2^63: the file written"
                print(f"  stopped (--max-of-passes, a row at 2^63): {e.code[:72]}")
        passes((6_100_000, 6_300_000, 6_200_000))
        os.remove(pas[1])
        open(eight, "w").write("before")
        try:
            max_of_passes(eight, *pas)
            raise AssertionError("a missing pass file")
        except SystemExit as e:
            assert isinstance(e.code, str) and e.code.startswith(f"FNDSA_MULTI_STOP {pas[1]}: no pass file"), e.code
            assert open(eight).read() == "before", "a missing pass: the file written"
            print(f"  stopped (--max-of-passes, a missing pass file): {e.code[:72]}")
    print(f"add-schedule --check ({SET}, pqzl {IDS['pqzl'][:10]}…): ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    elif sys.argv[1:2] == ["--max-of-passes"]:
        max_of_passes(*sys.argv[2:])
    else:
        main(*sys.argv[1:])
