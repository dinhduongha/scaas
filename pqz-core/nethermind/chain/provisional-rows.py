#!/usr/bin/env python3
"""Provisional engine.Pqz rows for a library built with new proofSystemIds (plan 5h Task 8d part 1), for the SCaaS
testnet only, until the calibration of plan 5h Task 9 measures real prices (owner 2026-10-24: deploy 8d part 1 to the
testnet now). NOT for any other chain.

  provisional-rows.py <corpus.jsonl> <engine-pqz.json> <out.json> [factor]
  provisional-rows.py --new <engine.json | genesis.json> <corpus.jsonl> <pool vectors of the set | ""> [first [chainspec]]
        (the rows of every op the schedules do not hold yet, priced by NEAREST, added to every schedule of the file from
        index first on: a new op's provisional price)

Every honest input of the corpus (built for the library's set, corpus.py) gives one row key (op, id, stmtLen, legs,
auditorOn) read exactly as the plugin and e2e.py read it. Its price is the live schedule's (the last one in
engine-pqz.json) row of the same op, proof system (PQZL / PQZH), legs and auditor flag, matched by statement-length rank
within that group, times `factor` (default 1.3: the new sets' larger n and q verify slower; an over-estimate is safe on
a testnet, an under-estimate is not). A key without such a row takes the largest live price of its op and system times
`factor`. `selftestGas` is scaled the same way; the ML-DSA prices are kept, and every optional PQ key of the live
schedule (mldsa87Gas, fndsa512Gas, fndsa1024Gas; fndsa-precompile FP-4) is carried at its value, an absent one stays
absent. Output: one schedule at timestamp 0x0 (the testnet reset, path B) with only the new rows — the library refuses
the retired ids, so their rows would be dead. provisional-rows.py --check runs the self-check. Run with python3 -I."""

import json
import os
import sys
import tempfile

PQZL_V3 = "8079d65b5e5c15e330f7e65c875776dfc1b0f6c93ced90c045e83865d116baef"
PQZH_V1 = "0a47a7689250ba178a52ad5972cdd9153358c022cb694c08d2389e82de2fead4"
OPTIONAL = ("mldsa87Gas", "fndsa512Gas", "fndsa1024Gas")  # fndsa-precompile FP-4: carried, value unchanged
# the live schedule's ids by system; env LIVE_IDS="pqzl:<hex>,pqzh:<hex>,…" adds those of a later live schedule (the
# three-key round's rows are derived from n2304-kmax4096's provisional rows of PQZL v5 / PQZH v3)
LIVE = {PQZL_V3: "pqzl", PQZH_V1: "pqzh"}
for _kv in filter(None, os.environ.get("LIVE_IDS", "").split(",")):
    _sys, _id = _kv.split(":")
    LIVE[_id.lower().removeprefix("0x")] = _sys


def small_word(b):
    return b[31] if not any(b[:31]) else -1


def key(b):
    legs = aud = 0
    if b[0] == 7:
        legs, aud = small_word(b[5 + 320 : 5 + 352]), small_word(b[5 + 448 : 5 + 480])
    return b[0], b[37:69].hex(), int.from_bytes(b[1:5], "big"), legs, aud


def main(corpus, engine, out, factor="1.3"):
    f = float(factor)
    live = json.load(open(engine))["schedules"][-1]
    old = {}  # (op, system, legs, aud) -> [(stmtLen, gas)] sorted
    for r in live["pqz"]:
        sysname = LIVE.get(r["id"].lower().removeprefix("0x"))
        if sysname:
            old.setdefault((r["op"], sysname, r.get("legs", 0), r.get("auditorOn", 0)), []).append(
                (r["stmtLen"], r["gas"])
            )
    for v in old.values():
        v.sort()
    keys = {}
    for line in open(corpus):
        c = json.loads(line)
        if c["kind"] != "honest" or c["op"] == 6:
            continue
        keys[key(bytes.fromhex(c["input"]))] = c["id"]
    new = {}  # (op, system, legs, aud) -> sorted stmtLens
    for (op, idh, sl, legs, aud), sysname in keys.items():
        new.setdefault((op, sysname, legs, aud), set()).add((sl, idh))
    rows = []
    for g, members in sorted(new.items()):
        members = sorted(members)
        ref = old.get(g)
        for rank, (sl, idh) in enumerate(members):
            if ref:
                base = ref[min(rank, len(ref) - 1)][1]
                src = f"live {g[1]} op {g[0]} legs {g[2]} auditor {g[3]} rank {rank}"
            else:
                base = max(gas for (op, s, _, _), v in old.items() if op == g[0] and s == g[1] for _, gas in v)
                src = f"largest live {g[1]} op {g[0]}"
            row = {"op": g[0], "id": "0x" + idh, "stmtLen": sl, "gas": int(round(base * f / 1000.0)) * 1000}
            if g[0] == 7:
                row["legs"], row["auditorOn"] = g[2], g[3]
            rows.append(row)
            print(f"op {g[0]} {g[1]} legs {g[2]} aud {g[3]} stmtLen {sl:,}: {row['gas']:,} ({src} {base:,} x {f})")
    sched = {
        "timestamp": "0x0",
        "pqz": rows,
        "selftestGas": int(round(live["selftestGas"] * f / 1000.0)) * 1000,
        "mldsa44Gas": live["mldsa44Gas"],
        "mldsa65Gas": live["mldsa65Gas"],
    } | {k: live[k] for k in OPTIONAL if k in live}
    json.dump({"schedules": [sched]}, open(out, "w"), indent=2)
    print(f"{len(rows)} rows, selftestGas {sched['selftestGas']:,} -> {out}")
    return sched


# a new op's provisional price (controller call 2026-12-24, plan 2026-12-22-pqz-taxed-payment B1): the rows of its nearest
# built op in the same schedule, ranked by statement length within the group (the same auditor flag, or the same matrix),
# the dearest up to its rank, times FACTOR. No timing run; every such row carries "provisional" with this rule. In order: a
# later op's nearest may be an earlier one. (op, id's name in the corpus; a pool row's name is "pool") -> the nearest's
NEAREST = {
    (16, "pqzl_tax"): (7, "pqzl"),  # the taxed payment: the multi-leg transfer
    (18, "pqzl_aud2"): (7, "pqzl"),  # a payment with the second auditor (SAU-0020): the multi-leg transfer
    (19, "pqzl_aud2"): (16, "pqzl_tax"),  # the taxed one (SAU-0022): the taxed payment
    (5, "pqzl_aud2"): (5, "pqzl"),  # the second auditor's disclosure (SAU-0027): the auditor's
    (17, "pool"): (11, "pool"),  # the pool's taxed payout: the untaxed payout
    (20, "pool"): (11, "pool"),  # the pool's payouts with the second auditor (SAU-0025): each its twin
    (21, "pool"): (10, "pool"),
    (22, "pool"): (17, "pool"),
}
FACTOR = 1.3
H_AUDITOR_ON = 14  # a debit statement's header word (its last byte)


def library_keys(corpus, pool_dir):
    """(op, id hex, stmtLen) -> (the id's name, the group within it) of the corpus's honest inputs and of every row of the
    pool's table (<pool_dir>/stmts.json and stmts-aud2.json, but the opening-only tags, which have no row; SAU-0028)"""
    out = {}
    for line in open(corpus):
        c = json.loads(line)
        if c["kind"] == "honest":
            b = bytes.fromhex(c["input"])
            aud = b[5 + 32 * H_AUDITOR_ON + 31] if b[0] in (7, 16, 18, 19) else 0
            out[b[0], b[37:69].hex(), int.from_bytes(b[1:5], "big")] = c["id"], aud
    for f in ("stmts.json", "stmts-aud2.json") if pool_dir else ():
        for r in json.load(open(os.path.join(pool_dir, f)))["rows"]:
            if not r.get("openingOnly"):
                out[r["op"], r["psid"].lower().removeprefix("0x"), r["stmtLen"]] = "pool", r["matrix"]
    return out


def add_rows(sched, keys):
    """the rows of <keys> whose op is new to the schedule, priced by NEAREST in it; the pool's only where it has the pool"""
    rkey = lambda r: (r["op"], r["id"].lower().removeprefix("0x"), r["stmtLen"])  # noqa: E731
    pool = any(r["op"] == 11 for r in sched["pqz"])
    for (op, name), near in NEAREST.items():
        have = {rkey(r) for r in sched["pqz"]}
        mine = sorted(k for k, v in keys.items() if (k[0], v[0]) == (op, name))
        if (name == "pool" and not pool) or not mine or have >= set(mine):
            continue
        if have & set(mine):
            sys.exit(f"{sched['timestamp']}: some op {op} {name} rows exist already, not all")
        for k in mine:
            sel = keys[k][1]
            of = lambda r: (r["op"], *keys.get(rkey(r), ("", 0))[:1], r.get("auditorOn", keys.get(rkey(r), ("", 0))[1]))  # noqa: E731
            group = sorted((r["stmtLen"], r["gas"]) for r in sched["pqz"] if of(r) == (*near, sel))
            if not group:
                sys.exit(f"{sched['timestamp']}: no op {near[0]} {near[1]} row of group {sel} to price op {op} from")
            rank = sorted(x[2] for x in mine if keys[x][1] == sel).index(k[2])
            base = max(g for _, g in group[: rank + 1])
            what = f"matrix {sel}" if name == "pool" else f"auditor flag {sel}"
            rule = (
                f"provisional: the dearest of op {near[0]}'s {near[1]} rows of {what} up to rank {rank} by statement length,"
                f" x {FACTOR}"
            )
            gas = int(round(base * FACTOR / 1000.0)) * 1000
            sched["pqz"].append({"op": op, "id": "0x" + k[1], "stmtLen": k[2], "gas": gas, "provisional": rule})
            print(f"{sched['timestamp']}: op {op} {name} stmtLen {k[2]:,}: {gas:,} ({rule}, base {base:,})")


def add_new(engine, corpus, pool_dir, first="0", chainspec=""):
    """--new: the provisional rows of every new op added to each schedule of <engine> from index <first> on, every other byte
    kept; <engine> is an engine file or, with a fifth argument "chainspec", a chain spec holding one"""
    j = json.load(open(engine))
    keys = library_keys(corpus, pool_dir)
    for s in (j["engine"]["Pqz"] if chainspec else j)["schedules"][int(first) :]:
        add_rows(s, keys)
    text = open(engine).read()
    end = "\n" if text.endswith("\n") else ""
    open(engine, "w").write(json.dumps(j, indent=2 if text.startswith("{\n  ") else 1) + end)


def check():
    """--check (fndsa-precompile FP-4): a one-row corpus over a live schedule with each optional key present, then absent
    (fixture values, not prices): a present key is carried at its value, an absent one stays absent."""
    new_id = "22" * 32
    b = bytearray(69)
    b[0], b[1:5], b[37:69] = 1, (1000).to_bytes(4, "big"), bytes.fromhex(new_id)
    live = {
        "timestamp": "0x0",
        "pqz": [{"op": 1, "id": "0x" + PQZL_V3, "stmtLen": 900, "gas": 2000}],
        "selftestGas": 1000,
        "mldsa44Gas": 6600,
        "mldsa65Gas": 9100,
    }
    with tempfile.TemporaryDirectory() as d:
        corpus, eng, out = (os.path.join(d, f) for f in ("corpus.jsonl", "e.json", "o.json"))
        open(corpus, "w").write(json.dumps({"kind": "honest", "op": 1, "id": "pqzl", "input": b.hex()}) + "\n")
        for k in OPTIONAL:
            for present in (True, False):
                json.dump({"schedules": [live | ({k: 14_000} if present else {})]}, open(eng, "w"))
                s = main(corpus, eng, out, "1.0")
                assert s == json.load(open(out))["schedules"][0], k
                assert s["pqz"] == [{"op": 1, "id": "0x" + new_id, "stmtLen": 1000, "gas": 2000}], s
                assert (s.get(k), (s["mldsa44Gas"], s["mldsa65Gas"])) == (
                    (14_000 if present else None),
                    (6600, 9100),
                ), (k, s)
                assert not set(OPTIONAL) - {k} & set(s), (k, s)
                print(f"  {k} {'present: carried' if present else 'absent: absent'}")
        json.dump({"schedules": [live | {k: 14_000 + i for i, k in enumerate(OPTIONAL)}]}, open(eng, "w"))
        s = main(corpus, eng, out, "1.0")
        assert [s.get(k) for k in OPTIONAL] == [14_000, 14_001, 14_002], s
    check_new()
    print("provisional-rows --check: ok")


def check_new():
    """add_rows on made-up rows: the dearest up to the rank within the group, x 1.3; a new op priced from a new op; no
    pool row without the pool; a second pass adds nothing; a half-filled op is refused; an opening-only tag is no key"""
    keys = {(7, "aa", 10): ("pqzl", 0), (7, "aa", 20): ("pqzl", 0), (16, "bb", 5): ("pqzl_tax", 0)}
    keys |= {(16, "bb", 6): ("pqzl_tax", 0), (19, "cc", 8): ("pqzl_aud2", 0), (20, "dd", 9): ("pool", "mds")}
    row = lambda op, i, n, g, **k: {"op": op, "id": "0x" + i, "stmtLen": n, "gas": g} | k  # noqa: E731
    base = [row(7, "aa", 10, 9000, legs=1, auditorOn=0), row(7, "aa", 20, 5000, legs=2, auditorOn=0)]
    base.append(row(7, "aa", 20, 90_000, legs=1, auditorOn=1))  # another group's
    s = {"timestamp": "0x0", "pqz": list(base)}
    add_rows(s, keys)
    got = [(r["op"], r["stmtLen"], r["gas"], r["provisional"][:12]) for r in s["pqz"][3:]]
    assert got == [(16, 5, 12_000, "provisional:"), (16, 6, 12_000, "provisional:"), (19, 8, 16_000, "provisional:")], (
        got
    )
    assert s["pqz"][:3] == base
    add_rows(s, keys)
    assert len(s["pqz"]) == 6, "a second pass"
    del s["pqz"][3]
    try:
        add_rows(s, keys)
    except SystemExit as e:
        assert "some op 16 pqzl_tax rows exist already" in str(e), e
    else:
        raise AssertionError("a half-filled op accepted")
    with tempfile.TemporaryDirectory() as d:
        r = {"op": 22, "psid": "0xEE", "matrix": "mds"}
        two = [r | {"stmtLen": 7, "openingOnly": True}, r | {"stmtLen": 8, "openingOnly": False}]
        for name, rows in (("stmts.json", []), ("stmts-aud2.json", two), ("corpus.jsonl", None)):
            with open(os.path.join(d, name), "w") as f:
                f.write("" if rows is None else json.dumps({"rows": rows}))
        got = library_keys(os.path.join(d, "corpus.jsonl"), d)
        assert got == {(22, "ee", 8): ("pool", "mds")}, f"an opening-only tag keyed: {got}"


if __name__ == "__main__":
    if sys.argv[1:2] == ["--new"]:
        add_new(*sys.argv[2:])
    else:
        check() if sys.argv[1:] == ["--check"] else main(*sys.argv[1:])
