#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The calibration of the taxed payments' precompile rows, op 16 (from the balance) and op 17 (from the pool); plan
2026-12-22-pqz-taxed-payment B1, owner 2026-12-26. Run on a quiet machine, the image built before:

  python3 -I pqz-core/nethermind/runs/2026-12-26-tax-calib.py run         the measurement, then `price`; the same command resumes
      ... estimate      every step at --n 1 (no quiet host needed, no figure used): proves the steps, prints the run's length
      ... dry           every input of the steps' rows answered once by the image, no clock
      ... price         the figures of the two passes, the controls, <date>-tax-<set>-prices.json
      ... install       the figures into chain/ (n2304-kmax4096: engine-pqz.json; else the set's provisional file, op 16)
      ... --self-test   the quiet check, the parser, the figure rule and the install on fixtures
  PQZ_SET=<set> (default n2304-kmax4096, the SCaaS testnet's), label taxcal-<set>, image
  `CALIB=1 PQZ_SET=<set> build-image.sh taxcal-<set>`; CAPPED_SLOTS / CAPPED_SLOT as scripts/capped reads them.

A pass is three steps, each a process with its own t_ecMul (a set without a pool: op16 alone):
  op16  the four S = 0 forms of PQZL_TAX_ID          controls: op 1's two PQZL rows
  mds   op 17's rows of the mds tax pool id          control: op 11's longest row of the mds pool id
  p2    op 17's rows of the p2 tax pool id           control: op 11's longest row of the p2 pool id
Rule (CTR-PQZ-0011 #calibration-passes, D6): a pass gives gas = 1000 * ceil(6000 * t_row / t_ecMul / 1000), t_row the larger
of the p99 of the valid and of the adversarial inputs, n = 1000 each; the price is the largest gas of the two passes, which
replaces the provisional one, lower or higher; a t_row over 60 ms goes to the owner (CTR-PQZ-0009). Quiet, before each step:
no scripts/capped slot held by any session and the 1-minute load under 3.0 (polled for QUIET_WAIT s, default 300, the
load of the step before decays; then refused, rc 3); a slot held at a step's end discards the step, which is run once more.
"""

import fcntl
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time

NM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(NM))
SET = os.environ.get("PQZ_SET", "n2304-kmax4096")
LABEL = f"taxcal-{SET}"
# what a later round's calibration sets on this module and reuses (2026-12-30-aud2-calib.py): its rows, its file name, its
# dry selection
NAME, POOL_OPS, ORDINARY, ORDINARY_ROWS = "tax", (17,), "16", 4
priced = lambda r: r["op"] in (16, 17)
RUNS = os.path.join(NM, "runs")
LOCKS = os.path.expanduser("~/.cache/r3-locks")
LOAD, PASSES, N, MARGIN = 3.0, (1, 2), 1000, 0.12
ESTIMATE = os.path.join(NM, "bin", "tax-estimate")
# spec 2026-12-22-pqz-pool-taxed-payment §10: up to this price a registry-key payment's regular gas is its calldata floor
FLOOR_PRICE = {("n2304-kmax4096", 74928): 9_435_284, ("n2304-kmax4096", 93616): 9_476_471}
say = lambda *a: print(time.strftime("%H:%M:%S"), *a, flush=True)
key = lambda r: (r["op"], r["id"].lower(), r["stmtLen"])


def held(locks=None):
    """the capped slot files a process holds"""
    out = []
    for f in sorted(glob.glob(os.path.join(locks or LOCKS, "heavy*"))):
        if not re.fullmatch(r"heavy(\.\d+)?", os.path.basename(f)):
            continue
        with open(f) as h:
            try:
                fcntl.flock(h, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                out.append(os.path.basename(f))
    return out


def not_quiet(locks=None, loadavg="/proc/loadavg"):
    """why the host is not quiet, or None"""
    if h := held(locks):
        return f"capped slot held: {' '.join(h)}"
    load = float(open(loadavg).read().split()[0])
    return None if load < LOAD else f"1-minute load {load} not under {LOAD}"


def pool_rows():
    """{matrix: (control selector, [the POOL_OPS' selectors])} from the set's pool vectors; {} for a set without a pool"""
    f = os.path.join(ROOT, "smartcontracts/vectors/pqz-pool", SET, "stmts.json")
    if not os.path.exists(f):
        return {}
    rows, out = json.load(open(f))["rows"], {}
    if NAME != "tax":
        rows += [
            r
            for r in json.load(open(os.path.join(os.path.dirname(f), f"stmts-{NAME}.json")))["rows"]
            if not r["openingOnly"]
        ]
    sel = lambda r: f"{r['op']}:{r['psid'][2:10]}:{r['stmtLen']}"
    for m in ("mds", "p2"):
        of = lambda op: [r for r in rows if r["op"] == op and r["matrix"] == m]
        out[m] = (sel(max(of(11), key=lambda r: r["stmtLen"])), sorted({sel(r) for op in POOL_OPS for r in of(op)}))
    return out


def steps():
    # the sorted key list of --ops 1,16: op 1's PQZH rows (absent at n2816-kmax65536), its two PQZL rows, op 16's four
    pool = pool_rows()
    first = 2 if pool else 0
    s = {"op16": ["--ops", "1,16", "--keys", f"{first}-{first + 5}"]}
    for m, (control, tax) in pool.items():
        s[m] = ["--ops", "11,13,17", "--pool-rows", ",".join([control, *tax])]
    return s


def want_rows():
    """the rows to price: op 16's of the provisional file (one per S = 0 form), op 17's of the vectors"""
    f = os.path.join(NM, "chain", f"engine-pqz-provisional-{SET.split('-')[0]}.json")
    r16 = [r for r in json.load(open(f))["schedules"][0]["pqz"] if r["op"] == 16]
    return [(16, r["id"][2:10], r["stmtLen"]) for r in r16] + [
        (int(o), i, int(n)) for _, tax in pool_rows().values() for o, i, n in (s.split(":") for s in tax)
    ]


def names():
    """{"<an id's name>_id": id hex} of the set"""
    j = json.load(open(os.path.join(ROOT, "pqz-core/params/sets", SET, "set.json")))
    return {k: v for k, v in j.items() if k.endswith("_id") and isinstance(v, str) and v}


def parse(txt):
    """a pass' text: ({(op, id8, stmtLen): {p50, adv, t, gas}}, t_ecMul ms); the columns by the table's own header (the
    saved passes have no p95), the ordinary table names its id by name"""
    rows, named = {}, names()
    head = []
    for line in txt.splitlines():
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if "t_row ms" in c:
            head = c
        elif len(c) == len(head) and re.fullmatch(r"\d+", c[0]):
            r = dict(zip(head, c))
            if int(c[0]) in POOL_OPS and "via dearest" in r["valid inputs"]:
                sys.exit(f"op {c[0]} {c[1]} {c[2]}: no proof of its own in the image ({r['valid inputs']})")
            rows[(int(c[0]), named.get(f"{c[1]}_id", c[1])[:8], int(c[2].split()[0]))] = {
                "p50": float(r["p50 valid ms"]),
                "adv": float(r["p99 adversarial ms"]),
                "t": float(r["t_row ms"]),
                "gas": int(r["gas"].replace(",", "")),
            }
    m = re.search(r"t_ecMul median ([\d.]+) ms", txt)
    return rows, float(m[1]) if m else None


def written(txt_path):
    """the schedule rows a pass wrote beside its text"""
    return json.load(open(txt_path[:-4] + "-engine-pqz.json"))["schedules"][0]["pqz"]


def gases(txt_path):
    return {(x["op"], x["id"][2:10], x["stmtLen"]): x["gas"] for x in written(txt_path)}


def done(p, step, runs=None):
    """the newest finished text of a step of a pass, or None"""
    for f in sorted(glob.glob(os.path.join(runs or RUNS, f"*-calib-{LABEL}-pass{p}-{step}.txt")), reverse=True):
        t = open(f).read()
        if "\n# quiet (" in t and "# DISCARDED" not in t and os.path.exists(f[:-4] + "-engine-pqz.json"):
            return f
    return None


def launch(p, step, args, runs, expect=None):
    """calibrate.sh under scripts/capped with a line every 30 s; (its rc, the seconds since capped got its slot)"""
    env = os.environ | {"PASS": str(p), "STEP": step, "RUNS": runs}
    env.setdefault("CAPPED_SLOTS", "5")
    log = os.path.join(runs, f"{time.strftime('%F')}-calib-{LABEL}-pass{p}-{step}.out.log")
    cmd = [os.path.join(ROOT, "scripts/capped"), os.path.join(NM, "calibrate.sh"), LABEL, *args]
    t0 = shown = time.time()
    waiting, rc = True, None
    with open(log, "w") as o:
        c = subprocess.Popen(cmd, stdout=o, stderr=subprocess.STDOUT, env=env, cwd=ROOT)
        while rc is None:
            try:
                rc = c.wait(1)
            except subprocess.TimeoutExpired:
                if waiting and "[capped] slot acquired" in open(log).read():
                    waiting, t0 = False, time.time()
                if time.time() - shown >= 30:
                    shown = time.time()
                    load = open("/proc/loadavg").read().split()[0]
                    of = "waiting for the slot" if waiting else f"of about {expect:.0f}" if expect else ""
                    say(f"  {step}: {shown - t0:.0f} s {of}, load {load}, slots {' '.join(held())}")
    if rc:
        say(f"FAIL {step} pass {p}: rc {rc}:", "".join(open(log).readlines()[-3:]).strip())
    return rc, time.time() - t0


def estimated():
    f = os.path.join(ESTIMATE, f"{SET}.json")
    return json.load(open(f)) if os.path.exists(f) else {}


def run():
    todo = [(p, s, a) for p in PASSES for s, a in steps().items()]
    est = estimated()
    left = sum(est.get(s, 0) for p, s, _ in todo if not done(p, s))
    say(f"set {SET}: {len(todo)} steps, about {left / 60:.0f} min left" if est else f"set {SET}: {len(todo)} steps")
    for i, (p, step, args) in enumerate(todo, 1):
        name = f"step {i}/{len(todo)} pass {p} {step}"
        if done(p, step):
            say(f"{name}: skip (done)")
            continue
        for attempt in (1, 2):
            until = time.time() + int(os.environ.get("QUIET_WAIT", 300))
            while why := not_quiet():
                if time.time() > until:
                    say(f"{name}: REFUSED, not a quiet host: {why}")
                    return 3
                say(f"{name}: waiting, {why}")
                time.sleep(15)
            stem = os.path.join(RUNS, f"{time.strftime('%F')}-calib-{LABEL}-pass{p}-{step}")
            for f in glob.glob(stem + ".txt") + glob.glob(stem + "-*.json"):  # a stopped or discarded try
                os.rename(f, f"{f}.discarded-{time.strftime('%H%M%S')}.log")
            load = open("/proc/loadavg").read().split()[0]
            say(f"{name}: start, load {load}")
            rc, _ = launch(p, step, args + ["--n", str(N), "--cold", "0", "--no-pq"], RUNS, est.get(step))
            if rc:
                return rc
            h = held()
            with open(stem + ".txt", "a") as o:
                o.write(f"# quiet (CTR-PQZ-0011 #calibration-passes): start 1-minute load {load}; capped slots held ")
                o.write(f"at the start: none; at the end: {' '.join(h) or 'none'}\n")
                if h:
                    o.write(f"# DISCARDED: capped slot held at the step's end: {' '.join(h)}\n")
            if not h:
                say(f"{name}: ok")
                break
            say(f"{name}: DISCARDED, capped slot held at the end: {' '.join(h)}")
        else:
            say(f"{name}: REFUSED, discarded twice")
            return 3
    return price()


def estimate():
    """each step at --n 1: its elapsed time (start-up, corpus, t_ecMul, warm calls) + N calls of each timed group"""
    os.makedirs(ESTIMATE, exist_ok=True)
    out = {}
    for step, args in steps().items():
        for f in glob.glob(os.path.join(ESTIMATE, f"*-{LABEL}-pass0-{step}*")):
            os.remove(f)
        rc, base = launch(0, step, args + ["--n", "1", "--cold", "0", "--no-pq"], ESTIMATE)
        if rc:
            return rc
        rows, _ = parse(open(glob.glob(os.path.join(ESTIMATE, f"*-{LABEL}-pass0-{step}.txt"))[0]).read())
        # four groups a row: valid; proof bit flips, the last statement word and the negatives
        out[step] = base + sum(N * (r["p50"] + 3 * r["adv"]) / 1000 for r in rows.values())
        say(f"{step}: {len(rows)} rows, {base:.0f} s at one iteration, about {out[step]:.0f} s at n = {N}")
    json.dump(out, open(os.path.join(ESTIMATE, f"{SET}.json"), "w"))
    say(f"set {SET}: about {len(PASSES) * sum(out.values()) / 60:.0f} min for {len(PASSES)} passes")
    return 0


def dry():
    os.makedirs(ESTIMATE, exist_ok=True)
    for f in glob.glob(os.path.join(ESTIMATE, f"*-{LABEL}-pass9-dry*")):
        os.remove(f)
    pool = pool_rows()
    args = (
        [
            "--ops",
            ",".join(["11", "13", ORDINARY, *map(str, POOL_OPS)]),
            "--pool-rows",
            ",".join(s for c, t in pool.values() for s in [c, *t]),
        ]
        if pool
        else ["--ops", ORDINARY]
    )
    rc, _ = launch(9, "dry", args + ["--dry"], ESTIMATE)
    if rc:
        return rc
    txt = open(glob.glob(os.path.join(ESTIMATE, f"*-{LABEL}-pass9-dry.txt"))[0]).read()
    ids = {i for _, i, _ in want_rows()} | {
        n.removesuffix("_id") for n, i in names().items() if i[:8] in {w[1] for w in want_rows()}
    }
    got = [ln for ln in txt.splitlines() if (m := re.match(r"\| \d+ \| (\w+) \|", ln)) and m[1] in ids]
    via = [ln for ln in got if "via dearest" in ln]
    say(f"{len(got)} {NAME} rows of {len(want_rows())}, {len(via)} without a proof of their own")
    print("\n".join(ln for ln in txt.splitlines() if "dry:" in ln or ln.startswith("corpus inputs") or "sha256" in ln))
    return int(len(got) != len(want_rows()) or bool(via))


def figures(passes, want):
    """{row: (gas per pass, the price, the largest t_row)}: the price is the largest gas; a pass without a row refused"""
    if len(passes) < 2:
        sys.exit(f"{len(passes)} pass(es), at least 2")
    out = {}
    for k in want:
        if miss := [i for i, p in enumerate(passes, 1) if k not in p]:
            sys.exit(f"row {k} absent from pass {miss}")
        g = [p[k]["gas"] for p in passes]
        out[k] = (g, max(g), max(p[k]["t"] for p in passes))
    return out


def saved_controls():
    """{row: the median p50 ms} of the set's saved quiet passes of 2026-12-13"""
    p50 = {}
    for f in glob.glob(os.path.join(RUNS, f"2026-12-13-calib-l1final-{SET}-pass[1-9]-ops*.txt")):
        for k, r in parse(open(f).read())[0].items():
            p50.setdefault(k, []).append(r["p50"])
    return {k: sorted(v)[len(v) // 2] for k, v in p50.items()}


def price():
    passes, ec = [], []
    for p in PASSES:
        rows = {}
        for step in steps():
            f = done(p, step)
            if not f:
                sys.exit(f"pass {p} {step}: not done")
            r, t = parse(open(f).read())
            if gases(f) != {k: v["gas"] for k, v in r.items()}:
                sys.exit(f"{f}: its table and its -engine-pqz.json differ")
            rows |= r
            ec.append(t)
        passes.append(rows)
    want = want_rows()
    fig = figures(passes, want)
    rc = 0
    print(f"set {SET}; t_ecMul per step {ec} ms")
    print("| op | id | stmtLen | gas per pass | price | largest t_row ms |\n|---|---|---|---|---|---|")
    for (op, i, n), (g, v, t) in fig.items():
        note = " OVER 60 ms: to the owner (CTR-PQZ-0009)" if t > 60 else ""
        rc |= t > 60
        c = FLOOR_PRICE.get((SET, n)) if op == 17 else None
        note += f" above {c:,}: the calldata floor no longer decides (pool spec §10)" if c and v > c else ""
        print(f"| {op} | {i} | {n} | {' / '.join(f'{x:,}' for x in g)} | {v:,} | {t}{note} |")
    print("controls (p50 valid ms; agree within 12 %):")
    for k, was in sorted(saved_controls().items()):
        if k in passes[0]:
            now = [p[k]["p50"] for p in passes]
            ok = all(abs(x / was - 1) <= MARGIN for x in now)
            verdict = "agree" if ok else "DIFFER, to the owner"
            print(f"  op {k[0]} {k[1]} {k[2]}: {now} against {was} saved 2026-12-13: {verdict}")
            rc |= not ok
    ids = {x["id"][2:10]: x["id"] for step in steps() for x in written(done(1, step))}
    rows = [{"op": o, "id": ids[i], "stmtLen": n, "gas": v[1]} for (o, i, n), v in fig.items()]
    # `install` reads *-prices.json: with a row or a control for the owner the file is held
    out = os.path.join(RUNS, f"{time.strftime('%F')}-{NAME}-{SET}-prices{'-held' if rc else ''}.json")
    with open(out, "w") as o:
        o.write(json.dumps({"schedules": [{"timestamp": "0x0", "pqz": rows}]}, indent=2) + "\n")
    print(f"{len(rows)} prices: {os.path.relpath(out, ROOT)}{'; held for the owner, not installed' if rc else ''}")
    return int(rc)


def install_text(text, prices):
    """the schedule file with every `priced` row at its price, `provisional` gone, nothing else changed"""
    j = json.loads(text)
    end = text[len(text.rstrip("\n")) :]
    if json.dumps(j, indent=2) + end != text:
        sys.exit("the schedule file is not json.dumps(indent=2): a rewrite would touch other lines")
    p = {key(r): r["gas"] for r in prices}
    n = 0
    for s in j["schedules"]:
        for r in s["pqz"]:
            if priced(r):
                if key(r) not in p:
                    sys.exit(f"no price for {key(r)}")
                r["gas"] = p[key(r)]
                r.pop("provisional", None)
                n += 1
        pool = [r["gas"] for r in s["pqz"] if r["op"] in (8, 9, 10, 11, 12, 14, 17, 20, 21, 22)]
        if pool and min(pool) != s["poolSelftestGas"]:
            sys.exit(f"poolSelftestGas {s['poolSelftestGas']} is not the smallest pool row {min(pool)}: to the owner")
    return json.dumps(j, indent=2) + end, n


def install():
    f = sorted(glob.glob(os.path.join(RUNS, f"*-{NAME}-{SET}-prices.json")))
    if not f:
        sys.exit("no prices file: `price` first")
    name = "engine-pqz.json" if SET == "n2304-kmax4096" else f"engine-pqz-provisional-{SET.split('-')[0]}.json"
    dst = os.path.join(NM, "chain", name)
    text, n = install_text(open(dst).read(), json.load(open(f[-1]))["schedules"][0]["pqz"])
    open(dst, "w").write(text)
    print(f"chain/{name}: {n} rows from {os.path.basename(f[-1])}")
    return 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        la = os.path.join(d, "loadavg")
        for n in ("heavy", "heavy.5", "heavy.notes"):
            open(os.path.join(d, n), "w").close()
        for load, bad in (("2.99", False), ("3.00", True)):
            open(la, "w").write(load + " 1 1 1/1 1\n")
            assert bool(not_quiet(d, la)) == bad, load
        open(la, "w").write("0.10 1 1 1/1 1\n")
        for n, bad in (("heavy", True), ("heavy.5", True), ("heavy.notes", False)):
            with open(os.path.join(d, n)) as h:
                fcntl.flock(h, fcntl.LOCK_EX)
                assert bool(not_quiet(d, la)) == bad, n
        assert not_quiet(d, la) is None
        # a finished step counts, a discarded or an unfinished one does not
        f = os.path.join(d, f"2026-12-26-calib-{LABEL}-pass1-op16")
        open(f + "-engine-pqz.json", "w").write("{}")
        for tail, ok in (("", False), ("# quiet (x)\n", True), ("# quiet (x)\n# DISCARDED: x\n", False)):
            open(f + ".txt", "w").write("x\n" + tail)
            assert bool(done(1, "op16", d)) == ok, tail
    k = (16, "aa", 1)
    row = lambda g, t=1.0: {k: {"gas": g, "t": t, "p50": 1.0}}
    assert figures([row(5), row(7, 61.0)], [k])[k] == ([5, 7], 7, 61.0)
    for bad in ([row(5)], [row(5), {}]):
        try:
            figures(bad, [k])
            raise AssertionError(bad)
        except SystemExit:
            pass
    # the parser on a saved pass of each kind: its table equals its schedule rows
    n = 0
    for f in glob.glob(os.path.join(RUNS, f"2026-12-13-calib-l1final-{SET}-pass1-ops*.txt")):
        got = parse(open(f).read())[0]
        gas = gases(f) if got else {}
        assert all(gas[k] == r["gas"] for k, r in got.items() if k[0] != 7) and got.keys() == gas.keys(), (
            f
        )  # op 7: a key per shape
        n += len(got)
    assert n, "no saved row parsed"
    # every step's control has a saved p50; the rows are the schedule's own
    want = want_rows()
    assert len(set(want)) == len(want) and sum(r[0] in map(int, ORDINARY.split(",")) for r in want) == ORDINARY_ROWS
    # install on the set's own file: only taxed rows change; a missing price refused
    for name in (
        {"engine-pqz.json", f"engine-pqz-provisional-{SET.split('-')[0]}.json"}
        if SET == "n2304-kmax4096"
        else {f"engine-pqz-provisional-{SET.split('-')[0]}.json"}
    ):
        text = open(os.path.join(NM, "chain", name)).read()
        rows = {key(r): r for s in json.loads(text)["schedules"] for r in s["pqz"] if priced(r)}
        assert {(o, i[2:10], n) for o, i, n in rows} <= set(want), name
        new, n = install_text(text, [dict(r, gas=9_000_001) for r in rows.values()])
        a, b = json.loads(text), json.loads(new)
        for x, y in zip(a["schedules"], b["schedules"]):
            for r, q in zip(x["pqz"], y["pqz"]):
                assert q == (
                    {**{k: v for k, v in r.items() if k != "provisional"}, "gas": 9_000_001} if priced(r) else r
                )
            assert {k: v for k, v in x.items() if k != "pqz"} == {k: v for k, v in y.items() if k != "pqz"}
        assert n >= 4
        try:
            install_text(text, list(rows.values())[1:])
            raise AssertionError("a missing price")
        except SystemExit:
            pass
    print(f"self-test: ok ({SET}: {len(want)} rows, steps {', '.join(steps())})")
    return 0


def main(doc):
    cmds = {"run": run, "estimate": estimate, "dry": dry, "price": price, "install": install, "--self-test": self_test}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(doc)
    sys.exit(cmds[sys.argv[1]]())


if __name__ == "__main__":
    main(__doc__)
