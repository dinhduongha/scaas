#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The calibration of the taxed payments' precompile rows, op 16 (from the balance) and op 17 (from the pool); plan
2026-12-22-pqz-taxed-payment B1, owner 2026-12-26. Run on a quiet machine, the image built before:

  python3 -I pqz-core/nethermind/runs/2026-12-26-tax-calib.py run         the measurement, then `price`; the same command resumes
      ... estimate      every step at --n 1 (no quiet host needed, no figure used): proves the steps, prints the run's length
      ... dry           every input of the steps' rows answered once by the image, no clock
      ... price         the figures of the two passes, the controls, <date>-tax-<set>-prices.json
      ... install       the figures into chain/ (n2304-kmax4096: engine-pqz.json; else the set's provisional file, op 16);
                        refused while the newest price file is a held one: after the owner's word on its figures,
                        `install --accept-held <that file>`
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
A pass counts only if it was made by the set's pinned library (SelfTest.cs) and all of them by one image. The prices are held
for the owner (rc 1) for a row over 60 ms, t_ecMul more than 12 % apart between two steps, or a control more than 12 % off its
saved p50 or above its installed price (#calibration-raise); a control without a saved figure is refused.
"""

import contextlib
import fcntl
import glob
import io
import json
import os
import re
import shutil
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
RUNS, CHAIN = os.path.join(NM, "runs"), os.path.join(NM, "chain")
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
    f = os.path.join(CHAIN, f"engine-pqz-provisional-{SET.split('-')[0]}.json")
    r16 = [r for r in json.load(open(f))["schedules"][0]["pqz"] if r["op"] == 16]
    return [(16, r["id"][2:10], r["stmtLen"]) for r in r16] + [
        (int(o), i, int(n)) for _, tax in pool_rows().values() for o, i, n in (s.split(":") for s in tax)
    ]


def names():
    """{"<an id's name>_id": id hex} of the set"""
    j = json.load(open(os.path.join(ROOT, "pqz-core/params/sets", SET, "set.json")))
    return {k: v for k, v in j.items() if k.endswith("_id") and isinstance(v, str) and v}


def library():
    """the sha256 the plugin's source pins for the set's libpqz_ffi.so"""
    src = open(os.path.join(NM, "Nethermind.Pqz", "SelfTest.cs")).read()
    [sha] = re.findall(rf'Set = "{SET}", .*ExpectedLibrarySha256 = "([0-9a-f]{{64}})"', src)
    return sha


def present_image():
    """the id of the set's calibration image on this host"""
    tag = f"scaas/nethermind-pqz:2.2.0-{LABEL}-calib"
    c = subprocess.run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], capture_output=True, text=True)
    return c.stdout.strip().removeprefix("sha256:") if c.returncode == 0 else sys.exit(f"no image {tag}")


def parse(txt):
    """a pass' text: ({(op, id8, stmtLen): {p50, adv, t, gas}}, the M gas per ms of its t_ecMul, which is printed finer than
    t_ecMul itself); the columns by the table's own header (the saved passes have no p95), the ordinary table names its id by
    name"""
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
    m = re.search(r"t_ecMul median .* ([\d.]+) M gas per ms", txt)
    return rows, float(m[1]) if m else None


def written(txt_path):
    """the schedule rows a pass wrote beside its text"""
    return json.load(open(txt_path[:-4] + "-engine-pqz.json"))["schedules"][0]["pqz"]


def gases(txt_path):
    return {(x["op"], x["id"][2:10], x["stmtLen"]): x["gas"] for x in written(txt_path)}


def texts(p, step, runs=None):
    """the texts of a step of a pass, the newest first"""
    return sorted(glob.glob(os.path.join(runs or RUNS, f"*-calib-{LABEL}-pass{p}-{step}.txt")), reverse=True)


def image_of(txt_path):
    m = re.search(r"^# image \S+ sha256:([0-9a-f]{64});", open(txt_path).read(), re.M)
    return m and m[1]


def unfit(txt_path, image=None):
    """why a step's text does not count, or None: finished, by the pinned library and, if named, by this image"""
    t = open(txt_path).read()
    if "\n# quiet (" not in t or "# DISCARDED" in t or not os.path.exists(txt_path[:-4] + "-engine-pqz.json"):
        return "unfinished or discarded"
    m = re.search(r"^# libpqz_ffi\.so .* sha256 ([0-9a-f]{64});", t, re.M)
    if not m or m[1] != library():
        return f"library {m and m[1]}, not the set's pinned {library()}"
    if image and image_of(txt_path) != image:
        return f"image {image_of(txt_path)}, not {image}"
    return None


def done(p, step, runs=None, image=None):
    """the newest text of a step of a pass that counts, or None"""
    return next((f for f in texts(p, step, runs) if not unfit(f, image)), None)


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
    est, image = estimated(), present_image()
    left = sum(est.get(s, 0) for p, s, _ in todo if not done(p, s, image=image))
    say(f"set {SET}: {len(todo)} steps, about {left / 60:.0f} min left" if est else f"set {SET}: {len(todo)} steps")
    for i, (p, step, args) in enumerate(todo, 1):
        name = f"step {i}/{len(todo)} pass {p} {step}"
        if done(p, step, image=image):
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
                if why := unfit(stem + ".txt", image):
                    say(f"FAIL {name}: {why}")
                    return 1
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


def target():
    """the schedule file `install` writes"""
    name = "engine-pqz.json" if SET == "n2304-kmax4096" else f"engine-pqz-provisional-{SET.split('-')[0]}.json"
    return os.path.join(CHAIN, name)


def installed():
    """{row: its schedule row} of that file's last schedule"""
    return {(r["op"], r["id"][2:10], r["stmtLen"]): r for r in json.load(open(target()))["schedules"][-1]["pqz"]}


def price():
    want, saved = want_rows(), saved_controls()
    passes, ec, images, controls = [], [], {}, set()
    for p in PASSES:
        rows = {}
        for step in steps():
            f = done(p, step)
            if not f:
                why = "".join(f"; {os.path.basename(x)}: {unfit(x)}" for x in texts(p, step))
                sys.exit(f"pass {p} {step}: not done{why}")
            r, t = parse(open(f).read())
            if gases(f) != {k: v["gas"] for k, v in r.items()}:
                sys.exit(f"{f}: its table and its -engine-pqz.json differ")
            rows |= r
            ec.append(t)
            images.setdefault(image_of(f), f"{os.path.basename(f)}: image {image_of(f)}")
            step_controls = set(r) - set(want)
            if not step_controls or (none := step_controls - saved.keys()):
                sys.exit(f"pass {p} {step}: a control with no saved figure: {none if step_controls else 'no control'}")
            controls |= step_controls
        passes.append(rows)
    if len(images) > 1:
        sys.exit(f"more than one image: {'; '.join(images.values())}")
    fig = figures(passes, want)
    spread = max(ec) / min(ec) - 1
    rc = int(spread > MARGIN)
    verdict = "DIFFER, to the owner" if rc else "agree"
    print(f"set {SET}; t_ecMul as M gas per ms, per step {ec}: {spread:.1%} apart, {verdict}")
    print("| op | id | stmtLen | gas per pass | price | largest t_row ms |\n|---|---|---|---|---|---|")
    for (op, i, n), (g, v, t) in fig.items():
        note = " OVER 60 ms: to the owner (CTR-PQZ-0009)" if t > 60 else ""
        rc |= t > 60
        c = FLOOR_PRICE.get((SET, n)) if op == 17 else None
        note += f" above {c:,}: the calldata floor no longer decides (pool spec §10)" if c and v > c else ""
        print(f"| {op} | {i} | {n} | {' / '.join(f'{x:,}' for x in g)} | {v:,} | {t}{note} |")
    print(
        "controls (p50 valid ms, agree within 12 %; the largest gas against the installed price, #calibration-raise):"
    )
    now = installed()
    for k, (g, most, _) in sorted(figures(passes, sorted(controls)).items()):
        p50, was = [p[k]["p50"] for p in passes], saved[k]
        ok = all(abs(x / was - 1) <= MARGIN for x in p50)
        print(f"  op {k[0]} {k[1]} {k[2]}: {p50} against {was} saved: {'agree' if ok else 'DIFFER, to the owner'}")
        above = k in now and most > now[k]["gas"]
        verdict = "ABOVE, a raise, to the owner" if above else "not above" if k in now else "nothing to compare"
        price_now = f"{now[k]['gas']:,}" if k in now else "no price"
        print(f"    gas {most:,} against {price_now} installed: {verdict}")
        rc |= not ok or above
    ids = {x["id"][2:10]: x["id"] for step in steps() for x in written(done(1, step))}
    rows = [{"op": o, "id": ids[i], "stmtLen": n, "gas": v[1]} for (o, i, n), v in fig.items()]
    # with a row or a control for the owner the file is held; a day has one price file, the other kind's is set aside
    stem = os.path.join(RUNS, f"{time.strftime('%F')}-{NAME}-{SET}-prices")
    out, other = (stem + s for s in (("-held.json", ".json") if rc else (".json", "-held.json")))
    if os.path.exists(other):
        os.rename(other, f"{other}.superseded-{time.strftime('%H%M%S')}.log")
    j = {"library": library(), "image": next(iter(images)), "schedules": [{"timestamp": "0x0", "pqz": rows}]}
    with open(out, "w") as o:
        o.write(json.dumps(j, indent=2) + "\n")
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


def beside(text):
    """[(path, text)] of the files that hold the schedule file's rows too; it exits if one cannot be written"""
    return []


def install(held=None):
    """the newest price file into the schedule file; `held`: the path of a held one the owner accepted"""
    is_held = lambda f: f.endswith("-held.json")
    every = glob.glob(os.path.join(RUNS, f"*-{NAME}-{SET}-prices*.json"))
    if not every:
        sys.exit("no prices file: `price` first")
    f = max(every, key=lambda f: (os.path.basename(f)[:10], is_held(f)))
    if held and not (is_held(f) and os.path.realpath(held) == os.path.realpath(f)):
        sys.exit(f"{held} is not the newest price file, held: {os.path.basename(f)}")
    if is_held(f) and not held:
        sys.exit(
            f"{os.path.basename(f)} is held for the owner: after the owner's word, `install --accept-held <its path>`"
        )
    prices = json.load(open(f))
    if prices.get("library") != library():
        sys.exit(f"{os.path.basename(f)}: library {prices.get('library')}, not the set's pinned {library()}")
    text, n = install_text(open(target()).read(), prices["schedules"][0]["pqz"])
    out = [(target(), text), *beside(text)]  # every file is checked before one is written
    for path, new in out:
        with open(path, "w") as o:
            o.write(new)
        print(f"{os.path.relpath(path, NM)}: written")
    print(f"{n} rows from {os.path.basename(f)}")
    return 0


def quietly(f, *a):
    """(its result, what it printed)"""
    with contextlib.redirect_stdout(io.StringIO()) as o:
        return f(*a), o.getvalue()


def refused(f, *a, says):
    """f must exit with a message that holds `says`"""
    try:
        got = quietly(f, *a)
    except SystemExit as e:
        assert says in str(e), f"refused with '{e}', not with '{says}'"
        return
    raise AssertionError(f"not refused ({says}): {got}")


def self_test_passes():
    """run, price and install over made passes and a copy of chain/: the good round, then one change at a time"""
    me, saved, was, today = globals(), saved_controls(), {}, time.strftime("%F")
    want, known, made = want_rows(), installed(), {}
    for step, args in steps().items():
        if "--pool-rows" in args:
            made[step] = [(int(o), i, int(n)) for o, i, n in (s.split(":") for s in args[-1].split(","))]
        else:
            ops = {int(o) for o in args[1].split(",")}
            built = sorted(k for k in saved if k[0] in ops and k not in want)
            made[step] = [k for k in want if k[0] in ops] + built[-2:]
    ids = {i[:8]: "0x" + i for i in names().values()} | {k[1]: r["id"] for k, r in known.items()}
    cost = lambda k: 9_000_001 if k in want or k not in known else known[k]["gas"]
    A, B = "a" * 64, "b" * 64

    def write(p, step, lib=None, image=A, rate=0.373, gas=cost, drop=None, day="2026-01-01"):
        stem = os.path.join(RUNS, f"{day}-calib-{LABEL}-pass{p}-{step}")
        rows = [k for k in made[step] if k != drop]
        with open(stem + ".txt", "w") as o:
            o.write(f"# libpqz_ffi.so /x sha256 {lib or library()}; n = 1000\n")
            o.write(f"t_ecMul median 0.016 ms (p99 0.024, n 10000) ⇒ {rate} M gas per ms; min of 5\n")
            o.write("| op | id | stmtLen | valid inputs | p50 valid ms | p99 adversarial ms | t_row ms | gas |\n")
            for k in rows:
                ms = saved.get(k, 1.0)
                o.write(f"| {k[0]} | {k[1]} | {k[2]} | honest | {ms} | {ms} | {ms} | {gas(k):,} |\n")
            o.write(f"# image x:y sha256:{image}; host load\n# quiet (made)\n")
        pqz = [{"op": o, "id": ids.get(i, "0x" + i), "stmtLen": n, "gas": gas((o, i, n))} for o, i, n in rows]
        with open(stem + "-engine-pqz.json", "w") as o:
            json.dump({"schedules": [{"pqz": pqz}]}, o)

    def fresh():
        for f in glob.glob(os.path.join(RUNS, "*")):
            os.remove(f)
        for p in PASSES:
            for step in made:
                write(p, step)

    tree = lambda: {f: open(f).read() for f in glob.glob(os.path.join(CHAIN, "**/*.json"), recursive=True)}
    first = next(iter(made))
    with tempfile.TemporaryDirectory() as d:
        try:
            for k, v in {
                "RUNS": os.path.join(d, "runs"),
                "CHAIN": os.path.join(d, "chain"),
                "saved_controls": lambda: saved,
                "held": lambda locks=None: [],
                "not_quiet": lambda *a: None,
                "present_image": lambda: A,
                "launch": lambda *a: sys.exit("launched"),
            }.items():
                was[k], me[k] = me[k], v
            os.mkdir(RUNS)
            shutil.copytree(was["CHAIN"], CHAIN)
            before = tree()
            # a pass of another library or image is not priced, and `run` makes it again
            fresh()
            rc, out = quietly(run)
            assert rc == 0, out
            write(2, first, lib=B)
            refused(price, says=f"pass 2 {first}: not done; 2026-01-01-calib-{LABEL}-pass2-{first}.txt: library {B}")
            refused(run, says="launched")
            write(2, first, image=B)
            refused(price, says="more than one image")
            refused(run, says="launched")
            for bad in ({"lib": B}, {"image": B}):
                fresh()
                os.remove(texts(2, first)[0])
                me["launch"] = lambda p, step, *a: (write(p, step, day=today, **bad), (0, 0))[1]
                try:
                    rc, out = quietly(run)
                except SystemExit as e:  # it went on to `price`
                    rc, out = 0, str(e)
                assert rc == 1 and "FAIL" in out, f"run: a new pass of {bad} taken"
            # t_ecMul over the steps; a control above its installed price, absent, or without a saved figure
            for rate, want_rc in ((0.334, 0), (0.332, 1)):
                fresh()
                write(2, first, rate=rate)
                rc, out = quietly(price)
                assert rc == want_rc, f"t_ecMul {rate} against 0.373: rc {rc}"
            for step, k in [(s, k) for s, ks in made.items() for k in ks if k not in want]:
                fresh()
                write(2, step, gas=lambda x: cost(x) + (x == k))
                rc, out = quietly(price)
                assert rc == (k in known), f"control {k} above its installed price: rc {rc}"
                assert f"gas {cost(k) + 1:,} against" in out, f"control {k}: its gas not printed"
                write(1, step, drop=k)
                others = [x for x in made[step] if x != k and x not in want]
                refused(price, says=" absent from pass [1]" if others else "no control")
                fresh()
                me["saved_controls"] = lambda: {x: v for x, v in saved.items() if x != k}
                refused(price, says="a control with no saved figure")
                me["saved_controls"] = lambda: saved
            # the newest price file decides; a held one goes in by its path alone; only the pinned library's figures
            fresh()
            quietly(price)
            old, new = (os.path.join(RUNS, f"{day}-{NAME}-{SET}-prices") for day in ("2026-01-01", "2099-01-01"))
            os.rename(os.path.join(RUNS, f"{today}-{NAME}-{SET}-prices.json"), old + ".json")
            shutil.copy(old + ".json", new + "-held.json")
            refused(install, says=f"{os.path.basename(new)}-held.json is held")
            refused(install, old + ".json", says="is not the newest price file, held")
            shutil.copy(old + ".json", old + "-held.json")
            refused(install, old + "-held.json", says="is not the newest price file, held")
            j = json.load(open(old + ".json"))
            for lib in (B, None):
                with open(new + "-held.json", "w") as o:
                    json.dump(j | {"library": lib}, o)
                refused(install, new + "-held.json", says=f"library {lib}")
            assert tree() == before, "a refused install wrote"
            shutil.copy(old + ".json", new + "-held.json")
            quietly(install, new + "-held.json")
            accepted = tree()
            assert accepted != before, "an accepted held file not installed"
            for f, text in before.items():
                open(f, "w").write(text)
            for f in glob.glob(os.path.join(RUNS, "*-held.json")):
                os.remove(f)
            quietly(install)
            assert tree() == accepted, "the same figures, not held, installed otherwise"
            # one price file a day
            os.remove(old + ".json")
            for rate, kind in ((0.1, "-held"), (0.373, ""), (0.1, "-held")):
                write(2, first, rate=rate)
                quietly(price)
                files = [os.path.basename(f) for f in glob.glob(os.path.join(RUNS, "*-prices*.json"))]
                assert files == [f"{today}-{NAME}-{SET}-prices{kind}.json"], f"price files of one day: {files}"
            # every file is checked before one is written
            if beside(open(target()).read()):
                for f, text in before.items():
                    open(f, "w").write(text)
                g = os.path.join(CHAIN, "scaas-testnet", "genesis.json")
                j = json.loads(before[g])
                next(r for r in j["engine"]["Pqz"]["schedules"][-1]["pqz"] if not priced(r))["gas"] += 1
                open(g, "w").write(json.dumps(j, indent=1) + "\n")
                write(2, first)
                quietly(price)
                other = tree()
                refused(install, says="genesis.json")
                assert tree() == other, "a file written beside a refused genesis.json"
        finally:
            me.update(was)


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
        lib = f"# libpqz_ffi.so x sha256 {library()}; n\n"
        for tail, ok in (("", False), ("# quiet (x)\n", True), ("# quiet (x)\n# DISCARDED: x\n", False)):
            open(f + ".txt", "w").write(lib + tail)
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
    self_test_passes()
    print(f"self-test: ok ({SET}: {len(want)} rows, steps {', '.join(steps())})")
    return 0


def main(doc):
    cmds = {"run": run, "estimate": estimate, "dry": dry, "price": price, "install": install, "--self-test": self_test}
    if len(sys.argv) == 4 and sys.argv[1:3] == ["install", "--accept-held"]:
        sys.exit(install(sys.argv[3]))
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(doc)
    sys.exit(cmds[sys.argv[1]]())


if __name__ == "__main__":
    main(__doc__)
