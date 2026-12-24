# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The helper of scripts/bench/run.sh: run one step with a heartbeat, then turn the benches' own output into tables.

bench.py meta <out> <mode> <set>                          the machine, commit and set (refuses another run's directory)
bench.py step <out> <i/M> <kind> <op> <cwd> <command...>  run in the foreground; stdout to raw/, stderr to logs/
bench.py skip <out> <kind> <op> <reason>
bench.py report <out>                                     the tables, summary.txt and summary.json; exit 1 on a failure
"""

import datetime
import json
import os
import platform
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HEARTBEAT_S = 30
COLUMNS = ("operation", "target", "proof B", "prove p50 ms", "n", "verify p50 ms", "verify p99 ms", "n", "peak MiB")
FIELDS = ("op", "target", "proof_bytes", "prove_p50_ms", "prove_n", "verify_p50_ms", "verify_p99_ms", "verify_n")
FIELDS += ("peak_mib",)
# what a kind measures and what its peak is, printed over its table
KINDS = {
    "pqzl": "PQZL (lattice) in Rust: pqzl/rust bench, specialised verifier; peak: the process, one per relation",
    "pqz-tax": "the taxed payment R_TX_TAX (PQZL), forms S F A; peak: the process, one per relation",
    "pqzl-sv": "PQZL, the C oracle: sv/bench.sh, generic and fast verifier, native and wasm32; peak: the arena",
    "pqzh": "PQZH (Ligero): ligero_bench; peak: the prover's heap",
    "ffi": "verify through pqz-ffi's C ABI, as the precompile calls it: ffi_bench (prove: one run); peak: the process",
    "wallet": "ua-rs, the wallet's side: ua_bench (prove p50: the item's own time); peak: the heap",
    "pqz-pool": "the PQZ anonymity pool: prove-cost, and pool-gap for the verify; flags a c l u; peak: the prover",
    "pqz-wasm": "PQZ provers on wasm32 under node: prove-cost; peak: the instance's linear memory",
    "zether-pool": "the Zether anonymity pool (PLONK): pool/bench.sh, no verify time there; peak: the prover",
}
ZETHER_CIRCUITS = {16: "ragequit (16)", 17: "ragequit (17)", 18: "deposit"}


def load1():
    try:
        return round(os.getloadavg()[0], 1)
    except OSError:
        return None


def first_match(path, pattern):
    try:
        m = re.search(pattern, Path(path).read_text(), re.MULTILINE)
    except OSError:
        return None
    return m and m.group(1).strip()


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()


def records(out):
    p = out / "steps.jsonl"
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


def record(out, **r):
    with open(out / "steps.jsonl", "a") as f:
        f.write(json.dumps(r) + "\n")


def meta(out, mode, pqz_set):
    ram = first_match("/proc/meminfo", r"^MemTotal:\s*(\d+)")
    m = {
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
        "set": pqz_set,
        "mode": mode,
        "cpu": first_match("/proc/cpuinfo", r"^model name\s*:\s*(.*)$") or platform.processor() or platform.machine(),
        "cores": os.cpu_count(),
        "ram_gib": ram and round(int(ram) / 2**20, 1),
        "os": f"{platform.system()} {platform.machine()}",
        "date": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "load1": load1(),
    }
    p = out / "meta.json"
    if p.exists():
        old = json.loads(p.read_text())
        if any(old[k] != m[k] for k in ("commit", "dirty", "set", "mode")):
            sys.exit(f"[bench] {out} holds a run of another commit, set or mode: take another label")
        print(f"[bench] resuming {out}", flush=True)
    else:
        p.write_text(json.dumps(m, indent=1) + "\n")
    print(f"[bench] {mode}, {pqz_set}, results in {out}; load {m['load1']} on {m['cores']} cores", flush=True)
    if busy(m["load1"], m["cores"]):
        print("[bench] WARNING this machine is busy: the timings will not be comparable", flush=True)


def busy(load, cores):
    return load is not None and load > cores / 4


def last_line(path):
    lines = path.read_text(errors="replace").split("\n")
    return next((x.strip()[:90] for x in reversed(lines) if x.strip()), "")


def step(out, at, kind, op, cwd, *cmd):
    name = f"{kind}-{op}"
    # a build runs again on a resume (cargo knows what is fresh; another run may have built another set)
    if op != "build" and any(r["kind"] == kind and r["op"] == op and r.get("rc") == 0 for r in records(out)):
        print(f"[bench] {at} {kind} {op}: ok, from the earlier run", flush=True)
        return 0
    raw, log = out / "raw" / f"{name}.out", out / "logs" / f"{name}.log"
    raw.parent.mkdir(exist_ok=True)
    log.parent.mkdir(exist_ok=True)
    print(f"[bench] {at} {kind} {op}: start", flush=True)
    t0, load, done = time.monotonic(), load1(), threading.Event()

    def beat():
        while not done.wait(HEARTBEAT_S):
            print(f"[bench] {at} {kind} {op}: running, {time.monotonic() - t0:.0f} s | {last_line(log)}", flush=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with open(raw, "wb") as so, open(log, "wb") as se:
        child = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=so, stderr=se)
        threading.Thread(target=beat, daemon=True).start()
        try:
            # wait4, not wait: the child's own peak memory (capped and systemd-run exec into the command)
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
        except KeyboardInterrupt:
            # die of the signal, so the calling shell stops too
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGINT)
        finally:
            done.set()
            if child.returncode is None:
                child.terminate()
    rc, wall = child.returncode, round(time.monotonic() - t0, 1)
    skip_rc, _, reason = os.environ.get("SKIP_RC", "").partition(":")
    if rc != 0 and str(rc) == skip_rc:
        return skip(out, kind, op, reason)
    unit = 1024 if platform.system() == "Darwin" else 1  # ru_maxrss: bytes there, KiB on Linux
    rss = usage.ru_maxrss // unit
    record(out, kind=kind, op=op, rc=rc, wall_s=wall, maxrss_kib=rss, load1=load, raw=f"raw/{name}.out")
    if rc == 0:
        print(f"[bench] {at} {kind} {op}: ok, {wall:.0f} s", flush=True)
        return 0
    print(f"[bench] {at} {kind} {op}: FAIL rc {rc}, {wall:.0f} s, log {log}", flush=True)
    for line in log.read_text(errors="replace").splitlines()[-5:]:
        print(f"[bench]   {line[:160]}", flush=True)
    return 1


def skip(out, kind, op, reason):
    print(f"[bench] {kind}: skipped: {reason}", flush=True)
    record(out, kind=kind, op=op, skipped=reason)
    return 0


def json_lines(path):
    """The JSON objects of a file, one per line; other lines (capped's, cargo's) are left out."""
    rows = []
    for line in path.read_text(errors="replace").splitlines() if path.exists() else []:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return [r for r in rows if isinstance(r, dict)]


def table_rows(path):
    """The cells of a Markdown table's numbered rows (prove-cost, pool-gap)."""
    lines = path.read_text(errors="replace").splitlines() if path.exists() else []
    return [[c.strip() for c in x.strip().strip("|").split("|")] for x in lines if re.match(r"\| \d+ \|", x)]


def number(s):
    return None if s == "-" else float(s)


def mib(n):
    return None if n is None else round(n / 2**20, 1)


def relation_rows(lines, target, peak=None):
    """pqzl's bench.rs, pqz_bench.c and run_wasm.mjs: `{timing: "<rel> prove"}`, `{rel, proof_bytes_max}`."""
    rows = {}
    for x in lines:
        rel, _, what = x.get("timing", "").partition(" ")
        rel = rel or x.get("rel")
        if not rel:
            continue
        r = rows.setdefault(rel, {"op": rel, "target": target, "peak_mib": peak})
        if what == "prove":
            r.update(prove_p50_ms=x["p50_ms"], prove_n=x["n"])
        elif what == "verify valid":
            r.update(verify_p50_ms=x["p50_ms"], verify_p99_ms=x.get("p99_ms"), verify_n=x["n"])
        elif "proof_bytes_max" in x:
            r["proof_bytes"] = x["proof_bytes_max"]
            r["peak_mib"] = peak if "arena_peak" not in x else mib(x["arena_peak"])
    return list(rows.values())


def ligero_rows(lines):
    rows = {}
    for x in lines:
        r = rows.setdefault(x["rel"], {"op": x["rel"], "target": "native"}) if "rel" in x else {}
        s = x.get("stats") or {}
        if x.get("timing") == "prove":
            r.update(prove_p50_ms=s["p50_ms"], prove_n=s["n"], peak_mib=x["peak_heap_mb"])
        elif x.get("timing") == "verify_honest":
            r.update(verify_p50_ms=s["p50_ms"], verify_p99_ms=s["p99_ms"], verify_n=s["n"])
        elif "proof_bytes_max" in x:
            r["proof_bytes"] = x["proof_bytes_max"]
    return list(rows.values())


def ffi_rows(lines, peak):
    rows = []
    for x in lines:
        if "c_abi" not in x:
            continue
        v, r = x["c_abi"], {"op": f"{x['sys']} {x['form']}", "target": "native", "peak_mib": peak}
        r.update(proof_bytes=x["proof_bytes"], verify_p50_ms=v["p50_ms"], verify_p99_ms=v["p99_ms"], verify_n=v["n"])
        if "prove_ms" in x:
            r.update(prove_p50_ms=x["prove_ms"], prove_n=1)
        rows.append(r)
    return rows


def wallet_rows(lines):
    keys = {"target": "native"}
    return [
        {**keys, "op": x["item"], "prove_p50_ms": x["p50_ms"], "prove_n": x["n"], "peak_mib": x["heap_peak_mib"]}
        for x in lines
        if "item" in x
    ]


def pool_rows(tables, verify, n, nv):
    """prove-cost native: case, name, stmt B, proof B, verifies, p50, p99, peak; pool-gap: op, input file, .., whole."""
    whole = {re.sub(r".*/|\.bin$", "", c[1]): [number(x) for x in c[-1].split(" / ")] for c in verify}
    rows = []
    for c in tables:
        r = {"op": c[1], "target": "native", "proof_bytes": int(c[3]), "prove_p50_ms": number(c[5]), "prove_n": n}
        r["peak_mib"] = number(c[7])
        if f"case{c[0]}" in whole:
            p50, p99 = whole[f"case{c[0]}"]
            r.update(verify_p50_ms=p50, verify_p99_ms=p99, verify_n=nv)
        rows.append(r)
    return rows


def header_n(path):
    """`n <N> per case` / `n <N> per row` of prove-cost's and pool-gap's first line."""
    m = first_match(path, r"^# .*\bn (\d+) per")
    return m and int(m)


def wasm_rows(path):
    n = header_n(path)
    keys = {"target": "wasm32", "prove_n": n}
    return [
        {**keys, "op": c[1], "proof_bytes": int(c[2]), "prove_p50_ms": number(c[4]), "peak_mib": number(c[7])}
        for c in table_rows(path)
    ]


def zether_rows(lines):
    rows = []
    for x in lines:
        if "p50Ms" not in x:
            continue
        i = x["circuitId"]
        r = {"op": ZETHER_CIRCUITS.get(i, f"withdraw ({i})"), "target": x["target"], "prove_n": x["proofs"]}
        r["prove_p50_ms"] = x["p50Ms"]
        kib = x.get("proveVmHwmKiB")
        r["peak_mib"] = mib(x["wasmMemBytes"]) if "wasmMemBytes" in x else mib(kib and kib * 1024)
        if "bytes" in x:
            r["proof_bytes"] = len(x["bytes"]["proof"]) // 2
        rows.append(r)
    return rows


def rows_of(out, kind, steps):
    """One kind's rows, from the raw output of its passed steps (`steps`: op -> record)."""
    raw = {op: out / s["raw"] for op, s in steps.items() if op != "build"}
    if kind in ("pqzl", "pqz-tax"):
        rss = {op: mib(steps[op]["maxrss_kib"] * 1024) for op in raw}
        return [r for op, p in raw.items() for r in relation_rows(json_lines(p), "native", rss[op])]
    if kind == "pqzl-sv":
        files = sorted(out.glob("sv-*.jsonl"))
        return [r for p in files for r in relation_rows(json_lines(p), p.stem[3:])]
    if kind == "pqzh":
        return [r for p in raw.values() for r in ligero_rows(json_lines(p))]
    if kind == "ffi":
        return [r for op, p in raw.items() for r in ffi_rows(json_lines(p), mib(steps[op]["maxrss_kib"] * 1024))]
    if kind == "wallet":
        return [r for p in raw.values() for r in wallet_rows(json_lines(p))]
    if kind == "pqz-pool":
        v = raw.pop("verify", out / "none")
        return [r for p in raw.values() for r in pool_rows(table_rows(p), table_rows(v), header_n(p), header_n(v))]
    if kind == "pqz-wasm":
        return [r for p in raw.values() for r in wasm_rows(p)]
    if kind == "zether-pool":
        files = [out / "zether-pool" / f for f in ("native.jsonl", "wasm32.jsonl")] + list(raw.values())
        rows = {(r["op"], r["target"]): r for p in files for r in zether_rows(json_lines(p))}
        # the native lines carry no proof bytes; a circuit's proof has one length on every target
        size = {op: r["proof_bytes"] for (op, _), r in rows.items() if "proof_bytes" in r}
        return [{**r, "proof_bytes": size.get(op)} for (op, _), r in rows.items()]
    return []


def cell(v):
    if v is None:
        return "-"
    return f"{v:,.1f}" if isinstance(v, float) else f"{v:,}" if isinstance(v, int) else str(v)


def render(rows):
    cells = [list(COLUMNS)] + [[cell(r.get(f)) for f in FIELDS] for r in rows]
    width = [max(len(c[i]) for c in cells) for i in range(len(COLUMNS))]
    lines = ["  ".join(x.ljust(w) if i < 2 else x.rjust(w) for i, (x, w) in enumerate(zip(c, width))) for c in cells]
    return [lines[0], "  ".join("-" * w for w in width), *lines[1:]]


def report(out):
    m, last = json.loads((out / "meta.json").read_text()), {}
    for r in records(out):
        last[(r["kind"], r["op"])] = r  # a resumed step's last record counts
    failed = [f"{k} {op}: rc {r['rc']} (logs/{k}-{op}.log)" for (k, op), r in last.items() if r.get("rc")]
    # sv/bench.sh goes on after a failed run: a file without its last line `{"fails": 0}` is a failure
    if ("pqzl-sv", "all") in last:
        bad = [p.name for p in sorted(out.glob("sv-*.jsonl")) if {"fails": 0} not in json_lines(p)]
        failed += [f"pqzl-sv {name}: did not finish with 0 fails" for name in bad]
    skipped = [f"{k} {op}: {r['skipped']}" for (k, op), r in last.items() if "skipped" in r]
    kinds = {}
    for kind in KINDS:
        steps = {op: r for (k, op), r in last.items() if k == kind and r.get("rc") == 0}
        if rows := rows_of(out, kind, steps):
            kinds[kind] = rows
    loads = [r["load1"] for r in last.values() if r.get("load1") is not None]
    ram = f"{m['ram_gib']} GiB RAM" if m["ram_gib"] else "RAM unknown"
    text = [
        "",
        f"machine  {m['cpu']}, {m['cores']} cores, {ram}, {m['os']}",
        f"commit   {m['commit']}{' (with local changes)' if m['dirty'] else ''}",
        f"set      {m['set']}   mode {m['mode']}   {m['date']}",
        f"load     {min(loads, default='-')} to {max(loads, default='-')} (1-minute, at each step's start)",
    ]
    noisy = bool(loads) and busy(max(loads), m["cores"])
    if noisy:
        text.append("WARNING  the machine was busy: these timings are not comparable with any other run")
    if m["mode"] == "quick":
        text.append("note     quick: few samples, so a p99 is about the slowest one")
    for kind, rows in kinds.items():
        text += ["", f"== {kind}: {KINDS[kind]}", *render(rows)]
    text += ["", *(f"skipped: {s}" for s in skipped), *(f"FAILED: {f}" for f in failed)]
    text.append(f"results: {out}/summary.json, {out}/summary.txt, raw/ and logs/ beside them")
    summary = {**m, "busy": noisy, "kinds": kinds, "skipped": skipped, "failed": failed}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    (out / "summary.txt").write_text("\n".join(text).lstrip("\n") + "\n")
    print("\n".join(text), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    command, out, *rest = sys.argv[1:]
    sys.exit({"meta": meta, "step": step, "skip": skip, "report": report}[command](Path(out), *rest))
