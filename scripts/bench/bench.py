# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The helper of scripts/bench/run.sh: run one step with a heartbeat, then turn the benches' own output into tables.

bench.py meta <out> <mode> <set> <capped|direct>          the machine, commit and set (refuses another run's directory)
bench.py step <out> <i/M> <kind> <op> <cwd> <command...>  run in the foreground; stdout to raw/, stderr to logs/
bench.py skip <out> <kind> <op> <reason>
bench.py report <out>                                     the tables, summary.txt, .md and .json; exit 1 on a failure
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
ROOT = Path(__file__).resolve().parents[2]
# (field, heading) of a kind's table
COLUMNS = [
    ("op", "operation"),
    ("target", "target"),
    ("proof_bytes", "proof B"),
    ("stmt_bytes", "statement B"),
    ("prove_p50_ms", "prove p50 ms"),
    ("prove_n", "n"),
    ("verify_p50_ms", "verify p50 ms"),
    ("verify_p99_ms", "verify p99 ms"),
    ("verify_n", "n"),
    ("prove_mib", "prove MiB"),
    ("verify_mib", "verify MiB"),
]
# of the table that joins the kinds, one line per operation; the key is (target, row field) or a field of the operation
JOINED = [
    ("op", "operation"),
    (("native", "prove_p50_ms"), "prove p50 ms"),
    (("wasm32", "prove_p50_ms"), "prove p50 wasm32"),
    (("native", "verify_p50_ms"), "verify p50 ms"),
    (("native", "verify_p99_ms"), "verify p99 ms"),
    (("wasm32", "verify_p50_ms"), "verify p50 wasm32"),
    (("wasm32", "verify_p99_ms"), "verify p99 wasm32"),
    ("proof_bytes", "proof B"),
    ("stmt_bytes", "statement B"),
    (("native", "prove_mib"), "prove MiB"),
    (("wasm32", "prove_mib"), "prove MiB wasm32"),
    (("native", "verify_mib"), "verify MiB"),
    (("wasm32", "verify_mib"), "verify MiB wasm32"),
    ("gas_regular", "gas regular"),
    ("gas_state", "gas state"),
    ("gas_total", "gas total"),
    ("gas_fits", "fits"),
    ("precompile_gas", "precompile gas"),
]
JOINED_KINDS = ("pqz-ops", "pqz-pool", "pqz-wasm", "zether", "zether-pool", "wallet", "fndsa-multi")
ARENA = [("op", "arena of the C oracle"), ("used_mib", "used MiB"), ("reserved_mib", "reserved MiB")]
# what a kind measures and what its memory is, printed over its table
KINDS = {
    "pqz-ops": "every PQZ token operation, PQZL and PQZH: op_prove, op_verify; memory: the heap, a process each",
    "pqz-pool": "every PQZ anonymity pool operation: op_prove, op_verify; memory: the heap, a process each",
    "pqz-wasm": "the same operations on wasm32 under node: op_bench.mjs; memory: the linear memory, an instance each",
    "pqzl": "PQZL (lattice) in Rust: pqzl/rust bench, specialised verifier; memory: the process, one per relation",
    "pqz-tax": "the taxed payment (PQZL): the same bench; memory: the process, one per relation",
    "pqzl-sv": "PQZL, the C oracle: sv/bench.sh, generic and fast verifier, native and wasm32; memory: the arena",
    "pqzh": "PQZH (Ligero): ligero_bench; memory: the prover's heap",
    "ffi": "verify through pqz-ffi's C ABI, as the precompile calls it: ffi_bench (prove: one run); memory: the arena, below",
    "wallet": "ua-rs, the wallet's side: ua_bench, app_bench; prove: sign, seal, build; memory: added by the operation",
    "zether": "classical Zether: zether_bench, and smoke/bench.cjs on wasm32; memory: the heap, the linear memory",
    "zether-pool": "the Zether anonymity pool (PLONK): pool/bench.sh; memory: the process (native), the linear memory",
    "fndsa-multi": "the aggregate of FN-DSA-512 signatures: fndsa_multi_bench; memory: the heap",
}
# an operation's name by its relation (pqzl/rust, sv, pqzh) or form (prove-cost, ffi_bench); the op number only in brackets
AUDITOR = {True: "with auditor", False: "without auditor"}
TOKEN_OPS = {
    "R_REG": "registration (key proof) [op 3]",
    "R_TX": "confidential transfer, with auditor [op 1]",
    "R_TX0": "confidential transfer, without auditor [op 1]",
    "R_BURN": "burn (unshield) [op 2]",
    "Refresh": "account refresh (burn of 0) [op 2]",
    "R_DS": "disclosure by the sender [op 4]",
    "R_DR": "disclosure by the receiver [op 5]",
    "DiscloseAuditor": "disclosure by the auditor [op 5]",
    "R_TXS": "confidential transfer from an opening token, with auditor [op 1]",
    "R_TXS0": "confidential transfer from an opening token, without auditor [op 1]",
}
FORMS = {"Register": "R_REG", "Transfer": "R_TX", "Transfer0": "R_TX0", "Burn": "R_BURN"}
FORMS |= {"DiscloseSender": "R_DS", "DiscloseReceiver": "R_DR"}
POOL_OPS = {
    "NoteIn": ("hidden deposit, completion", 8, "mtxPoolDepositComplete"),
    "Withdraw": ("withdrawal to a public amount", 9, "mtxPoolWithdraw"),
    "WithdrawCommit": ("two-step withdrawal, step A (commit)", 9, "mtxPoolWithdrawStepA"),
    "WithdrawHidden": ("hidden withdrawal in one step", 10, "mtxPoolWithdrawHidden"),
    "NoteOut": ("two-step withdrawal, step B (payout)", 11, "mtxPoolWithdrawStepB"),
    "RagequitPub": ("exit of a public deposit", 12, "mtxPoolRagequit"),
    "RagequitHid": ("exit of a hidden deposit", 12, None),
    "Link": ("link for the auditor", 14, "mtxPoolLink"),
    "NoteOutTax": ("taxed payout", 17, None),
    "NoteOutTaxFee": ("taxed payout with a fee leg", 17, None),
    "NoteOutTaxFee2": ("taxed payout with a fee leg of its own group", 17, None),
}
ZETHER_CIRCUITS = {16: "exit (ragequit), lineage token", 17: "exit (ragequit), creator token", 18: "deposit"}
# the committed gas tables (forge, checked by CI): a contract call's row per operation. PqzToken.json is at the default set
SDK_GAS, POOL_GAS = "smartcontracts/evm/test/vectors/sdk_gas", "smartcontracts/evm/test/vectors/pqz-pool-gas"
DEFAULT_SET = "n2304-kmax4096"
REGULAR_CAP, TOTAL_CAP = 1 << 24, 60_000_000  # EIP-7825 on regular gas; regular + state in a block of 60 M (EIP-8037)
PQZ, ZETHER = ("PqzToken", "pqz_mtx"), ("ZetherToken", "zether_mtx")
CALLS = {
    "PQZ registration": ("UARegistry", "pqz-pop_register_fresh_mldsa87"),
    "PQZ confidential transfer, ": (PQZ[0], PQZ[1] + "ConfidentialTransferSingle_used_normal"),
    "PQZ burn": (PQZ[0], PQZ[1] + "Unshield_used_normal"),
    "Zether registration": ("UARegistry", "ua-0x0141_register_fresh_vector"),
    "Zether confidential transfer": (ZETHER[0], ZETHER[1] + "ConfidentialTransferSingle_used_normal"),
    "Zether burn": (ZETHER[0], ZETHER[1] + "Unshield_used_normal"),
    "Zether pool: deposit": (ZETHER[0], ZETHER[1] + "PoolDepositHidden_fresh_bundle"),
    "Zether pool: withdrawal to a public amount (circuit 0)": (ZETHER[0], ZETHER[1] + "PoolWithdraw_fresh_public"),
    "Zether pool: hidden withdrawal (circuit 8)": (ZETHER[0], ZETHER[1] + "PoolWithdrawHidden_fresh_all"),
    "Zether pool: exit (ragequit), lineage": (ZETHER[0], ZETHER[1] + "PoolRagequit_fresh_public"),
    "Zether pool: exit (ragequit), creator": (ZETHER[0], ZETHER[1] + "PoolRagequit_fresh_creator"),
}
WALLET_ITEMS = {
    "pqz_r_tx_prove_pqzl": "PQZ transfer through the wallet's facade, with auditor, PQZL [op 1]",
    "pqz_r_tx_prove_pqzh": "PQZ transfer through the wallet's facade, with auditor, PQZH [op 1]",
    "scrypt_n17_open_vault": "open a seed vault (scrypt, N = 2^17)",
    "falcon1024_keygen_per_handle": "key generation FN-DSA-1024",
    "slhdsa128s_keygen_per_handle": "key generation SLH-DSA-128s",
}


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


def meta(out, mode, pqz_set, how):
    ram = first_match("/proc/meminfo", r"^MemTotal:\s*(\d+)")
    m = {
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
        "set": pqz_set,
        "mode": mode,
        "steps_run": how,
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
    if not op.startswith("build") and any(
        r["kind"] == kind and r["op"] == op and r.get("rc") == 0 for r in records(out)
    ):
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


def token_op(name):
    """The name of a relation (`R_TXM2_0`, `R_TAX101`) or of a form (`TransferMulti2_0`, `Tax101`)."""
    if m := re.fullmatch(r"(?:R_TXM|TransferMulti)(\d+)(_0)?", name):
        legs = "1 recipient" if m[1] == "1" else f"{m[1]} recipients"
        return f"multi-recipient transfer, {legs}, {AUDITOR[not m[2]]} [op 7]"
    if m := re.fullmatch(r"(?:R_TAX|Tax)([01])([01])([01])", name):
        split, fee = (" from an opening token" if m[1] == "1" else ""), (" with a fee leg" if m[2] == "1" else "")
        return f"taxed payment{split}{fee}, {AUDITOR[m[3] == '1']} [op 16]"
    return TOKEN_OPS.get(FORMS.get(name, name), name)


def pool_flags(case):
    """`Flags { a: true, … } Mds`: the token's options the variant is for, and the hash matrix."""
    f = [m == "true" for m in re.findall(r"\w: (true|false)", case)]
    return f, "p2" if case.endswith("P2") else "mds"


def case_op(case):
    """prove-cost's case name as (operation, its contract call's gas row or None)."""
    m = re.match(r"op \d+ (?:(pqz[lh]) )?(\w+)", case)
    if not m:
        return case, None
    if m[1]:
        return f"PQZ {token_op(m[2])}, {m[1].upper()}", None
    what, op, call = POOL_OPS[m[2]]
    flags, matrix = pool_flags(case)
    names = ("association set", "creator token", "auditor link", "with auditor")
    options = [n for n, on in zip(names, flags) if on]
    row = call and (rf"pqz_pool_{call}_k4_precompile_{matrix}_\w+", flags)
    return f"PQZ pool: {', '.join([what, *options, matrix.upper()])} [op {op}]", row


def meter_rows(lines, prefix="", memory="heap_peak_mib"):
    """scripts/bench/meter.rs's lines and the wasm32 benches' of the same shape; a line without a name (op_verify) is the
    verify of the line before it."""
    rows = []
    for x in lines:
        if "op" not in x:
            continue
        if x["op"] or not rows:
            op, row = case_op(x["op"]) if x["op"].startswith("op ") else (prefix + x["op"], None)
            r = {"op": op, "target": x["target"], "gas_row": row}
            r |= {k: x[k] for k in ("proof_bytes", "stmt_bytes", "case") if k in x}
            if "kind" in x:  # the registry's verify of a signature of this kind, alone
                r["gas_row"] = f"verify_0x{x['kind']:04x}"
            if "sig_bytes" in x:
                r["proof_bytes"] = x["sig_bytes"]
            rows.append(r)
        for side in ("prove", "verify"):
            if s := x.get(side):
                rows[-1] |= {f"{side}_p50_ms": s["p50_ms"], f"{side}_n": s["n"]}
                rows[-1][f"{side}_mib"] = float(s.get("memory_mib", s.get(memory)))
                if side == "verify":
                    rows[-1]["verify_p99_ms"] = s["p99_ms"]
    return rows


def relation_rows(lines, target, peak=None):
    """pqzl's bench.rs, pqz_bench.c and run_wasm.mjs: `{timing: "<rel> prove"}`, `{rel, proof_bytes_max}`."""
    rows = {}
    for x in lines:
        rel, _, what = x.get("timing", "").partition(" ")
        rel = rel or x.get("rel")
        if not rel:
            continue
        r = rows.setdefault(rel, {"op": token_op(rel), "target": target, "prove_mib": peak})
        if what == "prove":
            r.update(prove_p50_ms=x["p50_ms"], prove_n=x["n"])
        elif what == "verify valid":
            r.update(verify_p50_ms=x["p50_ms"], verify_p99_ms=x.get("p99_ms"), verify_n=x["n"])
        elif "proof_bytes_max" in x:
            r["proof_bytes"] = x["proof_bytes_max"]
            r["prove_mib"] = peak if "arena_peak" not in x else mib(x["arena_peak"])
    return list(rows.values())


def ligero_rows(lines):
    rows = {}
    for x in lines:
        r = rows.setdefault(x["rel"], {"op": token_op(x["rel"]), "target": "native"}) if "rel" in x else {}
        s = x.get("stats") or {}
        if x.get("timing") == "prove":
            r.update(prove_p50_ms=s["p50_ms"], prove_n=s["n"], prove_mib=x["peak_heap_mb"])
        elif x.get("timing") == "verify_honest":
            r.update(verify_p50_ms=s["p50_ms"], verify_p99_ms=s["p99_ms"], verify_n=s["n"])
        elif "proof_bytes_max" in x:
            r["proof_bytes"] = x["proof_bytes_max"]
    return list(rows.values())


def ffi_rows(lines):
    rows = []
    for x in lines:
        if "c_abi" not in x:
            continue
        v, r = x["c_abi"], {"op": f"{token_op(x['form'])}, {x['sys']}", "target": "native"}
        r.update(proof_bytes=x["proof_bytes"], verify_p50_ms=v["p50_ms"], verify_p99_ms=v["p99_ms"], verify_n=v["n"])
        r["stmt_bytes"] = x.get("stmt_bytes")
        if "prove_ms" in x:
            r.update(prove_p50_ms=float(x["prove_ms"]), prove_n=1)
        rows.append(r)
    return rows


def arena_rows(lines):
    """ffi_bench with the C backend: the arena's used bytes beside its reserved size, to prove and to verify only."""
    rows = []
    for x in lines:
        size = next((v for k, v in x.items() if re.fullmatch(r"ARENA_\w+_mib", k)), None)
        if "arena" in x and size:
            rows.append({"op": x["arena"], "used_mib": mib(x["peak_bytes"]), "reserved_mib": size})
    return rows


def wallet_rows(lines):
    rows = []
    for x in lines:
        if "item" in x:
            r = {"op": WALLET_ITEMS.get(x["item"], x["item"]), "target": "native", "prove_p50_ms": x["p50_ms"]}
            rows.append({**r, "prove_n": x["n"], "prove_mib": x["heap_added_mib"]})
    rows += meter_rows(lines, memory="heap_added_mib")
    for r in rows:
        if r["op"].startswith("pool "):
            r["op"] = "PQZ " + r["op"].replace("pool", "pool, the wallet's", 1)
    return rows


def zether_rows(lines):
    rows = []
    for x in lines:
        if "p50Ms" not in x:
            continue
        i = x["circuitId"]
        kind = "hidden withdrawal" if i & 8 else "withdrawal to a public amount"
        r = {"op": "Zether pool: " + ZETHER_CIRCUITS.get(i, f"{kind} (circuit {i})"), "target": x["target"]}
        r.update(prove_p50_ms=x["p50Ms"], prove_n=x["proofs"], verify_n=x["proofs"])
        r.update(verify_p50_ms=x.get("verifyP50Ms"), verify_p99_ms=x.get("verifyP99Ms"))
        kib = x.get("proveVmHwmKiB")
        r["prove_mib"] = mib(x["wasmMemBytes"]) if "wasmMemBytes" in x else mib(kib and kib * 1024)
        kib = x.get("verifyVmHwmKiB")
        r["verify_mib"] = mib(kib and kib * 1024)
        if "bytes" in x:
            r["proof_bytes"], r["stmt_bytes"] = (len(x["bytes"][k]) // 2 for k in ("proof", "public"))
        rows.append(r)
    return rows


def rows_of(out, kind, steps):
    """One kind's rows, from the raw output of its passed steps (`steps`: op -> record)."""
    raw = {op: out / s["raw"] for op, s in steps.items() if not op.startswith("build")}
    if kind in ("pqzl", "pqz-tax"):
        rss = {op: mib(steps[op]["maxrss_kib"] * 1024) for op in raw}
        return [r for op, p in raw.items() for r in relation_rows(json_lines(p), "native", rss[op])]
    if kind == "pqzl-sv":
        files = sorted(out.glob("sv-*.jsonl"))
        return [r for p in files for r in relation_rows(json_lines(p), p.stem[3:])]
    if kind == "pqzh":
        return [r for p in raw.values() for r in ligero_rows(json_lines(p))]
    if kind == "ffi":
        raw.pop("c-arena", None)
        return [r for p in raw.values() for r in ffi_rows(json_lines(p))]
    if kind == "wallet":
        return [r for p in raw.values() for r in wallet_rows(json_lines(p))]
    if kind == "zether-pool":
        files = [out / "zether-pool" / f for f in ("native.jsonl", "wasm32.jsonl")] + list(raw.values())
        rows = {}
        for r in (r for p in files for r in zether_rows(json_lines(p))):  # stdout repeats the lines without their bytes
            rows.setdefault((r["op"], r["target"]), {}).update(r)
        # the native lines carry no bytes; a circuit's proof and inputs have one length on every target
        size = {
            op: {k: r[k] for k in ("proof_bytes", "stmt_bytes")} for (op, _), r in rows.items() if "proof_bytes" in r
        }
        return [{**r, **size.get(op, {})} for (op, _), r in rows.items()]
    prefix = {"zether": "Zether "}.get(kind, "")
    return [r for p in raw.values() for r in meter_rows(json_lines(p), prefix)]


def load_json(path):
    try:
        return json.loads((ROOT / path).read_text())
    except (OSError, ValueError):
        return {}


def precompile_gas(out, rows):
    """operation -> the calibrated price of the precompile: the last schedule's row of the case's op, proof system and
    statement length (op 7 also its legs); for an aggregate, of its padded count 2^k."""
    schedules = load_json("pqz-core/nethermind/chain/engine-pqz.json").get("schedules") or [{}]
    multi = {r["k"]: r["gas"] for r in schedules[-1].get("fndsaMulti", [])}
    price = {(r["op"], r["id"], r["stmtLen"], r.get("legs")): r["gas"] for r in schedules[-1].get("pqz", [])}
    found = {}
    for r in rows:
        path = out / "cases" / f"case{r.get('case')}.bin"
        if "case" in r and path.exists():
            with open(path, "rb") as f:
                head = f.read(69)
            legs = re.search(r"transfer, (\d+) recipient", r["op"])
            key = (head[0], "0x" + head[37:69].hex(), int.from_bytes(head[1:5]), legs and int(legs[1]))
            found[r["op"]] = price.get(key)
        if m := re.match(r"aggregate of (\d+) ", r["op"]):
            found[r["op"]] = multi.get(max(3, (int(m[1]) - 1).bit_length()))
    return found


def gas_table(pqz_set):
    """A lookup of (operation, gas row) in the committed tables: {regular, state, total, row}."""
    files = {}

    def read(name):
        return files.setdefault(name, load_json(name))

    def row(path, key):
        g = read(path)
        if key not in g:
            return {}
        r, st = g.get(key + "_regular", g[key]), g.get(key + "_state", 0)
        fits = "yes" if r <= REGULAR_CAP and r + st <= TOTAL_CAP else "NO"
        return {
            "gas_regular": r,
            "gas_state": st,
            "gas_total": r + st,
            "gas_fits": fits,
            "gas_row": key,
            "gas_table": path,
        }

    def find(op, pattern):
        if isinstance(pattern, str):
            return row(f"{SDK_GAS}/UARegistry.json", pattern)
        if pattern:  # the pool: the token with the fewest options that include the variant's
            want, best = pattern[1], None
            for key in read(f"{POOL_GAS}/{pqz_set}.json"):
                if m := re.fullmatch(pattern[0] + r"_A(.)C(.)L(.)U(.)", key):
                    have = [x == "1" for x in m.groups()]
                    extra = sum(have) - sum(want)
                    if all(h or not w for h, w in zip(have, want)) and (best is None or extra < best[0]):
                        best = (extra, key)
            return row(f"{POOL_GAS}/{pqz_set}.json", best[1]) if best else {}
        if m := re.match(r"Zether multi-recipient transfer, (\d+) ", op):
            return row(f"{SDK_GAS}/{ZETHER[0]}.json", f"{ZETHER[1]}ConfidentialTransferCompact_n{m[1]}_used_normal")
        for start, (table, key) in CALLS.items():
            # the token table is of a PQZL token at the default set
            if op.startswith(start) and (table != "PqzToken" or (pqz_set == DEFAULT_SET and op.endswith("PQZL"))):
                return row(f"{SDK_GAS}/{table}.json", key)
        return {}

    return find


def joined(out, kinds, pqz_set):
    """One entry per operation over the kinds that name operations alike, with gas and the precompile's price."""
    ops, gas = {}, gas_table(pqz_set)
    for kind in JOINED_KINDS:
        rows = kinds.get(kind, [])
        prices = precompile_gas(out, rows)
        for r in rows:
            x = ops.setdefault(r["op"], {"op": r["op"]})
            x[r["target"]] = {k: v for k, v in r.items() if k.endswith(("_ms", "_mib", "_n"))}
            for k in ("proof_bytes", "stmt_bytes"):
                x.setdefault(k, r.get(k))
            if "gas_total" not in x:
                x.update(gas(r["op"], r.get("gas_row")))
            if prices.get(r["op"]):
                x["precompile_gas"] = prices[r["op"]]
    return list(ops.values())


def cell(v):
    if v is None or v == {}:
        return "-"
    if isinstance(v, float):
        return f"{v:,.1f}" if v >= 10 else f"{v:.2f}"
    return f"{v:,}" if isinstance(v, int) else str(v)


def value(r, key):
    return (r.get(key[0]) or {}).get(key[1]) if isinstance(key, tuple) else r.get(key)


def cells_of(rows, columns):
    """The heading and the rows as text; a column no row fills is left out."""
    used = [(k, h) for k, h in columns if any(value(r, k) is not None for r in rows)]
    return [[h for _, h in used]] + [[cell(value(r, k)) for k, _ in used] for r in rows]


def render(rows, columns=COLUMNS):
    cells = cells_of(rows, columns)
    left = {i for i, h in enumerate(cells[0]) if h in ("target", "fits") or i == 0}
    width = [max(len(c[i]) for c in cells) for i in range(len(cells[0]))]
    lines = [
        "  ".join(x.ljust(w) if i in left else x.rjust(w) for i, (x, w) in enumerate(zip(c, width))) for c in cells
    ]
    return [lines[0], "  ".join("-" * w for w in width), *lines[1:]]


def markdown(rows, columns=COLUMNS):
    head, *body = ["| " + " | ".join(x.replace("|", "\\|") for x in c) + " |" for c in cells_of(rows, columns)]
    n = len(cells_of(rows, columns)[0])
    return [head, "|---|" + "---:|" * (n - 1), *body]


def gas_notes(ops):
    """The gas columns' source: each table with the commit that last changed it."""
    tables = sorted({x["gas_table"] for x in ops if "gas_table" in x})
    notes = [f"{t} at {git('-C', str(ROOT), 'log', '-1', '--format=%h', '--', t) or 'no commit'}" for t in tables]
    if notes:
        notes = ["gas: a contract call's row of the committed tables CI checks: " + "; ".join(notes)]
        notes.append("fits: regular gas at most 2^24 and regular + state at most 60 M")
    if any("precompile_gas" in x for x in ops):
        notes.append(
            "precompile gas: the calibrated price in pqz-core/nethermind/chain/engine-pqz.json; - not measured"
        )
    else:
        notes.append(
            "precompile gas: no price for these operations (the kinds pqz-ops, pqz-pool and fndsa-multi have one)"
        )
    return notes


def report(out):
    m, last = json.loads((out / "meta.json").read_text()), {}
    for r in records(out):
        last[(r["kind"], r["op"])] = r  # a resumed step's last record counts
        if "rc" in r:  # the kind ran after all: a skip of an earlier run of this directory is over
            if "skipped" in last.get((r["kind"], "all"), {}):
                del last[(r["kind"], "all")]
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
    ops = joined(out, kinds, m["set"])
    arena = arena_rows(json_lines(out / "raw" / "ffi-c-arena.out"))
    loads = [r["load1"] for r in last.values() if r.get("load1") is not None]
    ram = f"{m['ram_gib']} GiB RAM" if m["ram_gib"] else "RAM unknown"
    head = [
        ("machine", f"{m['cpu']}, {m['cores']} cores, {ram}, {m['os']}"),
        ("commit", f"{m['commit']}{' (with local changes)' if m['dirty'] else ''}"),
        ("set", f"{m['set']}, mode {m['mode']}, steps run {m.get('steps_run', 'capped')}"),
        ("date", m["date"]),
        ("load", f"{min(loads, default='-')} to {max(loads, default='-')} (1-minute, at each step's start)"),
    ]
    noisy = bool(loads) and busy(max(loads), m["cores"])
    if noisy:
        head.append(("WARNING", "the machine was busy: these timings are not comparable with any other run"))
    if m["mode"] == "smoke":
        head.append(
            ("WARNING", "smoke: one sample each, only to see that every bench runs; no figure here means anything")
        )
    if m["mode"] == "quick":
        head.append(("note", "quick: few samples, so a p99 is about the slowest one"))
    if ("gas", "forge") in last and last[("gas", "forge")].get("rc") == 0:
        head.append(("gas", "measured again in this run: forge agrees with the committed tables"))
    tables = [("every operation", ops, JOINED, gas_notes(ops))] if ops else []
    tables += [(f"{kind}: {KINDS[kind]}", rows, COLUMNS, []) for kind, rows in kinds.items()]
    tables += [("the C oracle's arena, used and reserved", arena, ARENA, [])] if arena else []
    tail = [*(f"skipped: {s}" for s in skipped), *(f"FAILED: {f}" for f in failed)]
    text, md = [f"{k:<8} {v}" for k, v in head], ["# Benchmark run", "", *(f"- {k}: {v}" for k, v in head)]
    for title, rows, columns, notes in tables:
        text += ["", f"== {title}", *render(rows, columns), *notes]
        md += ["", f"## {title}", "", *markdown(rows, columns), *(["", *(f"- {n}" for n in notes)] if notes else [])]
    summary = {
        **m,
        "busy": noisy,
        "operations": ops,
        "kinds": kinds,
        "arena": arena,
        "skipped": skipped,
        "failed": failed,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    (out / "summary.txt").write_text("\n".join([*text, "", *tail]) + "\n")
    (out / "summary.md").write_text("\n".join([*md, "", *(f"- {t}" for t in tail)]).rstrip() + "\n")
    print("\n".join(["", *text, "", *tail]), flush=True)
    print(f"results: {out}/summary.md (also summary.txt, summary.json; raw/ and logs/ beside them)", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    command, out, *rest = sys.argv[1:]
    sys.exit({"meta": meta, "step": step, "skip": skip, "report": report}[command](Path(out), *rest))
