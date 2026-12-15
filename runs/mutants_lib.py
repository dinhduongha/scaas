# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Avalanche / Polkadot / Arweave plan's mutant runner (Global constraints; from the scaas-rpc plan's): each task's file
lists mutants as (name, [(file, old, new), ...], test command[, expect]); `expect`, when given, is a text the failing output must
hold (the named test's own failure reason), else the outcome is `killed elsewhere` and counts as a survivor; `check` verifies every `old` occurs exactly once (the mutant loads); `run` applies
one mutant at a time, runs its test command from the worktree root (through scripts/capped, foreground), restores the files
byte for byte, and records the outcome in the task's `-mutants.txt`: `killed` (the test failed), `survived` (it passed),
`not loaded` (the text is missing or the mutant does not compile). A run, baseline or mutant, that ran no test
(scripts/mutant_guard.py `ran_nothing`) refuses the whole run (rc 2, nothing written). Last line: `N mutants, K killed, S survived, L not loaded`.
A hung run is `killed (timeout N s)`: each command first runs once unmutated (it must pass), and a mutant's run past 3 x
that baseline (at least 10 min, or `--timeout N`) has its whole process group killed; it counts as killed. A target file that
differs from HEAD refuses the run (rc 2: a leftover mutation); every mutated file is restored and checked in a `finally`, on
SIGINT / SIGTERM too (scripts/mutant_guard.py, owner 2026-11-24). Full output in a git-ignored `.log` beside it.
`python3 -I runs/mutants_lib.py --list-tasks <runner>` prints a runner's task names, one per line, for the CI sweep
(.github/workflows/mutants.yml, ARCH-POS-0032): its module-level `TASKS` (name -> mutants, the runner selecting one by an
environment variable), an aggregate `all` left out when it has others; a runner with no `TASKS` has one task, `one`. The
runner is imported, not run (its `__main__` block stays out)."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as G  # noqa: E402


def check(mutants):
    bad = []
    for name, edits, *_ in mutants:
        for f, old, _new in edits:
            n = (ROOT / f).read_text().count(old)
            if n != 1:
                bad.append(f"{name}: {f}: the text occurs {n} times")
    return bad


def run(task, mutants, only=None, prefix="2026-11-21-avax-dot-arweave"):
    unknown = sorted(set(only or ()) - {m[0] for m in mutants})
    if unknown:  # a stale or misspelled name: refused before the log or the record is opened (review CX56 X-3)
        print(f"[mutants] {task}: FAIL not in the task's list, nothing written: {' '.join(unknown)}")
        return 2
    out = Path(__file__).with_name(f"{prefix}-{task}-mutants.txt")
    log = Path(__file__).with_name(f"{prefix}-{task}-mutants.log")
    sha = subprocess.run(
        ["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True
    ).stdout.strip()
    rows, counts = [], {"killed": 0, "survived": 0, "killed elsewhere": 0, "not loaded": 0}
    with log.open("w") as lg:
        lg.write(f"# {task} mutants at commit {sha}\n")
        sel = [m for m in mutants if not only or m[0] in only]
        G.refuse_dirty([f for m in sel for f, _, _ in m[1]], ROOT)
        base = {}
        for cmd in dict.fromkeys(m[2] for m in sel):
            print(f"[mutants] {task} baseline {len(base) + 1}: running", flush=True)
            p = G.run(cmd, G.TIMEOUT, shell=True, cwd=ROOT, capture_output=True, text=True)
            lg.write(
                f"\n## baseline\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{(p.stdout + p.stderr)[-6000:]}\n"
            )
            if p.returncode != 0:
                print(f"[mutants] {task}: FAIL baseline red (rc={p.returncode}), nothing written: {cmd}")
                return 2
            if G.ran_nothing(p.stdout + p.stderr):
                print(f"[mutants] {task}: FAIL baseline ran no test, nothing written: {cmd}")
                return 2
            base[cmd] = p.seconds
        for k, (name, edits, cmd, *ex) in enumerate(mutants, 1):
            if only and name not in only:
                continue
            files = {ROOT / f: (ROOT / f).read_bytes() for f, _, _ in edits}
            outcome = None
            try:
                for f, old, new in edits:
                    text = (ROOT / f).read_text()
                    if text.count(old) != 1:
                        outcome = "not loaded"
                        break
                    (ROOT / f).write_text(text.replace(old, new, 1))
                if outcome is None:
                    limit = G.deadline(base[cmd])
                    print(f"[mutants] {task} {k}/{len(mutants)} {name}: running (deadline {limit} s)", flush=True)
                    p = G.run(cmd, limit, shell=True, cwd=ROOT, capture_output=True, text=True)
                    text = p.stdout + p.stderr
                    lg.write(f"\n## {name}\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-6000:]}\n")
                    if not p.timeout and p.returncode == 0 and G.ran_nothing(text):
                        print(f"[mutants] {task}: FAIL {name}: its run ran no test, nothing written: {cmd}")
                        return 2
                    if p.timeout:
                        outcome = G.outcome(p, "killed")
                    elif p.returncode == 0:
                        outcome = "survived"
                    elif any(m in text for m in ("error[E", "could not compile", "Compiler run failed", "SyntaxError")):
                        outcome = "not loaded"
                    elif ex and ex[0] not in text:
                        outcome = "killed elsewhere"
                    else:
                        outcome = "killed"
            finally:
                G.restore(files)
            counts[G.counted(outcome)] += 1
            rows.append(f"{name} | {outcome} | {cmd.split('&&')[-1].strip()}")
            print(f"[mutants] {task} {name}: {outcome}", flush=True)
    total = sum(counts.values())
    summary = (
        f"{total} mutants, {counts['killed']} killed, {counts['survived'] + counts['killed elsewhere']} survived"
        f" ({counts['killed elsewhere']} killed elsewhere), {counts['not loaded']} not loaded"
    )
    out.write_text(f"# {task} mutants at commit {sha} (name | outcome | test)\n" + "\n".join(rows) + f"\n{summary}\n")
    print(summary)
    return 0 if counts["killed"] == total else 1


class Lanes:
    """Parallel forge mutants (owner 2026-12-16): worker k (1..jobs) owns the lane scratchpad/lanes/mutants-<k>/ of
    smartcontracts/evm/script/pqz/lanes.sh, a copy of the work tree's smartcontracts/ that `prepare` syncs once; each
    mutant is written into the lane's copy (never the work tree) and its command runs there with LANES_NOSYNC=1, the
    lane's own out/ and cache/ warm. Worker 1 keeps the caller's slot (CAPPED_SLOT or the slot-map); the others run
    `CAPPED_SLOT=any` (any free slot, waiting while other streams hold theirs). A mutant applies only where every edit is
    under smartcontracts/ and its command is an `at-set.sh mutants ` one; any other selection runs serially as before."""

    SH = "smartcontracts/evm/script/pqz/lanes.sh"
    AT = "smartcontracts/evm/script/pqz/at-set.sh mutants "

    def fits(self, mutants):
        return all(self.AT in m[2] and all(f.startswith("smartcontracts/") for f, _, _ in m[1]) for m in mutants)

    def root(self, k):
        return ROOT / "scratchpad" / "lanes" / f"mutants-{k}"

    def env(self, k):
        e = dict(os.environ)
        if k > 1:
            e["CAPPED_SLOT"] = "any"
        return e

    def prepare(self, k):
        p = subprocess.run(
            ["sh", self.SH, f"mutants-{k}", "true"], cwd=ROOT, capture_output=True, text=True, check=False
        )
        if p.returncode != 0:
            raise SystemExit(
                f"[mutants] lane mutants-{k}: sync failed (rc {p.returncode}): {(p.stdout + p.stderr)[-400:]}"
            )

    def command(self, cmd, k):
        return "LANES_NOSYNC=1 " + cmd.replace(self.AT, self.AT.replace("mutants ", f"mutants-{k} "), 1)


def jobs_of(env=os.environ):
    """MUTANT_JOBS: default 2 (owner 2026-12-16), at most 4."""
    v = env.get("MUTANT_JOBS", "2")
    if not v.isdigit() or not 1 <= int(v) <= 4:
        raise SystemExit("[mutants] MUTANT_JOBS takes 1..4")
    return int(v)


def _outcome(p, text, ex):
    if p.timeout:
        return G.outcome(p, "killed")
    if p.returncode == 0:
        return "survived"
    if any(m in text for m in ("error[E", "could not compile", "Compiler run failed", "SyntaxError")):
        return "not loaded"
    if ex and ex[0] not in text:
        return "killed elsewhere"
    return "killed"


def run_lanes(task, mutants, only, prefix, lanes, jobs):
    """`run`'s contract (the same rows in list order, the same summary and return codes) with `jobs` workers, one lane
    each (`Lanes`). The baseline runs once per distinct command per lane; a red or empty baseline, or a mutant run that
    ran no test, stops every worker and writes nothing (rc 2). On a signal the main thread kills the running groups;
    each worker restores its lane's files in its `finally`."""
    import queue
    import signal
    import threading
    import time

    unknown = sorted(set(only or ()) - {m[0] for m in mutants})
    if unknown:
        print(f"[mutants] {task}: FAIL not in the task's list, nothing written: {' '.join(unknown)}")
        return 2
    out = Path(__file__).with_name(f"{prefix}-{task}-mutants.txt")
    log = Path(__file__).with_name(f"{prefix}-{task}-mutants.log")
    sha = subprocess.run(
        ["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout.strip()
    sel = [(k, m) for k, m in enumerate(mutants, 1) if not only or m[0] in only]
    G.refuse_dirty([f for _, m in sel for f, _, _ in m[1]], ROOT)
    jobs = max(1, min(jobs, len(sel)))
    t0 = time.monotonic()
    print(f"[mutants] {task}: {len(sel)} mutants, {jobs} lane(s) (scratchpad/lanes/mutants-1..{jobs})", flush=True)
    for w in range(1, jobs + 1):
        lanes.prepare(w)
    todo = queue.Queue()
    for item in sel:
        todo.put(item)
    stop = threading.Event()
    lock = threading.Lock()
    live, results, fatal, logs = {}, {}, [], []

    def note(text):
        with lock:
            logs.append(text)

    def started(w):
        def f(p):
            with lock:
                live[w] = p
                if stop.is_set():
                    G.kill(p)

        return f

    def go(w, cmd, limit, env):
        try:
            return G.run(cmd, limit, shell=True, cwd=ROOT, env=env, capture_output=True, text=True, on_start=started(w))
        finally:
            with lock:  # an ended group's id is never killed later (another stream may hold it by then)
                live.pop(w, None)

    def worker(w):
        lane, base = lanes.root(w), {}
        env = lanes.env(w)
        # every distinct command's baseline first, on the unmutated lane: one compile, then each test from the cache
        for n, cmd in enumerate(dict.fromkeys(m[2] for _, m in sel), 1):
            if stop.is_set():
                return
            print(f"[mutants] {task} lane {w} baseline {n}: running", flush=True)
            p = go(w, lanes.command(cmd, w), G.TIMEOUT, env)
            text = p.stdout + p.stderr
            note(f"\n## baseline (lane {w})\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-6000:]}\n")
            if stop.is_set():
                return
            if p.returncode != 0 or G.ran_nothing(text):
                fatal.append(
                    f"baseline {f'red (rc={p.returncode})' if p.returncode else 'ran no test'} in lane {w}: {cmd}"
                )
                stop.set()
                return
            base[cmd] = p.seconds
        while not stop.is_set():
            try:
                k, (name, edits, cmd, *ex) = todo.get_nowait()
            except queue.Empty:
                return
            files = {lane / f: (ROOT / f).read_bytes() for f, _, _ in edits}
            for f, b in files.items():  # the lane holds the work tree's bytes (a clean target)
                if not f.is_file() or f.read_bytes() != b:
                    fatal.append(f"lane mutants-{w}: {f} differs from the work tree")
                    stop.set()
                    return
            outcome = None
            try:
                for f, old, new in edits:
                    text = (lane / f).read_text()
                    if text.count(old) != 1:
                        outcome = "not loaded"
                        break
                    (lane / f).write_text(text.replace(old, new, 1))
                if outcome is None:
                    limit = G.deadline(base[cmd])
                    print(
                        f"[mutants] {task} {k}/{len(mutants)} {name}: running in lane {w} (deadline {limit} s)",
                        flush=True,
                    )
                    p = go(w, lanes.command(cmd, w), limit, env)
                    text = p.stdout + p.stderr
                    note(f"\n## {name} (lane {w})\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-6000:]}\n")
                    if stop.is_set():
                        return
                    if not p.timeout and p.returncode == 0 and G.ran_nothing(text):
                        fatal.append(f"{name}: its run ran no test: {cmd}")
                        stop.set()
                        return
                    outcome = _outcome(p, text, ex)
            finally:
                G.restore(files)
            with lock:
                results[k] = (name, outcome, cmd)
            print(f"[mutants] {task} {name}: {outcome}", flush=True)

    # Each worker sets its own event on exit. The main thread never joins a worker: on Python 3.12 a signal that interrupts
    # Thread.join (or is_alive) marks a running thread stopped (bpo-45274's handler), and the interpreter would then exit
    # without waiting for the worker's `finally`, its lane left mutated.
    done = [threading.Event() for _ in range(jobs)]

    def run_worker(w):
        try:
            worker(w)
        finally:
            done[w - 1].set()

    for w in range(1, jobs + 1):
        threading.Thread(target=run_worker, args=(w,)).start()
    try:
        while not all(e.is_set() for e in done):
            time.sleep(0.5)
    except BaseException:
        signal.pthread_sigmask(signal.SIG_BLOCK, G.SIGS)  # a second signal does not cut the restore short
        stop.set()
        with lock:
            for p in live.values():
                G.kill(p)
        while not all(e.is_set() for e in done):  # a killed run returns within its readers' 10 s; its lane restored
            time.sleep(0.5)
        raise
    with log.open("w") as lg:
        lg.write(f"# {task} mutants at commit {sha}, {jobs} lane(s)\n" + "".join(logs))
    if fatal:
        print(f"[mutants] {task}: FAIL {fatal[0]}, nothing written")
        return 2
    counts = {"killed": 0, "survived": 0, "killed elsewhere": 0, "not loaded": 0}
    rows = []
    for k, _ in sel:
        name, outcome, cmd = results[k]
        counts[G.counted(outcome)] += 1
        rows.append(f"{name} | {outcome} | {cmd.split('&&')[-1].strip()}")
    total = sum(counts.values())
    summary = (
        f"{total} mutants, {counts['killed']} killed, {counts['survived'] + counts['killed elsewhere']} survived"
        f" ({counts['killed elsewhere']} killed elsewhere), {counts['not loaded']} not loaded"
    )
    out.write_text(f"# {task} mutants at commit {sha} (name | outcome | test)\n" + "\n".join(rows) + f"\n{summary}\n")
    print(summary)
    print(f"[mutants] {task}: wall {time.monotonic() - t0:.0f} s with {jobs} lane(s)", flush=True)
    return 0 if counts["killed"] == total else 1


def main(task, mutants, prefix="2026-11-21-avax-dot-arweave", lanes=None):
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    if mode == "check":
        bad = check(mutants)
        print("\n".join(bad) or f"{len(mutants)} mutants load")
        sys.exit(1 if bad else 0)
    if mode == "run":
        only = set(sys.argv[2:]) or None
        sel = [m for m in mutants if not only or m[0] in only]
        if lanes is not None and sel and lanes.fits(sel):
            sys.exit(run_lanes(task, mutants, only, prefix, lanes, jobs_of()))
        if lanes is not None:
            print(
                f"[mutants] {task}: a mutant outside smartcontracts/ or an at-set.sh mutants command: serial, in the work tree"
            )
        sys.exit(run(task, mutants, only, prefix))
    print("modes: check | run [name…]")
    sys.exit(2)


def tasks_of(runner):
    spec = importlib.util.spec_from_file_location("mutants_runner", runner)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    names = list(getattr(mod, "TASKS", None) or ["one"])
    return [n for n in names if n != "all"] or names


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--list-tasks":
        sys.exit("usage: python3 -I runs/mutants_lib.py --list-tasks <runner>")
    runner = Path(sys.argv[2]).resolve()
    os.chdir(runner.parents[1])  # a runner reads its targets by paths from its root
    print("\n".join(tasks_of(runner)))
