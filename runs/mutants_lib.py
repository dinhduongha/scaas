# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Avalanche / Polkadot / Arweave plan's mutant runner (Global constraints; from the scaas-rpc plan's): each task's file
lists mutants as (name, [(file, old, new), ...], test command[, expect[, "survives"]]); `expect`, when given, is a text the failing output must
hold (the named test's own failure reason), else the outcome is `killed elsewhere` and counts as a survivor; a row marked
"survives" is a control (a mutation a narrower test is shown not to see, beside the row that kills it): not scored, its
survival recorded `survived (expected)`, and its kill (`killed (expected to survive)`) fails the run (review CX-4); `check` verifies every `old` occurs exactly once (the mutant loads); `run` applies
one mutant at a time, runs its test command from the worktree root (through scripts/capped, foreground), restores the files
byte for byte, and records the outcome in the task's `-mutants.txt` (the whole list's run replaces it, a run of named mutants
adds its batch below): `killed` (the test failed), `survived` (it passed),
`not loaded` (the text is missing or the mutant does not compile), `not run (...)` (red with no failed test in the output, or
ended by a signal: no kill, `verdict`). The console and the log name what matters of a run that is no clean kill, a red
baseline's too, below its verdict (`why`). Each distinct command runs its baseline once per run, never once per mutant. Inside a capped scope (a session:
pqz-core/nethermind/test-session.sh run, owner 2026-12-16 "D") a selected command naming scripts/capped is refused (rc 2,
nothing written): the session holds the slot. A baseline that ran no test (scripts/mutant_guard.py `ran_nothing`) fails the
rows of its own command, `not run (its baseline ran no test)`, and the others run; a mutant's green run of no test refuses
the whole run (rc 2, nothing written). A mutant's output with a line starting `[mutants] ABORT` (test-session.sh:
its session could not be kept clean) stops the run there (rc 2, nothing written, the files restored; review RR1-3). Last line: `N mutants, K killed, S survived, L not loaded`.
A hung run is `killed (timeout N s)`: each command first runs once unmutated (it must pass), and a mutant's run past 3 x
that baseline (at least 10 min, or `--timeout N`) has its whole process group killed; it counts as killed. A target file that
differs from HEAD refuses the run (rc 2: a leftover mutation); every mutated file is restored and checked in a `finally`, on
SIGINT / SIGTERM too (scripts/mutant_guard.py, owner 2026-11-24). Full output in a git-ignored `.log` beside it.
`python3 -I runs/mutants_lib.py --list-tasks <runner>` prints a runner's task names, one per line, for the CI sweep
(.github/workflows/mutants.yml, ARCH-POS-0032): its module-level `TASKS` (name -> mutants, the runner selecting one by an
environment variable), an aggregate `all` left out when it has others; a runner with no `TASKS` has one task, `one`. The
runner is imported, not run (its `__main__` block stays out). `--prepare <runner> <task>` runs the runner's module-level
`PREPARE[task]` (a shell command, from the root) when it has one: the inputs a fresh CI runner lacks (review CX-4). `--plan <runner> <shards> <tasks> [<name>...]` prints
the sweep's cells (`plan`). A task in
the runner's `LOCAL_ONLY` (passed to `main`: its commands need the machine, Docker images or a chain copy) is not run under
the sweep's MUTANTS_CI=1: `[mutants] <task>: local only: see runs/<record>`, rc 0 (rc 2 when that record is missing)."""
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as G  # noqa: E402


# a failed test in any runner's output: cargo, forge, unittest, go, dotnet (FAIL, FAILED, a panic), node, dart
FAILED = re.compile(
    r"\bFAIL(?:ED|URE)?\b|panicked at|AssertionError|^error: test failed|^not ok |^\s*✖ |: .* \[E\]$|^Failed!|^\s*Failed \S",
    re.M,
)
# ended from outside (the OOM killer, a cancelled job): SIGKILL or SIGTERM, of the command or as cargo and sh report one of
# its processes. An abort or a segfault is the test's own end.
KILLED = re.compile(r"\(signal: (?:9|15)\b|^(?:Killed|Terminated)$|line \d+: +\d+ (?:Killed|Terminated)\b", re.M)
NOT_COMPILED = ("error[E", "could not compile", "Compiler run failed", "SyntaxError")


def verdict(p, text, ex):
    """The outcome of a mutant's run `p` with the output `text`; `ex`: the row's expected text, if any. A kill needs a failed
    test (or the row's own failure text, of a script that names none): a red run without one proves nothing about the
    mutant, so it is `not run (...)`, never a kill, and the whole run exits non-zero."""
    if p.timeout:
        return G.outcome(p, "killed")
    if p.returncode == 0:
        return "survived"
    if p.returncode in (-9, -15, 137, 143) or KILLED.search(text):
        return "not run (ended by a signal)"
    if any(m in text for m in NOT_COMPILED):
        return "not loaded"
    want = ex[0] if ex else ""
    if not FAILED.search(text) and not (want and want in text):
        return "not run (no failed test)"
    return "killed" if want in text else "killed elsewhere"


# in the lines of `why`: a failed test's name alone (cargo), the lines a message starts at, a compile error (rustc, solc, python)
NAME = re.compile(r"^test .* FAILED$")
MESSAGE = re.compile(FAILED.pattern.replace("^error: test failed|", ""))
COMPILE = re.compile(r"^\s*error(?:\[E\d+\])?: (?!could not compile|test failed|aborting)|^Error \(\d+\)|SyntaxError")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
PROGRESS = re.compile(r"^\s*(?:Compiling|Checking|Finished|Running|Fresh|Download(?:ed|ing)|Blocking) |^\[capped\]")


def clean(outcome):
    """a row whose outcome needs no reading: a kill (by its deadline too), a control that survived"""
    return outcome in ("killed", "survived (expected)") or outcome.startswith("killed (timeout")


def why(p, ex=()):
    """What a run that is no clean kill printed that matters, for the lines below its verdict (CI's log shows no more):
    the row's expected text, then the failed tests' names (10) and their messages, or the first compile errors; the last
    lines of stdout and stderr where the output has neither. Read from the whole output, at most 40 lines of 200
    characters, each behind `    | ` (no line of a test's is a runner's own or a workflow command)."""
    out, err = (
        [y for y in ANSI.sub("", x or "").splitlines() if y.strip() and not PROGRESS.search(y)] for x in (p.stdout, p.stderr)
    )
    lines = out + err
    got = [f"expected: {ex[0]!r}"] if ex and ex[0] else []
    if p.returncode != 0:
        if any(m in x for x in lines for m in NOT_COMPILED):
            names, start, more = [], COMPILE, 12
        else:
            names, start, more = [x for x in lines if NAME.search(x)], MESSAGE, 8
        got += names[:10] + ([f"... and {len(names) - 10} more failed tests"] if len(names) > 10 else [])
        found, end = [], 0
        for i, x in enumerate(lines):
            if start.search(x) and not NAME.search(x):
                end = i + more
            if i < end and not NAME.search(x):
                found.append(x)
        got += found
        if names or found:
            return "".join(f"    | {x[:200]}\n" for x in got[:40])
    return "".join(f"    | {x[:200]}\n" for x in got + out[-12:] + err[-12:])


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
    # a session holds this work tree's slot (pqz-core/nethermind/test-session.sh); CI's pass-through capped holds none
    # (CAPPED_PASSTHROUGH=1 beside CAPPED_SCOPE=1 in .github/workflows/mutants.yml, review CX-3)
    if os.environ.get("CAPPED_SCOPE") and os.environ.get("CAPPED_PASSTHROUGH") != "1":
        nested = [m[2] for m in mutants if (not only or m[0] in only) and "scripts/capped" in m[2]]
        if nested:  # a nested capped would wait for the slot its own session holds, or take a second one
            print(f"[mutants] {task}: FAIL inside a capped scope, a command names scripts/capped, nothing written: {nested[0]}")
            return 2
    out = Path(__file__).with_name(f"{prefix}-{task}-mutants.txt")
    log = Path(__file__).with_name(f"{prefix}-{task}-mutants.log")
    sha = subprocess.run(
        ["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True
    ).stdout.strip()
    rows, counts = [], {"killed": 0, "survived": 0, "killed elsewhere": 0, "not loaded": 0, "not run": 0}
    controls = {"survived (expected)": 0, "killed (expected to survive)": 0, "broken": 0}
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
                print(f"[mutants] {task}: FAIL baseline red (rc={p.returncode}), nothing written: {cmd}\n{why(p)}", end="")
                return 2
            if G.ran_nothing(p.stdout + p.stderr):
                print(f"[mutants] {task}: FAIL baseline ran no test, its rows are not run: {cmd}", flush=True)
                base[cmd] = None
                continue
            base[cmd] = p.seconds
        for k, (name, edits, cmd, *ex) in enumerate(mutants, 1):
            if only and name not in only:
                continue
            files = {ROOT / f: (ROOT / f).read_bytes() for f, _, _ in edits}
            outcome, detail = G.NO_BASE if base[cmd] is None else None, ""
            try:
                for f, old, new in edits if outcome is None else ():
                    text = (ROOT / f).read_text()
                    if (n := text.count(old)) != 1:
                        outcome, detail = "not loaded", f"    | {f}: the text occurs {n} times\n"
                        break
                    (ROOT / f).write_text(text.replace(old, new, 1))
                if outcome is None:
                    limit = G.deadline(base[cmd])
                    print(f"[mutants] {task} {k}/{len(mutants)} {name}: running (deadline {limit} s)", flush=True)
                    p = G.run(cmd, limit, shell=True, cwd=ROOT, capture_output=True, text=True)
                    text = p.stdout + p.stderr
                    lg.write(f"\n## {name}\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-6000:]}\n")
                    # review RR1-3: the run's environment is not clean (a session gone); a line of its own only
                    if ab := re.search(r"^\[mutants\] ABORT.*$", text, re.M):
                        print(f"[mutants] {task}: FAIL {name}: the run aborted, nothing written: {ab.group(0)}")
                        return 2
                    if not p.timeout and p.returncode == 0 and G.ran_nothing(text):
                        print(f"[mutants] {task}: FAIL {name}: its run ran no test, nothing written: {cmd}")
                        return 2
                    outcome, detail = verdict(p, text, ex), why(p, ex)
            finally:
                G.restore(files)
            if ex[1:2] == ["survives"]:  # a control, not scored
                if outcome == "survived":
                    outcome = "survived (expected)"
                elif outcome == "killed" or outcome.startswith("killed ("):
                    outcome = "killed (expected to survive)"
                else:  # review FR1-4: not loaded or killed elsewhere keeps its name, never `killed`, and fails the run
                    controls["broken"] += 1
                if outcome in controls:
                    controls[outcome] += 1
            else:
                counts[G.counted(outcome)] += 1
            rows.append(f"{name} | {outcome} | {cmd.split('&&')[-1].strip()}")
            said = f"[mutants] {task} {name}: {outcome}\n" + ("" if clean(outcome) else detail)
            lg.write(said)
            print(said, end="", flush=True)
    total = sum(counts.values())
    summary = (f"{total} mutants, {counts['killed']} killed, {counts['survived'] + counts['killed elsewhere']} survived"
               f" ({counts['killed elsewhere']} killed elsewhere), {counts['not loaded']} not loaded")
    if counts["not run"]:
        summary += f", {counts['not run']} not run"
    if any(controls.values()):
        summary += f"; {controls['survived (expected)']} control survived as expected"
        if controls["killed (expected to survive)"]:
            summary += f", {controls['killed (expected to survive)']} killed (expected to survive)"
        if controls["broken"]:
            summary += f", {controls['broken']} not run as a control (not loaded, not run or killed elsewhere)"
    batch = f"# {task} mutants at commit {sha} (name | outcome | test)\n" + "\n".join(rows) + f"\n{summary}\n"
    # a run of named mutants adds its batch; the whole list's run replaces the record (zether-pool L3 re-review FR1-6)
    out.write_text((out.read_text() if only and out.exists() else "") + batch)
    print(summary)
    return 0 if counts["killed"] == total and not controls["killed (expected to survive)"] and not controls["broken"] else 1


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


def is_control(m):
    """a row marked "survives" (run): a control, not scored"""
    return m[4:5] == ("survives",)


def run_lanes(task, mutants, only, prefix, lanes, jobs):
    """`run`'s contract (the same rows in list order, the same summary and return codes) with `jobs` workers, one lane
    each (`Lanes`). The baseline runs once per distinct command per lane; a red baseline, or a mutant run that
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
    sel = [(k, m) for k, m in enumerate(mutants, 1) if not only or m[0] in only]
    if ctl := [m[0] for _, m in sel if is_control(m)]:  # scored by the serial run alone (main sends it there)
        print(f"[mutants] {task}: FAIL LANES_CONTROL a control row runs serially, nothing written: {' '.join(ctl)}")
        return 2
    out = Path(__file__).with_name(f"{prefix}-{task}-mutants.txt")
    log = Path(__file__).with_name(f"{prefix}-{task}-mutants.log")
    sha = subprocess.run(
        ["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout.strip()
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
            if p.returncode != 0:
                note(said := why(p))
                fatal.append(f"baseline red (rc={p.returncode}) in lane {w}: {cmd}\n{said}")
                stop.set()
                return
            if none := G.ran_nothing(text):
                print(f"[mutants] {task}: FAIL baseline ran no test, its rows are not run: {cmd}", flush=True)
            base[cmd] = None if none else p.seconds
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
            outcome, detail = G.NO_BASE if base[cmd] is None else None, ""
            try:
                for f, old, new in edits if outcome is None else ():
                    text = (lane / f).read_text()
                    if (n := text.count(old)) != 1:
                        outcome, detail = "not loaded", f"    | {f}: the text occurs {n} times\n"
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
                    outcome, detail = verdict(p, text, ex), why(p, ex)
            finally:
                G.restore(files)
            with lock:
                results[k] = (name, outcome, cmd)
            said = f"[mutants] {task} {name}: {outcome}\n" + ("" if clean(outcome) else detail)
            note(said)
            print(said, end="", flush=True)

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
        first, _, said = fatal[0].partition("\n")
        print(f"[mutants] {task}: FAIL {first}, nothing written\n{said}", end="")
        return 2
    counts = {"killed": 0, "survived": 0, "killed elsewhere": 0, "not loaded": 0, "not run": 0}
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
    if counts["not run"]:
        summary += f", {counts['not run']} not run"
    batch = f"# {task} mutants at commit {sha} (name | outcome | test)\n" + "\n".join(rows) + f"\n{summary}\n"
    out.write_text((out.read_text() if only and out.exists() else "") + batch)  # as `run`: a named run adds its batch
    print(summary)
    print(f"[mutants] {task}: wall {time.monotonic() - t0:.0f} s with {jobs} lane(s)", flush=True)
    return 0 if counts["killed"] == total else 1


def main(task, mutants, prefix="2026-11-21-avax-dot-arweave", lanes=None, local_only=()):
    G.takes(("check", "run"), [m[0] for m in mutants])
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    if blank := [m[0] for m in mutants if m[3:4] == ("",) and not is_control(m)]:  # any failure at all would hold it
        print(f"[mutants] {task}: FAIL an empty expected text, nothing written: {' '.join(blank)}")
        sys.exit(2)
    if mode == "run" and task in local_only and os.environ.get("MUTANTS_CI") == "1":
        # ARCH-POS-0032: a task whose commands need the machine (Docker images, a chain copy) runs there; CI's sweep names
        # its committed record instead, and refuses a task that has none
        rec = f"runs/{prefix}-{task}-mutants.txt"
        if not (ROOT / rec).exists():
            print(f"[mutants] {task}: FAIL local only and no record {rec}")
            sys.exit(2)
        print(f"[mutants] {task}: local only: see {rec}")
        sys.exit(0)
    if mode == "check":
        bad = check(mutants)
        print("\n".join(bad) or f"{len(mutants)} mutants load")
        sys.exit(1 if bad else 0)
    if mode == "run":
        only = set(sys.argv[2:]) or None
        sel = [m for m in mutants if not only or m[0] in only]
        if lanes is not None and sel and lanes.fits(sel) and not any(map(is_control, sel)):
            sys.exit(run_lanes(task, mutants, only, prefix, lanes, jobs_of()))
        if lanes is not None:
            print(
                f"[mutants] {task}: a control row, or a mutant outside smartcontracts/ or an at-set.sh mutants command: "
                "serial, in the work tree"
            )
        sys.exit(run(task, mutants, only, prefix))
    print("modes: check | run [name…]")
    sys.exit(2)


def _load(runner):
    spec = importlib.util.spec_from_file_location("mutants_runner", runner)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tasks_of(runner):
    names = list(getattr(_load(runner), "TASKS", None) or ["one"])
    return [n for n in names if n != "all"] or names


def shards(mutants, n):
    """The names of `mutants` in at most `n` parts, none empty, every name in exactly one. The rows of one command stay
    together (a part runs the baseline of its own commands alone); the largest group first, into the lightest part, a
    baseline weighing as one mutant. The same list and `n` give the same parts."""
    groups = {}
    for m in mutants:
        groups.setdefault(m[2], []).append(m[0])
    parts = [[] for _ in range(min(n, len(groups)))]
    weight = [0] * len(parts)
    for g in sorted(groups.values(), key=len, reverse=True):
        k = weight.index(min(weight))
        parts[k] += g
        weight[k] += len(g) + 1
    names = [x for p in parts for x in p]
    if len(set(names)) != len(names) or sorted(names) != sorted(m[0] for m in mutants):
        raise SystemExit("[mutants] shards: a name twice in the list: the parts would not be the list")
    return parts


def plan(runner, tasks, n, names):
    """The sweep's cells, one JSON line: `[{task, shard, names}]`, `names` null for a whole task as one cell (the runner's own
    whole-list run). `names` cuts one task to some of its rows."""
    lists = getattr(_load(runner), "TASKS", None) or {}
    cells = []
    for t in tasks:
        ms = lists.get(t)
        if ms is None or (n == 1 and not names):
            if ms is None and (n > 1 or names):
                raise SystemExit(f"[mutants] {t}: the runner has no TASKS: no shards, no names")
            cells.append({"task": t, "shard": 1, "names": None})
            continue
        if missing := sorted(set(names) - {m[0] for m in ms}):
            raise SystemExit(f"[mutants] {t}: not in the task's list: {' '.join(missing)}")
        parts = shards([m for m in ms if not names or m[0] in names], n)
        cells += [{"task": t, "shard": i, "names": p} for i, p in enumerate(parts, 1)]
    return cells


def prepare(runner, task):
    """review CX-4: the runner's PREPARE[task] (a shell command or None), run from the root before a CI shard's run"""
    cmd = (getattr(_load(runner), "PREPARE", None) or {}).get(task)
    if not cmd:
        print(f"[mutants] {task}: nothing to prepare")
        return 0
    print(f"[mutants] {task} prepare: {cmd}", flush=True)
    return subprocess.run(cmd, shell=True, executable="/bin/bash").returncode


def cli(argv):
    usage = (
        "usage: python3 -I runs/mutants_lib.py --list-tasks <runner> | --prepare <runner> <task> | "
        "--plan <runner> <shards> <task>[,<task>...] [<name>...]"
    )
    mode, n = (argv or [""])[0], len(argv)
    if not (mode == "--list-tasks" and n == 2 or mode == "--prepare" and n == 3 or mode == "--plan" and n >= 4):
        raise SystemExit(usage)
    runner = Path(argv[1]).resolve()
    os.chdir(runner.parents[1])  # a runner reads its targets by paths from its root
    if mode == "--prepare":
        return prepare(runner, argv[2])
    if mode == "--plan":
        tasks, names = argv[3].split(","), argv[4:]
        if not argv[2].isdigit() or int(argv[2]) < 1 or (names and len(tasks) != 1):
            raise SystemExit(usage + "; shards >= 1; names cut one task")
        print(json.dumps(plan(runner, tasks, int(argv[2]), names)))
        return 0
    print("\n".join(tasks_of(runner)))
    return 0


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
