# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Avalanche / Polkadot / Arweave plan's mutant runner (Global constraints; from the scaas-rpc plan's): each task's file
lists mutants as (name, [(file, old, new), ...], test command[, expect[, "survives"]]); `expect`, when given, is a text the failing output must
hold (the named test's own failure reason), else the outcome is `killed elsewhere` and counts as a survivor; a row marked
"survives" is a control (a mutation a narrower test is shown not to see, beside the row that kills it): not scored, its
survival recorded `survived (expected)`, and its kill (`killed (expected to survive)`) fails the run (review CX-4); `check` verifies every `old` occurs exactly once (the mutant loads); `run` applies
one mutant at a time, runs its test command from the worktree root (through scripts/capped, foreground), restores the files
byte for byte, and records the outcome in the task's `-mutants.txt` (the whole list's run replaces it, a run of named mutants
adds its batch below): `killed` (the test failed), `survived` (it passed),
`not loaded` (the text is missing or the mutant does not compile). Each distinct command runs its baseline once per run, never once per mutant. Inside a capped scope (a session:
pqz-core/nethermind/test-session.sh run, owner 2026-12-16 "D") a selected command naming scripts/capped is refused (rc 2,
nothing written): the session holds the slot. A run, baseline or mutant, that ran no test
(scripts/mutant_guard.py `ran_nothing`) refuses the whole run (rc 2, nothing written). A mutant's output with a line starting `[mutants] ABORT` (test-session.sh:
its session could not be kept clean) stops the run there (rc 2, nothing written, the files restored; review RR1-3). Last line: `N mutants, K killed, S survived, L not loaded`.
A hung run is `killed (timeout N s)`: each command first runs once unmutated (it must pass), and a mutant's run past 3 x
that baseline (at least 10 min, or `--timeout N`) has its whole process group killed; it counts as killed. A target file that
differs from HEAD refuses the run (rc 2: a leftover mutation); every mutated file is restored and checked in a `finally`, on
SIGINT / SIGTERM too (scripts/mutant_guard.py, owner 2026-11-24). Full output in a git-ignored `.log` beside it.
`python3 -I runs/mutants_lib.py --list-tasks <runner>` prints a runner's task names, one per line, for the CI sweep
(.github/workflows/mutants.yml, ARCH-POS-0032): its module-level `TASKS` (name -> mutants, the runner selecting one by an
environment variable), an aggregate `all` left out when it has others; a runner with no `TASKS` has one task, `one`. The
runner is imported, not run (its `__main__` block stays out). `--prepare <runner> <task>` runs the runner's module-level
`PREPARE[task]` (a shell command, from the root) when it has one: the inputs a fresh CI runner lacks (review CX-4). A task in
the runner's `LOCAL_ONLY` (passed to `main`: its commands need the machine, Docker images or a chain copy) is not run under
the sweep's MUTANTS_CI=1: `[mutants] <task>: local only: see runs/<record>`, rc 0 (rc 2 when that record is missing)."""
import importlib.util
import os
import re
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
    # a session holds this work tree's slot (pqz-core/nethermind/test-session.sh); CI's pass-through capped holds none
    # (CAPPED_PASSTHROUGH=1 beside CAPPED_SCOPE=1 in .github/workflows/mutants.yml, review CX-3)
    if os.environ.get("CAPPED_SCOPE") and os.environ.get("CAPPED_PASSTHROUGH") != "1":
        nested = [m[2] for m in mutants if (not only or m[0] in only) and "scripts/capped" in m[2]]
        if nested:  # a nested capped would wait for the slot its own session holds, or take a second one
            print(f"[mutants] {task}: FAIL inside a capped scope, a command names scripts/capped, nothing written: {nested[0]}")
            return 2
    out = Path(__file__).with_name(f"{prefix}-{task}-mutants.txt")
    log = Path(__file__).with_name(f"{prefix}-{task}-mutants.log")
    sha = subprocess.run(["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    rows, counts = [], {"killed": 0, "survived": 0, "killed elsewhere": 0, "not loaded": 0}
    controls = {"survived (expected)": 0, "killed (expected to survive)": 0, "broken": 0}
    with log.open("w") as lg:
        lg.write(f"# {task} mutants at commit {sha}\n")
        sel = [m for m in mutants if not only or m[0] in only]
        G.refuse_dirty([f for m in sel for f, _, _ in m[1]], ROOT)
        base = {}
        for cmd in dict.fromkeys(m[2] for m in sel):
            print(f"[mutants] {task} baseline {len(base) + 1}: running", flush=True)
            p = G.run(cmd, G.TIMEOUT, shell=True, cwd=ROOT, capture_output=True, text=True)
            lg.write(f"\n## baseline\n$ {cmd}\nrc={p.returncode} in {p.seconds:.0f} s\n{(p.stdout + p.stderr)[-6000:]}\n")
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
                    # review RR1-3: the run's environment is not clean (a session gone); a line of its own only
                    if ab := re.search(r"^\[mutants\] ABORT.*$", text, re.M):
                        print(f"[mutants] {task}: FAIL {name}: the run aborted, nothing written: {ab.group(0)}")
                        return 2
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
            print(f"[mutants] {task} {name}: {outcome}", flush=True)
    total = sum(counts.values())
    summary = (f"{total} mutants, {counts['killed']} killed, {counts['survived'] + counts['killed elsewhere']} survived"
               f" ({counts['killed elsewhere']} killed elsewhere), {counts['not loaded']} not loaded")
    if any(controls.values()):
        summary += f"; {controls['survived (expected)']} control survived as expected"
        if controls["killed (expected to survive)"]:
            summary += f", {controls['killed (expected to survive)']} killed (expected to survive)"
        if controls["broken"]:
            summary += f", {controls['broken']} not run as a control (not loaded or killed elsewhere)"
    batch = f"# {task} mutants at commit {sha} (name | outcome | test)\n" + "\n".join(rows) + f"\n{summary}\n"
    # a run of named mutants adds its batch; the whole list's run replaces the record (zether-pool L3 re-review FR1-6)
    out.write_text((out.read_text() if only and out.exists() else "") + batch)
    print(summary)
    return 0 if counts["killed"] == total and not controls["killed (expected to survive)"] and not controls["broken"] else 1


def main(task, mutants, prefix="2026-11-21-avax-dot-arweave", local_only=()):
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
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
        sys.exit(run(task, mutants, set(sys.argv[2:]) or None, prefix))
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


def prepare(runner, task):
    """review CX-4: the runner's PREPARE[task] (a shell command or None), run from the root before a CI shard's run"""
    cmd = (getattr(_load(runner), "PREPARE", None) or {}).get(task)
    if not cmd:
        print(f"[mutants] {task}: nothing to prepare")
        return 0
    print(f"[mutants] {task} prepare: {cmd}", flush=True)
    return subprocess.run(cmd, shell=True, executable="/bin/bash").returncode


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("--list-tasks", "--prepare") or (sys.argv[1] == "--prepare") != (len(sys.argv) == 4):
        sys.exit("usage: python3 -I runs/mutants_lib.py --list-tasks <runner> | --prepare <runner> <task>")
    runner = Path(sys.argv[2]).resolve()
    os.chdir(runner.parents[1])  # a runner reads its targets by paths from its root
    if sys.argv[1] == "--prepare":
        sys.exit(prepare(runner, sys.argv[3]))
    print("\n".join(tasks_of(runner)))
