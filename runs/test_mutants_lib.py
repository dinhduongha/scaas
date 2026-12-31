#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Control of runs/mutants_lib.py's name selection (review CX56 X-3), its record (a run of named mutants adds its batch,
the whole list's run replaces it: zether-pool L3 re-review FR1-6) and its refusal of a run of no test: `run` with a name outside the task's list, alone or
beside a valid one, is refused (rc 2) before the log or the record is opened, and the previous record stays. A copy of
the runner and scripts/mutant_guard.py in a temp tree, so nothing in the repository is written. `--list-tasks` (the CI
sweep's task list, ARCH-POS-0032): a runner's `TASKS` keys in its order without the aggregate `all`, `one` for a runner
with no `TASKS`, the runner imported from its root and its `__main__` block not run. Sessions (owner 2026-12-16 "D"):
one baseline per distinct command, not per mutant; inside a capped scope a command naming scripts/capped is refused, not
inside CI's pass-through scope (review CX-3, the workflow's own env read). A control marked "survives" is scored apart and
`--prepare` runs a runner's PREPARE[task] before the sweep's run (review CX-4). A deadline under a session reaps the test
inside the container (review CX-5, fake docker and dotnet). Every list's rows load, but for those of finished rounds that
runs/mutants-not-loading.txt names (EveryListLoads). Beside the runner: the path of the C core's archive in two pqz-core
scripts (ArchivePath).
Run: python3 -I runs/test_mutants_lib.py"""

import contextlib
import importlib.util
import io
import json
import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def workflow_steps(name="task", after="summary"):
    """.github/workflows/mutants.yml's job `name` (the job `after` follows it), one dict a step (name, run, env), read without a YAML library (CI's
    docs job has none): a step starts at `      - `; `run: |` takes the deeper lines after it, `env:` its `KEY: value`"""
    text = (ROOT / ".github" / "workflows" / "mutants.yml").read_text()
    job = text.split(f"\n  {name}:\n", 1)[1].split(f"\n  {after}:\n", 1)[0]
    steps = []
    for chunk in job.split("\n      - ")[1:]:
        st, key, lines = {"run": "", "env": {}}, None, chunk.split("\n")
        lines[0] = "        " + lines[0]
        for ln in lines:
            m = re.match(r"^        (\w[\w-]*): ?(.*)$", ln)
            if m:
                key = m[1]
                if key == "run" and m[2] != "|":
                    st["run"] = m[2]
                elif key == "name":
                    st["name"] = m[2]
            elif key == "run" and ln.startswith("          "):
                st["run"] += ln[10:] + "\n"
            elif key == "env" and (e := re.match(r"^          (\w+): (.*)$", ln)):
                st["env"][e[1]] = e[2]
        steps.append(st)
    return steps


class UnknownName(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "runs").mkdir()
        (self.tmp / "scripts").mkdir()
        shutil.copy(ROOT / "runs" / "mutants_lib.py", self.tmp / "runs")
        shutil.copy(ROOT / "scripts" / "mutant_guard.py", self.tmp / "scripts")
        spec = importlib.util.spec_from_file_location("mutants_lib_copy", self.tmp / "runs" / "mutants_lib.py")
        self.lib = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.lib)
        self.record = self.tmp / "runs" / "p-t-mutants.txt"
        self.log = self.tmp / "runs" / "p-t-mutants.log"
        self.record.write_text("the previous record\n")
        # one mutant with no edit: its test command passes, so a run that reaches it records a survivor
        self.mutants = [("valid", [], "true")]

    def tearDown(self):
        shutil.rmtree(self.tmp)
        sys.path.remove(str(self.tmp / "scripts"))

    def refused(self, names):
        rc = self.lib.run("t", self.mutants, set(names), "p")
        self.assertEqual(rc, 2, f"{names}: not refused")
        self.assertEqual(self.record.read_text(), "the previous record\n", f"{names}: the record was replaced")
        self.assertFalse(self.log.exists(), f"{names}: the log was opened")

    def test_unknown_alone(self):
        self.refused(["valid-typo"])

    def test_unknown_beside_a_valid_name(self):
        self.refused(["valid", "valid-typo"])

    def test_positive_control_valid_name_runs(self):
        rc = self.lib.run("t", self.mutants, {"valid"}, "p")
        self.assertEqual(rc, 1)  # the edit-less mutant survives
        self.assertIn("valid | survived", self.record.read_text())

    def test_subset_appends_whole_list_replaces(self):
        # zether-pool L3 re-review FR1-6: a run of named mutants adds its batch to the record, the list's run replaces it
        self.lib.run("t", self.mutants, {"valid"}, "p")
        text = self.record.read_text()
        self.assertTrue(text.startswith("the previous record\n"), "a subset run replaced the record")
        self.assertIn("valid | survived", text)
        self.lib.run("t", self.mutants, None, "p")
        self.assertNotIn("the previous record", self.record.read_text(), "the whole list's run kept the old record")


class UnknownArgument(unittest.TestCase):
    """Every mutant runner refuses a mode or an argument it does not know, before it touches a file: an old list without
    `check` took the word for "run all" and mutated the work tree of someone else's session. The check is one function,
    scripts/mutant_guard.py `takes`."""

    # started in place under this hook: a write, a delete or a command other than a read of git ends the runner at once
    HOOK = r"""
import os, re, runpy, sys
def hook(e, a):
    bad = e in ("os.system", "os.exec", "os.posix_spawn", "os.fork", "os.remove", "os.rename", "os.rmdir", "shutil.rmtree")
    if e == "subprocess.Popen":
        cmd = a[1] if isinstance(a[1], str) else " ".join(map(str, a[1]))
        bad = not re.match(r"git (-C \S+ )?(rev-parse|diff|status|ls-files|show)\b", cmd)
    if e == "os.mkdir" or e == "open" and a[0] != "/dev/null":
        w = e == "os.mkdir" or (a[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) if a[1] is None else set(str(a[1])) & set("wax+"))
        bad = bool(w)
    if bad:
        print("TOUCHED", e, str(a)[:200], flush=True)
        os._exit(99)
sys.argv = sys.argv[1:]
sys.path[0] = os.path.dirname(os.path.abspath(sys.argv[0]))
sys.dont_write_bytecode = True
sys.addaudithook(hook)
"""
    AS_MAIN = 'runpy.run_path(sys.argv[0], run_name="__main__")'
    LISTS = re.compile(r"(^|/)(scripts?|runs|research|wallet-wasm)/(.*[-_/])?mutants?([-_][^/]*)?\.(py|sh)$")
    NOT_RUNNERS = re.compile(r"^runs/mutants/|/legacy/|(^|/)(test_)?mutants_lib\.py$|/pqc_mutants\.py$|mutants-run\.py$|/mutant_guard\.py$")
    ARGS = (["no-such-word"], ["check", "no-such-word"], ["run", "no-such-word"])

    @classmethod
    def runners(cls, end):
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
        return [f for f in out if f.endswith(end) and cls.LISTS.search(f"/{f}") and not cls.NOT_RUNNERS.search(f"/{f}"[1:])]

    def start(self, f, args, env=None):
        p = subprocess.run([sys.executable, "-c", self.HOOK + self.AS_MAIN, f, *args], cwd=ROOT, env={**os.environ, **(env or {})},
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        text = p.stdout + p.stderr
        # a runner of several tasks names them first: started again with its first one
        if env is None and (m := re.search(r"^(\w+_TASK)(?: must be|:) one of \W*(\w+)", text, re.M)):
            return self.start(f, args, {m[1]: m[2]})
        return p.returncode, text

    def test_python_runners(self):
        from concurrent.futures import ThreadPoolExecutor

        fs = self.runners(".py")
        self.assertGreater(len(fs), 450)
        with ThreadPoolExecutor(os.cpu_count()) as ex:
            res = ex.map(lambda x: (*x, *self.start(*x)), [(f, a) for f in fs for a in self.ARGS])
        said = 0
        bad = []
        for f, a, rc, text in res:
            said += "unknown argument" in text
            if rc in (0, 99):
                bad.append(f"{f} {' '.join(a)}: rc {rc} {text.strip()[-200:]}")
        self.assertEqual(bad, [], "a runner that does not refuse")
        # the others end before their list is read (a stale anchor, a task's file read by name): the refusal is the rule
        self.assertGreater(said / len(fs) / len(self.ARGS), 0.85)

    def test_shell_runners(self):
        fs = self.runners(".sh")
        self.assertGreater(len(fs), 40)
        for f in fs:  # in a directory of its own, with no tool but what reads the command line
            with self.subTest(f), tempfile.TemporaryDirectory() as d:
                for g in (f, "scripts/mutant_guard.py", *(str(x.relative_to(ROOT)) for x in (ROOT / f).parent.glob("t*_mutants.py"))):
                    (Path(d) / g).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(ROOT / g, Path(d) / g)
                (Path(d) / "bin").mkdir()
                for tool in ("python3", "dirname", "git", "bash"):
                    (Path(d) / "bin" / tool).symlink_to(shutil.which(tool))
                subprocess.run(["git", "init", "-q", d], check=True)
                p = subprocess.run([shutil.which("bash"), f, "no-such-word"], cwd=d, env={"PATH": f"{d}/bin", "HOME": d},
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("unknown argument no-such-word", p.stdout)
                self.assertEqual(p.stderr, "", "something ran before the refusal")

    def test_the_hook_can_fail(self):
        with tempfile.TemporaryDirectory() as d:
            for body in ("open('x', 'w')", "import subprocess; subprocess.run(['true'])", "import os; os.mkdir('x')"):
                (Path(d) / "m.py").write_text(body)
                self.assertEqual(self.start(f"{d}/m.py", ["check"])[0], 99, body)

    def test_takes(self):
        spec = importlib.util.spec_from_file_location("guard_takes", ROOT / "scripts" / "mutant_guard.py")
        G = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(G)

        def rc(args, *a, **k):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    G.takes(*a, argv=["r", *args], **k)
            except SystemExit as e:
                return e.code
            return 0

        for args in ([], ["check"], ["run"], ["run", "a", "b"], ["b"]):
            self.assertEqual(rc(args, ("check", "run"), ("a", "b")), 0, args)
        for args in (["chek"], ["--run"], [""], ["check", "c"], ["run", "a", "c"], ["a", "run"]):
            self.assertEqual(rc(args, ("check", "run"), ("a", "b")), 2, args)
        for args in ([], ["1", "5"], ["5", "5"], ["check"]):
            self.assertEqual(rc(args, ("check",), span=5), 0, args)
        for args in (["1"], ["0", "2"], ["2", "1"], ["1", "6"], ["1", "2", "3"], ["check", "1", "2"]):
            self.assertEqual(rc(args, ("check",), span=5), 2, args)
        self.assertEqual(rc(["check"]), 2, "a runner that takes no argument")


class EveryListLoads(unittest.TestCase):
    """A change of the code that moves a mutated line leaves its row without a mutant, and nobody learns it until the list is run
    again: every row of every list on the shared runner is loaded here, on every pull request (the docs job). A change
    that moves a mutated line points its row at the line's new place; where the list is a finished round's, or the check is gone
    for good, it names the row in runs/mutants-not-loading.txt instead, one `runner | task | row | why` a line."""

    KNOWN = ROOT / "runs" / "mutants-not-loading.txt"
    MOVED = (
        "the code moved: point these rows at the line's new place, or, for a finished round's list or a check that is gone "
        "for good, add each to runs/mutants-not-loading.txt with ` | <the reason>` in this commit"
    )
    # no list on the shared `check`: a retired one, and one with a `check` of its own
    maxDiff = None
    WITHOUT = {"runs/2026-12-01-gas8037-b4-sdk-mutants.py", "runs/2026-12-04-core-l0-mutants.py"}
    ROWS = r"""
import json
f, seen = sys.argv[0], {}
def start(name):
    try:
        return runpy.run_path(f, run_name=name)
    except SystemExit:
        return {}
g = start("a_list")
L = sys.modules["mutants_lib"]
check, tasks = L.check, g.get("TASKS")
if isinstance(tasks, dict):
    seen = {k: v for k, v in tasks.items() if k != "all"}
elif tasks:
    seen = {k: g["load"](k) for k in tasks}
else:
    L.main = lambda task, mutants, *a, **k: seen.update({task: mutants})
    L.check = lambda mutants: seen.setdefault("one", []).extend(mutants) or []
    start("__main__")
print("\n@@" + json.dumps([[k, m[0], bool(check([m]))] for k, v in seen.items() for m in v]))
"""

    @classmethod
    def rows(cls, f):
        """(task, row, whether it does not load) of the runner `f`; None: it ended before its rows were read."""
        p = subprocess.run([sys.executable, "-c", UnknownArgument.HOOK + cls.ROWS, f, "check"], cwd=ROOT,
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        m = re.search(r"^@@(.*)$", p.stdout, re.M)
        return json.loads(m[1]) if m else None

    def test_no_row_stops_loading(self):
        from concurrent.futures import ThreadPoolExecutor

        fs = [f for f in UnknownArgument.runners(".py") if re.search("mutants_lib|pqc_mutants", (ROOT / f).read_text())]
        self.assertGreater(len(fs), 280)
        with ThreadPoolExecutor(os.cpu_count()) as ex:
            got = dict(zip(fs, ex.map(self.rows, fs)))
        self.assertEqual({f for f, rows in got.items() if not rows}, self.WITHOUT, "a list whose rows were not read")
        self.assertGreater(sum(map(len, filter(None, got.values()))), 8000)
        now = {f"{f} | {t} | {row}" for f, rows in got.items() for t, row, stale in rows or [] if stale}
        lines = [x.rsplit(" | ", 1) for x in self.KNOWN.read_text().splitlines() if not x.startswith("#")]
        self.assertEqual([x for x in lines if len(x) != 2 or not x[1].strip()], [], "a line without its reason")
        known = {x[0] for x in lines}
        self.assertEqual(sorted(now - known), [], self.MOVED)
        self.assertEqual(sorted(known - now), [], f"these load again or are gone: take them out of {self.KNOWN.name}")


class NoTestRan(unittest.TestCase):
    """Follow-up of the sdk-gas-split review: a run that ran no test proves nothing, read from each runner's own count
    (forge, cargo, node, pytest / unittest). A baseline of none fails the rows of its own command, the other rows run; a
    mutant's run of none is refused (rc 2, nothing written)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "runs").mkdir()
        (self.tmp / "scripts").mkdir()
        shutil.copy(ROOT / "runs" / "mutants_lib.py", self.tmp / "runs")
        shutil.copy(ROOT / "scripts" / "mutant_guard.py", self.tmp / "scripts")
        spec = importlib.util.spec_from_file_location("mutants_lib_zero", self.tmp / "runs" / "mutants_lib.py")
        self.lib = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.lib)
        self.record = self.tmp / "runs" / "p-t-mutants.txt"
        self.record.write_text("the previous record\n")
        (self.tmp / "n.txt").write_text("1\n")
        git = ["git", "-C", str(self.tmp), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "t"], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp)
        sys.path.remove(str(self.tmp / "scripts"))

    def test_counts_of_each_runner(self):
        z = self.lib.G.ran_nothing
        for text in (
            "Warning: no tests match the provided pattern:\n",  # forge, a filter of none
            "No tests found in project! Forge looks for functions that start with `test`\n",
            "Ran 1 test suite in 1s (1s CPU time): 0 tests passed, 0 failed, 0 skipped (0 total tests)\n",
            "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured\n",  # cargo
            "ℹ tests 0\nℹ pass 0\n",  # node, spec reporter
            "# tests 0\n# pass 0\n",  # node, TAP
            "collected 0 items\n\n===== no tests ran in 0.01s =====\n",  # pytest
            "\nRan 0 tests in 0.000s\n\nNO TESTS RAN\n",  # unittest
        ):
            self.assertTrue(z(text), text)
        for text in (  # controls: each runner's count of one or more
            "Ran 4 test suites in 1s (2s CPU time): 47 tests passed, 0 failed, 0 skipped (47 total tests)\n",
            "test result: ok. 0 passed; 0 failed\ntest result: ok. 3 passed; 0 failed\n",
            "ℹ tests 3\nℹ pass 3\n",
            "# tests 2\n",
            "collected 4 items\n",
            "Ran 2 tests in 0.1s\n\nOK\n",
            "ℹ tests 0\nℹ tests 5\n",  # two runs, one of them with tests
        ):
            self.assertFalse(z(text), text)

    # two rows whose baseline ran nothing (none; all filtered out), around one that is killed by its own test
    MIXED = [
        ("none", [("n.txt", "1", "2")], "echo 'ℹ tests 0'"),
        ("kills", [("n.txt", "1", "2")], "echo 'ℹ tests 1'; grep -q 1 n.txt || { echo FAILED; exit 1; }"),
        ("filtered", [("n.txt", "1", "2")], "echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out'"),
        ("control", [("n.txt", "1", "2")], "echo 'ℹ tests 0' ", "", "survives"),
    ]

    def test_baseline_of_no_test_fails_its_own_rows_only(self):
        rc = self.lib.run("t", self.MIXED, None, "p")
        rec = self.record.read_text()
        self.assertEqual(rc, 1, rec)
        for name in ("none", "filtered", "control"):
            self.assertIn(f"\n{name} | not run (its baseline ran no test) | ", rec)
        self.assertIn("\nkills | killed | ", rec)
        self.assertIn("3 mutants, 1 killed, 0 survived (0 killed elsewhere), 0 not loaded, 2 not run; ", rec)
        self.assertEqual(self.lib.run("t", self.MIXED, {"kills"}, "p"), 0, "the row whose baseline runs is whole alone")

    def test_lanes_baseline_of_no_test_fails_its_own_rows_only(self):
        lib, d = self.lib, self.tmp
        shutil.copy(d / "n.txt", d / "scripts" / "n.txt")

        class Here(lib.Lanes):
            def root(self, k):
                return d / "scripts"

            def prepare(self, k):
                pass

            def command(self, cmd, k):
                return f"cd scripts && {{ {cmd}; }}"

        rc = lib.run_lanes("t", self.MIXED[:3], None, "p", Here(), 1)
        rec = self.record.read_text()
        self.assertEqual(rc, 1, rec)
        for name in ("none", "filtered"):
            self.assertIn(f"\n{name} | not run (its baseline ran no test) | ", rec)
        self.assertIn("\nkills | killed | ", rec)
        self.assertIn(", 2 not run\n", rec)

    def test_mutant_of_no_test_refused(self):
        cmd = "printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        rc = self.lib.run("t", [("m", [("n.txt", "1", "0")], cmd)], None, "p")
        self.assertEqual(rc, 2, "a mutant whose run ran no test")
        self.assertEqual(self.record.read_text(), "the previous record\n")
        self.assertEqual((self.tmp / "n.txt").read_text(), "1\n", "the mutated file restored")

    def test_red_mutant_with_zero_counts_is_a_kill(self):
        # follow-up FF-1: a filtered multi-binary cargo run whose target binary aborts leaves only the other binaries'
        # `0 passed` lines; red, it goes to the kill rule, never refused as a run of no test
        cmd = (
            'if [ "$(cat n.txt)" = 0 ]; then printf \'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured;'
            " 5 filtered out\\nerror: test failed, to rerun pass `--lib`\\n'; exit 101;"
            " else printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out\\n'; fi"
        )
        rc = self.lib.run("t", [("m", [("n.txt", "1", "0")], cmd)], None, "p")
        self.assertEqual(rc, 0, "a red mutant run is a kill")
        self.assertIn("m | killed", self.record.read_text())

    def test_positive_control_a_mutant_that_runs_survives(self):
        cmd = "printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        rc = self.lib.run("t", [("m", [("n.txt", "1", "2")], cmd)], None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("m | survived", self.record.read_text())


class Session(unittest.TestCase):
    """A mutant session (pqz-core/nethermind/test-session.sh run under scripts/capped): the unmutated tree's result does not
    change within a run, so each distinct command runs its baseline once; a command naming scripts/capped inside the
    session's scope would wait for the slot the session holds, so the run is refused before anything is written."""

    setUp, tearDown = NoTestRan.setUp, NoTestRan.tearDown

    def test_baseline_once_per_distinct_command(self):
        # every run, baseline or mutant, appends a line to runs.txt (not a target): 2 distinct commands, 3 mutants
        a = "echo a >> runs.txt; printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        b = "echo b >> runs.txt; printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        muts = [("m1", [("n.txt", "1", "2")], a), ("m2", [("n.txt", "1", "3")], a), ("m3", [("n.txt", "1", "4")], b)]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 1)  # all survive
        self.assertEqual((self.tmp / "runs.txt").read_text().split(), ["a", "b", "a", "a", "b"])

    def test_nested_capped_refused_in_a_scope(self):
        muts = [("m", [("n.txt", "1", "2")], "scripts/capped true"), ("plain", [("n.txt", "1", "3")], "true")]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "1", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
            self.assertEqual(rc, 2)
            self.assertFalse((self.tmp / "runs" / "p-t-mutants.log").exists(), "the log was opened")
            self.assertEqual(self.record.read_text(), "the previous record\n")
            # positive control: the same scope, only the command without capped selected, runs
            rc = self.lib.run("t", muts, {"plain"}, "p")
        self.assertEqual(rc, 1)
        self.assertIn("plain | survived", self.record.read_text())

    def test_ci_pass_through_scope_not_refused(self):
        # review CX-3: CI's sweep (.github/workflows/mutants.yml) replaces scripts/capped with a pass-through and runs the
        # runner with CAPPED_SCOPE=1 (for test-session.sh); that scope holds no slot, so a command naming scripts/capped
        # runs. The workflow's own pass-through and the runner step's own env, read from the file.
        steps = workflow_steps()
        cap_cmd = next(st["run"] for st in steps if st.get("name") == "scripts/capped as a pass-through")
        env = next(st["env"] for st in steps if "python3 \"$RUNNER\" run" in st["run"])
        self.assertEqual(str(env.get("CAPPED_SCOPE")), "1", "the workflow's scope")
        subprocess.run(cap_cmd, shell=True, cwd=self.tmp, check=True)
        (self.tmp / "scripts" / "capped").chmod(0o755)
        cmd = "scripts/capped sh -c \"printf 'ℹ tests %s\\n' $(cat n.txt)\""
        # the step's env alone for these two (review RR1-1: none inherited from a parent CI run)
        bare = {k: v for k, v in os.environ.items() if k not in ("CAPPED_SCOPE", "CAPPED_PASSTHROUGH")}
        with mock.patch.dict(os.environ, {**bare, **{k: str(v) for k, v in env.items()}}, clear=True):
            rc = self.lib.run("t", [("m", [("n.txt", "1", "2")], cmd)], None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("m | survived", self.record.read_text())

    def test_the_suite_under_the_ci_step_env(self):
        # review RR1-1: t25's sweep runs this suite inside CI's run step, which exports CAPPED_SCOPE=1 and
        # CAPPED_PASSTHROUGH=1; every test here must pass under that env (the nested refusal sets its own scope)
        env = next(st["env"] for st in workflow_steps() if "python3 \"$RUNNER\" run" in st["run"])
        if os.environ.get("TEST_MUTANTS_LIB_NESTED"):
            self.skipTest("the run under the step's env itself")
        p = subprocess.run(
            [sys.executable, "-I", str(ROOT / "runs" / "test_mutants_lib.py")],
            capture_output=True,
            text=True,
            env={**os.environ, **{k: str(v) for k, v in env.items()}, "TEST_MUTANTS_LIB_NESTED": "1"},
        )
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])

    def test_an_abort_line_stops_the_run(self):
        # review RR1-3: a run that prints `[mutants] ABORT` (test-session.sh: the session could not be kept clean) stops
        # the whole run (rc 2): its files restored, no later mutant run, the record not written
        cmd = (
            "if [ \"$(cat n.txt)\" = 1 ]; then printf 'ℹ tests 1\\n'; "
            "else echo \"[mutants] ABORT: the session is gone\"; echo $(cat n.txt) >> ran.txt; exit 1; fi"
        )
        muts = [("m1", [("n.txt", "1", "2")], cmd), ("m2", [("n.txt", "1", "3")], cmd)]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 2)
        self.assertEqual((self.tmp / "n.txt").read_text(), "1\n", "not restored")
        self.assertEqual((self.tmp / "ran.txt").read_text(), "2\n", "a later mutant ran")
        self.assertEqual(self.record.read_text(), "the previous record\n")
        # only a line that starts with it: a test suite quoting the text (this one, as a mutant's command) is no abort
        quoted = "echo \"x [mutants] ABORT quoted\"; test \"$(cat n.txt)\" = 1 && printf 'ℹ tests 1\\n' || { echo FAIL: m; false; }"
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", [("q", [("n.txt", "1", "2")], quoted)], None, "p")
        self.assertEqual(rc, 0)
        self.assertIn("q | killed |", self.record.read_text())

    def test_expected_survivor_scored_apart(self):
        # review CX-4: a control row marked "survives" (a mutation a narrower test is shown not to see) is not scored:
        # its survival passes the run, the other rows are scored as before; the same control killed fails the run
        ok = "printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        killer = "test \"$(cat n.txt)\" = 1 && printf 'ℹ tests 1\\n' || { echo FAIL: m; false; }"
        muts = [("kill", [("n.txt", "1", "2")], killer, ""), ("ctl", [("n.txt", "1", "3")], ok, "", "survives")]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
        rec = self.record.read_text()
        self.assertEqual(rc, 0, rec)
        self.assertIn("ctl | survived (expected) |", rec)
        self.assertIn("1 mutants, 1 killed, 0 survived (0 killed elsewhere), 0 not loaded; 1 control survived as expected", rec)
        # the control killed: the run fails
        muts[1] = ("ctl", [("n.txt", "1", "3")], killer, "", "survives")
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("ctl | killed (expected to survive) |", self.record.read_text())
        # review FR1-4: a control that does not load keeps its own outcome (never `killed`) and fails the run
        muts[1] = ("ctl", [("n.txt", "no such text", "3")], ok, "", "survives")
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("ctl | not loaded |", self.record.read_text())

    def test_capped_outside_a_scope_not_refused(self):
        # control of the refusal's condition: outside a scope (CI's pass-through capped) the command runs
        cap = self.tmp / "scripts" / "capped"
        cap.write_text('#!/bin/sh\necho "[capped] slot acquired" >&2\nexec "$@"\n')
        cap.chmod(0o755)
        cmd = "scripts/capped sh -c \"printf 'ℹ tests %s\\n' $(cat n.txt)\""
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}):
            rc = self.lib.run("t", [("m", [("n.txt", "1", "2")], cmd)], None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("m | survived", self.record.read_text())


class SessionDeadline(unittest.TestCase):
    """Review CX-5: a mutant's deadline under a session (pqz-core/nethermind/test-session.sh test) stops and reaps the test
    inside the container before the run returns: scripts/mutant_guard.py signals the host's process group, which holds
    `docker exec` and not the container's process. A fake `docker` (exec: the command in a session of its own, as a
    container's process is outside the caller's group; the client dies on TERM and leaves it running) and a fake
    `dotnet` (`test` hangs with a child, or passes) on PATH; test-session.sh copied into a temp tree."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        nd = self.tmp / "pqz-core" / "nethermind"
        (nd / "runs").mkdir(parents=True)
        shutil.copy(ROOT / "pqz-core" / "nethermind" / "test-session.sh", nd)
        b = self.tmp / "bin"
        b.mkdir()
        (b / "docker").write_text(
            "#!/bin/sh\n"
            # rm -f NAME: the session removed (a file the next exec reads, as docker's "No such container")
            '[ "$1" = rm ] && { touch "$HOME/removed"; exit 0; }\n'
            '[ "$1" = exec ] || exit 2\nshift\n'
            '[ -e "$HOME/removed" ] && { echo "Error response from daemon: No such container" >&2; exit 1; }\n'
            # FAKE_STOP=fail: the stop's own exec fails (review RR1-3)
            'case "$*" in *"walk()"*) [ "$FAKE_STOP" = fail ] && exit 1 ;; esac\n'
            "while :; do case $1 in -e) export \"$2\"; shift 2 ;; -w) cd \"$2\" || exit 2; shift 2 ;; *) break ;; esac; done\n"
            "shift\n"  # the container's name
            "sleep 0.5\n"  # a real docker exec's latency: a stop that the guard's KILL would cut short
            'setsid "$@" &\nwait $!\n'
        )
        (b / "dotnet").write_text(
            "#!/bin/sh\n"
            '[ "$1" = --version ] && { echo 10.0.0; exit 0; }\n'
            'if [ "$FAKE_TEST" = pass ]; then echo "Total tests: 1"; echo "Passed!  - Failed: 0, Passed: 1"; exit 0; fi\n'
            # unkillable: the pid file names a process the stop cannot signal (pid 1), as one that outlives its KILL
            '[ "$FAKE_TEST" = unkillable ] && echo 1 >"$HOME/pqz-session-test.pid"\n'
            # nopid: the pid file gone before the stop reads it (a TERM before the test's shell wrote it)
            '[ "$FAKE_TEST" = nopid ] && rm -f "$HOME/pqz-session-test.pid"\n'
            'sleep 300 &\necho "$$ $!" >"$MARK"\nwait\n'
        )
        for f in ("docker", "dotnet"):
            (b / f).chmod(0o755)
        self.mark = self.tmp / "mark"
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "HOME": str(self.tmp), "MARK": str(self.mark),
                    "PQZ_TEST_SESSION": "fake", "CAPPED_SCOPE": "", "CAPPED_PASSTHROUGH": ""}
        sys.path.insert(0, str(ROOT / "scripts"))
        import mutant_guard

        self.G = mutant_guard

    def tearDown(self):
        for pid in self.pids():
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        shutil.rmtree(self.tmp)

    def pids(self):
        return [int(x) for x in self.mark.read_text().split()] if self.mark.exists() else []

    @staticmethod
    def alive(pid):
        try:
            st = Path(f"/proc/{pid}/status").read_text()
        except FileNotFoundError:
            return False
        return not re.search(r"^State:\s*Z", st, re.M)

    def run_session(self, mode):
        cmd = "PQZ_TEST_FILTER=Name=x pqz-core/nethermind/test-session.sh test"
        return self.G.run(cmd, 3, shell=True, cwd=self.tmp, capture_output=True, text=True, env={**self.env, "FAKE_TEST": mode})

    def test_a_hung_test_reaped_at_the_deadline(self):
        r = self.run_session("hang")
        self.assertTrue(r.timeout, r.stdout + r.stderr)
        self.assertEqual(len(self.pids()), 2, "the fake test started")
        left = [p for p in self.pids() if self.alive(p)]
        self.assertEqual(left, [], f"the test in the container outlived the deadline: {r.stderr}")

    def test_a_failed_stop_aborts_and_removes_the_session(self):
        # review RR1-3: a stop that is not confirmed removes the whole session and says ABORT (the runner stops there)
        self.env["FAKE_STOP"] = "fail"
        r = self.run_session("hang")
        self.assertTrue(r.timeout)
        self.assertIn("[mutants] ABORT", r.stdout + r.stderr)
        self.assertTrue((self.tmp / "removed").exists(), "the session not removed")

    def test_a_test_not_confirmed_stopped_aborts(self):
        # review RR1-3: the stop ran but a process it names is still alive after the wait: ABORT, the session removed
        r = self.run_session("unkillable")
        self.assertTrue(r.timeout)
        self.assertIn("[mutants] ABORT", r.stdout + r.stderr)
        self.assertTrue((self.tmp / "removed").exists(), "the session not removed")

    def test_a_stop_without_a_pid_file_aborts(self):
        # review RR1-3: no pid file to stop by is no confirmation: ABORT, the session removed
        r = self.run_session("nopid")
        self.assertTrue(r.timeout)
        self.assertIn("[mutants] ABORT", r.stdout + r.stderr)
        self.assertTrue((self.tmp / "removed").exists(), "the session not removed")

    def test_a_gone_session_aborts(self):
        # review RR1-3: a test in a session that is gone is refused by name, never read as a failing test
        (self.tmp / "removed").touch()
        r = self.run_session("pass")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("[mutants] ABORT", r.stdout + r.stderr)

    def test_a_passing_test_runs_to_its_end(self):
        # positive control: no deadline, the summary read, exit 0
        r = self.run_session("pass")
        self.assertFalse(r.timeout)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("test-session.sh: exit 0", r.stdout)
        self.assertFalse((self.tmp / "pqz-session-test.pid").exists(), "the pid file left after a normal end (review FR1-4)")


class FndsaRunner(unittest.TestCase):
    """Review RR1-2: the whole-list sweep (one shard a task) runs only if every task's edits load on this tree, and
    Task 9's wasm32 rows find the target and the wasm-bindgen CLI that ci.yml pins"""

    RUNNER = ROOT / "runs" / "2026-12-14-fndsa-multi-mutants.py"

    def test_every_task_loads(self):
        tasks = subprocess.run(
            [sys.executable, "-I", str(ROOT / "runs" / "mutants_lib.py"), "--list-tasks", str(self.RUNNER)],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertGreater(len(tasks), 20)
        for t in tasks:
            p = subprocess.run(
                [sys.executable, str(self.RUNNER), "check"],
                cwd=ROOT, capture_output=True, text=True, env={**os.environ, "FNDSA_MULTI_TASK": t},
            )
            self.assertEqual(p.returncode, 0, f"{t}: {(p.stdout + p.stderr)[-1500:]}")

    def test_wasm32_tasks_prepare_cis_bindgen(self):
        pin = re.search(r"cargo install wasm-bindgen-cli [^\n]*", (ROOT / ".github/workflows/ci.yml").read_text()).group(0)
        spec = importlib.util.spec_from_file_location("fndsa_runner", self.RUNNER)
        r = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(r)
        wasm = [t for t, ms in r.TASKS.items() if any("backends.sh wasm32" in m[2] for m in ms)]
        self.assertIn("t9", wasm)
        for t in wasm:
            self.assertIn("rustup target add wasm32-unknown-unknown", r.PREPARE[t] or "", t)
            self.assertIn(pin, r.PREPARE[t] or "", t)

    def test_fuzz_tasks_prepare_cis_clang(self):
        # fndsa-multi CI t10: fuzz/build.sh links with clang-18 and libFuzzer, which ci.yml's pqz job installs and a fresh
        # mutants runner lacks (baseline rc 127)
        apt = re.search(r"sudo apt-get install [^\n]*clang-18[^\n]*", (ROOT / ".github/workflows/ci.yml").read_text()).group(0)
        spec = importlib.util.spec_from_file_location("fndsa_runner", self.RUNNER)
        r = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(r)
        fuzz = [t for t, ms in r.TASKS.items() if any("fuzz/build.sh" in m[2] for m in ms)]
        self.assertIn("t10", fuzz)
        for t in fuzz:
            self.assertIn(apt, r.PREPARE[t] or "", t)

    def test_pool_runner_prepares_what_its_commands_read(self):
        # run 52688525519: p1bp2's wasm32 target and rereview's plugin library were on no fresh runner (baselines red)
        spec = importlib.util.spec_from_file_location("pool_runner", ROOT / "runs/2026-12-02-pqz-pool-l0-l1-mutants.py")
        r = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(r)
        needs = {
            "--target wasm32-unknown-unknown": ("wasm32-unknown-unknown", {"p1bp2"}),
            "--target wasm32-wasip1": ("wasm32-wasip1", {"rereview"}),
            "nethermind/run-tests.sh": ("libpqz_ffi_fault_hooks.so", {"rereview"}),
            "fuzz/build.sh": ("clang-18", {"merkle-7"}),
            "PQZ_BUILD_TAG=rev10": ("PQZ_BUILD_TAG=rev10 PQZ_SET=n2304-kmax4096 pqz-core/fuzz/build.sh", {"merkle-fndsa-rev10"}),
            "nethermind/pool-evm-bounds": ("bounds.py rows n2304-kmax4096", {"final", "merkle-12", "rereview"}),
            "ligero/runs/ct.sh": ("valgrind", {"26a", "rxcore", "rxr11"}),
            "wallet-wasm/run.sh": ("wasm32-unknown-unknown", {"rv15"}),
            "prove_cost.wasm": ("--target-dir target/n2304-kmax4096-wasm", {"wasm-peak"}),
        }
        for cmd, (part, known) in needs.items():
            tasks = {t for t, ms in r.TASKS.items() if any(cmd in m[2] for m in ms)}
            self.assertLessEqual(known, tasks, cmd)
            for t in tasks:
                self.assertIn(part, r.PREPARE[t] or "", t)
        docker = {t for t, ms in r.TASKS.items() if any("cb_vendor_control.sh" in m[2] for m in ms)}
        self.assertEqual(docker, r.LOCAL_ONLY)

    def test_docs_job_installs_the_runners_vendor_groups(self):
        # fndsa-multi CI docs: test_every_task_loads reads the runner's targets under vendor/; ci.yml's docs job (which
        # runs this suite) installs every vendor.sh group holding one (no group named: all)
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        docs = re.split(r"\n  [\w-]+:\n", ci.split("\n  docs:\n", 1)[1], maxsplit=1)[0]
        inst = re.search(r"scripts/vendor\.sh install([^\n]*)", docs)
        self.assertIsNotNone(inst, "the docs job installs no vendor/ package")
        pins = (ROOT / "scripts/vendor.sh").read_text().split("\nPINS='\n", 1)[1].split("\n'", 1)[0]
        group = dict(ln.split("|")[1::-1] for ln in pins.splitlines())
        want = set(inst[1].split()) or set(group.values())
        dirs = set(re.findall(r'"vendor/([^/"]+)/', self.RUNNER.read_text()))
        self.assertTrue(dirs, "the runner names no vendor/ target (the test reads nothing)")
        for d in sorted(dirs):
            self.assertIn(group[d], want, f"vendor/{d} (group {group[d]}) not installed by the docs job")


class ListTasks(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "runs").mkdir()
        (self.tmp / "scripts").mkdir()
        shutil.copy(ROOT / "runs" / "mutants_lib.py", self.tmp / "runs")
        shutil.copy(ROOT / "scripts" / "mutant_guard.py", self.tmp / "scripts")
        (self.tmp / "t.txt").write_text("x\n")
        head = "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent))\nfrom mutants_lib import main\n"
        tail = '\nif __name__ == "__main__":\n    raise SystemExit(5)\n'
        # read from the root, as runners do (zether-pool-l2's _follow): the listing runs from the runner's root
        (self.tmp / "runs" / "multi-mutants.py").write_text(
            head + 'assert Path("t.txt").read_text() == "x\\n"\n'
            'TASKS = {"2": [], "10": [], "9rel": []}\nTASKS["all"] = TASKS["2"] + TASKS["10"]\n' + tail
        )
        (self.tmp / "runs" / "single-mutants.py").write_text(head + "MUTANTS = []\n" + tail)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def listed(self, runner):
        p = subprocess.run(
            [sys.executable, "-I", "runs/mutants_lib.py", "--list-tasks", f"runs/{runner}"],
            cwd=self.tmp,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.split()

    def test_tasks_in_order_without_all(self):
        self.assertEqual(self.listed("multi-mutants.py"), ["2", "10", "9rel"])

    def test_prepare_runs_the_tasks_own_preparation(self):
        # review CX-4: `--prepare <runner> <task>` runs the runner's PREPARE[task] from the root, with the caller's
        # environment (GITHUB_ENV); a task without one, and a runner without PREPARE, prepare nothing (rc 0)
        r = self.tmp / "runs" / "multi-mutants.py"
        r.write_text(r.read_text().replace("TASKS[\"all\"]", 'PREPARE = {"2": "cat t.txt >> \\"$GITHUB_ENV\\"", "10": None}\nTASKS["all"]'))
        env_file = self.tmp / "env.txt"

        def prep(runner, task):
            return subprocess.run(
                [sys.executable, "-I", "runs/mutants_lib.py", "--prepare", f"runs/{runner}", task],
                cwd=self.tmp,
                capture_output=True,
                text=True,
                env={**os.environ, "GITHUB_ENV": str(env_file)},
            )

        for runner, task in (("multi-mutants.py", "10"), ("multi-mutants.py", "9rel"), ("single-mutants.py", "one")):
            p = prep(runner, task)
            self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(env_file.exists(), "prepared without a PREPARE entry")
        p = prep("multi-mutants.py", "2")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(env_file.exists(), "task 2 prepared nothing")
        self.assertEqual(env_file.read_text(), "x\n")
        r.write_text(r.read_text().replace("cat t.txt", "false"))
        self.assertNotEqual(prep("multi-mutants.py", "2").returncode, 0, "a failed preparation passed")

    def test_the_workflow_prepares_before_the_run(self):
        # review CX-4: the sweep's task job runs `--prepare` for its task, after the pass-through and before the run
        runs = [st["run"] for st in workflow_steps()]
        prep = [i for i, r in enumerate(runs) if 'runs/mutants_lib.py --prepare "$RUNNER" "$TASK"' in r]
        run = [i for i, r in enumerate(runs) if 'python3 "$RUNNER" run' in r]
        self.assertEqual(len(prep), 1, "one prepare step")
        self.assertLess(prep[0], run[0])
        # review RR1-2: every mutant of the task loads (its `check`) before anything is prepared or run
        check = [i for i, r in enumerate(runs) if 'python3 "$RUNNER" check' in r]
        self.assertEqual(len(check), 1, "one check step")
        self.assertLess(check[0], prep[0])

    def test_a_runner_without_tasks_has_one(self):
        self.assertEqual(self.listed("single-mutants.py"), ["one"])

    def test_listed_from_another_directory(self):
        p = subprocess.run(
            [sys.executable, "-I", str(self.tmp / "runs" / "mutants_lib.py"), "--list-tasks", "multi-mutants.py"],
            cwd=self.tmp / "runs",
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.stdout.split(), ["2", "10", "9rel"], p.stderr)

    def test_usage_refused(self):
        p = subprocess.run([sys.executable, "-I", "runs/mutants_lib.py"], cwd=self.tmp, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)


class LocalOnly(unittest.TestCase):
    """A runner's LOCAL_ONLY tasks (their commands need the machine: Docker images, a chain copy; ARCH-POS-0032) are not
    run by CI's sweep (the run step's MUTANTS_CI): a named line pointing at the committed record, rc 0, nothing written;
    without that record, refused (rc 2). Off CI they run as any task."""

    setUp, tearDown = NoTestRan.setUp, NoTestRan.tearDown

    def runner(self, env, local="{'t'}"):
        r = self.tmp / "runs" / "r-mutants.py"
        r.write_text(
            "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent))\n"
            "from mutants_lib import main\n"
            f"main('t', [('m', [], \"printf 'ℹ tests 1\\\\n'\")], prefix='p', local_only={local})\n"
        )
        bare = {k: v for k, v in os.environ.items() if k != "MUTANTS_CI"}
        return subprocess.run(
            [sys.executable, "-I", str(r), "run"], cwd=self.tmp, capture_output=True, text=True, env={**bare, **env}
        )

    def test_skipped_on_ci_with_its_record(self):
        env = next(st["env"] for st in workflow_steps() if "python3 \"$RUNNER\" run" in st["run"])
        ci = {k: str(v) for k, v in env.items() if k == "MUTANTS_CI"}
        self.assertTrue(ci, "the run step sets MUTANTS_CI")
        p = self.runner(ci)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("[mutants] t: local only: see runs/p-t-mutants.txt", p.stdout)
        self.assertEqual(self.record.read_text(), "the previous record\n")
        self.assertFalse((self.tmp / "runs" / "p-t-mutants.log").exists(), "the log was opened")
        # a task not in LOCAL_ONLY runs on CI
        p = self.runner(ci, local="set()")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("m | survived", self.record.read_text())
        # without its record: refused
        self.record.unlink()
        self.assertEqual(self.runner(ci).returncode, 2)

    def test_runs_off_ci(self):
        p = self.runner({})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)  # the edit-less mutant survives
        self.assertIn("m | survived", self.record.read_text())


class Verdict(unittest.TestCase):
    """A kill needs a failed test: a red run that shows none, or that a signal from outside ended, is `not run (...)` and the
    run exits non-zero (zether-pool L4's lists on a machine short of memory)."""

    setUp, tearDown = NoTestRan.setUp, NoTestRan.tearDown

    def verdict(self, rc, text, *ex, timeout=None):
        return self.lib.verdict(mock.Mock(returncode=rc, timeout=timeout), text, list(ex))

    def test_table(self):
        sig, none = "not run (ended by a signal)", "not run (no failed test)"
        cargo = "test a ... FAILED\ntest result: FAILED. 0 passed; 1 failed\nerror: test failed, to rerun pass `--lib`\n"
        died = "error: test failed, to rerun pass `--lib`\n\nCaused by:\n  process didn't exit successfully: `t` (signal: %s)\n"
        for want, rc, text, *ex in (
            ("killed", 101, cargo),
            ("killed", 101, cargo + "left: 1", "left: 1"),
            ("killed elsewhere", 101, cargo, "another text"),
            ("killed", 1, "[FAIL: x] test_a() (gas: 1)\nSuite result: FAILED. 0 passed; 1 failed\n"),
            ("killed", 1, "✖ a (1ms)\n"),
            ("killed", 1, "FAIL: test_a (x.Y)\nAssertionError: 1 != 2\n"),
            ("killed", 1, "--- FAIL: TestA (0.00s)\n"),
            ("killed", 1, "00:00 +0 -1: test/a_test.dart: loads [E]\n"),
            ("killed", 3, "drift: a.json\n", "drift:"),  # a script that names its own failure
            ("killed", 101, died % "6, SIGABRT: process abort signal"),  # the test's own end: a stack overflow, an abort
            ("killed", 101, died % "11, SIGSEGV: invalid memory reference"),
            (sig, 101, died % "9, SIGKILL: kill"),
            (sig, 101, "error: could not compile `x` (lib)\n  process didn't exit successfully: `rustc` (signal: 9, SIGKILL: kill)"),
            (sig, 137, cargo),
            (sig, -15, cargo),
            (sig, 1, "sh: line 1:  4242 Killed                  forge test\n"),
            (sig, 1, "Killed\n"),
            ("not loaded", 101, "error[E0609]: no field `other`\nerror: could not compile `x`\n"),
            (none, 1, "error: failed to download `x`\n"),
            (none, 1, "", ""),
            ("survived", 0, "test result: ok. 1 passed; 0 failed\n"),
        ):
            self.assertEqual(self.verdict(rc, text, *ex), want, (rc, text, ex))
        self.assertEqual(self.verdict(-9, "", timeout=5), "killed (timeout 5 s)", "ARCH-POS-0023: recorded apart")

    def test_a_run_without_a_failed_test_is_no_kill(self):
        for end, why in (("echo gone; exit 1", "no failed test"), ("echo FAIL: a; kill -9 $$", "ended by a signal")):
            cmd = f"if [ $(cat n.txt) = 0 ]; then {end}; else echo 'ℹ tests 1'; fi"
            rc = self.lib.run("t", [("m", [("n.txt", "1", "0")], cmd)], None, "p")
            rec = self.record.read_text()
            self.assertEqual(rc, 1, rec)
            self.assertIn(f"m | not run ({why})", rec)
            self.assertIn("1 mutants, 0 killed, 0 survived (0 killed elsewhere), 0 not loaded, 1 not run", rec)

    def test_an_unknown_mode_is_refused(self):
        for argv in (["r", "runn"], ["r", "--run"], ["r", ""]):
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as e:
                    self.lib.main("t", [("m", [], "true")], "p")
            self.assertEqual(e.exception.code, 2, argv)


class Why(unittest.TestCase):
    """A row that is no clean kill says on the console what its run printed that matters: the runs of a cargo test end in
    their compile lines (stderr after stdout), which pushed the failure out of the log's last 6000 characters. The verdict itself reads
    the whole output (the positive control here is a row killed by a text far above them)."""

    setUp, tearDown = NoTestRan.setUp, NoTestRan.tearDown
    PANIC = "thread 'a::b' (7) panicked at tests/a.rs:9:5:\nassertion `left == right` failed: another leaf\n  left: \"Ok\"\n right: \"Mismatch\"\n"
    RED = f"running 1 test\ntest a::b ... FAILED\n\nfailures:\n\n---- a::b stdout ----\n\n{PANIC}note: run with X\n\ntest result: FAILED. 0 passed; 1 failed\n"
    GREEN = "running 1 test\ntest a::b ... ok\n\ntest result: ok. 1 passed; 0 failed\n"
    LONG = "\x1b[1m\x1b[92m   Compiling\x1b[0m some-crate v0.1.0\n" * 400

    def ran(self, red, expect, rc=101, err="", lanes=False, base=0):
        """(the console, the log) of one mutant whose run prints `red`, 20,000 characters of compile lines and `err`"""
        d = self.tmp
        for f, x in (("red", red), ("green", self.GREEN), ("long", self.LONG + err)):
            (d / f).write_text(x)
        cmd = f"cd {d}; cat long >&2; [ $(cat {'scripts/' if lanes else ''}n.txt) = 1 ] && {{ cat green; exit {base}; }}; cat red; exit {rc}"
        rows, out = [("m", [("n.txt", "1", "2")], cmd, *([expect] if expect else []))], io.StringIO()
        with contextlib.redirect_stdout(out):
            if lanes:
                shutil.copy(d / "n.txt", d / "scripts" / "n.txt")
                here = type("Here", (self.lib.Lanes,), {"root": lambda s, k: d / "scripts", "prepare": lambda s, k: None, "command": lambda s, c, k: c})
                self.lib.run_lanes("t", rows, None, "p", here(), 1)
            else:
                self.lib.run("t", rows, None, "p")
        return out.getvalue(), (d / "runs" / "p-t-mutants.log").read_text()

    def test_killed_elsewhere_names_the_test_and_the_message(self):
        want = "\n[mutants] t m: killed elsewhere\n    | expected: 'the wanted text'\n    | test a::b ... FAILED\n"
        for lanes in (False, True):
            con, log = self.ran(self.RED, "the wanted text", lanes=lanes)
            self.assertIn(want, con)
            for ln in self.PANIC.splitlines():
                self.assertIn(f"\n    | {ln}\n", con)
                self.assertIn(f"\n    | {ln}\n", log)
            self.assertNotIn("Compiling", con)
        self.assertNotIn("    | ", self.record.read_text(), "the record keeps one line a row")

    def test_a_clean_kill_by_a_text_the_log_cuts_says_nothing_more(self):
        for lanes in (False, True):
            con, _ = self.ran(self.RED, "another leaf", lanes=lanes)
            self.assertIn("\n[mutants] t m: killed\n", con)
            self.assertNotIn("    | ", con)

    def test_not_loaded_names_the_first_errors(self):
        err = "\x1b[1m\x1b[91merror[E0609]\x1b[0m\x1b[1m: no field `other`\x1b[0m\n  --> src/a.rs:3:4\n" + "error: could not compile `x` (lib)\n"
        con, _ = self.ran("", None, err=err + "warning: later\n" * 900)
        self.assertIn("\n[mutants] t m: not loaded\n    | error[E0609]: no field `other`\n    |   --> src/a.rs:3:4\n", con)

    def test_survived_shows_what_ran(self):
        con, _ = self.ran(self.GREEN, None, rc=0)
        self.assertIn("\n[mutants] t m: survived\n    | running 1 test\n    | test a::b ... ok\n", con)

    def test_a_red_baseline_says_why(self):
        self.GREEN = self.RED
        for lanes in (False, True):
            con, _ = self.ran(self.RED, None, base=101, lanes=lanes)
            self.assertRegex(con, r"FAIL baseline red \(rc=101\).*\n    \| test a::b \.\.\. FAILED\n")
            self.assertIn("\n    |  right: \"Mismatch\"\n", con)

    def test_bounded(self):
        red = "".join(f"test t{i} ... FAILED\n" for i in range(99)) + ("panicked at a.rs:1:1:\n" + "x" * 5000 + "\n") * 99
        con, _ = self.ran(red, "gone")
        said = [x for x in con.split("\n") if x.startswith("    | ")]
        self.assertEqual(len(said), 40)
        self.assertLessEqual(max(map(len, said)), 206)
        self.assertIn("    | ... and 89 more failed tests", said)
        self.assertIn("    | panicked at a.rs:1:1:", said)


class Sweep(unittest.TestCase):
    """The sweep's cells (`--plan`), and the workflow's own `list` and `summary` steps run by hand on a small runner: every
    planned mutant has one row in one cell, or the summary is red."""

    TASKS = {"a": [(f"m{i}", f"c{i // 2}") for i in range(7)], "b": [("x", "c"), ("y", "c")]}

    def setUp(self):
        ListTasks.setUp(self)
        rows = {t: [(n, [], c) for n, c in ms] for t, ms in self.TASKS.items()}
        (self.tmp / "runs" / "s-mutants.py").write_text(f"TASKS = {rows!r}\n")

    tearDown = ListTasks.tearDown

    def sh(self, step, **env):
        out = self.tmp / "gh"
        out.write_text("")
        p = subprocess.run(
            ["bash", "-c", step], cwd=self.tmp, capture_output=True, text=True,
            env={**os.environ, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(self.tmp / "sum"), **env},
        )
        return p.returncode, out.read_text(), p.stdout + p.stderr

    def cells(self, tasks="all", shards="1", names="", timeout="", ok=True):
        step = next(st["run"] for st in workflow_steps("list", "task") if "--list-tasks" in st["run"])
        rc, out, log = self.sh(step, RUNNER="runs/s-mutants.py", SELECTOR="T", TASKS=tasks, SHARDS=shards, NAMES=names, TIMEOUT=timeout)
        self.assertEqual(rc == 0, ok, log)
        return json.loads(out.removeprefix("cells=")) if ok else log

    def test_one_cell_a_task_by_default(self):
        self.assertEqual(self.cells(), [{"task": t, "shard": 1, "names": None} for t in ("a", "b")])

    def test_every_name_in_one_shard_and_a_command_whole(self):
        for n in ("2", "3", "9"):
            cells = [c for c in self.cells(shards=n) if c["task"] == "a"]
            self.assertEqual(sorted(x for c in cells for x in c["names"]), sorted(x for x, _ in self.TASKS["a"]))
            self.assertEqual(len(cells), min(int(n), 4), "no empty cell")
            of = dict(self.TASKS["a"])
            cmds = [{of[x] for x in c["names"]} for c in cells]
            self.assertEqual(sum(map(len, cmds)), len(set().union(*cmds)), "a command in two cells")

    def test_names_cut_one_task(self):
        self.assertEqual(self.cells("a", names="m1, m6"), [{"task": "a", "shard": 1, "names": ["m1", "m6"]}])
        self.cells("a", names="m1 nope", ok=False)
        self.cells("all", names="m1", ok=False)
        self.cells("a", shards="0", ok=False)
        self.cells("a", names="$(id)", ok=False)
        self.cells("a", timeout="1h", ok=False)

    def summary(self, cells, results, flat=False):
        shutil.rmtree(self.tmp / "out", ignore_errors=True)
        for (t, i), (rc, rows) in results.items():
            d = self.tmp / "out" / ("" if flat else f"mutants-task-{t}-{i}")
            d.mkdir(parents=True)
            (d / "result.json").write_text(json.dumps({"task": t, "rc": rc, "local_only": None, "records": ["r.txt"]}))
            k = sum(o.startswith("killed") for _, o in rows)
            (d / "r.txt").write_text(
                "# t mutants at commit 1 (name | outcome | test)\nold | survived | c\n1 mutants, 0 killed, 1 survived (x\n"
                "# t mutants at commit 2 (name | outcome | test)\n" + "".join(f"{n} | {o} | c\n" for n, o in rows)
                + f"{len(rows)} mutants, {k} killed, {len(rows) - k} survived (0 killed elsewhere), 0 not loaded\n"
            )
        step = next(st["run"] for st in workflow_steps("summary", "end of file") if "CELLS" in st["run"])
        rc, _, log = self.sh(step, CELLS=json.dumps(cells), RUNNER="r", RUN_URL="u")
        return rc, log

    def test_summary_adds_the_shards_up(self):
        cells = self.cells("a", shards="2")
        good = {("a", c["shard"]): (0, [(n, "killed") for n in c["names"]]) for c in cells}
        rc, log = self.summary(cells, good)
        self.assertEqual(rc, 0, log)
        self.assertIn("1 | a | 7 | 0 | 0\n", log)
        lost = {**good, ("a", 2): (0, good["a", 2][1][1:])}
        rc, log = self.summary(cells, lost)
        self.assertEqual(rc, 1, "a planned mutant without a row")
        self.assertIn(f"(no row: {good['a', 2][1][0][0]})", log)
        twice = {**good, ("a", 2): (0, good["a", 2][1] + good["a", 1][1][:1])}
        self.assertEqual(self.summary(cells, twice)[0], 1, "a mutant of another cell")
        self.assertEqual(self.summary(cells, {("a", 1): good["a", 1]})[0], 1, "a cell without a result")
        rc, log = self.summary(cells, {**good, ("a", 1): (1, [(n, "survived") for n, _ in good["a", 1][1]])})
        self.assertEqual(rc, 1)
        self.assertIn("(failed cells: 1)", log)
        late = {**good, ("a", 1): (0, [(n, "killed (timeout 9 s)") for n, _ in good["a", 1][1]])}
        self.assertIn("(ended by the deadline alone: ", self.summary(cells, late)[1])

    def test_summary_of_a_single_artifact(self):
        """download-artifact extracts a pattern's only artifact into `out/`: read there for a plan of one cell, and for no other."""
        one = self.cells("a", names="m1")
        for flat in (True, False):
            rc, log = self.summary(one, {("a", 1): (0, [("m1", "killed")])}, flat)
            self.assertEqual(rc, 0, log)
            self.assertIn("1 | a | 1 | 0 | 0\n", log)
        self.assertEqual(self.summary(one, {("a", 1): (1, [("m1", "survived")])}, True)[0], 1, "a survivor")
        self.assertEqual(self.summary(one, {("a", 1): (0, [("m2", "killed")])}, True)[0], 1, "another mutant's row")
        self.assertEqual(self.summary(one, {})[0], 1, "no result")
        two = self.cells("a", shards="2")
        rows = [(n, "killed") for n in two[0]["names"]]
        self.assertEqual(self.summary(two, {("a", 1): (0, rows)}, True)[0], 1, "one artifact of two cells")


class LanesControls(unittest.TestCase):
    """A control row ("survives") is scored by the serial run alone: the parallel lanes refuse one by name, and `main`
    sends a selection that holds one to the serial run."""

    setUp, tearDown = NoTestRan.setUp, NoTestRan.tearDown

    def test_run_lanes_refuses_a_control(self):
        muts = [("kill", [], "true"), ("ctl", [], "true", "", "survives")]
        lanes = mock.Mock()
        lanes.prepare.side_effect = AssertionError("a lane was prepared")
        out = io.StringIO()
        with mock.patch.object(self.lib.G, "refuse_dirty"), contextlib.redirect_stdout(out):
            rc = self.lib.run_lanes("t", muts, None, "p", lanes, 1)
        self.assertEqual(rc, 2)
        self.assertIn("[mutants] t: FAIL LANES_CONTROL", out.getvalue())
        self.assertEqual(self.record.read_text(), "the previous record\n")

    def route(self, muts, names=()):
        lanes = mock.Mock()
        lanes.fits.return_value = True
        with (
            mock.patch.object(self.lib, "run", return_value=0) as serial,
            mock.patch.object(self.lib, "run_lanes", return_value=0) as par,
            mock.patch.object(sys, "argv", ["r", "run", *names]),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            self.lib.main("t", muts, "p", lanes=lanes)
        return serial.called, par.called

    def test_main_sends_a_control_to_the_serial_run(self):
        muts = [("kill", [], "true"), ("ctl", [], "true", "", "survives")]
        self.assertEqual(self.route(muts), (True, False))
        # controls of the route: no control row, or a named subset that leaves it out, goes to the lanes
        self.assertEqual(self.route(muts[:1]), (False, True))
        self.assertEqual(self.route(muts, ["kill"]), (False, True))

    def test_main_refuses_an_empty_expected_text(self):
        self.assertEqual(self.route([("kill", [], "true", "")]), (False, False))
        # the controls: a text, no text named, and a control row's
        for row in [("kill", [], "true", "x"), ("kill", [], "true"), ("ctl", [], "true", "", "survives")]:
            self.assertNotEqual(self.route([row]), (False, False))


class ArchivePath(unittest.TestCase):
    """The C core's archive for the symbol scan (feature pqzl-c) in pqz-core/ffi/run.sh and pqz-core/artifact/reproduce.sh:
    each script's own case arm, run on a made-up target/. cargo 1.100.1 moved a build script's output from
    build/<crate>-<hash>/out to build/<crate>/<hash>/out. The newest archive is scanned; with none the real scan refuses."""

    OLD, NEW = "pqz-ffi-0a", "pqz-ffi/0b"
    SCRIPTS = ("ffi/run.sh", "artifact/reproduce.sh")

    def scan(self, script, dirs, stub=True):
        """the arm's exit status and output with an archive in each of `dirs`, oldest first; `stub`: a scan that prints its path"""
        text = (ROOT / "pqz-core" / script).read_text()
        if script == "artifact/reproduce.sh":  # the arm stands inside sh -c "...": undo that quoting
            text = re.sub(r'\\([$"])', r"\1", text)
        arms = re.findall(r"""\*'pqz-ffi feature "pqzl-c"'\*\)(.*?);;""", text, re.S)
        self.assertEqual(len(arms), 1, script)
        with tempfile.TemporaryDirectory() as tmp:
            ffi, check = Path(tmp).resolve() / "ffi", Path(tmp) / "pqzl" / "check_symbols.sh"
            ffi.mkdir()
            check.parent.mkdir()
            check.write_text("#!/bin/sh\necho \"$1\"\n")
            check.chmod(0o755)
            if not stub:
                shutil.copy(ROOT / "pqz-core" / "pqzl" / "check_symbols.sh", check)
            for i, d in enumerate(dirs):
                a = ffi / "target" / "release" / "build" / d / "out" / "libpqz.a"
                a.parent.mkdir(parents=True)
                a.touch()
                os.utime(a, (1000 + i, 1000 + i))
            sh = f'set -u; f=0; TD=$(pwd)/target; OUT() {{ "$@"; }}\n{arms[0]}\n[ $? = 0 ] && [ $f = 0 ]'
            p = subprocess.run(["sh", "-c", sh], cwd=ffi, capture_output=True, text=True)
            return p.returncode, (p.stdout + p.stderr).replace(f"{ffi}/target/release/build/", "").strip()

    def test_the_newest_archive_of_either_layout(self):
        for script in self.SCRIPTS:
            for dirs in (
                [self.OLD],
                [self.NEW],
                [self.OLD, self.NEW],
                [self.NEW, self.OLD],
                [self.OLD, "pqz-ffi-0c"],
                [self.NEW, "pqz-ffi/0a"],
            ):
                with self.subTest(script=script, dirs=dirs):
                    self.assertEqual(self.scan(script, dirs), (0, f"{dirs[-1]}/out/libpqz.a"))

    def test_no_archive_is_refused(self):
        for script in self.SCRIPTS:
            with self.subTest(script=script):
                rc, out = self.scan(script, [], stub=False)
                self.assertNotEqual(rc, 0)
                self.assertIn("check_symbols: no such file:", out)


if __name__ == "__main__":
    unittest.main()
