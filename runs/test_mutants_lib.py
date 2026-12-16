#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Control of runs/mutants_lib.py's name selection (review CX56 X-3) and its refusal of a run of no test: `run` with a name outside the task's list, alone or
beside a valid one, is refused (rc 2) before the log or the record is opened, and the previous record stays. A copy of
the runner and scripts/mutant_guard.py in a temp tree, so nothing in the repository is written. `--list-tasks` (the CI
sweep's task list, ARCH-POS-0032): a runner's `TASKS` keys in its order without the aggregate `all`, `one` for a runner
with no `TASKS`, the runner imported from its root and its `__main__` block not run. Sessions (owner 2026-12-16 "D"):
one baseline per distinct command, not per mutant; inside a capped scope a command naming scripts/capped is refused, not
inside CI's pass-through scope (review CX-3, the workflow's own env read). A control marked "survives" is scored apart and
`--prepare` runs a runner's PREPARE[task] before the sweep's run (review CX-4). A deadline under a session reaps the test
inside the container (review CX-5, fake docker and dotnet).
Run: python3 -I runs/test_mutants_lib.py"""

import contextlib
import importlib.util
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


def workflow_steps():
    """.github/workflows/mutants.yml's task job, one dict a step (name, run, env), read without a YAML library (CI's
    docs job has none): a step starts at `      - `; `run: |` takes the deeper lines after it, `env:` its `KEY: value`"""
    text = (ROOT / ".github" / "workflows" / "mutants.yml").read_text()
    job = text.split("\n  task:\n", 1)[1].split("\n  summary:\n", 1)[0]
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


class NoTestRan(unittest.TestCase):
    """Follow-up of the sdk-gas-split review: a run that ran no test proves nothing, so it is refused (rc 2, nothing
    written) for the baseline and a mutant alike, read from each runner's own count (forge, cargo, node, pytest /
    unittest)."""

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

    def test_baseline_of_no_test_refused(self):
        rc = self.lib.run("t", [("m", [("n.txt", "1", "2")], "echo 'ℹ tests 0'")], None, "p")
        self.assertEqual(rc, 2)
        self.assertEqual(self.record.read_text(), "the previous record\n")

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
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 1)  # all survive
        self.assertEqual((self.tmp / "runs.txt").read_text().split(), ["a", "b", "a", "a", "b"])

    def test_nested_capped_refused_in_a_scope(self):
        muts = [("m", [("n.txt", "1", "2")], "scripts/capped true"), ("plain", [("n.txt", "1", "3")], "true")]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "1"}):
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
        with mock.patch.dict(os.environ, {k: str(v) for k, v in env.items()}):
            rc = self.lib.run("t", [("m", [("n.txt", "1", "2")], cmd)], None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("m | survived", self.record.read_text())

    def test_expected_survivor_scored_apart(self):
        # review CX-4: a control row marked "survives" (a mutation a narrower test is shown not to see) is not scored:
        # its survival passes the run, the other rows are scored as before; the same control killed fails the run
        ok = "printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
        killer = "test \"$(cat n.txt)\" = 1 && printf 'ℹ tests 1\\n'"
        muts = [("kill", [("n.txt", "1", "2")], killer, ""), ("ctl", [("n.txt", "1", "3")], ok, "", "survives")]
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": ""}):
            rc = self.lib.run("t", muts, None, "p")
        rec = self.record.read_text()
        self.assertEqual(rc, 0, rec)
        self.assertIn("ctl | survived (expected) |", rec)
        self.assertIn("1 mutants, 1 killed, 0 survived (0 killed elsewhere), 0 not loaded; 1 control survived as expected", rec)
        # the control killed: the run fails
        muts[1] = ("ctl", [("n.txt", "1", "3")], killer, "", "survives")
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": ""}):
            rc = self.lib.run("t", muts, None, "p")
        self.assertEqual(rc, 1)
        self.assertIn("ctl | killed (expected to survive) |", self.record.read_text())

    def test_capped_outside_a_scope_not_refused(self):
        # control of the refusal's condition: outside a scope (CI's pass-through capped) the command runs
        cap = self.tmp / "scripts" / "capped"
        cap.write_text('#!/bin/sh\necho "[capped] slot acquired" >&2\nexec "$@"\n')
        cap.chmod(0o755)
        cmd = "scripts/capped sh -c \"printf 'ℹ tests %s\\n' $(cat n.txt)\""
        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": ""}):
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
            '[ "$1" = exec ] || exit 2\nshift\n'
            "while :; do case $1 in -e) export \"$2\"; shift 2 ;; -w) cd \"$2\" || exit 2; shift 2 ;; *) break ;; esac; done\n"
            "shift\n"  # the container's name
            "sleep 0.5\n"  # a real docker exec's latency: a stop that the guard's KILL would cut short
            'setsid "$@" &\nwait $!\n'
        )
        (b / "dotnet").write_text(
            "#!/bin/sh\n"
            '[ "$1" = --version ] && { echo 10.0.0; exit 0; }\n'
            'if [ "$FAKE_TEST" = pass ]; then echo "Total tests: 1"; echo "Passed!  - Failed: 0, Passed: 1"; exit 0; fi\n'
            'sleep 300 &\necho "$$ $!" >"$MARK"\nwait\n'
        )
        for f in ("docker", "dotnet"):
            (b / f).chmod(0o755)
        self.mark = self.tmp / "mark"
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "HOME": str(self.tmp), "MARK": str(self.mark),
                    "PQZ_TEST_SESSION": "fake", "CAPPED_SCOPE": ""}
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

    def test_a_passing_test_runs_to_its_end(self):
        # positive control: no deadline, the summary read, exit 0
        r = self.run_session("pass")
        self.assertFalse(r.timeout)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("test-session.sh: exit 0", r.stdout)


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


if __name__ == "__main__":
    unittest.main()
