#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Control of runs/mutants_lib.py's name selection (review CX56 X-3) and its refusal of a run of no test: `run` with a name outside the task's list, alone or
beside a valid one, is refused (rc 2) before the log or the record is opened, and the previous record stays. A copy of
the runner and scripts/mutant_guard.py in a temp tree, so nothing in the repository is written. `--list-tasks` (the CI
sweep's task list, ARCH-POS-0032): a runner's `TASKS` keys in its order without the aggregate `all`, `one` for a runner
with no `TASKS`, the runner imported from its root and its `__main__` block not run. Sessions (owner 2026-12-16 "D"):
one baseline per distinct command, not per mutant; inside a capped scope a command naming scripts/capped is refused.
Run: python3 -I runs/test_mutants_lib.py"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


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
