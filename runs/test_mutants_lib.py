#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Control of runs/mutants_lib.py's name selection (review CX56 X-3): `run` with a name outside the task's list, alone or
beside a valid one, is refused (rc 2) before the log or the record is opened, and the previous record stays. A copy of
the runner and scripts/mutant_guard.py in a temp tree, so nothing in the repository is written.
Run: python3 -I runs/test_mutants_lib.py"""

import importlib.util
import shutil
import sys
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
