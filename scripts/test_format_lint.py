#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Control of scripts/format.sh's lint part: actionlint without a shellcheck skips every shellcheck rule silently, so the
part must fail when shellcheck is missing, hand actionlint the shellcheck it checked, and fail when actionlint fails.
Offline: actionlint and hadolint are stubs. Run: python3 scripts/test_format_lint.py"""

import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORMAT = os.path.join(ROOT, "scripts", "format.sh")


def stub(d, name, rc=0):
    p = os.path.join(d, name)
    with open(p, "w") as h:
        h.write(f'#!/bin/sh\necho "$0 $*" >> "{d}/calls"\nexit {rc}\n')
    os.chmod(p, 0o755)
    return p


class LintPart(unittest.TestCase):
    def run_lint(self, shellcheck, actionlint_rc=0):
        with tempfile.TemporaryDirectory() as d:
            stub(d, "actionlint", actionlint_rc)
            stub(d, "hadolint")
            sc = stub(d, "shellcheck") if shellcheck else os.path.join(d, "no-such-shellcheck")
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], SHELLCHECK=sc)
            r = subprocess.run([FORMAT, "--check", "lint"], capture_output=True, text=True, env=env)
            calls = open(os.path.join(d, "calls")).read() if os.path.exists(os.path.join(d, "calls")) else ""
            return r.returncode, r.stdout + r.stderr, calls, sc

    def test_missing_shellcheck_fails(self):
        rc, out, calls, sc = self.run_lint(shellcheck=False)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"FAIL actionlint: {sc} not found", out)
        self.assertNotIn("/actionlint ", calls)  # never run without it

    def test_positive_control_passes_with_shellcheck(self):
        rc, out, calls, sc = self.run_lint(shellcheck=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("actionlint ok", out)
        self.assertIn(f"/actionlint -shellcheck {sc}", calls)

    def test_actionlint_failure_fails(self):
        rc, out, _, _ = self.run_lint(shellcheck=True, actionlint_rc=1)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL actionlint", out)


if __name__ == "__main__":
    unittest.main()
