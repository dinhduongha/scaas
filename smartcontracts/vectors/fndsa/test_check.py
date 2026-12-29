# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""check.py over a mutated copy of verify.json (fndsa-precompile FP-7; review C-2): a timed row whose `expect` is not
its class's word (1 for timed-valid, 0 for timed-late) fails, naming the row; the unmutated file passes (positive
control). Run: python3 -I smartcontracts/vectors/fndsa/test_check.py"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def check(d):
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "verify.json")
        with open(p, "w") as f:
            json.dump(d, f)
        return subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "check.py"), p], check=False, capture_output=True, text=True
        )


class CheckPy(unittest.TestCase):
    def test_timed_word_of_its_class(self):
        with open(os.path.join(HERE, "verify.json")) as f:
            d = json.load(f)
        self.assertEqual(check(d).returncode, 0, "the unmutated file")
        for id_ in ("fndsa512-timed-valid-65536", "fndsa1024-timed-late-0032"):
            m = json.loads(json.dumps(d))
            r = next(r for r in m["wire"] if r["id"] == id_)
            r["expect"] = 1 - r["expect"]
            out = check(m)
            self.assertEqual(out.returncode, 1, id_)
            self.assertIn(f"FAIL {id_}: expect", out.stdout, id_)


if __name__ == "__main__":
    unittest.main()
