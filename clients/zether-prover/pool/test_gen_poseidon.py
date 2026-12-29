# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tests of gen_poseidon.py (ZAP-0027): the Grain port regenerates the committed constants, and the recorded reference
digest row equals the digest of ours. Run: python3 -I clients/zether-prover/pool/test_gen_poseidon.py"""

import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("gen_poseidon", HERE / "gen_poseidon.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


class GenPoseidon(unittest.TestCase):
    def test_grain_regenerates_committed(self):
        rc, mds = gen.grain()
        self.assertEqual(gen.render(rc, mds), (HERE / "src" / "poseidon_consts.rs").read_text())

    def test_reference_digest_row(self):
        row = json.loads(gen.ROW.read_text())
        rc, mds = gen.grain()
        self.assertEqual(row["constantsDigest"], gen.digest(rc, mds))
        self.assertEqual(row["referenceSha256"], gen.REF_SHA256)
        self.assertTrue(row["equal"])

    def test_linked_output_refused(self):
        """Review CX4 X-1: the generator reads and writes regular files only; a benign link at an output name is
        refused and its target stays unchanged."""
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "target.rs"
            target.write_text("unchanged")
            link = Path(d) / "poseidon_consts.rs"
            link.symlink_to(target)
            old = gen.OUT
            gen.OUT = link
            try:
                with self.assertRaises(SystemExit) as e:
                    gen.main([])
                self.assertIn("NOT_A_FILE", str(e.exception))
                with self.assertRaises(SystemExit):
                    gen.main(["--check"])
            finally:
                gen.OUT = old
            self.assertEqual(target.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
