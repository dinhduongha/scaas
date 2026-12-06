# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pool_ceilings.py (L1 plan Task 29, call 14 and the Task 29 rulings). Run: python3 -I pqz-core/nethermind/test_pool_ceilings.py"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pool_ceilings as P  # noqa: E402

MDS = "mds"


def row(j, set_, rel, flags, matrix=MDS):
    (r,) = [r for r in j["sets"][set_]["rows"] if (r["relation"], r["flags"], r["matrix"]) == (rel, flags, matrix)]
    return r["kind"], r["price"]


class PoolCeilings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.j = P.compute()

    def test_design_set_figures(self):
        # pinned per pool set from the vectors' max_proof_len (ruling 1: exact; the spike's 7.13 / 6.88 / 6.73 M were
        # estimates at its measured proofs). Worked: n2304 public withdraw, max_proof_len 189,688 -> 189,696 padded,
        # + 548 B of arguments = 190,244; 2^24 - 1,000,000 - 15,000 - 16 x 190,244 - (5,545,492 + 100,000) = 7,072,820.
        want = {
            "n2304-kmax4096": {
                ("WITHDRAW", "A0C0L0U0"): ("ceiling", 7_072_820),
                ("WITHDRAW", "A1C0L0U0"): ("ceiling", 6_796_340),
                ("NOTE-IN", "A0C0L0U0"): ("ceiling", 6_759_268),
                # ruling 2: the merged form's floor-binding price 48 cd - execution, 48 x 249,252 - 5,645,492
                ("WITHDRAW-HIDDEN", "A0C0L0U0"): ("floor-bound", 6_318_604),
            },
            "n2048-kmax1024": {
                ("WITHDRAW", "A0C0L0U0"): ("ceiling", 7_389_156),
                ("WITHDRAW", "A1C0L0U0"): ("ceiling", 7_075_300),
                ("NOTE-IN", "A0C0L0U0"): ("ceiling", 7_073_556),
                ("WITHDRAW-HIDDEN", "A0C0L0U0"): ("ceiling", 6_437_348),
            },
            "n2560-kmax16384": {
                ("WITHDRAW", "A0C0L0U0"): ("ceiling", 6_784_620),
                ("WITHDRAW", "A1C0L0U0"): ("ceiling", 6_415_980),
                ("NOTE-IN", "A0C0L0U0"): ("ceiling", 6_203_804),
                # the floor alone, 15,000 + 64 x 286,276, is over 2^24: two transactions (PQP-28)
                ("WITHDRAW-HIDDEN", "A0C0L0U0"): ("over", None),
            },
        }
        for s, rows in want.items():
            for (rel, fl), w in rows.items():
                self.assertEqual(row(self.j, s, rel, fl), w, f"{s} {rel} {fl}")
        # the worked example, by hand
        self.assertEqual(P.ceiling(189_688, 548, 5_545_492 + 100_000), (190_244, "ceiling", 7_072_820))

    def test_larger_set_lower(self):
        # R2-P-4: at n2560-kmax16384 each relation's ceiling is at most the design set's (a worse kind counts lower)
        big = {
            (r["relation"], r["flags"], r["matrix"]): (r["kind"], r["price"])
            for r in self.j["sets"]["n2560-kmax16384"]["rows"]
        }
        n = 0
        for r in self.j["sets"]["n2304-kmax4096"]["rows"]:
            b = big[(r["relation"], r["flags"], r["matrix"])]
            d = (r["kind"], r["price"])
            self.assertFalse(P.below(d, b), f"{r['relation']} {r['flags']} {r['matrix']}: n2560 {b} above n2304 {d}")
            n += 1
        self.assertEqual(n, 62)

    def test_keys_take_the_lowest_variant(self):
        for s, v in self.j["sets"].items():
            for k in v["keys"]:
                share = [
                    (r["kind"], r["price"])
                    for r in v["rows"]
                    if (r["op"], r["id"], r["stmtLen"]) == (k["op"], k["id"], k["stmtLen"])
                ]
                self.assertTrue(share)
                self.assertFalse(any(P.below(x, (k["kind"], k["price"])) for x in share), f"{s} {k}")

    def test_missing_input_is_error(self):
        with tempfile.TemporaryDirectory() as t:
            # no fix-forge.txt
            shutil.copy(os.path.join(P.SPIKE, "2026-11-30-fix-measure.txt"), t)
            with self.assertRaisesRegex(P.InputError, "missing input"):
                P.compute(spike_dir=t)
            # an entry's row missing from fix-measure
            shutil.copy(os.path.join(P.SPIKE, "2026-11-30-fix-forge.txt"), t)
            m = os.path.join(t, "2026-11-30-fix-measure.txt")
            with open(m) as f:
                lines = [x for x in f.read().splitlines(True) if not x.startswith("(c) R_NOTE_IN")]
            with open(m, "w") as f:
                f.writelines(lines)
            with self.assertRaisesRegex(P.InputError, r"no spike row '\(c\) R_NOTE_IN'"):
                P.compute(spike_dir=t)
            # a matrix without its forge insert
            with open(os.path.join(P.SPIKE, "2026-11-30-fix-forge.txt")) as f:
                forge = [x for x in f.read().splitlines(True) if "PoolHashN2560P2" not in x]
            shutil.copy(os.path.join(P.SPIKE, "2026-11-30-fix-measure.txt"), t)
            with open(os.path.join(t, "2026-11-30-fix-forge.txt"), "w") as f:
                f.writelines(forge)
            with self.assertRaisesRegex(P.InputError, "n2560-kmax16384 p2: no forge insert row"):
                P.compute(spike_dir=t)
        self.assertRaisesRegex(P.InputError, "no spike entry", P.entry_inputs, {}, {}, "s", MDS, "NEW", "A0C0L0U0")

    def test_generated_file_current(self):
        with open(P.OUT) as f:
            self.assertEqual(f.read(), P.dump(self.j), "pool-ceilings.json is stale: rerun pool_ceilings.py")


if __name__ == "__main__":
    unittest.main()
