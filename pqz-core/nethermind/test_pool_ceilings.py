# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pool_ceilings.py (L1 plan Task 29 Step 1, controller call 14). Run: python3 -I pqz-core/nethermind/test_pool_ceilings.py"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pool_ceilings as P  # noqa: E402

N2048, N2304, N2560 = "n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"
# Task 29 Step 1's table [computed, call 14; Cauchy rows]: (set, relation, flags) -> (maxProofLen, calldata, kind, figure).
# A pin moves only when a vector or a spike input moves, old -> new in the commit.
PINS = {
    (N2304, "WITHDRAW", "A0C0L0U0"): (189_688, 190_244, "7825-margin", 7_072_820),
    (N2304, "WITHDRAW", "A1C0L0U0"): (206_968, 207_524, "7825-margin", 6_796_340),
    (N2304, "NOTE-IN", "A0C0L0U0"): (206_248, 209_841, "7825-margin", 6_759_268),
    (N2304, "WITHDRAW-HIDDEN", "A0C0L0U0"): (230_008, 249_252, "floor-bound", 6_318_604),
    (N2304, "WITHDRAW-HIDDEN", "A0C0L0U1"): (230_728, 249_988, "floor-bound", 6_353_932),
    (N2048, "WITHDRAW", "A0C0L0U0"): (176_664, 177_220, "7825-margin", 7_389_156),
    (N2048, "WITHDRAW", "A1C0L0U0"): (196_266, 196_836, "7825-margin", 7_075_300),
    (N2048, "NOTE-IN", "A0C0L0U0"): (193_362, 196_945, "7825-margin", 7_073_556),
    (N2048, "WITHDRAW-HIDDEN", "A0C0L0U0"): (219_498, 236_708, "7825-margin", 6_437_348),
    (N2048, "WITHDRAW-HIDDEN", "A0C0L0U1"): (219_498, 236_708, "7825-margin", 6_437_348),
    (N2560, "WITHDRAW", "A0C0L0U0"): (200_932, 201_508, "7825-margin", 6_784_620),
    (N2560, "WITHDRAW", "A1C0L0U0"): (223_990, 224_548, "7825-margin", 6_415_980),
    (N2560, "NOTE-IN", "A0C0L0U0"): (234_238, 237_809, "7825-margin", 6_203_804),
    (N2560, "WITHDRAW-HIDDEN", "A0C0L0U0"): (264_982, 286_276, "over-cap", None),
    (N2560, "WITHDRAW-HIDDEN", "A0C0L0U1"): (264_982, 286_276, "over-cap", None),
}


def rows(j, set_):
    return {(r["relation"], r["flags"], r["matrix"]): r for r in j["sets"][set_]["rows"]}


class PoolCeilings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.j = P.compute()

    def test_pinned_figures(self):
        for (s, rel, fl), want in PINS.items():
            r = rows(self.j, s)[(rel, fl, "mds")]
            got = (r["maxProofLen"], r["calldata"], r["kind"], r["price"])
            self.assertEqual(got, want, f"{s} {rel} {fl}")
            if r["price"] is not None:
                self.assertIs(type(r["price"]), int)
        # the worked example by hand: 189,688 -> 189,696 padded + 548 B; 2^24 - 1,000,000 - 15,000 - 16 x 190,244 -
        # (5,545,492 + 100,000) = 7,072,820; a measured proof's length (186,264) would not give it
        self.assertEqual(P.ceiling(189_688, 548, 5_645_492), (190_244, "7825-margin", 7_072_820))
        self.assertNotEqual(P.ceiling(186_264, 548, 5_645_492)[2], 7_072_820)

    def test_floor_bound_has_no_ceiling(self):
        for fl, (cd, fig) in {"A0C0L0U0": (249_252, 6_318_604), "A0C0L0U1": (249_988, 6_353_932)}.items():
            r = rows(self.j, N2304)[("WITHDRAW-HIDDEN", fl, "mds")]
            floor = 15_000 + 64 * cd
            self.assertTrue((1 << 24) - 1_000_000 < floor <= 1 << 24, f"{fl}: floor {floor}")
            self.assertEqual((r["kind"], r["price"]), ("floor-bound", 48 * cd - r["execution"]))
            self.assertEqual(r["price"], fig)
        for fl in ("A0C0L0U0", "A0C0L0U1"):
            r = rows(self.j, N2560)[("WITHDRAW-HIDDEN", fl, "mds")]
            self.assertGreater(15_000 + 64 * r["calldata"], 1 << 24)
            self.assertEqual((r["kind"], r["price"]), ("over-cap", None))

    def test_larger_set_lower(self):
        # R2-P-4: each relation 7825-margin at both sets: the n2560-kmax16384 ceiling <= the design set's, same matrix
        big, n = rows(self.j, N2560), 0
        for k, d in rows(self.j, N2304).items():
            b = big[k]
            if d["kind"] == b["kind"] == "7825-margin":
                self.assertLessEqual(b["price"], d["price"], f"{k}: n2560 {b['price']} > n2304 {d['price']}")
                n += 1
        self.assertEqual(n, 36, "rows 7825-margin at both sets (not vacuous)")

    def test_generated_file_current(self):
        with open(P.OUT) as f:
            self.assertEqual(f.read(), P.dump(self.j), "pool-ceilings.json is stale: rerun pool_ceilings.py")
        self.assertEqual(sorted(self.j["sets"]), [N2048, N2304, N2560])
        for s in self.j["sets"]:
            self.assertEqual(len(self.j["sets"][s]["rows"]), 62, s)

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
        measure, forge = (os.path.join(P.SPIKE, f"2026-11-30-fix-{x}.txt") for x in ("measure", "forge"))
        with tempfile.TemporaryDirectory() as t:
            shutil.copy(measure, t)
            with self.assertRaisesRegex(P.InputError, "missing input"):
                P.compute(spike_dir=t)
            shutil.copy(forge, t)
            P.compute(spike_dir=t)  # positive control: both inputs present
            m = os.path.join(t, os.path.basename(measure))
            with open(measure) as f:
                lines = [x for x in f.read().splitlines(True) if not x.startswith("(c) R_NOTE_IN")]
            with open(m, "w") as f:
                f.writelines(lines)
            with self.assertRaisesRegex(P.InputError, r"no spike row '\(c\) R_NOTE_IN'"):
                P.compute(spike_dir=t)
            shutil.copy(measure, t)
            with open(forge) as f:
                lines = [x for x in f.read().splitlines(True) if "PoolHashN2560P2" not in x]
            with open(os.path.join(t, os.path.basename(forge)), "w") as f:
                f.writelines(lines)
            with self.assertRaisesRegex(P.InputError, "n2560-kmax16384 p2: no forge insert row"):
                P.compute(spike_dir=t)
        self.assertRaisesRegex(P.InputError, "no spike entry", P.entry_inputs, {}, {}, "s", "mds", "NEW", "A0C0L0U0")
        # a max-proof-len.json row without an equal stmts.json row
        with tempfile.TemporaryDirectory() as t:
            src = os.path.join(P.POOL_VEC, N2304)
            os.mkdir(os.path.join(t, N2304))
            for f in ("stmts.json", "max-proof-len.json"):
                shutil.copy(os.path.join(src, f), os.path.join(t, N2304))
            P.compute(pool_vec=t)  # positive control
            mp = os.path.join(t, N2304, "max-proof-len.json")
            with open(mp) as f:
                s = f.read()
            with open(mp, "w") as f:
                f.write(s.replace('"maxProofLen":189688', '"maxProofLen":189720', 1))
            with self.assertRaisesRegex(P.InputError, "no equal stmts.json row"):
                P.compute(pool_vec=t)


if __name__ == "__main__":
    unittest.main()
