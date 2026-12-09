# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pool_ceilings.py (L1 plan Task 29 Step 1 as revised, controller call 14; the Merkle hash plan's Task 11). Run:
python3 -I pqz-core/nethermind/test_pool_ceilings.py"""

import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pool_ceilings as P  # noqa: E402

N2048, N2304, N2560 = "n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"
POOL_SETS = [N2048, N2304, N2560]
# PQP-0053's illustrative Cauchy single-APPEND execution (100,000 + 247,148 + 88,000, no codec): a test fixture, not a
# price; the figures below are at E = this + the row's length charge, deducted once
FIXTURE_E = 435_148
# Task 29 Step 1's current pins [computed, call 14 as amended; Cauchy, PRECOMPILE]: (set, relation, flags, shape) ->
# (maxProofLen, calldata, floor, kind, figure at the fixture or None where the table states none). A pin moves only when
# a vector, the counted ABI, the proof call's length tariff or an execution bound or fixture input moves, old -> new.
PINS = {
    (N2304, "WITHDRAW", "A0C0L0U0", "basic"): (189_688, 191_236, 12_254_104, "7825-margin", 12_249_466),
    (N2304, "WITHDRAW", "A1C0L0U0", "basic"): (206_968, 208_516, 13_360_024, "7825-margin", 11_971_360),
    (N2304, "NOTE-IN", "A0C0L0U0", "basic"): (206_248, 207_012, 13_263_768, "7825-margin", 11_992_031),
    (N2304, "WITHDRAW-HIDDEN", "A0C0L0U0", "basic"): (230_008, 245_380, 15_719_320, "7825-margin", None),
    (N2304, "WITHDRAW-HIDDEN", "A0C1L0U1", "basic"): (230_728, 246_212, 15_772_568, "7825-margin", 11_360_790),
    (N2304, "WITHDRAW-HIDDEN", "A0C1L0U0", "pass"): (230_008, 247_236, 15_838_104, "floor-bound", None),
    (N2304, "WITHDRAW-HIDDEN", "A0C1L0U1", "pass"): (230_728, 248_068, 15_891_352, "floor-bound", 11_445_230),
    (N2048, "WITHDRAW", "A0C0L0U0", "basic"): (176_664, 178_212, 11_420_568, "7825-margin", None),
    (N2048, "WITHDRAW", "A1C0L0U0", "basic"): (196_266, 197_828, 12_675_992, "7825-margin", None),
    (N2048, "NOTE-IN", "A0C0L0U0", "basic"): (193_362, 194_116, 12_438_424, "7825-margin", None),
    (N2048, "WITHDRAW-HIDDEN", "A0C0L0U0", "basic"): (219_498, 232_388, 14_887_832, "7825-margin", None),
    (N2048, "WITHDRAW-HIDDEN", "A0C1L0U1", "basic"): (219_498, 232_484, 14_893_976, "7825-margin", None),
    (N2048, "WITHDRAW-HIDDEN", "A0C1L0U0", "pass"): (219_498, 234_244, 15_006_616, "7825-margin", None),
    (N2048, "WITHDRAW-HIDDEN", "A0C1L0U1", "pass"): (219_498, 234_340, 15_012_760, "7825-margin", None),
    (N2560, "WITHDRAW", "A0C0L0U0", "basic"): (200_932, 202_500, None, "7825-margin", None),
    (N2560, "WITHDRAW", "A1C0L0U0", "basic"): (223_990, 225_540, None, "7825-margin", None),
    (N2560, "NOTE-IN", "A0C0L0U0", "basic"): (234_238, 234_980, None, "7825-margin", None),
    (N2560, "WITHDRAW-HIDDEN", "A0C0L0U0", "basic"): (264_982, 283_140, None, "over-cap", None),
    (N2560, "WITHDRAW-HIDDEN", "A0C0L0U1", "basic"): (264_982, 283_268, None, "over-cap", None),
}
# the contract spec's §10 floors of the other entries [computed there]: each relation's counted ABI checked against them
SPEC_FLOORS = {
    (N2304, "NOTE-OUT", "A0C0L0U1"): 14_168_984,
    (N2304, "LINK", "A0C0L0U0"): 14_132_120,
    (N2304, "RAGEQUIT-PUB", "A0C0L0U0"): 11_101_080,
    (N2304, "RAGEQUIT-HID", "A0C0L0U1"): 14_541_720,
    (N2304, "WITHDRAW-COMMIT", "A1C0L0U0"): 13_366_168,
    (N2304, "WITHDRAW-COMMIT", "A1C1L0U0"): 13_505_432,
    (N2048, "NOTE-OUT", "A0C0L0U1"): 13_044_632,
    (N2048, "LINK", "A0C0L0U0"): 13_007_768,
    (N2048, "RAGEQUIT-HID", "A0C0L0U1"): 13_558_680,
    (N2048, "RAGEQUIT-HID", "A0C1L0U1"): 13_419_416,
    (N2560, "NOTE-OUT", "A0C0L0U1"): 15_975_320,
    (N2560, "LINK", "A0C0L0U0"): 15_936_408,
}


def shapes(j, set_):
    """{(relation, flags, matrix, shape): shape} with its key's (op, id, stmtLen) added"""
    out = {}
    for k in j["sets"][set_]["keys"]:
        for s in k["shapes"]:
            rel, fl, mx = s["variant"].split()
            out[(rel, fl, mx, s["shape"])] = s | {"key": (k["op"], k["id"], k["stmtLen"])}
    return out


def fixture_figure(s, e=FIXTURE_E):
    return P.figure(s["kind"], s["calldata"], e + s["lengthCharge"])


def prices(am, ap, pm, pp):
    return {"poolAppendMdsGas": am, "poolAppendP2Gas": ap, "poolPathMdsGas": pm, "poolPathP2Gas": pp}


class PoolCeilings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.j = P.compute()

    def test_pinned_figures(self):
        for (s, rel, fl, sh), (mpl, cd, floor, kind, fig) in PINS.items():
            x = shapes(self.j, s)[(rel, fl, "mds", sh)]
            self.assertEqual((x["maxProofLen"], x["calldata"], x["kind"]), (mpl, cd, kind), f"{s} {rel} {fl} {sh}")
            if floor is not None:
                self.assertEqual(x["floor"], floor, f"{s} {rel} {fl} {sh}: floor")
            if fig is not None:
                self.assertEqual(fixture_figure(x), fig, f"{s} {rel} {fl} {sh}: the figure at the fixture")
                self.assertIs(type(fixture_figure(x)), int)
        # the worked example by hand: 189,688 -> 189,696 padded + 1,540 B; at the fixture, length charge 17,826 (5 + 448
        # + 189,688 = 190,141 B, 5,942 words); a measured proof's length (186,264) or the spike's 548 B would not give it
        x = shapes(self.j, N2304)[("WITHDRAW", "A0C0L0U0", "mds", "basic")]
        self.assertEqual(x["lengthCharge"], 3 * math.ceil((5 + 448 + 189_688) / 32))
        self.assertEqual(x["lengthCharge"], 17_826)
        self.assertEqual(P.figure("7825-margin", 191_236, FIXTURE_E + 17_826), 12_249_466)
        self.assertNotEqual(P.figure("7825-margin", 186_264 + 1_540, FIXTURE_E + 17_826), 12_249_466)
        self.assertNotEqual(P.figure("7825-margin", 189_696 + 548, FIXTURE_E + 17_826), 12_249_466)

    def test_spec_floors(self):
        for (s, rel, fl), floor in SPEC_FLOORS.items():
            self.assertEqual(shapes(self.j, s)[(rel, fl, "mds", "basic")]["floor"], floor, f"{s} {rel} {fl}")

    def test_merged_per_shape(self):
        sh = shapes(self.j, N2304)
        for u, fl0, fl1, basic, pass_ in (
            ("U0", "A0C0L0U0", "A0C1L0U0", 15_719_320, 15_838_104),
            ("U1", "A0C0L0U1", "A0C1L0U1", 15_772_568, 15_891_352),
        ):
            for fl in (fl0, fl1):
                x = sh[("WITHDRAW-HIDDEN", fl, "mds", "basic")]
                self.assertEqual((x["kind"], x["floor"]), ("7825-margin", basic), f"{u} basic {fl}")
            x = sh[("WITHDRAW-HIDDEN", fl1, "mds", "pass")]
            self.assertEqual((x["kind"], x["floor"]), ("floor-bound", pass_), f"{u} pass")
            self.assertNotIn(("WITHDRAW-HIDDEN", fl0, "mds", "pass"), sh, "LINEAGE carries no delivery")
        # the CREATOR U1 key (10, Cauchy id, 56,024): two shapes, two kinds, each its own figure; length charge once
        key = sh[("WITHDRAW-HIDDEN", "A0C1L0U1", "mds", "basic")]["key"]
        self.assertEqual((key[0], key[2]), (10, 56_024))
        on_key = {k[3]: v for k, v in sh.items() if v["key"] == key}
        self.assertEqual(set(on_key), {"basic", "pass"})
        self.assertEqual(on_key["basic"]["lengthCharge"], 26_886)
        self.assertEqual(fixture_figure(on_key["basic"]), 11_360_790)
        self.assertEqual(fixture_figure(on_key["pass"]), 11_445_230)
        self.assertEqual(fixture_figure(on_key["basic"]) + 26_886, 11_387_676, "the whole charge, PQP-0053")
        for k in self.j["sets"][N2304]["keys"]:
            self.assertNotIn("kind", k, "no key reduced to one figure")
            self.assertNotIn("figure", k, "no key reduced to one figure")
        for fl in ("A0C0L0U0", "A0C0L0U1"):
            x = shapes(self.j, N2560)[("WITHDRAW-HIDDEN", fl, "mds", "basic")]
            self.assertEqual((x["kind"], x["figure"]), ("over-cap", None))
            self.assertGreater(15_000 + 64 * x["calldata"], 1 << 24)

    def test_regeneration_controls(self):
        # distinct Cauchy and Poseidon2 prices, every mode distinct
        base = prices(11_001, 13_003, 17_005, 19_007)
        j = P.compute(prices={s: base for s in P.FIGURE_SETS})
        for s in P.FIGURE_SETS:
            sh = shapes(j, s)
            for mx, app, path in (("mds", 11_001, 17_005), ("p2", 13_003, 19_007)):
                # step 2 where poolAssocStep() = 2, unexcluded: one APPEND and one PATH, each at its matrix's price, once
                x = sh[("NOTE-IN", "A0C0L0U0", mx, "assoc-step-2")]
                got = [e["gas"] for e in x["execution"] if e["item"].startswith("op 13")]
                self.assertEqual(sorted(got), sorted([app, path]), f"{s} {mx}: step 2's op 13 prices")
                self.assertEqual(sum(1 for e in x["execution"] if e["item"].endswith("EVM side")), 2, f"{s} {mx}")
                # the link: one ciphertext leg and no tree write: no APPEND price moves its E
                lk = sh[("LINK", "A0C0L0U0", mx, "basic")]
                self.assertFalse([e for e in lk["execution"] if e["item"].startswith("op 13")], f"{s} {mx} link")
                for f in ("poolAppendMdsGas", "poolAppendP2Gas"):
                    j2 = P.compute(prices={t: base | {f: base[f] + 5_000} for t in P.FIGURE_SETS})
                    self.assertEqual(shapes(j2, s)[("LINK", "A0C0L0U0", mx, "basic")]["execution"], lk["execution"])
                    n2 = shapes(j2, s)[("NOTE-IN", "A0C0L0U0", mx, "assoc-step-2")]
                    moved = f == ("poolAppendMdsGas" if mx == "mds" else "poolAppendP2Gas")
                    self.assertEqual(n2["execution"] != x["execution"], moved, f"{s} {mx} {f}: its own matrix only")
            # the link's calldata: one leg whatever its flags, the padded proof + its ABI + u + one v
            lk = sh[("LINK", "A0C0L0U0", "mds", "basic")]
            u, v = P.legs(s)
            self.assertEqual(lk["calldata"], (lk["maxProofLen"] + 31) // 32 * 32 + P.ABI["LINK"] + u + v)
        # a one-leg row against an independent byte count: op 10 Cauchy basic U0 at the design set (n = 2,304, q of 46
        # bits: u 2,304 x 46 / 8 = 13,248 B, v 16 x 46 / 8 = 92 B padded to 96): 230,016 + 2,020 + 13,344 = 245,380
        x = shapes(self.j, N2304)[("WITHDRAW-HIDDEN", "A0C0L0U0", "mds", "basic")]
        self.assertEqual(x["calldata"], 230_016 + 2_020 + 2_304 * 46 // 8 + 96)
        self.assertEqual(x["calldata"], 245_380)

    def test_merkle_hash_prices_are_inputs(self):
        ps = {N2304: prices(31_001, 37_003, 41_005, 43_007), N2048: prices(47_011, 53_013, 59_017, 61_019)}
        j = P.compute(prices=ps)
        for s, p in ps.items():
            for (rel, fl, mx, sh), x in shapes(j, s).items():
                want = [p[P.MERKLE_FIELD[(mode, mx)]] for mode in P.TREE_WRITES[(rel, sh)]]
                got = [e["gas"] for e in x["execution"] if e["item"].startswith("op 13")]
                self.assertEqual(sorted(got), sorted(want), f"{s} {rel} {fl} {mx} {sh}")
        # absent price input: the op 13 items are unresolved, never a default
        for x in shapes(self.j, N2304).values():
            for e in x["execution"]:
                if e["item"].startswith("op 13"):
                    self.assertIsNone(e["gas"])
        with open(P.__file__) as f:
            src = f.read()
        for lit in ("88_000", "88000", "130_000", "130000", "79_000", "103_000", "83_000", "98_000"):
            self.assertNotIn(lit, src, "op 13's prices are inputs, never literals of the module")

    def test_larger_set_lower(self):
        # the merkle plan's Global Constraints: n2560-kmax16384 is a customer set, its shapes keep bytes and kind only
        sh = shapes(self.j, N2560)
        self.assertTrue(sh)
        for k, x in sh.items():
            self.assertIs(type(x["calldata"]), int, k)
            self.assertIn(x["kind"], ("7825-margin", "floor-bound", "over-cap"), k)
            self.assertIsNone(x["figure"], f"{k}: no numeric ceiling at the customer set")
            self.assertNotIn("execution", x, k)

    def test_generated_file_current(self):
        with open(P.OUT) as f:
            self.assertEqual(f.read(), P.dump(self.j), "pool-ceilings.json is stale: rerun pool_ceilings.py")
        self.assertEqual(sorted(self.j["sets"]), POOL_SETS)
        for s in self.j["sets"]:
            self.assertEqual(len(self.j["sets"][s]["rows"]), 62, f"{s}: vector rows")
            # every row its basic shape; a CREATOR row of the withdraw family (10 per matrix) its pass delivery; step 2
            # (2 per matrix) its poolAssocStep() = 2 shape
            self.assertEqual(sum(len(k["shapes"]) for k in self.j["sets"][s]["keys"]), 62 + 20 + 4, f"{s}: shapes")

    def test_keys_keep_every_shape(self):
        for s, v in self.j["sets"].items():
            by_key = {
                (k["op"], k["id"], k["stmtLen"]): {(x["variant"], x["shape"]) for x in k["shapes"]} for k in v["keys"]
            }
            for r in v["rows"]:
                key = (r["op"], r["id"], r["stmtLen"])
                variant = f"{r['relation']} {r['flags']} {r['matrix']}"
                for sh in P.row_shapes(r["relation"], r["flags"]):
                    self.assertIn((variant, sh), by_key[key], f"{s} {variant} {sh}")
        # the CREATOR U1 pass shape survives on its shared key beside the basic shape of the same row
        sh = shapes(self.j, N2304)
        key = sh[("WITHDRAW-HIDDEN", "A0C1L0U1", "mds", "pass")]["key"]
        self.assertEqual(key, sh[("WITHDRAW-HIDDEN", "A0C1L0U1", "mds", "basic")]["key"])

    def test_missing_input_is_error(self):
        src = os.path.join(P.POOL_VEC, N2304)
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, N2304))
            for f in ("stmts.json", "max-proof-len.json"):
                shutil.copy(os.path.join(src, f), os.path.join(t, N2304))
            P.compute(pool_vec=t)  # positive control: the complete current inputs
            st = os.path.join(t, N2304, "stmts.json")
            with open(st) as f:
                j = json.load(f)
            j["rows"] = [r for r in j["rows"] if (r["relation"], r["flags"], r["matrix"]) != ("LINK", "A0C0L0U0", "p2")]
            with open(st, "w") as f:
                json.dump(j, f)
            with self.assertRaisesRegex(P.InputError, "LINK A0C0L0U0 p2: no equal stmts.json row"):
                P.compute(pool_vec=t)
        # a max-proof-len.json row whose maxProofLen differs from its stmts.json row
        with tempfile.TemporaryDirectory() as t:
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

    def test_unresolved_until_bounded(self):
        # before Task 12's bounds every shape of a figure set lacks an execution input: unresolved, no figure
        for s in P.FIGURE_SETS:
            for k, x in shapes(self.j, s).items():
                if x["kind"] == "over-cap":
                    continue
                self.assertIsNone(x["figure"], k)
                self.assertTrue(x["status"].startswith("unresolved: "), k)


class PoolCorpus(unittest.TestCase):
    def test_pool_corpus_holds_merkle_hash_shapes(self):
        for s in POOL_SETS:
            r = subprocess.run(
                [sys.executable, "-I", os.path.join(HERE, "corpus.py"), "--self-check"],
                env={**os.environ, "PQZ_SET": s},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, f"{s}: {r.stdout}{r.stderr}")
            self.assertIn("pool_corpus_holds_merkle_hash_shapes: ok", r.stdout, s)


class CalibrateScript(unittest.TestCase):
    def test_output_label_per_image_label(self):
        def label(img):
            r = subprocess.run(
                ["sh", os.path.join(HERE, "calibrate.sh"), img, "--print-label"],
                capture_output=True,
                text=True,
                env={**os.environ, "PASS": "1"},
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.strip()

        a, b = label("merkle-n2304-kmax4096"), label("merkle-n2048-kmax1024")
        self.assertNotEqual(a, b, "two sets run on one day write different files")
        self.assertTrue(re.fullmatch(r"\d{4}-\d\d-\d\d-calib-merkle-n2304-kmax4096-pass1", a), a)


if __name__ == "__main__":
    unittest.main()
