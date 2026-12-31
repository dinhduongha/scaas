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
# a landed ragequit's own work, the largest by (relation, v legs) and matrix (R2-7; how it is taken: WORK_RAGEQUIT's
# comment; the rows: smartcontracts/evm/runs/2026-12-13-pqz-pool-l2-ragequit-fit.txt)
LANDED_WORK = {
    ("RAGEQUIT-HID", 1): {"mds": 948_574, "p2": 957_099},
    ("RAGEQUIT-HID", 2): {"mds": 1_135_784, "p2": 1_143_413},
    ("RAGEQUIT-PUB", 0): {"mds": 575_572, "p2": 581_135},
}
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
# the ragequit depositor's kinds (owner 2026-12-13): (kind, verifier path, the registry's cap, signature bytes padded)
KINDS = [
    ("mldsa44", "precompile", 200_000, 2_432),
    ("mldsa65", "precompile", 200_000, 3_328),
    ("mldsa87", "precompile", 250_000, 4_640),
    ("mldsa44", "cache", 4_250_000, 2_432),
    ("mldsa65", "cache", 5_950_000, 3_328),
    ("mldsa87", "cache", 8_850_000, 4_640),
    ("fndsa512", "solidity", 2_500_000, 672),
    ("fndsa1024", "solidity", 5_250_000, 1_280),
]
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
        # the committed file reads the owner's run's prices (pool-prices.json, the Merkle hash plan's Task 13), each at its
        # own field; no price input: the op 13 items are unresolved, never a default
        with open(P.PRICES) as f:
            run = json.load(f)
        self.assertEqual(sorted(run), POOL_SETS)
        for s in P.FIGURE_SETS:
            for (rel, fl, mx, sh), x in shapes(self.j, s).items():
                want = [run[s][P.MERKLE_FIELD[(mode, mx)]] for mode in P.TREE_WRITES[(rel, sh)]]
                got = [e["gas"] for e in x["execution"] if e["item"].startswith("op 13")]
                self.assertEqual(sorted(got), sorted(want), f"{s} {rel} {fl} {mx} {sh}: the run's price")
        for x in shapes(P.compute(prices={}), N2304).values():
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

    def test_invalid_prices_refused(self):
        """final review C-4: a price is a positive integer, as a bound: zero, a negative, a boolean, a float or a string
        resolves nothing"""
        ok = prices(31_001, 37_003, 41_005, 43_007)
        P.compute(prices={N2304: ok})  # positive control
        for f in ok:
            for bad in (0, -1_000, False, True, 31_001.0, "31001", None):
                with self.assertRaisesRegex(P.InputError, f"{N2304} {f}: the price .* is not a positive integer"):
                    P.compute(prices={N2304: ok | {f: bad}})

    def test_solidity_hashes_in_execution(self):
        """final review C-2: every entry that builds its statement's label from the deposit record carries H_6 once, the
        stored-node step 2 its association leaf's H_6 again and H_5 (PqzPoolExitLib.assocLeaf, review D-2), each at its
        matrix's bound; no other entry a hash"""
        ps = {N2304: prices(31_001, 37_003, 41_005, 43_007), N2048: prices(47_011, 53_013, 59_017, 61_019)}
        b = self.bounds()
        j = P.compute(prices=ps, bounds=b)
        for s in P.FIGURE_SETS:
            for (rel, fl, mx, sh), x in shapes(j, s).items():
                g = b[s]["hashMds" if mx == "mds" else "hashP2"]
                want = []
                if rel in ("NOTE-IN", "RAGEQUIT-PUB", "RAGEQUIT-HID"):
                    want.append(("H_6(label) in Solidity", g))
                if sh == "assoc-step-2":
                    want += [("H_6(label) in Solidity", g), ("H_5(association leaf) in Solidity", g)]
                got = [(e["item"], e["gas"]) for e in x["execution"] if e["item"].endswith("in Solidity")]
                self.assertEqual(got, want, f"{s} {rel} {fl} {mx} {sh}")

    def vectors(self, edit):
        """compute() over a copy of the design set's two inputs, `edit(stmts, max-proof-len)` applied to their rows"""
        src = os.path.join(P.POOL_VEC, N2304)
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, N2304))
            shutil.copy(os.path.join(src, P.AUD2), os.path.join(t, N2304))
            js = []
            for f in ("stmts.json", "max-proof-len.json"):
                with open(os.path.join(src, f)) as h:
                    js.append(json.load(h))
            edit(js[0]["rows"], js[1]["rows"])
            for f, j in zip(("stmts.json", "max-proof-len.json"), js, strict=True):
                with open(os.path.join(t, N2304, f), "w") as h:
                    json.dump(j, h)
            return P.compute(pool_vec=t)

    def test_variant_sets_unique_and_equal(self):
        """final review E-1: a variant duplicated over another one keeps every count and loses that one's ceiling"""

        def at(rows, rel, fl):
            return next(i for i, r in enumerate(rows) if (r["relation"], r["flags"], r["matrix"]) == (rel, fl, "mds"))

        self.vectors(lambda st, mp: None)  # positive control

        def dup_len(st, mp):
            mp[at(mp, "WITHDRAW", "A1C0L0U0")] = dict(mp[at(mp, "WITHDRAW", "A0C0L0U0")])

        with self.assertRaisesRegex(P.InputError, "max-proof-len.json: WITHDRAW A0C0L0U0 mds twice"):
            self.vectors(dup_len)

        def dup_stmt(st, mp):
            st.append(dict(st[at(st, "LINK", "A0C0L0U0")]))

        with self.assertRaisesRegex(P.InputError, "stmts.json: LINK A0C0L0U0 mds twice"):
            self.vectors(dup_stmt)

        def short_len(st, mp):
            del mp[at(mp, "LINK", "A0C0L0U0")]

        with self.assertRaisesRegex(P.InputError, "LINK A0C0L0U0 mds: no max-proof-len.json row"):
            self.vectors(short_len)

    def test_rows_without_a_ceiling_are_listed_by_key(self):
        """op 17's vector rows and those of ops 20 to 22 the precompile serves have a key and no ceiling, and no other row
        (their ceilings come with their entries)"""
        for s, v in self.j["sets"].items():
            with open(os.path.join(P.POOL_VEC, s, "max-proof-len.json")) as f:
                rows = json.load(f)["rows"]
            key = [(r["relation"], r["flags"], r["matrix"]) for r in rows]
            taxed = {k for k, r in zip(key, rows, strict=True) if r["op"] == P.TAX_OP}
            self.assertTrue(taxed, s)
            self.assertEqual({k[0] for k in taxed}, {"NOTE-OUT-TAX", "NOTE-OUT-TAX-FEE", "NOTE-OUT-TAX-FEE2"}, s)
            got = {(r["relation"], r["flags"], r["matrix"]) for r in v["rows"]}
            self.assertEqual(got, set(key) - taxed, s)
            with open(os.path.join(P.POOL_VEC, s, "stmts-aud2.json")) as f:
                aud2 = json.load(f)["rows"]
            self.assertEqual({r["op"] for r in aud2}, {20, 21, 22}, s)
            only = {(r["relation"], r["flags"], r["matrix"]) for r in aud2 if r["openingOnly"]}
            two = {("NOTE-OUT-TAX-AUD2", "A0C0L0U1"), ("NOTE-OUT-TAX-FEE2-AUD2", "A0C0L0U1")} if s == N2048 else set()
            self.assertEqual(only, {(*k, m) for k in two for m in ("mds", "p2")}, s)
            bare = {(r["relation"], r["flags"], r["matrix"]): r for r in v["noCeiling"]}
            self.assertEqual(len(bare), len(v["noCeiling"]), s)
            self.assertEqual(set(bare), taxed | {(r["relation"], r["flags"], r["matrix"]) for r in aud2} - only, s)
            for r in aud2:
                if not r["openingOnly"]:
                    x = bare[r["relation"], r["flags"], r["matrix"]]
                    self.assertEqual((x["op"], x["id"], x["stmtLen"]), (r["op"], r["psid"], r["stmtLen"]), s)

    def test_missing_input_is_error(self):
        src = os.path.join(P.POOL_VEC, N2304)
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, N2304))
            for f in ("stmts.json", "max-proof-len.json"):
                shutil.copy(os.path.join(src, f), os.path.join(t, N2304))
            with self.assertRaisesRegex(P.InputError, "missing input .*stmts-aud2.json"):
                P.compute(pool_vec=t)
            shutil.copy(os.path.join(src, P.AUD2), os.path.join(t, N2304))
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
            for f in ("stmts.json", "max-proof-len.json", P.AUD2):
                shutil.copy(os.path.join(src, f), os.path.join(t, N2304))
            P.compute(pool_vec=t)  # positive control
            mp = os.path.join(t, N2304, "max-proof-len.json")
            with open(mp) as f:
                s = f.read()
            with open(mp, "w") as f:
                f.write(s.replace('"maxProofLen":189688', '"maxProofLen":189720', 1))
            with self.assertRaisesRegex(P.InputError, "no equal stmts.json row"):
                P.compute(pool_vec=t)

    def test_every_shape_resolved(self):
        # after the owner's run (Task 13) op 13's prices and Task 12's bounds are inputs, and a ragequit's depositor
        # authorization is a term per depositor kind (owner 2026-12-13): no shape lacks an execution input; every shape
        # has a figure but the hidden ragequit, whose kinds each carry their own
        for s in P.FIGURE_SETS:
            for k, x in shapes(self.j, s).items():
                if x["kind"] == "over-cap":
                    continue
                self.assertEqual([e["item"] for e in x["execution"] if e["gas"] is None], [], k)
                self.assertFalse(x["status"].startswith("unresolved"), k)
                if k[0] == "RAGEQUIT-HID":
                    self.assertIsNone(x["figure"], k)
                else:
                    self.assertIs(type(x["figure"]), int, k)

    def test_depositor_authorization_per_kind(self):
        """owner 2026-12-13: each ragequit shape carries the depositor's authorization per depositor kind, the kind's
        verifier cap (the registry's capped call) plus the registry's measured overhead, at the kind's own signature bytes;
        dropping either term from a kind's figure fails here. An msig's w holds its members' overhead"""
        with open(os.path.join(P.ROOT, "smartcontracts/evm/script/DeployBase.sol")) as f:
            deploy = f.read()
        for name, path, const, cap, _sig in P.DEPOSITOR_KINDS:
            m = re.search(rf"uint64 internal constant {const} = ([0-9_]+);", deploy)
            self.assertIsNotNone(m, const)
            self.assertEqual(int(m.group(1).replace("_", "")), cap, f"{name} {path}: the cap is DeployBase's {const}")
        n = 0
        for s in P.FIGURE_SETS:
            for (rel, fl, mx, sh), x in shapes(self.j, s).items():
                if rel not in P.AUTH:
                    self.assertNotIn("depositorKinds", x, (rel, fl, mx, sh))
                    continue
                base = sum(e["gas"] for e in x["execution"]) + x["lengthCharge"]
                got = [(r["kind"], r["path"], r["verify"], r["sigBytes"]) for r in x["depositorKinds"]]
                self.assertEqual(got, KINDS, (s, rel, fl, mx))
                for r in x["depositorKinds"]:
                    self.assertEqual(r["overhead"], 22_000, "the largest measured, 21,177, rounded up (R2-7)")
                    self.assertEqual(r["calldata"], x["calldata"] + r["sigBytes"] - 3_328, (s, rel, fl, r["kind"]))
                    want = P.figure(P.kind_of(r["calldata"]), r["calldata"], base + r["verify"] + 22_000)
                    self.assertEqual(r["figure"], want, (s, rel, fl, mx, r["kind"], r["path"]))
                    self.assertLessEqual(r["figure"], P.figure(x["kind"], r["calldata"], base) - r["verify"])
                    n += 1
                ms = x["msig"]
                self.assertEqual(ms["figureBeforeAuth"], P.figure(x["kind"], x["calldata"], base), (s, rel, fl, mx))
                # the debit bound's line 1 with PQZ_DEBIT_RETENTION_GAS (CTR-UA-0016). debit_min_gas + 12,000, the proof's
                # hash in the debit's record (CTR-PQZ-0083): 8,170,211 -> 8,158,398, 9,274,679 -> 9,262,867. The edge the
                # chain run checked is the old one (runs/2026-12-20-pqz-pool-l2-chain-gap.txt)
                self.assertEqual(ms["registrableW"], {N2048: 8_158_398, N2304: 9_262_867}[s])
                if rel == "RAGEQUIT-PUB":
                    self.assertEqual(x["figure"], min(r["figure"] for r in x["depositorKinds"]), (s, fl, mx))
                else:
                    self.assertTrue(x["status"].startswith("per depositor kind"), (s, fl, mx))
        self.assertEqual(n, 2 * 12 * len(KINDS))
        # by hand: n2304 HID A0C0L0U0 p2, fndsa1024 on Solidity: 2^24 - 1,000,000 - 15,000 - 16 x (229,060 - 2,048) -
        # 1,252,822 (E: the measured work 960,000, H_6(label) 106,744, the codec 186,078; 492,822 with the spike's work until
        # R2-7) - 23,256 (length charge) - 5,250,000 - 22,000 = 5,581,946 (6,363,946 until R2-7)
        x = shapes(self.j, N2304)[("RAGEQUIT-HID", "A0C0L0U0", "p2", "basic")]
        r = next(r for r in x["depositorKinds"] if r["kind"] == "fndsa1024")
        self.assertEqual((x["calldata"], r["calldata"], r["figure"]), (229_060, 227_012, 5_581_946))

    def test_ragequit_work_holds_the_measurements(self):
        """R2-7: no measured ragequit passes the record: each forge pin, then the dearest entry gas of the landed rows per
        shape (run 2 of 2026-12-19 at n2304-kmax4096, at the maximum proof length; the record's items beside the work taken
        out), which the work exceeds by less than 12,000 (it is that measurement rounded, not an allowance)"""
        evm = os.path.join(P.ROOT, "smartcontracts/evm")
        n = 0
        for s in P.FIGURE_SETS:
            with open(os.path.join(evm, f"test/vectors/pqz-pool-gas/{s}.json")) as f:
                pins = json.load(f)
            with open(os.path.join(HERE, f"runs/2026-12-13-t13-pool-{s}-engine-pqz.json")) as f:
                price = {
                    (r["id"], r["stmtLen"]): r["gas"]
                    for k in json.load(f)["schedules"]
                    for r in k["pqz"]
                    if r["op"] == 12
                }
            by = {x["variant"]: (x, price[(k["id"], k["stmtLen"])]) for k in self.j["sets"][s]["keys"] if k["op"] == 12
                  for x in k["shapes"]}  # fmt: skip
            for name, cd in pins.items():
                m = re.fullmatch(r"pqz_pool_mtxPoolRagequit_k4_precompile_(mds|p2)_all_(A0C\dL0)(U\d)_calldata", name)
                if not m:
                    continue
                at = name.removesuffix("_calldata")
                hid = pins[at + "_state"] > 5_000_000  # the hidden payout's blob; a public one's flags read U0
                x, p = by[f"RAGEQUIT-{'HID' if hid else 'PUB'} {m[2]}{m[3] if hid else 'U0'} {m[1]}"]
                kind = next(r for r in x["depositorKinds"] if (r["kind"], r["path"]) == ("mldsa65", "precompile"))
                total = 15_000 + pins[at + "_calldataGas"] + pins[at + "_regular"]
                rec = P.LIMIT - kind["figure"] + p - 16 * (kind["calldata"] - cd)
                self.assertLessEqual(total, rec, f"{s} {at}: measured, the record")
                n += 1
        self.assertEqual(n, 4 + 3, "the pinned ragequits")
        for (rel, nv), at in LANDED_WORK.items():
            for mx, work in at.items():
                over = P.WORK_RAGEQUIT[(rel, nv)] - work
                self.assertTrue(0 <= over < 12_000, f"{rel} {nv} {mx}: {over:,} over the landed rows")

    def test_entry_work_holds_the_forge_pins(self):
        """R2-10: no forge pin of the other entries passes the record: per pin, its execution and calldata less 16 a byte,
        the op's price and length charge, + 3 a byte up to the maximum proof length, against the shape's E (WORK_ENTRY's
        comment); the work is the dearest pin per key rounded up to 5,000 (less than 5,000 over it), but for the one key
        no pin holds (NOTE-OUT with one leg), which takes its two legs' figure"""
        evm = os.path.join(P.ROOT, "smartcontracts/evm")
        ent = {"DepositComplete": "NOTE-IN", "Withdraw": "WITHDRAW", "WithdrawStepA": "WITHDRAW-COMMIT"}
        ent |= {"WithdrawHidden": "WITHDRAW-HIDDEN", "WithdrawStepB": "NOTE-OUT", "Link": "LINK"}
        dear, n = {}, 0
        for s in P.FIGURE_SETS:
            with open(os.path.join(evm, f"test/vectors/pqz-pool-gas/{s}.json")) as f:
                pins = json.load(f)
            with open(os.path.join(HERE, f"runs/2026-12-13-t13-pool-{s}-engine-pqz.json")) as f:
                price = {
                    (r["op"], r["id"], r["stmtLen"]): r["gas"] for k in json.load(f)["schedules"] for r in k["pqz"]
                }
            sh = {(x["variant"], x["shape"]): (x, k) for k in self.j["sets"][s]["keys"] for x in k["shapes"]}
            for at in pins:
                m = re.fullmatch(r"pqz_pool_mtxPool(\w+?)_k\d+_(precompile|offchain)_(mds|p2)_\w+?_(A\dC\dL\dU\d)", at)
                if not m or m[1] not in ent:
                    continue
                rel, fl, mx = ent[m[1]], m[4], m[3]
                if m[2] == "offchain" and P.TREE_WRITES[(rel, "basic")]:
                    continue  # an OFFCHAIN token's tree runs in Solidity: not the record's PRECOMPILE token
                vs = [v.split()[1] for v, _ in sh if v.split()[0] == rel]
                # the token's flags as the relation's variant reads them: a flag no variant of it sets is the variants'
                fl = "".join(c if i % 2 == 0 or len({v[i] for v in vs}) > 1 else vs[0][i] for i, c in enumerate(fl))
                step2 = rel == "NOTE-IN" and pins[at + "_state"] > 1_000_000  # the stored path's writes
                x, k = sh[(f"{rel} {fl} {mx}", "assoc-step-2" if step2 else "basic")]
                d = x["calldata"] - pins[at + "_calldata"]
                p, lc = 0, 0
                if m[2] == "precompile":
                    p = price[(k["op"], k["id"], k["stmtLen"])]
                    lc = 3 * ((5 + k["stmtLen"] + x["maxProofLen"] - d + 31) // 32)
                e = pins[at + "_regular"] + pins[at + "_calldataGas"] - 16 * pins[at + "_calldata"] - p - lc + 3 * d
                self.assertLessEqual(e, sum(i["gas"] for i in x["execution"]), f"{s} {at}: measured, the record")
                nv = {"U": 1 + (fl[6:8] == "U1"), 1: 1}.get(P.LEGS.get(rel), 0)
                own = e - sum(i["gas"] for i in x["execution"][1:])
                dear[(rel, nv)] = max(dear.get((rel, nv), 0), own)
                n += 1
        # the scripts' 54, the merged two-leg withdraw with the creator's memo and without (2), the public withdraw without it (8)
        self.assertEqual(n, 54 + 2 + 8, "the pins of the other entries")
        for key, work in P.WORK_ENTRY.items():
            if key == ("NOTE-OUT", 1):
                continue
            self.assertTrue(0 <= work - dear[key] < 5_000, f"{key}: {work:,} for the dearest pin {dear[key]:,}")
        self.assertEqual(P.WORK_ENTRY[("NOTE-OUT", 1)], P.WORK_ENTRY[("NOTE-OUT", 2)])

    def bounds(self, bump=0):
        """a fixture bound per item and set, distinct (never Task 12's figures)"""
        return {
            s: {k: 10_000 * (i + 1) + 101 * (s == N2048) + bump for i, k in enumerate(P.EVM_BOUNDS)}
            for s in P.FIGURE_SETS
        }

    def test_evm_bounds_are_inputs(self):
        ps = {N2304: prices(31_001, 37_003, 41_005, 43_007), N2048: prices(47_011, 53_013, 59_017, 61_019)}
        b = self.bounds()
        j = P.compute(prices=ps, bounds=b)
        seen = set()
        for s in P.FIGURE_SETS:
            for (rel, fl, mx, sh), x in shapes(j, s).items():
                items = [(e["item"], e["gas"]) for e in x["execution"]]
                want = [(f"{m} EVM side", b[s][P.EVM_SIDE[m]]) for m in P.TREE_WRITES[(rel, sh)]]
                got = [i for i in items if i[0].endswith("EVM side")]
                self.assertEqual(got, want, f"{s} {rel} {fl} {mx} {sh}: each tree write's bound, once")
                codec = [g for i, g in items if i == "codec"]
                if rel in P.CODEC:
                    two = P.LEGS[rel] == "U" and fl[6:8] == "U1"
                    self.assertEqual(codec, [b[s]["codec2" if two else "codec1"]], f"{s} {rel} {fl} {sh}")
                    seen.add("codec2" if two else "codec1")
                else:
                    self.assertEqual(codec, [], f"{s} {rel} {fl} {sh}: no codec")
                seen |= {P.EVM_SIDE[m] for m in P.TREE_WRITES[(rel, sh)]}
                if x["figure"] is not None and rel not in P.AUTH:  # a ragequit's: per depositor kind
                    e = sum(g for _, g in items)
                    self.assertEqual(x["figure"], P.figure(x["kind"], x["calldata"], e + x["lengthCharge"]))
        self.assertEqual(seen, {"append", "pathStored", "codec1", "codec2"}, "every bound the rows read")
        # one bound raised by 1,000: each figure that takes it falls by exactly 1,000 (counted once), no other moves
        for item, uses in (
            ("append", lambda rel, fl, sh: "APPEND" in P.TREE_WRITES[(rel, sh)]),
            ("pathStored", lambda rel, fl, sh: "PATH" in P.TREE_WRITES[(rel, sh)]),
            ("codec2", lambda rel, fl, sh: rel in P.CODEC and P.LEGS[rel] == "U" and fl[6:8] == "U1"),
        ):
            b2 = self.bounds()
            b2[N2304][item] += 1_000
            j2 = P.compute(prices=ps, bounds=b2)
            moved = 0
            for k, x in shapes(j, N2304).items():
                y = shapes(j2, N2304)[k]
                if x["figure"] is None:
                    self.assertIsNone(y["figure"], k)
                    continue
                d = 1_000 if uses(k[0], k[1], k[3]) else 0
                self.assertEqual(x["figure"] - y["figure"], d, f"{item} {k}")
                moved += d > 0
            self.assertGreater(moved, 0, item)
            for k, x in shapes(j, N2048).items():
                self.assertEqual(x["figure"], shapes(j2, N2048)[k]["figure"], f"{item}: another set unchanged")

    def test_missing_bound_is_unresolved(self):
        ps = {N2304: prices(31_001, 37_003, 41_005, 43_007), N2048: prices(47_011, 53_013, 59_017, 61_019)}
        b = self.bounds()
        del b[N2304]["codec2"]
        j = P.compute(prices=ps, bounds=b)
        for (rel, fl, mx, sh), x in shapes(j, N2304).items():
            if x["kind"] == "over-cap" or rel in P.AUTH:
                continue
            two = rel in P.CODEC and P.LEGS[rel] == "U" and fl[6:8] == "U1"
            if two:
                self.assertIsNone(x["figure"], (rel, fl, sh))
                self.assertIn("codec", x["status"], (rel, fl, sh))
            else:
                self.assertIsNotNone(x["figure"], (rel, fl, sh))
        # no bound file: every EVM side and codec unresolved, never a default
        j = P.compute(prices=ps, bounds={})
        for s in P.FIGURE_SETS:
            for x in shapes(j, s).values():
                for e in x["execution"]:
                    if e["item"].endswith("EVM side") or e["item"] == "codec":
                        self.assertIsNone(e["gas"])
        # the committed result file holds every bound the rows read, as integers
        with open(P.BOUNDS) as f:
            r = json.load(f)
        for s in P.FIGURE_SETS:
            for k in P.EVM_BOUNDS:
                self.assertIs(type(r["sets"][s][k]["gas"]), int, f"{s} {k}")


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


class BoundsL2(unittest.TestCase):
    """bounds.py l2 and --check (Task 26 Step 4b; fix-round question 2, controller call (a) + (i))"""

    def setUp(self):
        sys.path.insert(0, os.path.join(HERE, "pool-evm-bounds"))
        import bounds as B

        self.B = B
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.figs = os.path.join(self.tmp, "figs")
        self.out = os.path.join(self.tmp, "bounds.json")
        sets = {}
        for i, s in enumerate(B.SETS):
            os.makedirs(os.path.join(self.figs, s))
            b = {k: 1_000 * (j + 1) + 7 * i for j, k in enumerate(B.BOUNDS)}
            half = len(B.BOUNDS) // 2
            for f, ks in (("a.json", B.BOUNDS[:half]), ("b.json", B.BOUNDS[half:])):
                x = {k: {"bound": b[k], "measured": b[k], "allowance": 0, "state": 0, "worst": "w"} for k in ks}
                with open(os.path.join(self.figs, s, f), "w") as h:
                    json.dump({**x, "meterCost": 7, "set": s}, h)
            sets[s] = {k: {"gas": v} for k, v in b.items()}
        self.j = {"source": "L2", "sets": sets}

    def write(self, j):
        with open(self.out, "w") as h:
            json.dump(j, h)

    def test_check_holds_l2_figures(self):
        self.write(self.j)
        self.B.check(self.out, self.figs)  # the positive control
        self.j["sets"][self.B.SETS[1]]["codec2"]["gas"] += 1
        self.write(self.j)
        with self.assertRaises(SystemExit) as e:
            self.B.check(self.out, self.figs)
        self.assertIn("codec2", str(e.exception))
        # the harness's file (no L2 source) is not held to L2's figures
        self.write({"sets": self.j["sets"]})
        self.B.check(self.out, self.figs)

    def test_l2_figures_every_item_once(self):
        d = os.path.join(self.figs, self.B.SETS[0])
        os.remove(os.path.join(d, "b.json"))
        with self.assertRaises(SystemExit) as e:
            self.B.l2_figures(self.figs)
        self.assertIn("no L2 figure", str(e.exception))
        with open(os.path.join(d, "b.json"), "w") as h:
            json.dump({"append": {"bound": 1}}, h)
        with self.assertRaises(SystemExit) as e:
            self.B.l2_figures(self.figs)
        self.assertIn("twice", str(e.exception))

    def test_committed_bounds_are_l2s(self):
        with open(self.B.OUT) as h:
            self.assertEqual(json.load(h).get("source"), "L2", "bounds.json made by bounds.py l2")
        self.B.check()


if __name__ == "__main__":
    unittest.main()
