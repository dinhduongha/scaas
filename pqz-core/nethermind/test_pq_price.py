# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pq_price.py (fndsa-precompile FP-10, FP-13 (h); the Merkle hash plan's Task 11a) and calibrate.sh's pass rule. Run:
python3 -I pqz-core/nethermind/test_pq_price.py"""

import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pq_price as P  # noqa: E402

LENGTHS = [0, 32, 95, 96, 231, 232, 1024, 2048, 4096]


def words(n):
    return (n + 31) // 32


def row(kind, cls, n, gas):
    return {"id": f"{kind}-{cls}-{n}", "kind": kind, "class": cls, "msgLen": n, "p99Ms": gas / 1000, "gas": gas}


def falcon_pass(base, slope=6, bump=None, kinds=("fndsa512", "fndsa1024")):
    """a synthetic pass: gas = base + slope * words, every class and kind; bump {(kind, cls, n): extra gas}"""
    rows = []
    for k in kinds:
        for cls in ("timed-valid", "timed-late"):
            for n in LENGTHS:
                rows.append(row(k, cls, n, base + slope * words(n) + (bump or {}).get((k, cls, n), 0)))
    return {"pass": "fixture", "tEcMs": 0.02, "rows": rows}


class PqPrice(unittest.TestCase):
    def test_base_covers_every_row_of_both_passes(self):
        # the costliest row differs per pass: pass a at fndsa512 valid 32 B (+900), pass b at fndsa512 late 2,048 B (+1,500)
        a = falcon_pass(40_000, bump={("fndsa512", "timed-valid", 32): 900})
        b = falcon_pass(40_000, bump={("fndsa512", "timed-late", 2048): 1_500})
        t = P.price([a, b])
        self.assertEqual(t["fndsa512"], 41_500, "the smallest base over both passes")
        for p in (a, b):
            for r in p["rows"]:
                if r["kind"] == "fndsa512":
                    self.assertGreaterEqual(t["fndsa512"] + 6 * words(r["msgLen"]), r["gas"], r["id"])
        self.assertEqual(P.price([b, a])["fndsa512"], 41_500, "either order")
        self.assertEqual(t["fndsa1024"], 40_000)

    def test_slope_over_6_refused(self):
        # passes the base calculation (the base covers every row) and fails the slope: 7 per word on the rows >= 1 KiB
        bump = {("fndsa512", "timed-valid", n): words(n) for n in (1024, 2048, 4096)}
        a = falcon_pass(40_000, bump=bump)
        base = max(r["gas"] - 6 * words(r["msgLen"]) for r in a["rows"] if r["kind"] == "fndsa512")
        self.assertGreater(base, 0)
        with self.assertRaisesRegex(P.Refused, r"slope 7\.0+ > 6 per word.*fndsa512 timed-valid"):
            P.price([a, falcon_pass(40_000)])
        P.price([falcon_pass(40_000), falcon_pass(40_000)])  # positive control

    def test_repeated_lengths_refused(self):
        a = falcon_pass(40_000)
        for r in a["rows"]:
            if r["msgLen"] >= 1024:
                r["msgLen"] = 2048
        with self.assertRaisesRegex(P.Refused, "two distinct word counts"):
            P.price([a, falcon_pass(40_000)])

    def test_non_finite_refused(self):
        a = falcon_pass(40_000)
        a["rows"][0]["gas"] = math.inf
        with self.assertRaisesRegex(P.Refused, "not finite"):
            P.price([a, falcon_pass(40_000)])
        b = falcon_pass(40_000)
        b["rows"][-1]["gas"] = math.nan
        with self.assertRaisesRegex(P.Refused, "not finite"):
            P.price([falcon_pass(40_000), b])

    def test_missing_class_refused(self):
        a = falcon_pass(40_000)
        a["rows"] = [r for r in a["rows"] if not (r["kind"] == "fndsa1024" and r["class"] == "timed-late")]
        with self.assertRaisesRegex(P.Refused, "fndsa1024 timed-late: no rows"):
            P.price([a, falcon_pass(40_000)])
        with self.assertRaisesRegex(P.Refused, "two passes"):
            P.price([falcon_pass(40_000)])

    def test_one_price_per_kind_all_sets(self):
        t = P.price([falcon_pass(40_000), falcon_pass(41_000)])
        self.assertEqual(t, {"fndsa512": 41_000, "fndsa1024": 41_000}, "one figure per kind, no set dimension")
        self.assertTrue(all(type(v) is int for v in t.values()))
        ml = ("mldsa44", "mldsa65", "mldsa87")
        t = P.price([falcon_pass(40_000, kinds=P.FALCON + ml), falcon_pass(40_000, kinds=P.FALCON + ml)])
        self.assertEqual(sorted(t), sorted(P.FALCON + ml), "an ML-DSA pass: a price per level too")
        with self.assertRaisesRegex(P.Refused, "fndsa1024"):
            P.price([falcon_pass(40_000, kinds=("fndsa512",)), falcon_pass(40_000, kinds=("fndsa512",))])

    def test_cli_writes_nothing_on_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
            bad = falcon_pass(40_000, bump={("fndsa512", "timed-valid", n): 2 * words(n) for n in (1024, 2048, 4096)})
            json.dump(bad, open(a, "w"))
            json.dump(falcon_pass(40_000), open(b, "w"))
            r = subprocess.run([sys.executable, "-I", P.__file__, a, b, out], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("shortfall", r.stdout + r.stderr)
            self.assertFalse(os.path.exists(out), "no price written")

    def test_price_table_read_by_add_schedule(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, tab, src, cal, out = (
                os.path.join(d, f) for f in ("a.json", "b.json", "t.json", "g.json", "c.json", "o.json")
            )
            json.dump(falcon_pass(40_000, bump={("fndsa1024", "timed-valid", 0): 7_000}), open(a, "w"))
            json.dump(falcon_pass(39_000), open(b, "w"))
            r = subprocess.run([sys.executable, "-I", P.__file__, a, b, tab], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(json.load(open(tab)), {"fndsa512": 40_000, "fndsa1024": 47_000})
            row_ = {"op": 1, "id": "0x" + "11" * 32, "stmtLen": 83072, "gas": 5}
            sched = {"timestamp": "0x0", "pqz": [row_], "selftestGas": 4, "mldsa44Gas": 59_000, "mldsa65Gas": 100_000}
            json.dump({"params": {}, "engine": {"Pqz": {"schedules": [sched]}}, "accounts": {}}, open(src, "w"))
            json.dump({"schedules": [sched]}, open(cal, "w"))
            ts = str(int(time.time()) + 900)
            r = subprocess.run(
                [sys.executable, "-I", os.path.join(HERE, "chain", "add-schedule.py"), src, cal, ts, out, "--ops", "1"]
                + ["--fndsa512", tab, "--fndsa1024", tab],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            s1 = json.load(open(out))["engine"]["Pqz"]["schedules"][1]
            self.assertEqual((s1["fndsa512Gas"], s1["fndsa1024Gas"]), (40_000, 47_000), "the table's two figures")


class CalibratePass(unittest.TestCase):
    """calibrate.sh with the image's run replaced by a fixture docker on PATH (no clock, no image): a pass writes only its
    run directory, a pass id in its outputs' names, never overwritten on the same day"""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "chain"))
        os.makedirs(os.path.join(self.d, "fake"))
        shutil.copy(os.path.join(HERE, "calibrate.sh"), self.d)
        self.engine = os.path.join(self.d, "chain", "engine-pqz.json")
        two = {"schedules": [{"timestamp": "0x0", "pqz": []}, {"timestamp": "0x10", "pqz": []}]}
        with open(self.engine, "w") as f:
            json.dump(two, f, indent=1)
        # the fixture docker: `run ... -v <runs>:/out ... --label L ...` writes L.txt and L-engine-pqz.json (a one-schedule
        # pass output, as Calibrate writes) and L-pq.json; `image inspect` prints an id
        docker = os.path.join(self.d, "fake", "docker")
        with open(docker, "w") as f:
            f.write(
                "#!/bin/sh\n"
                'if [ "$1" = image ]; then echo sha256:fixture; exit 0; fi\n'
                'R=""; L=""; prev=""\n'
                'for a in "$@"; do case "$prev" in -v) R=${a%%:/out};; --label) L=$a;; esac; prev=$a; done\n'
                'echo fixture > "$R/$L.txt"\n'
                'echo \'{"schedules": [{"timestamp": "0x0", "pqz": []}]}\' > "$R/$L-engine-pqz.json"\n'
                'echo \'{"rows": []}\' > "$R/$L-pq.json"\n'
            )
        os.chmod(docker, os.stat(docker).st_mode | stat.S_IEXEC)

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_sh(self, *args, env=None):
        e = {**os.environ, "PATH": os.path.join(self.d, "fake") + os.pathsep + os.environ["PATH"], **(env or {})}
        return subprocess.run(
            ["sh", os.path.join(self.d, "calibrate.sh"), *args], capture_output=True, text=True, env=e
        )

    def test_calibrate_pass_leaves_engine_pqz(self):
        before = open(self.engine, "rb").read()
        for args, env in ((("lbl",), {"PASS": "1"}), (("lbl", "--ops", "7"), {"PASS": "2"}), (("lbl",), {"PASS": "3"})):
            r = self.run_sh(*args, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(open(self.engine, "rb").read(), before, "a pass writes only its run directory")
        names = sorted(os.listdir(os.path.join(self.d, "runs")))
        self.assertTrue(any(n.endswith("-calib-lbl-pass1-engine-pqz.json") for n in names), names)
        self.assertTrue(any(n.endswith("-calib-lbl-pass3-pq.json") for n in names), names)

    def test_pass_never_overwritten(self):
        self.assertEqual(self.run_sh("lbl", env={"PASS": "1"}).returncode, 0)
        r = self.run_sh("lbl", env={"PASS": "1"})
        self.assertNotEqual(r.returncode, 0, "the same pass on the same day")
        self.assertIn("exists", r.stdout + r.stderr)
        r = self.run_sh("lbl", env={"PASS": "x1"})
        self.assertNotEqual(r.returncode, 0, "a pass id is a number")
        self.assertNotEqual(self.run_sh("lbl").returncode, 0, "a pass id is required")


if __name__ == "__main__":
    unittest.main()
