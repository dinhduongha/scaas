# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pq_price.py (fndsa-precompile FP-10, revision 10; the Merkle hash plan's Task 11a) and calibrate.sh's pass rule. Run:
python3 -I pqz-core/nethermind/test_pq_price.py"""

import itertools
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

LENGTHS = [0, 32, 95, 96, 231, 232, 1024, 2048, 4096, 65536]
_IDS = itertools.count(1)


def words(n):
    return (n + 31) // 32


def row(kind, cls, n, gas):
    return {"id": f"{kind}-{cls}-{n:04}", "kind": kind, "class": cls, "msgLen": n, "p99Ms": gas / 1000, "gas": gas}


def falcon_pass(base, slope=64, bump=None, kinds=("fndsa512", "fndsa1024")):
    """a synthetic pass with its own pass id: gas = base + slope * words, every class and kind; bump {(kind, cls, n):
    extra gas}"""
    rows = []
    for k in kinds:
        for cls in ("timed-valid", "timed-late"):
            for n in LENGTHS:
                rows.append(row(k, cls, n, base + slope * words(n) + (bump or {}).get((k, cls, n), 0)))
    return {"pass": f"fixture-pass{next(_IDS)}", "tEcMs": 0.02, "rows": rows}


def strip(p, key, value=None, kind=None):
    """the pass with one row's key removed (value None) or set to value; the first row, or the first of kind"""
    r = next(r for r in p["rows"] if kind in (None, r["kind"]))
    r.pop(key) if value is None else r.update({key: value})
    return p


def cli(*files):
    return subprocess.run([sys.executable, "-I", P.__file__, *files], capture_output=True, text=True)


class PqPrice(unittest.TestCase):
    def test_base_over_every_pass(self):
        # the costliest fndsa512 row is in the third pass (+1,500), the second pass's is smaller (+900)
        a = falcon_pass(40_000)
        b = falcon_pass(40_000, bump={("fndsa512", "timed-valid", 32): 900})
        c = falcon_pass(40_000, bump={("fndsa512", "timed-late", 2048): 1_500})
        t, w = P.price([a, b, c])
        self.assertEqual(w, {})
        self.assertEqual(t["fndsa512"], 41_500, "the largest gas - 64 * words over every row of every pass")
        for p in (a, b, c):
            for r in p["rows"]:
                if r["kind"] == "fndsa512":
                    self.assertGreaterEqual(t["fndsa512"] + 64 * words(r["msgLen"]), r["gas"], r["id"])
        self.assertEqual(P.price([c, b, a])[0]["fndsa512"], 41_500, "any order")
        self.assertEqual(t["fndsa1024"], 40_000)

    def test_long_row_sets_base(self):
        # the 64 KiB row of one pass has the largest gas - 64 * words: the base is its value, and without it the base
        # is another
        a = falcon_pass(40_000, bump={("fndsa1024", "timed-valid", 65536): 3_000})
        b = falcon_pass(40_000)
        t, _ = P.price([a, b])
        self.assertEqual(t["fndsa1024"], 43_000, "the long row's value")
        rows = [r for p in (a, b) for r in p["rows"] if r["kind"] == "fndsa1024"]
        long_ = next(r for r in a["rows"] if r["id"] == "fndsa1024-timed-valid-65536")
        self.assertEqual(P.base(rows, 64), 43_000)
        self.assertEqual(P.base([r for r in rows if r is not long_], 64), 40_000, "the row removed")

    def test_falcon_64_mldsa_6(self):
        # the same rows (gas = 40,000 + 64 per word) under a Falcon degree and an ML-DSA level
        ks = ("fndsa512", "mldsa44")
        t, _ = P.price([falcon_pass(40_000, kinds=ks), falcon_pass(40_000, kinds=ks)])
        self.assertEqual(t["fndsa512"], 40_000, "64 per word for a Falcon degree")
        self.assertEqual(t["mldsa44"], 40_000 + 58 * 2048, "6 per word for an ML-DSA level: the 64 KiB row")
        self.assertEqual(P.WORD, {"fndsa512": 64, "fndsa1024": 64, "mldsa44": 6, "mldsa65": 6, "mldsa87": 6})

    def test_one_pass_refused(self):
        with self.assertRaisesRegex(P.Refused, "1 pass"):
            P.price([falcon_pass(40_000)])
        P.price([falcon_pass(40_000), falcon_pass(40_000)])  # positive control

    def test_different_kinds_refused(self):
        with self.assertRaisesRegex(P.Refused, "different kinds"):
            P.price([falcon_pass(40_000), falcon_pass(40_000, kinds=("fndsa512",)), falcon_pass(40_000)])

    def test_unreadable_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, bad, out = (os.path.join(d, f) for f in ("a.json", "b.json", "bad.json", "prices.json"))
            json.dump(falcon_pass(40_000), open(a, "w"))
            json.dump(falcon_pass(40_000), open(b, "w"))
            open(bad, "w").write('{"pass": "x", "rows": [')
            for files in ((a, b, os.path.join(d, "absent.json")), (a, bad, b)):
                r = cli(*files, out)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("cannot be read", r.stdout)
                self.assertFalse(os.path.exists(out), "no price written")
            self.assertEqual(cli(a, b, out).returncode, 0, "positive control")

    def test_pass_id_refused(self):
        with tempfile.TemporaryDirectory() as d:
            a, a2, b, out = (os.path.join(d, f) for f in ("a.json", "a-copy.json", "b.json", "prices.json"))
            pa = falcon_pass(40_000)
            json.dump(pa, open(a, "w"))
            json.dump(pa, open(a2, "w"))
            json.dump(falcon_pass(40_000), open(b, "w"))
            r = cli(a, b, a2, out)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(f"the pass id {pa['pass']} twice", r.stdout)
            self.assertFalse(os.path.exists(out), "no price written")
            r = cli(a, b, out)  # two passes of distinct ids: the positive control
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for drop in ("absent", "empty"):
            p = falcon_pass(40_000)
            p.pop("pass") if drop == "absent" else p.update({"pass": ""})
            with self.assertRaisesRegex(P.Refused, "a pass without a pass id"):
                P.price([falcon_pass(40_000), p])

    def test_long_row_missing_withheld(self):
        a, b = falcon_pass(40_000), falcon_pass(40_000)
        b["rows"] = [r for r in b["rows"] if (r["kind"], r["class"], r["msgLen"]) != ("fndsa1024", "timed-late", 65536)]
        t, w = P.price([a, b])
        self.assertEqual(t, {"fndsa512": 40_000}, "the other kind priced")
        self.assertIn(f"no 65,536 B row in {b['pass']} timed-late", w["fndsa1024"][0])
        with tempfile.TemporaryDirectory() as d:
            fa, fb, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
            json.dump(a, open(fa, "w"))
            json.dump(b, open(fb, "w"))
            r = cli(fa, fb, out)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(json.load(open(out)), {"fndsa512": 40_000}, "the table holds the priced kinds only")
            self.assertIn("WITHHELD fndsa1024", r.stdout)
            self.assertIn(f"{a['pass']} fndsa1024-timed-late-65536", r.stdout, "the withheld kind's rows")

    def test_non_finite_withheld(self):
        for bad in (math.inf, math.nan):
            a, b = falcon_pass(40_000), falcon_pass(40_000)
            next(r for r in b["rows"] if r["kind"] == "fndsa512")["gas"] = bad
            t, w = P.price([a, b])
            self.assertEqual(t, {"fndsa1024": 40_000}, f"{bad}: the other kind priced")
            self.assertIn("not finite", w["fndsa512"][0])

    def test_add_schedule_refuses_withheld_kind(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, tab, src, cal, out = (
                os.path.join(d, f) for f in ("a.json", "b.json", "t.json", "g.json", "c.json", "o.json")
            )
            pb = falcon_pass(39_000)
            pb["rows"] = [r for r in pb["rows"] if (r["kind"], r["msgLen"]) != ("fndsa1024", 65536)]
            json.dump(falcon_pass(40_000, bump={("fndsa512", "timed-valid", 0): 7_000}), open(a, "w"))
            json.dump(pb, open(b, "w"))
            r = cli(a, b, tab)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(json.load(open(tab)), {"fndsa512": 47_000})
            row_ = {"op": 1, "id": "0x" + "11" * 32, "stmtLen": 83072, "gas": 5}
            sched = {"timestamp": "0x0", "pqz": [row_], "selftestGas": 4, "mldsa44Gas": 59_000, "mldsa65Gas": 100_000}
            json.dump({"params": {}, "engine": {"Pqz": {"schedules": [sched]}}, "accounts": {}}, open(src, "w"))
            json.dump({"schedules": [sched]}, open(cal, "w"))
            add = [sys.executable, "-I", os.path.join(HERE, "chain", "add-schedule.py"), src, cal]
            ts = lambda: str(int(time.time()) + 900)
            r = subprocess.run(add + [ts(), out, "--ops", "1", "--fndsa1024", tab], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "a withheld kind")
            self.assertIn("fndsa1024 absent, the price table lacks it", r.stderr)
            self.assertFalse(os.path.exists(out), "nothing written")
            r = subprocess.run(add + [ts(), out, "--ops", "1", "--fndsa512", tab], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            s1 = json.load(open(out))["engine"]["Pqz"]["schedules"][1]
            self.assertEqual(s1["fndsa512Gas"], 47_000, "the table's figure")
            self.assertNotIn("fndsa1024Gas", s1)

    def test_malformed_pass_cannot_be_read(self):
        # a parseable file of the wrong shape: the whole input refused as unreadable, by name, no traceback
        good = falcon_pass(40_000)
        other = falcon_pass(40_000, kinds=("fndsa512", "fndsa1024", "falcon2048"))
        for name, bad in (
            ("a list", []),
            ("no rows", {"pass": "fixture-norows"}),
            ("rows not a list", {"pass": "fixture-rowsdict", "rows": {}}),
            ("a row not an object", {"pass": "fixture-rowstr", "rows": ["x"]}),
            ("a kind outside WORD", other),
            ("a kind that is a list", strip(falcon_pass(40_000), "kind", ["fndsa512"])),
            ("a row without class", strip(falcon_pass(40_000), "class")),
            ("a msgLen not a number", strip(falcon_pass(40_000), "msgLen", "96")),
            ("a msgLen NaN", strip(falcon_pass(40_000), "msgLen", float("nan"))),
            ("a msgLen Infinity", strip(falcon_pass(40_000), "msgLen", float("inf"))),
        ):
            with tempfile.TemporaryDirectory() as d:
                a, b, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
                json.dump(good, open(a, "w"))
                json.dump(bad, open(b, "w"))
                r = cli(a, b, out)
                self.assertEqual(r.returncode, 1, f"{name}: {r.stdout}{r.stderr}")
                self.assertIn("cannot be read", r.stdout, name)
                self.assertNotIn("Traceback", r.stderr, name)
                self.assertFalse(os.path.exists(out), name)

    def test_msglen_number_priced(self):
        # a negative or float msgLen is a number: priced as before, no check of its own (R2-2, minimal checks)
        for v, want in ((-32, 40_064), (96.0, 40_000)):
            with tempfile.TemporaryDirectory() as d:
                a, b, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
                json.dump(strip(falcon_pass(40_000), "msgLen", v), open(a, "w"))
                json.dump(falcon_pass(40_000), open(b, "w"))
                r = cli(a, b, out)
                self.assertEqual(r.returncode, 0, f"msgLen {v!r}: " + r.stdout + r.stderr)
                self.assertEqual(json.load(open(out))["fndsa512"], want, f"msgLen {v!r}")

    def test_fractional_msglen_words(self):
        # FP-10's words = ceil(msgLen / 32) for any finite msgLen: 32.5 B is two words, on the row that sets the base
        a, b = falcon_pass(40_000), falcon_pass(40_000)
        next(r for r in a["rows"] if r["kind"] == "fndsa512").update({"msgLen": 32.5, "gas": 50_000})
        self.assertEqual(P.price([a, b])[0]["fndsa512"], 50_000 - 64 * 2)
        self.assertIs(type(P.words(96.0)), int, "an integer word count, so the base stays exact")
        # a float gas beside a huge finite msgLen: integer arithmetic, no overflow; the ordinary row sets the base
        a, b = falcon_pass(40_000), falcon_pass(40_000)
        next(r for r in a["rows"] if r["kind"] == "fndsa512").update({"msgLen": 1e308, "gas": 1.0})
        self.assertEqual(P.price([a, b])[0]["fndsa512"], 40_000)

    def test_non_number_gas_withheld(self):
        # a gas that is no finite number (null, a string, missing, an integer too large for a float): that kind withheld
        for bad in (None, "41000", 10**400, "absent"):
            a, b = falcon_pass(40_000), falcon_pass(40_000)
            r0 = next(r for r in b["rows"] if r["kind"] == "fndsa1024")
            r0.pop("gas") if bad == "absent" else r0.update({"gas": bad})
            t, w = P.price([a, b])
            self.assertEqual(t, {"fndsa512": 40_000}, f"{bad!r}: the other kind priced")
            self.assertIn("not finite", w["fndsa1024"][0], repr(bad))
        # through the CLI: a gas of 401 digits, a row without gas, a row without id (its kind withheld): no traceback
        big = falcon_pass(40_000)
        next(r for r in big["rows"] if r["kind"] == "fndsa1024")["gas"] = 7  # a marker, written as 401 digits
        noid = falcon_pass(40_000)
        r1, r2 = [r for r in noid["rows"] if r["kind"] == "fndsa1024"][:2]
        r1.pop("id"), r2.pop("gas")
        for name, text in (
            ("401 digits", json.dumps(big).replace('"gas": 7}', '"gas": 1' + "0" * 400 + "}")),
            ("no gas", json.dumps(strip(falcon_pass(40_000), "gas", kind="fndsa1024"))),
            ("no id", json.dumps(noid)),
        ):
            with tempfile.TemporaryDirectory() as d:
                fa, fb, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
                json.dump(a, open(fa, "w"))
                open(fb, "w").write(text)
                r = cli(fa, fb, out)
                self.assertEqual(r.returncode, 0, f"{name}: {r.stdout}{r.stderr}")
                self.assertNotIn("Traceback", r.stderr, name)
                self.assertEqual(json.load(open(out)), {"fndsa512": 40_000}, name)
                self.assertIn("WITHHELD fndsa1024", r.stdout, name)

    def test_refusal_leaves_last_file(self):
        # the output path forgotten: the second pass file is the last argument; the refusal writes and removes nothing
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "pass1-pq.json"), os.path.join(d, "pass2-pq.json")
            json.dump(falcon_pass(40_000), open(a, "w"))
            json.dump(falcon_pass(40_000), open(b, "w"))
            before = open(b, "rb").read()
            r = cli(a, b)  # one pass: the whole input refused
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual(
                open(b, "rb").read() if os.path.exists(b) else None, before, "the pass file left as it was"
            )

    def test_existing_output_refused(self):
        # the output path forgotten with three passes: the last pass file would be the output; an existing path is
        # refused and left as it was (the table goes to a new path, Task 13)
        with tempfile.TemporaryDirectory() as d:
            a, b, c = (os.path.join(d, f"pass{i}-pq.json") for i in (1, 2, 3))
            for f in (a, b, c):
                json.dump(falcon_pass(40_000), open(f, "w"))
            before = open(c, "rb").read()
            r = cli(a, b, c)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("exists", r.stdout)
            self.assertEqual(open(c, "rb").read(), before, "the pass file left as it was")
            # a dangling symlink (os.path.exists is false): the exclusive create refuses it by the same name
            link = os.path.join(d, "link.json")
            os.symlink(os.path.join(d, "nowhere.json"), link)
            r = cli(a, b, link)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("exists", r.stdout)
            self.assertNotIn("Traceback", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "nowhere.json")), "nothing written through the link")
            # an existing directory spelled with a trailing slash, and a new name ending in /: refused by one wording
            os.mkdir(os.path.join(d, "outdir"))
            for name in ("outdir", "newdir"):
                r = cli(a, b, os.path.join(d, name) + os.sep)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("a directory or a path ending in /; give a new file name", r.stdout, name)
                self.assertNotIn("Traceback", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "newdir")), "nothing made at the new name")
            out = os.path.join(d, "prices.json")
            self.assertEqual(cli(a, b, out).returncode, 0, "positive control: a new path")

    def test_all_withheld_no_kind_priced(self):
        a, b = falcon_pass(40_000), falcon_pass(40_000)
        b["rows"] = [r for r in b["rows"] if r["msgLen"] != 65536]
        with tempfile.TemporaryDirectory() as d:
            fa, fb, out = (os.path.join(d, f) for f in ("a.json", "b.json", "prices.json"))
            json.dump(a, open(fa, "w"))
            json.dump(b, open(fb, "w"))
            r = cli(fa, fb, out)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(json.load(open(out)), {})
            self.assertIn("no kind priced", r.stdout)

    def test_one_price_per_kind_all_sets(self):
        t, _ = P.price([falcon_pass(40_000), falcon_pass(41_000)])
        self.assertEqual(t, {"fndsa512": 41_000, "fndsa1024": 41_000}, "one figure per kind, no set dimension")
        self.assertTrue(all(type(v) is int for v in t.values()))
        ml = ("mldsa44", "mldsa65", "mldsa87")
        t, _ = P.price([falcon_pass(40_000, kinds=P.FALCON + ml), falcon_pass(40_000, kinds=P.FALCON + ml)])
        self.assertEqual(sorted(t), sorted(P.FALCON + ml), "an ML-DSA pass: a figure per level too")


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
        # a pass stopped after its -pq.json, before its log: a retry of that pass is refused, the file kept
        label = self.run_sh("lbl", "--print-label", env={"PASS": "2"}).stdout.strip()
        pq = os.path.join(self.d, "runs", f"{label}-pq.json")
        open(pq, "w").write("interrupted\n")
        r = self.run_sh("lbl", env={"PASS": "2"})
        self.assertNotEqual(r.returncode, 0, "only the -pq.json of the pass exists")
        self.assertEqual(open(pq).read(), "interrupted\n", "the pass output left as it was")
        r = self.run_sh("lbl", env={"PASS": "x1"})
        self.assertNotEqual(r.returncode, 0, "a pass id is a number")
        self.assertNotEqual(self.run_sh("lbl").returncode, 0, "a pass id is required")


if __name__ == "__main__":
    unittest.main()
