# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""python3 scripts/bench/test_bench.py: bench.py's parsers on a sample of each bench's output, its step and its report."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench

PQZL = """[capped] slot acquired
{"init_ms": 118.2, "verify": "fast"}
{"timing": "R_REG prove", "n": 3, "mean_ms": 267.7, "p50_ms": 277.1, "p99_ms": 258.4, "max_ms": 277.1}
{"rel": "R_REG", "proof_bytes_last": 28080, "proof_bytes_max": 28084, "proofs_fnv": "9587d32d"}
{"timing": "R_REG verify valid", "n": 20, "mean_ms": 4.0, "p50_ms": 3.9, "p99_ms": 4.5, "max_ms": 5.1}
{"timing": "R_REG verify adversarial", "n": 25, "mean_ms": 1.7, "p50_ms": 0.3, "p99_ms": 4.7, "max_ms": 5.1}
{"fails": 0}
"""
STATS = '{"n": 3, "mean_ms": 1.0, "p50_ms": 2.0, "p99_ms": 3.0, "max_ms": 4.0}'
LIGERO = f"""{{"rel": "R_TX", "proof_bytes": 7, "proof_bytes_min": 6, "proof_bytes_max": 8}}
{{"rel": "R_TX", "timing": "prove", "stats": {STATS}, "peak_heap_mb": 65.1}}
{{"rel": "R_TX", "timing": "verify_honest", "stats": {STATS}, "peak_heap_mb": 1.0}}
{{"rel": "R_TX", "timing": "verify_adversarial", "stats": {STATS}}}
"""
PROVE = """# prove-cost native set n2304-kmax4096; cases 2..=2 of 94; timed; n 3 per case
| case | name | stmt B | proof B | verifies | p50 ms | p99 ms | peak MiB |
|---|---|---|---|---|---|---|---|
| 2 | op 8 NoteIn Mds | 37424 | 202952 | yes | 585.2 | 676.3 | 44.4 |
"""
GAP = """# pool-gap set n2304-kmax4096: 1 dearest rows; op 15 at start 9 ms; n 20 per row after 3 warm
| 8 | <dir>/case2.bin | 37424 | 202952 | 0.01 / 0.02 | 12.50 / 13.75 |
"""
WASM = """# prove-cost wasm32; cases 0..=93 of 94; timed, n 3 per case
| 62 | op 1 pqzl Transfer | 46669 | yes | 3390.4 | 15456.2 | 11.8 | 84.4 |
"""


class Bench(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.out = Path(self.dir.name)

    def write(self, name, text):
        p = self.out / name
        p.write_text(text)
        return p

    def test_relations(self):
        (r,) = bench.relation_rows(bench.json_lines(self.write("a", PQZL)), "native", 78.5)
        self.assertEqual((r["proof_bytes"], r["prove_p50_ms"], r["prove_n"]), (28084, 277.1, 3))
        self.assertEqual((r["verify_p50_ms"], r["verify_p99_ms"], r["verify_n"], r["peak_mib"]), (3.9, 4.5, 20, 78.5))

    def test_ligero(self):
        (r,) = bench.ligero_rows(bench.json_lines(self.write("a", LIGERO)))
        self.assertEqual((r["proof_bytes"], r["prove_p50_ms"], r["verify_p99_ms"], r["peak_mib"]), (8, 2.0, 3.0, 65.1))

    def test_pool_joins_the_verify_by_case(self):
        prove, gap = bench.table_rows(self.write("a", PROVE)), bench.table_rows(self.write("b", GAP))
        (r,) = bench.pool_rows(prove, gap, bench.header_n(self.out / "a"), bench.header_n(self.out / "b"))
        self.assertEqual((r["prove_p50_ms"], r["prove_n"], r["proof_bytes"], r["peak_mib"]), (585.2, 3, 202952, 44.4))
        self.assertEqual((r["verify_p50_ms"], r["verify_p99_ms"], r["verify_n"]), (12.5, 13.75, 20))

    def test_wasm(self):
        (r,) = bench.wasm_rows(self.write("a", WASM))
        self.assertEqual((r["proof_bytes"], r["prove_p50_ms"], r["prove_n"], r["peak_mib"]), (46669, 3390.4, 3, 84.4))

    def test_ffi_wallet_zether(self):
        v = {"n": 20, "p50_ms": 11.0, "p99_ms": 12.0}
        (r,) = bench.ffi_rows([{"sys": "PQZL", "form": "Burn", "proof_bytes": 5, "c_abi": v}, {"arena": "x"}], 9.0)
        self.assertEqual((r["op"], r["verify_p99_ms"], r.get("prove_p50_ms")), ("PQZL Burn", 12.0, None))
        (r,) = bench.wallet_rows([{"set": "x"}, {"item": "scrypt", "n": 3, "p50_ms": 7.0, "heap_peak_mib": 128.0}])
        self.assertEqual((r["op"], r["prove_p50_ms"], r["peak_mib"]), ("scrypt", 7.0, 128.0))
        native = {"target": "native", "circuitId": 18, "proofs": 3, "p50Ms": 5.0, "proveVmHwmKiB": 2048}
        wasm = {"target": "wasm32", "circuitId": 18, "proofs": 3, "p50Ms": 9.0, "wasmMemBytes": 1048576}
        wasm["bytes"] = {"proof": "00" * 10}
        self.assertEqual([r["peak_mib"] for r in bench.zether_rows([native, wasm])], [2.0, 1.0])
        self.assertEqual(bench.zether_rows([wasm])[0]["proof_bytes"], 10)

    def run_steps(self, *commands):
        meta = {"commit": "c", "dirty": False, "set": "s", "mode": "quick", "cpu": "x", "cores": 1, "ram_gib": 1.0}
        self.write("meta.json", json.dumps({**meta, "os": "o", "date": "d", "load1": 0.0}))
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            for i, code in enumerate(commands):
                bench.step(self.out, "1/1", "pqzl", f"op{i}", ".", sys.executable, "-c", code)
            rc = bench.report(self.out)
        return rc, text.getvalue(), json.loads((self.out / "summary.json").read_text())

    def test_step_and_report(self):
        rc, text, summary = self.run_steps(f"print({PQZL!r})")
        self.assertEqual((rc, summary["failed"], summary["kinds"]["pqzl"][0]["proof_bytes"]), (0, [], 28084))
        self.assertIn("28,084", text)
        # the same step again is not run again
        rc, text, _ = self.run_steps("raise SystemExit(1)")
        self.assertEqual(rc, 0)
        self.assertIn("from the earlier run", text)

    def test_a_failed_step_fails_the_report_and_keeps_the_rest(self):
        rc, text, summary = self.run_steps("raise SystemExit(4)", f"print({PQZL!r})")
        self.assertEqual((rc, len(summary["failed"]), len(summary["kinds"]["pqzl"])), (1, 1, 1))
        self.assertIn("FAIL rc 4", text)


if __name__ == "__main__":
    unittest.main()
