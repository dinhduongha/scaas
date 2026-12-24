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
STAT = {"n": 3, "p50_ms": 2.0, "p99_ms": 4.0, "heap_peak_mib": 9.0, "heap_added_mib": 1.0}
FLAGS = "Flags { a: false, c: true, l: false, u: false }"
OPS = [
    {"op": "op 1 pqzl Transfer", "target": "native", "prove": STAT, "case": 62, "proof_bytes": 7, "stmt_bytes": 5},
    {"op": "", "target": "native", "verify": {**STAT, "heap_peak_mib": 3.0}, "code": 1},
    {"op": f"op 8 NoteIn {FLAGS} Mds", "target": "native", "prove": STAT, "case": 2},
]
WASM = [{"op": "op 1 pqzl Transfer", "target": "wasm32", "prove": {**STAT, "memory_mib": 84.0}, "verify": STAT}]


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
        self.assertEqual((r["verify_p50_ms"], r["verify_p99_ms"], r["verify_n"], r["prove_mib"]), (3.9, 4.5, 20, 78.5))

    def test_names_say_what_an_operation_does(self):
        for raw, name in (
            ("R_TXM2_0", "multi-recipient transfer, 2 recipients, without auditor [op 7]"),
            ("TransferMulti1", "multi-recipient transfer, 1 recipient, with auditor [op 7]"),
            ("R_TAX101", "taxed payment from an opening token, with auditor [op 16]"),
            ("Tax010", "taxed payment with a fee leg, without auditor [op 16]"),
            ("DiscloseSender", "disclosure by the sender [op 4]"),
        ):
            self.assertEqual(bench.token_op(raw), name)
        # every relation run.sh names has a name of its own
        rels = (bench.ROOT / "scripts/bench/run.sh").read_text().split("RELS=(")[1].split(")")[0].split()
        self.assertEqual(len({bench.token_op(r) for r in rels} - set(rels)), len(rels))

    def test_ligero(self):
        (r,) = bench.ligero_rows(bench.json_lines(self.write("a", LIGERO)))
        self.assertEqual((r["proof_bytes"], r["prove_p50_ms"], r["verify_p99_ms"], r["prove_mib"]), (8, 2.0, 3.0, 65.1))

    def test_a_nameless_line_is_the_verify_of_the_one_before(self):
        a, b = bench.meter_rows(OPS)
        self.assertEqual(a["op"], "PQZ confidential transfer, with auditor [op 1], PQZL")
        self.assertEqual((a["prove_mib"], a["verify_mib"], a["verify_p99_ms"], a["proof_bytes"]), (9.0, 3.0, 4.0, 7))
        self.assertEqual(b["op"], "PQZ pool: hidden deposit, completion, creator token, MDS [op 8]")
        self.assertNotIn("verify_p50_ms", b)

    def test_operations_join_targets_gas_and_the_precompile(self):
        kinds = {"pqz-ops": bench.meter_rows(OPS), "pqz-wasm": bench.meter_rows(WASM)}
        price = bench.load_json("pqz-core/nethermind/chain/engine-pqz.json")["schedules"][-1]["pqz"][0]
        head = bytes([price["op"]]) + price["stmtLen"].to_bytes(4) + bytes(32) + bytes.fromhex(price["id"][2:])
        (self.out / "cases").mkdir()
        (self.out / "cases" / "case62.bin").write_bytes(head)
        a, b = bench.joined(self.out, kinds, bench.DEFAULT_SET)
        self.assertEqual((a["native"]["prove_mib"], a["wasm32"]["prove_mib"]), (9.0, 84.0))
        self.assertEqual(a["precompile_gas"], price["gas"])
        self.assertEqual(a["gas_total"], a["gas_regular"] + a["gas_state"])
        # the pool's row is of a creator token, never of one without that option
        self.assertRegex(b["gas_row"], r"mtxPoolDepositComplete_k4_precompile_mds_\w+_A0C1L0U0$")
        # the token table is the default set's: another set has no figure rather than a wrong one
        self.assertNotIn("gas_total", bench.joined(self.out, kinds, "n2560-kmax16384")[0])
        self.assertIn("| PQZ confidential", bench.markdown([a], bench.JOINED)[2])

    def test_every_gas_row_exists(self):
        for table, key in bench.CALLS.values():
            rows = bench.load_json(f"{bench.SDK_GAS}/{table}.json")
            self.assertTrue({key, key + "_regular", key + "_state"} <= rows.keys(), key)
        pool = bench.load_json(f"{bench.POOL_GAS}/{bench.DEFAULT_SET}.json")
        for _, _, call in bench.POOL_OPS.values():
            self.assertTrue(call is None or any(k.startswith(f"pqz_pool_{call}_k4_precompile_") for k in pool), call)

    def test_ffi_arena_wallet_zether(self):
        v = {"n": 20, "p50_ms": 11.0, "p99_ms": 12.0}
        arena = {"arena": "verify-only", "peak_bytes": 1 << 20, "x1.5_mib": 2, "ARENA_SMALL_mib": 24}
        (r,) = bench.ffi_rows([{"sys": "PQZL", "form": "Burn", "proof_bytes": 5, "c_abi": v}, arena])
        self.assertEqual(
            (r["op"], r["verify_p99_ms"], r.get("prove_p50_ms")), ("burn (unshield) [op 2], PQZL", 12.0, None)
        )
        self.assertEqual(bench.arena_rows([arena]), [{"op": "verify-only", "used_mib": 1.0, "reserved_mib": 24}])
        item = {"item": "scrypt_n17_open_vault", "n": 3, "p50_ms": 7.0, "heap_added_mib": 128.0}
        sign = {"op": "signature P-256", "target": "native", "prove": STAT, "verify": STAT, "sig_bytes": 64}
        (r, s) = bench.wallet_rows([{"set": "x"}, item, sign])
        self.assertEqual((r["op"][:9], r["prove_p50_ms"], r["prove_mib"]), ("open a se", 7.0, 128.0))
        self.assertEqual((s["proof_bytes"], s["verify_mib"]), (64, 1.0))
        (s,) = bench.joined(self.out, {"wallet": bench.wallet_rows([{**sign, "kind": 0x0101}])}, "s")
        self.assertEqual((s["gas_row"], s["gas_fits"]), ("verify_0x0101", "yes"))
        native = {"target": "native", "circuitId": 18, "proofs": 3, "p50Ms": 5.0, "proveVmHwmKiB": 2048}
        native |= {"verifyP50Ms": 1.0, "verifyP99Ms": 2.0, "verifyVmHwmKiB": 1024}
        wasm = {"target": "wasm32", "circuitId": 18, "proofs": 3, "p50Ms": 9.0, "wasmMemBytes": 1048576}
        wasm["bytes"] = {"proof": "00" * 10, "public": "00" * 4}
        a, b = bench.zether_rows([native, wasm])
        self.assertEqual((a["prove_mib"], a["verify_mib"], a["verify_p99_ms"], b["prove_mib"]), (2.0, 1.0, 2.0, 1.0))
        self.assertEqual((b["proof_bytes"], b["stmt_bytes"]), (10, 4))
        (self.out / "zether-pool").mkdir()
        (self.out / "zether-pool" / "wasm32.jsonl").write_text(json.dumps(wasm))
        (self.out / "raw").mkdir(exist_ok=True)
        repeated = [native, {k: v for k, v in wasm.items() if k != "bytes"}]
        (self.out / "raw" / "z.out").write_text("\n".join(map(json.dumps, repeated)))
        rows = bench.rows_of(self.out, "zether-pool", {"all": {"raw": "raw/z.out"}})
        self.assertEqual([r["proof_bytes"] for r in rows], [10, 10])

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
        bench.skip(self.out, "pqzl", "all", "an earlier run had no cargo")
        rc, text, summary = self.run_steps(f"print({PQZL!r})")
        self.assertEqual(summary["skipped"], [])
        self.assertEqual((rc, summary["failed"], summary["kinds"]["pqzl"][0]["proof_bytes"]), (0, [], 28084))
        self.assertIn("28,084", text)
        md = (self.out / "summary.md").read_text()
        self.assertIn("| registration (key proof) [op 3] | native | 28,084 |", md)
        self.assertIn("- commit: c", md)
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
