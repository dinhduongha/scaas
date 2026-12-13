#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tests of the pool hash generator gen_pool_hash.py (PQP-0010, PQP-0119 row 1; pqz-pool L0 Task 1). UNAUDITED.
python3 -I pqz-core/params/sets/test_gen_pool_hash.py"""

import functools
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
GEN = os.path.join(HERE, "gen_pool_hash.py")
_spec = importlib.util.spec_from_file_location("gen_pool_hash", GEN)
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)

SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"]
POOL_SETS = SETS[:3]
NO_POOL = "n2816-kmax65536"
FILES = ["rust/pool_hash_mds.rs", "rust/pool_hash_p2.rs", "PqzPoolPermMds.sol", "PqzPoolPermP2.sol"]
# the reviewed constants of the design set (the spike's outputs, pqz-core/research/pool-spike/src/params/): sha256 of
# the compact JSON of [RC_FULL, RC_PART, ME, MU, IV]
PINNED = {
    "mds": "cb169a1e64e90f9f6230dd15823f2456747c3899720a7293cec06b3f0e7e3161",
    "p2": "e9c56b46cfa25a94306ca5e5f79a7fd2e38dea77118b8331ba610e97758f5919",
}


def read(*p):
    with open(os.path.join(*p)) as h:
        return h.read()


def consts(set_name, variant):
    return G.parse_rust(read(HERE, set_name, "rust", f"pool_hash_{variant}.rs"))


@functools.lru_cache(maxsize=None)
def rendered(s):
    """the generator's outputs of a set, derived afresh (once per run)"""
    return G.render(s)


def digest(c):
    v = [c[k] for k in ("RC_FULL", "RC_PART", "ME", "MU", "IV")]
    return hashlib.sha256(json.dumps(v, separators=(",", ":")).encode()).hexdigest()


class GenPoolHash(unittest.TestCase):
    def test_outputs_at_every_set(self):
        for s in SETS:
            for f in FILES:
                self.assertTrue(os.path.isfile(os.path.join(HERE, s, f)), f"{s}/{f}")
                # every generated source carries the licence line first (L0+L1 review cx V-13)
                first = read(HERE, s, f).splitlines()[0]
                self.assertIn("SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0", first, f"{s}/{f}")
            for v in ("mds", "p2"):
                c = consts(s, v)
                self.assertEqual(c["HAS_POOL"], s != NO_POOL, s)
                if s == NO_POOL:
                    nums = [c[k] for k in ("Q", "RF", "RP", "RC_FULL", "RC_PART", "ME", "MU", "IV")]
                    flat = json.dumps(nums).replace("[", " ").replace("]", " ").replace(",", " ").split()
                    self.assertTrue(all(x == "0" for x in flat), f"{s} {v}: a non-zero constant in the stub")
                    self.assertEqual(c["LABEL"], "")
        for v, lib in (("mds", "PqzPoolPermMds"), ("p2", "PqzPoolPermP2")):
            stub = read(HERE, NO_POOL, f"{lib}.sol")
            self.assertIn(f"library {lib} ", stub)
            body = stub[stub.index("function permute") :]
            self.assertIn("revert PoolUnsupportedSet();", body)
            for s in POOL_SETS:
                text = read(HERE, s, f"{lib}.sol")
                self.assertIn(f"library {lib} ", text)
                self.assertIn("error NonCanonical();", text)
                self.assertIn("error PoolUnsupportedSet();", text)
            # the committed default set's copy (as src/pqz/PqzSet.sol)
            self.assertEqual(
                read(REPO, "smartcontracts", "evm", "src", "pqz", "pool", f"{lib}.sol"),
                read(HERE, "n2304-kmax4096", f"{lib}.sol"),
            )

    def test_solidity_iv_equals_rust(self):
        """the sponge's IV (PQP-0011, capacity words 10-15) in both Solidity outputs, as IV0..IV5, equal to the Rust
        output's IV at every set (zeros in the stub): a contract-only output, controller call 22"""
        import re

        for s in SETS:
            for v in ("mds", "p2"):
                text = rendered(s)[f"pqz-core/params/sets/{s}/{G.LIB[v]}.sol"]
                got = [re.search(rf"uint256 internal constant IV{i} = 0x([0-9a-f]+);", text) for i in range(6)]
                self.assertTrue(all(got), f"{s} {v}: IV0..IV5 in the Solidity output")
                self.assertEqual([int(m.group(1), 16) for m in got], consts(s, v)["IV"], f"{s} {v}")

    def test_solidity_zeros_equal_rows(self):
        """the empty subtrees z_0 .. z_32 (PQP-0007: z_0 = 0^8, z_(h+1) = C(z_h, z_h)) in both Solidity outputs as `Z`,
        33 digests of 8 be8 words: z_32 the committed hash rows' empty root, each level the recurrence over the committed
        Rust constants; empty in the stub (controller call 22's class, Task 5)"""
        import re

        for s in SETS:
            for v in ("mds", "p2"):
                text = rendered(s)[f"pqz-core/params/sets/{s}/{G.LIB[v]}.sol"]
                m = re.search(r'bytes internal constant Z =\s*hex"([0-9a-f]*)";', text)
                self.assertTrue(m, f"{s} {v}: Z in the Solidity output")
                raw = bytes.fromhex(m.group(1))
                if s == NO_POOL:
                    self.assertEqual(raw, b"", f"{s} {v}: the stub's Z is empty")
                    continue
                self.assertEqual(len(raw), 33 * 64, f"{s} {v}")
                z = [
                    [int.from_bytes(raw[64 * k + 8 * i : 64 * k + 8 * i + 8], "big") for i in range(8)]
                    for k in range(33)
                ]
                h = consts(s, v)
                self.assertEqual(z[0], [0] * 8, f"{s} {v}: z_0")
                for k in range(32):
                    self.assertEqual(z[k + 1], G.compress(z[k], z[k], h), f"{s} {v}: z_{k + 1}")
                rows = json.loads(read(REPO, "smartcontracts/vectors/pqz-pool", s, f"hash-{v}.json"))
                self.assertEqual(z[32], rows["tree"]["emptyRoot"], f"{s} {v}: z_32 = the empty root")

    def test_design_set_rounds(self):
        want = {
            "n2304-kmax4096": (35, "SCAAS-POOL-HASH-Q46-T16-X3-V0", "SCAAS-POOL-HASH-Q46-T16-X3-P2-V0"),
            "n2560-kmax16384": (38, "SCAAS-POOL-HASH-Q50-T16-X3-V0", "SCAAS-POOL-HASH-Q50-T16-X3-P2-V0"),
            "n2048-kmax1024": (32, "SCAAS-POOL-HASH-Q42-T16-X3-V0", "SCAAS-POOL-HASH-Q42-T16-X3-P2-V0"),
        }
        for s, (rp, lm, lp) in want.items():
            for v, rf, label in (("mds", 10, lm), ("p2", 14, lp)):
                c = consts(s, v)
                self.assertEqual((c["RF"], c["RP"], c["LABEL"]), (rf, rp, label), f"{s} {v}")
        # the pinned constants of the design set, derived afresh (the generator's checks included)
        for v, pin in PINNED.items():
            self.assertEqual(digest(G.parse_rust(G.render("n2304-kmax4096")[G.rust_path("n2304-kmax4096", v)])), pin, v)

    def test_check_refuses_hand_edit(self):
        s = "n2048-kmax1024"
        with tempfile.TemporaryDirectory() as t:
            for rel in [f"pqz-core/params/sets/{s}/{f}" for f in FILES + ["set.toml"]] + [
                f"smartcontracts/vectors/pqz-pool/{s}/hash-{v}.json" for v in ("mds", "p2")
            ]:
                os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
                shutil.copy(os.path.join(REPO, rel), os.path.join(t, rel))
            cmd = [sys.executable, "-I", GEN, "--check", "--set", s, "--root", t]
            ok = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)  # positive control
            rs = os.path.join(t, "pqz-core", "params", "sets", s, "rust", "pool_hash_mds.rs")
            text = read(rs)
            i = text.index("pub const RC_PART")
            i = next(k for k in range(i, len(text)) if text[k] in "123456789")
            with open(rs, "w") as h:
                h.write(text[:i] + str(int(text[i]) % 9 + 1) + text[i + 1 :])
            bad = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn(f"pqz-core/params/sets/{s}/rust/pool_hash_mds.rs", bad.stdout + bad.stderr)

    def test_rows_cross_checked(self):
        for s in POOL_SETS:
            out = rendered(s)
            for v in ("mds", "p2"):
                kat = json.loads(read(REPO, "smartcontracts", "vectors", "pqz-pool", s, f"hash-{v}.json"))
                toml = f"pqz-core/params/sets/{s}/set.toml"
                self.assertEqual(
                    kat["inputs"], {toml: hashlib.sha256(open(os.path.join(REPO, toml), "rb").read()).hexdigest()}
                )
                # the generator's own Python permutation on the constants its Rust output carries
                h = G.parse_rust(out[G.rust_path(s, v)])
                self.assertEqual(G.check_rows(h, kat), [], f"{s} {v}")
                # L0+L1 review cx V-12: a file missing a class of known answers is refused, one class at a time
                for k in ("permute", "compress", "sponge", "tcompress"):
                    self.assertNotEqual(G.check_rows(h, {**kat, k: kat[k][1:]}), [], f"{s} {v}: {k} one row short")
                modes = [(r["tag"], "sponge") for r in kat["sponge"]] + [
                    (r["tag"], "tcompress") for r in kat["tcompress"]
                ]
                self.assertEqual(sorted(t for t, _ in modes), list(range(1, 15)), f"{s} {v}: tags 1-14, each once")
                self.assertEqual({t for t, m in modes if m == "tcompress"}, {3, 7, 9, 10, 11, 12, 14})
                self.assertEqual(
                    sorted((r["tag"], r["len"]) for r in kat["sponge"]),
                    [(1, 19), (2, 8), (4, 10), (5, 8), (6, 1), (8, 8), (13, 8)],
                    f"{s} {v}: the sponge tags and lengths",
                )

    def rows(self):
        """the hash rows the generator writes (rendered afresh, so a generator change is seen before --check)"""
        for s in POOL_SETS:
            for v in ("mds", "p2"):
                yield s, v, json.loads(rendered(s)[f"smartcontracts/vectors/pqz-pool/{s}/hash-{v}.json"])

    def test_key_chain_rows_dom_zero(self):
        """PQP-0011's key chain (O4): the rows of tags 13, 14 and 3 have dom six zeros; tag 7's row (control) the pool's pi"""
        for s, v, kat in self.rows():
            by = {r["tag"]: r for r in kat["sponge"] + kat["tcompress"]}
            for tag in (13, 14, 3):
                self.assertEqual(by[tag]["dom"], [0] * 6, f"{s} {v}: tag {tag}")
            self.assertEqual(by[7]["dom"], kat["pool"]["dom"], f"{s} {v}: tag 7")
            self.assertNotEqual(kat["pool"]["dom"], [0] * 6)

    def test_lineage_rows_restated(self):
        """the overview's §15 restates R-1: no a, no capacityA; nf = C_10(rho, nk) and the old order C_10(nk, rho)
        recomputed by the generator's Python permutation, and they differ"""
        for s, v, kat in self.rows():
            h = G.parse_rust(read(HERE, s, "rust", f"pool_hash_{v}.rs"))
            ln = kat["lineage"]
            self.assertNotIn("a", ln)
            self.assertNotIn("capacityA", ln)
            self.assertEqual(ln["nf"], G.tcompress(10, ln["dom"], ln["rho"], ln["nk"], h), f"{s} {v}: nf")
            self.assertEqual(ln["nfOldOrder"], G.tcompress(10, ln["dom"], ln["nk"], ln["rho"], h), f"{s} {v}")
            self.assertNotEqual(ln["nf"], ln["nfOldOrder"])

    def test_hash_inputs_refused(self):
        """L0 review group 11 (Fable C-2; Codex C-9, X-3, V-7): the Python reference refuses what Rust and Solidity
        refuse, never reduces it: a word outside [0, q), a sponge message outside 1..19 words, a compression input other
        than 8 + 8 words, a domain other than 6 words; expand's modulus in [2, 2^64) and count in [0, 2^16]"""
        h = consts("n2304-kmax4096", "mds")
        q, z6, w8 = h["Q"], [0] * 6, [h["Q"] - 1] * 8
        # positive controls: the edges accepted
        self.assertEqual(len(G.sponge(1, z6, [q - 1], h)), 8)
        self.assertEqual(len(G.sponge(1, [q - 1] * 6, [q - 1] * 19, h)), 8)
        self.assertEqual(len(G.compress(w8, w8, h)), 8)
        self.assertEqual(len(G.tcompress(3, z6, w8, w8, h)), 8)
        self.assertEqual(len(G.tcompress(q - 1, z6, w8, w8, h)), 8)
        self.assertEqual(len(G.permute([q - 1] * 16, h)), 16)
        self.assertEqual(len(G.expand(b"x", 1 << 16, h)), 1 << 16)
        refused = {
            "an empty message": lambda: G.sponge(1, z6, [], h),
            "a 20-word message": lambda: G.sponge(1, z6, [1] * 20, h),
            "compression 7 + 9": lambda: G.compress([1] * 7, [1] * 9, h),
            "tagged compression 7 + 9": lambda: G.tcompress(3, z6, [1] * 7, [1] * 9, h),
            "a 5-word domain": lambda: G.sponge(1, [0] * 5, [1], h),
            "a 15-word permutation": lambda: G.permute([1] * 15, h),
            "a message word q": lambda: G.sponge(1, z6, [q], h),
            "a message word q + 5": lambda: G.sponge(1, z6, [q + 5], h),
            "a message word -1": lambda: G.sponge(1, z6, [-1], h),
            "a domain word q": lambda: G.sponge(1, [0] * 5 + [q], [1], h),
            "a permutation word q": lambda: G.permute([q] + [0] * 15, h),
            "a compression word q": lambda: G.compress([q] + [0] * 7, [0] * 8, h),
            "a tagged compression word q": lambda: G.tcompress(3, z6, [0] * 8, [q] + [0] * 7, h),
            # L0+L1 review cx C-4: the tag is a word, refused outside [0, q) (the control: the tags above)
            "a sponge tag q": lambda: G.sponge(q, z6, [1], h),
            "a tagged compression tag q + 3": lambda: G.tcompress(q + 3, z6, [0] * 8, [0] * 8, h),
            "a tag -1": lambda: G.tcompress(-1, z6, [0] * 8, [0] * 8, h),
            "expand count -1": lambda: G.expand(b"x", -1, h),
            "expand count 2^16 + 1": lambda: G.expand(b"x", (1 << 16) + 1, h),
            "expand modulus 1": lambda: G.expand(b"x", 1, {**h, "Q": 1}),
            "expand modulus 2^64": lambda: G.expand(b"x", 1, {**h, "Q": 1 << 64}),
        }
        for name, f in refused.items():
            with self.assertRaises(ValueError, msg=name):
                f()


if __name__ == "__main__":
    unittest.main()
