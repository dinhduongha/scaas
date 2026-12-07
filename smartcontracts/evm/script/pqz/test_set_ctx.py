# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""NET-ALL-0022 (plan 2026-12-02-chain-uid-derived T3): `e2e.set_ctx` gives CTX[1] = the word derived from the RPC's block 0
hash and the chain id (chain_uid.json's KAT), never block 0 itself; a missing or zero block 0 is refused (BLOCK0_MISSING).
Run: python3 -I smartcontracts/evm/script/pqz/test_set_ctx.py"""

import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e2e", os.path.join(HERE, "e2e.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

g0 = "0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2"
kat = bytes.fromhex("e3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19")
assert e2e.set_ctx(22779, g0) == kat and e2e.CTX == [22779, kat], e2e.CTX
assert e2e.set_ctx(22777, g0) != kat, "the chain id is part of the word"
for bad in (None, "", "0x" + "00" * 32):
    try:
        e2e.set_ctx(22779, bad)
        raise AssertionError(f"block 0 {bad!r} accepted")
    except SystemExit as e:
        assert str(e.code).startswith("BLOCK0_MISSING"), e.code
print("ok")
