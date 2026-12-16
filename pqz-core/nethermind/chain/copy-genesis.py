#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""copy.sh init's genesis step (plan 2026-12-13-fndsa-multi-l01 Task 20: moved out of copy.sh's inline python, unchanged,
so that it runs alone, with no container and no key tool): from the source chainspec, genesis.faithful.json (the SCaaS
testnet params as they are, the throwaway signer in extraData and its one funded account) and genesis.stock.json (the
copy deviations below). A source whose engine.Pqz holds fndsaMulti[k=10] at 8,000,000, the test fixtures' placeholder
(spec §9 item 21), is refused by name (PQ_PLACEHOLDER_ROW, patch-chainspec.py's rule) before either file is written.
  python3 -I copy-genesis.py <source chainspec> <stock out> <signer address, 40 hex> <faithful out>
  python3 -I copy-genesis.py --check
Test chains only."""

import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_pc = importlib.util.spec_from_file_location("patch_chainspec", os.path.join(HERE, "patch-chainspec.py"))
pc = importlib.util.module_from_spec(_pc)
_pc.loader.exec_module(pc)
FIXTURE = os.path.join(HERE, "../Nethermind.Pqz.Test/chainspecs/genesis-scaas-testnet.json")


def main(src, stock, low, faithful):
    g = json.load(open(src))
    if why := pc.placeholder(src, g.get("engine", {}).get("Pqz", {}).get("schedules")):
        sys.exit(why)
    g["genesis"]["extraData"] = "0x" + "00" * 32 + low + "00" * 65
    g["accounts"] = {"0x" + low: {"balance": hex(10**30)}}
    json.dump(g, open(faithful, "w"), indent=1)  # the SCaaS testnet params as they are (path B starts from this)
    # copy deviations (runs/2026-10-15-copy-stock-history.txt): a follower cannot sync the SCaaS testnet params as they
    # are -- eip4844 without eip4895 (InvalidWithdrawalsRoot) and no maximumExtraDataSize (default 32 B < Clique's 97 B)
    g["params"]["eip4895TransitionTimestamp"] = 0
    g["params"]["maximumExtraDataSize"] = "0xffff"
    json.dump(g, open(stock, "w"), indent=1)


def _before(src, stock, low, faithful):
    """copy.sh init's inline python before Task 20, verbatim: the reference of the byte-identical check"""
    g = json.load(open(src))
    g["genesis"]["extraData"] = "0x" + "00" * 32 + low + "00" * 65
    g["accounts"] = {"0x" + low: {"balance": hex(10**30)}}
    json.dump(g, open(faithful, "w"), indent=1)
    g["params"]["eip4895TransitionTimestamp"] = 0
    g["params"]["maximumExtraDataSize"] = "0xffff"
    json.dump(g, open(stock, "w"), indent=1)


def check():
    """--check: from the committed fixture both files byte-identical to the inline step's; a source holding the
    placeholder (in a schedule that is not the last) leaves neither file; its control at 7,999,999 writes both"""
    low = "11" * 20
    with tempfile.TemporaryDirectory() as d:
        f = lambda n: os.path.join(d, n)
        _before(FIXTURE, f("s0"), low, f("f0"))
        main(FIXTURE, f("s1"), low, f("f1"))
        for a, b in (("s0", "s1"), ("f0", "f1")):
            assert open(f(a), "rb").read() == open(f(b), "rb").read(), f"{b}: not the inline step's bytes"
        print(
            f"  fixture: both files byte-identical to the inline step's ({os.path.getsize(f('s1'))} B, {os.path.getsize(f('f1'))} B)"
        )
        rows = lambda g10: [{"k": k, "gas": 3_000_000 + k} for k in range(3, 10)] + [{"k": 10, "gas": g10}]
        for g10 in (pc.PLACEHOLDER - 1, pc.PLACEHOLDER, "0x7a1200", "8000000"):  # review B-1: a string hides the mark
            g = json.load(open(FIXTURE))
            g.setdefault("engine", {})["Pqz"] = {
                "schedules": [{"timestamp": "0x0", "pqz": [], "fndsaMulti": rows(g10)}, {"timestamp": "0x1", "pqz": []}]
            }
            json.dump(g, open(f("src.json"), "w"))
            out = (f(f"stock{g10}"), f(f"faithful{g10}"))
            try:
                main(f("src.json"), out[0], low, out[1])
                assert g10 == pc.PLACEHOLDER - 1, "placeholder written"
                assert all(os.path.exists(o) for o in out), "the control wrote both"
            except SystemExit as e:
                assert g10 != pc.PLACEHOLDER - 1, e.code
                assert isinstance(e.code, str) and e.code.startswith(pc.PLACEHOLDER_NAME), e.code
                assert not any(os.path.exists(o) for o in out), "a file written"
                print(f"  refused (a marked source): {e.code[:60]}; neither file written")
    print("copy-genesis --check: ok")


if __name__ == "__main__":
    check() if sys.argv[1:] == ["--check"] else main(*sys.argv[1:])
