#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""T66b Step 5b: the local copy's genesis for the on-chain matrix, after `copy.sh init` and `copy.sh genesis0`: the
SCaaS testnet's Amsterdam transitions (patch-chainspec.py's AMSTERDAM list, from timestamp 1; EIP-7954 stays off, as a
reset removes it), which `init`'s chainspec lacks (without them the copy caps a transaction at 2^24 and charges no
EIP-8037 state gas), the genesis-funded test keys 0x…01-0x…03 and the deterministic CREATE2 deployer (NET-EVM-0005).
  python3 -I script/onchain/copygen.py <copy dir> [--period <s> --chain-id <n>]   (rewrites <copy dir>/genesis.pqz0.json)
--period and --chain-id (both or neither; mldsa_on_copy.sh init's, plan 2026-12-13-fndsa-multi-l01 Task 20) set the Clique
block period and chainId = networkID in the same checked write. A genesis whose engine.Pqz holds fndsaMulti[k=10] at
8,000,000, the test fixtures' placeholder (spec §9 item 21), is refused by name (PQ_PLACEHOLDER_ROW, patch-chainspec.py's
rule), read and result, and the file is left as it was.
  python3 -I script/onchain/copygen.py --check            (the self-check; CI's pqz job runs it)
Test chains only."""

import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH = os.path.join(HERE, "../../../../pqz-core/nethermind/chain/patch-chainspec.py")
CREATE2 = "0x4e59b44847b379578588920ca78fbf26c0b4956c"
CREATE2_CODE = (
    "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f580151560"
    "39578182fd5b8082525050506014600cf3"
)
KEYS = [
    "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
    "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
    "0x6813eb9362372eef6200f3b1dbc3f819671cba69",
]  # keys 0x…01, 0x…02, 0x…03


def _pc():
    spec = importlib.util.spec_from_file_location("patch_chainspec", PATCH)
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    return pc


def main(copy, *flags):
    pc = _pc()
    asked = [f for f in ("--period", "--chain-id") if f in flags]
    if len(asked) == 1:
        sys.exit(f"{asked[0]} without {({'--period', '--chain-id'} - set(asked)).pop()}: both or neither")
    p = os.path.join(copy, "genesis.pqz0.json")
    g = json.load(open(p))
    sch = lambda x: x.get("engine", {}).get("Pqz", {}).get("schedules")
    if why := pc.placeholder(p, sch(g)):
        sys.exit(why)
    if int(g["params"]["chainId"], 16) != pc.TESTNET:
        sys.exit(f"{p}: not a copy of the SCaaS testnet")
    for n in pc.AMSTERDAM:
        if n != 7954:
            g["params"][f"eip{n}TransitionTimestamp"] = 1
    for a in KEYS:
        g["accounts"][a] = {"balance": hex(10**30)}
    g["accounts"][CREATE2] = {"balance": "0x0", "code": CREATE2_CODE}
    if asked:
        g["engine"]["Clique"]["params"]["period"] = int(flags[flags.index("--period") + 1])
        g["params"]["chainId"] = g["params"]["networkID"] = hex(int(flags[flags.index("--chain-id") + 1]))
    if why := pc.placeholder("result", sch(g)):
        sys.exit(why)
    json.dump(g, open(p, "w"), indent=1)
    print(
        f"{p}: Amsterdam from timestamp 1, keys 1-3 funded, CREATE2 deployer"
        + (
            f", Clique period {g['engine']['Clique']['params']['period']}, chain id {int(g['params']['chainId'], 16)}"
            if asked
            else ""
        )
    )


def check():
    """--check: mldsa_on_copy.sh init's genesis (period 2, chain id 1337) byte-identical to what copygen and the runner's
    own edit gave before Task 20 (that edit kept below as the reference); a copy's genesis holding the placeholder refused
    and left byte-identical, with and without a period and chain id asked for, beside its control at 7,999,999"""
    pc = _pc()
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "genesis.pqz0.json")
        rows = lambda g10: [{"k": k, "gas": 3_000_000 + k} for k in range(3, 10)] + [{"k": 10, "gas": g10}]
        src = lambda g10: {
            "params": {"chainId": hex(pc.TESTNET), "networkID": hex(pc.TESTNET)},
            "engine": {
                "Clique": {"params": {"period": 5, "epoch": 30000}},
                "Pqz": {
                    "schedules": [
                        {"timestamp": "0x0", "pqz": []},
                        {"timestamp": "0x1", "pqz": [], "fndsaMulti": rows(g10)},
                    ]
                },
            },
            "genesis": {"timestamp": "0x0"},
            "accounts": {"0x1": {"balance": "0x1"}},
        }
        # the reference: copygen, then mldsa_on_copy.sh init's python edit before Task 20, verbatim
        json.dump(src(pc.PLACEHOLDER - 1), open(p, "w"), indent=1)
        main(d)
        g = json.load(open(p))
        g["engine"]["Clique"]["params"]["period"] = 2
        c = hex(int("1337"))
        g["params"]["chainId"] = g["params"]["networkID"] = c
        json.dump(g, open(p, "w"), indent=1)
        want = open(p, "rb").read()
        json.dump(src(pc.PLACEHOLDER - 1), open(p, "w"), indent=1)
        main(d, "--period", "2", "--chain-id", "1337")
        assert open(p, "rb").read() == want, "period 2, chain id 1337: not the bytes of copygen and the runner's edit"
        print(f"  period 2, chain id 1337: byte-identical to copygen and the runner's edit ({len(want)} B)")
        for flags in ((), ("--period", "2", "--chain-id", "1337")):
            # review B-1: a string hides the mark
            for g10 in (pc.PLACEHOLDER - 1, pc.PLACEHOLDER, "0x7a1200", "8000000"):
                json.dump(src(g10), open(p, "w"), indent=1)
                before = open(p, "rb").read()
                try:
                    main(d, *flags)
                    assert g10 == pc.PLACEHOLDER - 1, ("placeholder written", flags)
                    assert open(p, "rb").read() != before, "the control rewritten"
                except SystemExit as e:
                    assert g10 != pc.PLACEHOLDER - 1, (flags, e.code)
                    assert isinstance(e.code, str) and e.code.startswith(pc.PLACEHOLDER_NAME), e.code
                    assert open(p, "rb").read() == before, "the refused genesis changed"
                    print(f"  refused ({' '.join(flags) or 'no flags'}): {e.code[:60]}")
        for bad in (("--period", "2"), ("--chain-id", "1337")):
            json.dump(src(pc.PLACEHOLDER - 1), open(p, "w"), indent=1)
            try:
                main(d, *bad)
                raise AssertionError(bad)
            except SystemExit as e:
                assert isinstance(e.code, str) and "both or neither" in e.code, e.code
    print("copygen --check: ok")


if __name__ == "__main__":
    check() if sys.argv[1:] == ["--check"] else main(*sys.argv[1:])
