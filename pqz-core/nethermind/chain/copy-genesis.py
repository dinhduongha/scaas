#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""copy.sh init's genesis step (plan 2026-12-13-fndsa-multi-l01 Task 20: moved out of copy.sh's inline python, unchanged,
so that it runs alone, with no container and no key tool): from the source chainspec, genesis.faithful.json (the SCaaS
testnet params as they are, the throwaway signer in extraData and its one funded account) and genesis.stock.json (the
copy deviations below). A source whose engine.Pqz holds fndsaMulti[k=10] at 8,000,000, the test fixtures' placeholder
(spec §9 item 21), is refused by name (PQ_PLACEHOLDER_ROW, patch-chainspec.py's rule) before either file is written.
  python3 -I copy-genesis.py <source chainspec> <stock out> <signer address, 40 hex> <faithful out>
  python3 -I copy-genesis.py --chain <name> <out>
  python3 -I copy-genesis.py --check
--chain: the genesis of one of the two long-lived local chains (local-chain.sh; CHAINS below), from the SCaaS testnet's
reset genesis scaas-testnet/genesis.json (its engine.Pqz, prices, forks and test accounts, the RescueVault): the chain's
own chain id, its own signer and its own extraData nonce (NET-ALL-0025), nothing else changed; the chain without the plugin
loses engine.Pqz. The signer key is the number of the chain id, a public test key like 0x...01-0x...05: the genesis is the
same on every machine, so its hash stands in chain-uids.json and the books take the chains' names (NET-EVM-0013).
Test chains only."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_pc = importlib.util.spec_from_file_location("patch_chainspec", os.path.join(HERE, "patch-chainspec.py"))
pc = importlib.util.module_from_spec(_pc)
_pc.loader.exec_module(pc)
sys.path.insert(0, HERE)
from eth import address, keccak256  # noqa: E402

RESET = os.path.join(HERE, "scaas-testnet", "genesis.json")
UIDS = os.path.join(HERE, "../../../smartcontracts/evm/chain-uids.json")
CHAINS = {"scaas-testnet-pre": (22780, True), "scaas-testnet-noprecompile": (22781, False)}  # chain id, the PQZ plugin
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


def chain(name, out):
    """--chain: the reset genesis under `name`'s chain id, signer and extraData nonce; engine.Pqz only with the plugin"""
    if name not in CHAINS:
        sys.exit(f"CHAIN_UNKNOWN {name}: one of {', '.join(CHAINS)}")
    cid, plugin = CHAINS[name]
    g = json.load(open(RESET))
    if why := pc.placeholder(RESET, g["engine"]["Pqz"]["schedules"]):
        sys.exit(why)
    old, low = "0x" + g["genesis"]["extraData"][66:106], address(cid)[2:].lower()
    g["name"] = name
    g["params"]["chainId"] = g["params"]["networkID"] = hex(cid)
    g["genesis"]["extraData"] = "0x" + keccak256(f"{name}:{cid}:2026-12-27".encode()).hex() + low + "00" * 65
    g["accounts"] = {("0x" + low if a.lower() == old.lower() else a): v for a, v in g["accounts"].items()}
    if not plugin:
        del g["engine"]["Pqz"]
    json.dump(g, open(out, "w"), indent=1)


def _before(src, stock, low, faithful):
    """copy.sh init's inline python before Task 20, verbatim: the reference of the byte-identical check"""
    g = json.load(open(src))
    g["genesis"]["extraData"] = "0x" + "00" * 32 + low + "00" * 65
    g["accounts"] = {"0x" + low: {"balance": hex(10**30)}}
    json.dump(g, open(faithful, "w"), indent=1)
    g["params"]["eip4895TransitionTimestamp"] = 0
    g["params"]["maximumExtraDataSize"] = "0xffff"
    json.dump(g, open(stock, "w"), indent=1)


def check_chains(d):
    """each local chain's genesis: the reset genesis but for the chain id, the name, the signer, the nonce and engine.Pqz;
    its hash and chain_uid the chain-uids.json row's, whose own precompiles are the SCaaS testnet's or none"""
    spec = importlib.util.spec_from_file_location("genesis_hash", os.path.join(HERE, "genesis-hash.py"))
    gh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gh)
    rows = {r["key"]: r for r in json.load(open(UIDS))["chains"]}
    r0, uids = json.load(open(RESET)), set()
    for name, (cid, plugin) in CHAINS.items():
        out = os.path.join(d, name)
        chain(name, out)
        g = json.load(open(out))
        h, uid = gh.genesis_hash(g), gh.chain_uid(gh.genesis_hash(g), cid)
        row = rows.get(name, {})
        assert (row.get("chainId"), row.get("genesisHash"), row.get("chainUid")) == (cid, h, uid), (
            f"{name}: chain-uids.json's row is not chain id {cid}, genesisHash {h}, chainUid {uid}"
        )
        assert row["private"] is True and row.get("ownPrecompiles") == (
            rows["scaas-testnet"]["ownPrecompiles"] if plugin else None
        ), f"{name}: ownPrecompiles"
        assert ("Pqz" in g["engine"]) == plugin, name
        assert int(g["params"]["chainId"], 16) == int(g["params"]["networkID"], 16) == cid, name
        sig = "0x" + g["genesis"]["extraData"][66:106]
        assert len(g["genesis"]["extraData"]) == len(r0["genesis"]["extraData"]) and sig in g["accounts"], name
        uids |= {uid, h}
        g["name"], g["params"]["chainId"], g["params"]["networkID"] = r0["name"], "0x58fb", "0x58fb"
        g["genesis"]["extraData"], g["engine"] = r0["genesis"]["extraData"], g["engine"] | {"Pqz": r0["engine"]["Pqz"]}
        s0 = "0x" + r0["genesis"]["extraData"][66:106]
        g["accounts"] = {(s0 if a == sig else a): v for a, v in g["accounts"].items()}
        assert g == r0, f"{name}: another difference from the reset genesis"
        print(f"  {name} (chain id {cid}, {'engine.Pqz' if plugin else 'no engine.Pqz'}): {h} = its row's")
    assert len(uids) == 2 * len(CHAINS), "two chains share a genesis or a chain_uid"
    try:
        chain("scaas-testnet", os.path.join(d, "no"))
        raise AssertionError("the SCaaS testnet's genesis written")
    except SystemExit as e:
        assert str(e.code).startswith("CHAIN_UNKNOWN"), e.code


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
        check_chains(d)
    # local-chain.sh's refusals
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "test_local_chain.py")], check=True)
    print("copy-genesis --check: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    elif sys.argv[1:2] == ["--chain"]:
        chain(*sys.argv[2:])
    else:
        main(*sys.argv[1:])
