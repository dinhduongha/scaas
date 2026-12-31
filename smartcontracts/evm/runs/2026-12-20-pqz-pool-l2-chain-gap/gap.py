#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Replay one dumped entry (a probe beside this file writes <name>-state.json, -cd.bin and -env.json into the lane's
cache/test-fixtures/) on a Nethermind copy with eth_simulateV1 and state overrides: the largest cost the burner may take
for the entry to run offered 60,000,000 gas (2^24 regular, the rest state), against what the bound admits. The holder debit
(`gap-debit`: its env has `cap` and names the ML-DSA-65 stand-in as the burned account) runs with the PQZ and ML-DSA
precompiles moved aside (`movePrecompileToAddress`) for the stand-ins, and prints the retention term its edge needs. The
2026-12-20 figure of that entry came from a driver that was not kept; this one is written 2026-12-31 and not run yet: its
control is that figure on the tree of that day (edge 9,274,850, term 934,827). UNAUDITED research tooling.
  GAP_RPC=<follower url> GAP_FIXTURES=<dir> python3 -I gap.py <name> [W]"""

import json, os, sys, urllib.request

R = os.environ.get("GAP_RPC", "http://127.0.0.1:8545")  # the follower, not the proxy: the bodies pass 2 MB
D = os.environ["GAP_FIXTURES"].rstrip("/") + "/"
name = sys.argv[1]
env = json.load(open(D + name + "-env.json"))
cd = "0x" + open(D + name + "-cd.bin", "rb").read().hex()
dump = json.load(open(D + name + "-state.json"))
acc = dump.get("accounts", dump)
base = {}
for a, v in acc.items():
    o = {}
    if v.get("code") not in (None, "0x", ""):
        o["code"] = v["code"]
    if v.get("balance") not in (None,):
        o["balance"] = hex(int(v["balance"], 16)) if str(v["balance"]).startswith("0x") else hex(int(v["balance"]))
    if v.get("nonce") is not None:
        o["nonce"] = hex(int(v["nonce"], 16) if isinstance(v["nonce"], str) else v["nonce"])
    st = v.get("storage") or {}
    if st:
        o["state"] = {k: ("0x" + format(int(x, 16), "064x")) for k, x in st.items()}
    base[a.lower()] = o
DEBIT = "cap" in env
if DEBIT:  # PqzSafety.PQZ and ML-DSA-65: the stand-ins' code stands where the precompiles were
    for i, a in enumerate(("0x000000000000000000000000000000005caa0f01", env["reg"].lower())):
        base[a]["movePrecompileToAddress"] = f"0x{0xC0DE00 + i:040x}"


def rpc(m, p):
    r = json.loads(
        urllib.request.urlopen(
            urllib.request.Request(
                R,
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
                {"content-type": "application/json"},
            ),
            timeout=300,
        ).read()
    )
    return r


TH = "0xe1d12d351275cb3f1d0d9c47d41363b6e34736dbe1f80c3f75b843f4ffe804e6"  # keccak256("gap.threshold")


def run(w, gas=60_000_000, th=0):
    ov = dict(base)
    reg = env["reg"].lower()
    ov[reg] = dict(ov[reg])
    ov[reg]["balance"] = hex(w)
    if th:
        st = dict(ov[reg].get("state", {}))
        st[TH] = "0x" + format(th, "064x")
        ov[reg]["state"] = st
    p = [
        {
            "blockStateCalls": [
                {
                    "blockOverrides": {
                        "number": hex(env["block"]),
                        "time": hex(env["time"]),
                        "gasLimit": hex(200_000_000),
                        "baseFeePerGas": "0x0",
                    },
                    "stateOverrides": ov,
                    "calls": [{"from": env["from"], "to": env["t"], "data": cd, "gas": hex(gas)}],
                }
            ],
            "validation": False,
        },
        "latest",
    ]
    r = rpc("eth_simulateV1", p)
    if "error" in r:
        return None, r["error"]
    c = r["result"][-1]["calls"][0]
    return c["status"] == "0x1", c


if __name__ == "__main__":
    if len(sys.argv) > 2:
        print(run(int(sys.argv[2])))
        sys.exit()
    ok, c = run(1_000_000)
    print("low W", ok, int(c["gasUsed"], 16) if ok is not None else c)
    if not ok:
        print(json.dumps(c)[:2000])
        sys.exit(1)
    lo, hi = 1_000_000, 11_000_000 if DEBIT else 9_000_000
    while hi - lo > 64:
        m = (lo + hi) // 2
        if run(m)[0]:
            lo = m
        else:
            hi = m
    room = env["room"]
    adm = room * 63 // 64
    while (adm + 1) + (adm + 1) // 63 <= room:
        adm += 1
    while adm + adm // 63 > room:
        adm -= 1
    print(f"{name}: W admitted by line 1 {adm:,}, largest W that runs {lo:,}, gap {adm - lo:,}")
    a, b = 0, 0 if DEBIT else 30_000_000  # the threshold is the verifier burner's
    while b - a > 1:
        m = (a + b) // 2
        if run(1_000_000, th=m)[0]:
            a = m
        else:
            b = m
    print(f"  gas at the verdict call (W 1,000,000, offered 60,000,000): {a:,}")
    lo2 = lo
    while run(lo2 + 1)[0]:
        lo2 += 1  # refine to the gas
    hi3 = lo2 + 1
    print(f"  largest W that runs (to the gas) {lo2:,}")
    if DEBIT:
        e = lo2 + 2_900  # the burner's balance and the cost around it: the holder's check, as the bound counts it
        print(f"  holder edge {e:,}; the retention term it needs: {room - (e + e // 63):,} (debit_min_gas {env['rest']:,})")
    for w in (lo2, hi3, adm):
        ok, c = run(w)
        print("  W", w, ok, int(c["gasUsed"], 16), c.get("error", {}).get("message", "") if not ok else "")
