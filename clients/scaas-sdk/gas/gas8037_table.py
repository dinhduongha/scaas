#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T2 (ARCH-POS-33): the measurement table, every figure as regular, state and regular + state, and per chain
profile whether it fits (regular <= the transaction cap, regular + state <= the block). Reads the pin file
smartcontracts/evm/test/vectors/sdk_gas/*.json, the SDK table clients/scaas-sdk/gas/reference/, the chain profiles and the
round's forge logs (git-ignored, smartcontracts/evm/runs/2026-11-30-gas8037-*.log); writes
clients/scaas-sdk/gas/gas-8037-table.json. Nothing it reads is changed (the pins and reference.json move in plan task 4).

  python3 -I clients/scaas-sdk/gas/gas8037_table.py           write the table
  python3 -I clients/scaas-sdk/gas/gas8037_table.py --self-check
  python3 -I clients/scaas-sdk/gas/gas8037_table.py --check    the committed table equals what the inputs give

Limits per chain profile (controller call, ARCH-POS-33): the regular cap is 2^24 (EIP-7825; every EVM target runs Amsterdam),
lowered by a chain profile's own `txGasCap` below it; the total cap is the block gas limit, lowered by a `txGasCap` above 2^24
(Arbitrum's 32 M, Moonbeam's 52 M: a transaction's whole gas there). Polkadot Hub is left out (its gas is no Ethereum
gas, NET-EVM-17). The SCaaS testnet's block: 200,000,000 (its config, the M20 runner's TargetBlockGasLimit).
"""

import glob
import json
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
EVM = os.path.join(ROOT, "smartcontracts", "evm")
RUNS = os.path.join(EVM, "runs")
OUT = os.path.join(ROOT, "clients", "scaas-sdk", "gas", "gas-8037-table.json")
CAP = 2**24
SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"]


def chain_profiles():
    p = {"scaas-testnet": (CAP, 200_000_000), "block-60M": (CAP, 60_000_000), "block-200M": (CAP, 200_000_000)}
    for f in sorted(glob.glob(os.path.join(EVM, "src", "chains", "*", "chain-profile.json"))):
        key = os.path.basename(os.path.dirname(f))
        if key.startswith("polkadot-hub"):
            continue
        with open(f) as fh:
            d = json.load(fh)
        tx, blk = d.get("txGasCap"), d["blockGasLimit"]
        reg = min(CAP, tx) if tx else CAP
        tot = min(blk, tx) if tx and tx > CAP else blk
        p[key] = (reg, tot)
    return p


def row(name, regular, state, old=None, old_kind=None, **extra):
    r = {"row": name, "regular": regular, "state": state, "total": regular + state}
    if old is not None:
        r["old"], r["old_kind"] = old, old_kind
    r.update(extra)
    return r


def misfit(r, prof):
    """The chain profiles where the row does not fit: `regular` over the cap, or `total` over the block."""
    out = []
    for k, (reg, tot) in prof.items():
        why = []
        if r["regular"] > reg:
            why.append("regular")
        if r["total"] > tot:
            why.append("total")
        if why:
            out.append(f"{k}:{'+'.join(why)}")
    return out


def sdk_rows():
    m = {}
    d = os.path.join(EVM, "test", "vectors", "sdk_gas")  # one file per measured contract (owner 2026-12-06)
    for name in sorted(n for n in os.listdir(d) if n.endswith(".json")):
        with open(os.path.join(d, name)) as fh:
            m.update(json.load(fh))
    rows = []
    for k in sorted(m):
        if k.endswith(("_regular", "_state")) or k + "_regular" not in m:
            continue
        rows.append(
            row(
                f"sdk {k}", m[k + "_regular"], m[k + "_state"], m[k], "total (sdk_gas.json pins the sum and both parts)"
            )
        )
    return rows


def reference_rows():
    ref = {"base": []}
    d = os.path.join(ROOT, "clients", "scaas-sdk", "gas", "reference")  # one file per measured contract (ARCH-POS-41)
    for name in sorted(n for n in os.listdir(d) if n.endswith(".json")):
        with open(os.path.join(d, name)) as fh:
            ref["base"] += json.load(fh).get("base", [])
    rows = []
    for b in ref["base"]:
        if "regular" not in b:
            continue
        name = f"reference {b['kind']} {b['entry']} {'fresh' if b.get('fresh') else 'used'}"
        # the worst variants' measured total and regular (each the worst of its own: state = total - regular, a bound)
        reg, tot = b["regular"]["measured"], b["measured"]
        rows.append(row(name, reg, tot - reg, b["gas"], "total, rounded up to 1,000 (the table's gas; regular apart)"))
    return rows


def lines(f):
    if not os.path.exists(f):
        return []
    with open(f) as fh:
        return fh.readlines()


LINE = re.compile(r"^\s*(.*?)\s*gas: regular / state / total (\d+) (\d+) (\d+)")
FULL = re.compile(r"^\s*full tx regular / state / total (\d+) (\d+) (\d+)")


def pqz_rows(s):
    f = os.path.join(RUNS, f"2026-11-30-gas8037-pqz-{s}.log")
    rows, test = [], ""
    for ln in lines(f):
        t = re.match(r"\[PASS\] (test_\w+)", ln)
        if t:
            test = t[1]
        a, b = LINE.match(ln), FULL.match(ln)
        if a:
            rows.append(row(f"pqz {s} {test}: {a[1]}", int(a[2]), int(a[3]), set=s))
        elif b:
            rows.append(row(f"pqz {s} {test}: full relayed tx", int(b[1]), int(b[2]), set=s))
    return rows


TREE = re.compile(r"GAS (.*) (regular|state|regular with the verify): (\d+)$")


def tree_rows(label, leaves, contract, prefix="tree"):
    f = os.path.join(RUNS, label)
    d = {}
    for ln in lines(f):
        t = TREE.search(ln.strip())
        if t:
            d.setdefault(t[1], {})[t[2]] = int(t[3])  # the last figure of a name (a row measured twice: the later)
    out = []
    for name in sorted(d):
        g = d[name]
        if "regular" in g and "state" in g:
            # a row with a signature check counts its verify cap as regular gas (the harness's "regular with the verify")
            v = "regular with the verify" in g
            out.append(
                row(
                    f"{prefix} {leaves} ({contract}): {name}",
                    g["regular with the verify" if v else "regular"],
                    g["state"],
                    leaves=leaves,
                    verify_included=v,
                )
            )
    return out


def proofhash_rows():
    f = os.path.join(RUNS, "2026-11-30-gas8037-proofhash.log")
    g = {}
    for ln in lines(f):
        t = re.search(r"PROOFHASH (\d+) (\d+) (\d+)", ln)
        if t:
            g[int(t[1])] = (int(t[2]), int(t[3]))
    rows = []
    for s in SETS:
        with open(os.path.join(EVM, "test", "vectors", "pqz-gas", f"{s}.json")) as fh:
            d = json.load(fh)
        for system, forms in d.items():
            if not isinstance(forms, dict):
                continue
            for form, v in sorted(forms.items()):
                if isinstance(v, dict) and v.get("proof") in g:
                    c, i = g[v["proof"]]
                    rows.append(
                        {
                            "set": s,
                            "system": system,
                            "form": form,
                            "proof_bytes": v["proof"],
                            "copy_and_hash": c,
                            "hash_in_place": i,
                        }
                    )
    return rows


def build():
    prof = chain_profiles()
    rows = sdk_rows() + reference_rows()
    for s in SETS:
        rows += pqz_rows(s)
    rows += tree_rows("2026-11-30-gas8037-tree512.log", 512, "today's build")
    rows += tree_rows("2026-11-30-gas8037-tree-1024c20.log", 1024, "lane: limits 1024, 20 changes")
    rows += tree_rows("2026-11-30-gas8037-tree-c1024s512.log", 512, "lane: limits 1024, 20 changes")
    rows += tree_rows("2026-11-30-gas8037-pqvault.log", "-", "PqVaultGas.t.sol, signatures mocked", "pqvault")
    for r in rows:
        r["misfit"] = misfit(r, prof)
    return {
        "format": "scaas.gas-8037-table",
        "source": "clients/scaas-sdk/gas/gas8037_table.py (round gas-8037, plan task 2); forge 1.9.0, isolate = true",
        "chain_profiles": {k: {"regular_cap": a, "total_cap": b} for k, (a, b) in prof.items()},
        "rows": rows,
        "proof_hash": proofhash_rows(),
    }


def self_check():
    r = row("x", 16_000_000, 50_000_000)
    p = {"a": (CAP, 60_000_000), "b": (CAP, 40_000_000), "c": (15_000_000, 200_000_000)}
    assert r["total"] == 66_000_000
    assert misfit(r, p) == ["a:total", "b:total", "c:regular"], misfit(r, p)
    assert misfit(row("y", CAP, 0), p) == ["c:regular"]
    pr = chain_profiles()
    assert pr["arbitrum-mainnet"] == (CAP, 32_000_000) and pr["moonbeam-mainnet"] == (CAP, 52_000_000)
    print("self-check ok")


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        self_check()
    elif "--check" in sys.argv:
        with open(OUT) as fh:
            same = json.load(fh) == build()
        print("[table] check " + ("ok" if same else f"FAILED: {os.path.relpath(OUT, ROOT)} differs; regenerate it"))
        sys.exit(0 if same else 1)
    else:
        t = build()
        with open(OUT, "w") as fh:
            json.dump(t, fh, indent=1)
            fh.write("\n")
        print(f"[table] {len(t['rows'])} rows, {len(t['proof_hash'])} proof-hash rows -> {os.path.relpath(OUT, ROOT)}")
