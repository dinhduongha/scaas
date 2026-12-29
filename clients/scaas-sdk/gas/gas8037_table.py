#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T2 (ARCH-POS-0033): the measurement table, every figure as regular, state and regular + state, and per chain
profile whether it fits (regular <= the transaction cap, regular + state <= the block). Reads the pin file
smartcontracts/evm/test/vectors/sdk_gas/*.json, the SDK table clients/scaas-sdk/gas/reference/, the chain profiles and the
round's forge logs (git-ignored, smartcontracts/evm/runs/2026-11-30-gas8037-*.log); writes
clients/scaas-sdk/gas/gas-8037-table.json. Nothing it reads is changed (the pins and reference.json move in plan task 4).
A log that is not here keeps the committed table's rows of it; a table that would lose a committed row is never written.

  python3 -I clients/scaas-sdk/gas/gas8037_table.py           write the table
  python3 -I clients/scaas-sdk/gas/gas8037_table.py --self-check
  python3 -I clients/scaas-sdk/gas/gas8037_table.py --check    the committed table equals what the inputs give

Limits per chain profile (controller call, ARCH-POS-0033): the regular cap is 2^24 (EIP-7825; every EVM target runs Amsterdam),
lowered by a chain profile's own `txGasCap` below it; the total cap is the block gas limit, lowered by a `txGasCap` above 2^24
(Arbitrum's 32 M, Moonbeam's 52 M: a transaction's whole gas there). Polkadot Hub is left out (its gas is no Ethereum
gas, NET-EVM-0017). The SCaaS testnet's block: 200,000,000 (its config, the M20 runner's TargetBlockGasLimit).
"""

import collections
import glob
import json
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
EVM = os.path.join(ROOT, "smartcontracts", "evm")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate  # the measurement and reference loaders (ARCH-POS-0041)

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
    # one file per measured contract (ARCH-POS-0041), merged by the generator's loader: a key in two files refused (G-4)
    m = generate.load_measurements(os.path.join(EVM, "test", "vectors", "sdk_gas"))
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
    ref = generate.load_table(os.path.join(ROOT, "clients", "scaas-sdk", "gas", "reference"))  # ARCH-POS-0041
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
    with open(f) as fh:
        return fh.readlines()


def kept(f, part, mine):
    """The committed table's rows of the log `f` when it is not here (the logs are git-ignored); None: read the log."""
    if os.path.exists(f):
        return None
    print(f"[table] {os.path.basename(f)} is not here: its committed rows are kept", file=sys.stderr)
    with open(OUT) as fh:
        return [{k: v for k, v in r.items() if k != "misfit"} for r in json.load(fh)[part] if mine(r)]


def lost(new, old):
    """What `new` lacks of `old`: a row name (as often as it stands there) or a proof-hash row (set, system, form)."""

    def names(t):
        c = collections.Counter(r["row"] for r in t["rows"])
        return c + collections.Counter((r["set"], r["system"], r["form"]) for r in t["proof_hash"])

    return sorted(map(str, names(old) - names(new)))


LINE = re.compile(r"^\s*(.*?)\s*gas: regular / state / total (\d+) (\d+) (\d+)")
FULL = re.compile(r"^\s*full tx regular / state / total (\d+) (\d+) (\d+)")


def pqz_rows(s):
    f = os.path.join(RUNS, f"2026-11-30-gas8037-pqz-{s}.log")
    old = kept(f, "rows", lambda r: r["row"].startswith(f"pqz {s} "))
    if old is not None:
        return old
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
    old = kept(f, "rows", lambda r: r["row"].startswith(f"{prefix} {leaves} ({contract}): "))
    if old is not None:
        return old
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
    old = kept(f, "proof_hash", lambda r: True)
    if old is not None:
        return old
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
    with open(OUT) as fh:
        t = json.load(fh)
    assert lost(t, t) == []
    for part, i in (("rows", 0), ("rows", -1), ("proof_hash", 0)):  # one row of each kind taken out is seen
        cut = {**t, part: t[part][:i] + t[part][i + 1 :] if i >= 0 else t[part][:-1]}
        assert len(lost(cut, t)) == 1, part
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
        with open(OUT) as fh:
            gone = lost(t, json.load(fh))
        if gone:
            sys.exit(f"[table] REFUSED: {len(gone)} committed rows would be lost, the first: {gone[0]}")
        with open(OUT, "w") as fh:
            json.dump(t, fh, indent=1)
            fh.write("\n")
        print(f"[table] {len(t['rows'])} rows, {len(t['proof_hash'])} proof-hash rows -> {os.path.relpath(OUT, ROOT)}")
