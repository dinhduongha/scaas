#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The calibration of the second auditor's precompile rows (plan 2026-12-27-second-auditor, step PC; CTR-PQZ-0011), by the
steps, the rule over passes, the quiet check and the install of 2026-12-26-tax-calib.py. It waits for the owner's word and a
quiet machine; only `dry`, `rows` and `--self-test` read no clock.

  python3 -I pqz-core/nethermind/runs/2026-12-30-aud2-calib.py rows          the rows to price and each step's selection
      ... dry | estimate | run | price | install | --self-test               as 2026-12-26-tax-calib.py
  PQZ_SET=<set> (default n2304-kmax4096), image `CALIB=1 PQZ_SET=<set> build-image.sh aud2cal-<set>`

A pass is three steps (a set without a pool: aud2 alone):
  aud2  ops 18 and 19 and C's op 5 under PQZL_AUD2_ID    controls: op 5's rows of the built ids
  mds   ops 20 to 22 under the mds ids                   control: op 11's longest row of the mds pool id
  p2    ops 20 to 22 under the p2 ids                    control: op 11's longest row of the p2 pool id
`install` replaces each marked row, its `provisional` gone (n2304-kmax4096: chain/engine-pqz.json, and by the same rows
chain/scaas-testnet/genesis.json; else the set's provisional file, ops 18, 19 and 5). UNAUDITED tooling."""

import importlib.util
import json
import os
import sys

_f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "2026-12-26-tax-calib.py")
_s = importlib.util.spec_from_file_location("tax_calib", _f)
T = importlib.util.module_from_spec(_s)
_s.loader.exec_module(T)

AUD2 = T.names()["pqzl_aud2_id"]
T.NAME, T.LABEL, T.ESTIMATE = "aud2", f"aud2cal-{T.SET}", os.path.join(T.NM, "bin", "aud2-estimate")
T.POOL_OPS, T.ORDINARY, T.ORDINARY_ROWS = (20, 21, 22), "5,18,19", 13
T.FLOOR_PRICE = {}
T.priced = lambda r: r["op"] in T.POOL_OPS or r["id"].lower().removeprefix("0x") == AUD2


def steps():
    s = {"aud2": ["--ops", "5,18,19"]}
    for m, (control, rows) in T.pool_rows().items():
        s[m] = ["--ops", "11,13,20,21,22", "--pool-rows", ",".join([control, *rows])]
    return s


def want_rows():
    """the ordinary rows of the set's provisional file under PQZL_AUD2_ID, the pool rows of its vectors"""
    f = os.path.join(T.NM, "chain", f"engine-pqz-provisional-{T.SET.split('-')[0]}.json")
    rows = [r for r in json.load(open(f))["schedules"][0]["pqz"] if T.priced(r)]
    pool = [s.split(":") for _, sel in T.pool_rows().values() for s in sel]
    return [(r["op"], r["id"][2:10], r["stmtLen"]) for r in rows] + [(int(o), i, int(n)) for o, i, n in pool]


def install():
    rc = tax_install()
    if T.SET == "n2304-kmax4096":  # the next reset's genesis holds the same schedules
        g = os.path.join(T.NM, "chain", "scaas-testnet", "genesis.json")
        text = open(g).read()
        j = json.loads(text)
        end = text[len(text.rstrip("\n")) :]
        if json.dumps(j, indent=1) + end != text:
            sys.exit("genesis.json is not json.dumps(indent=1): a rewrite would touch other lines")
        new = json.load(open(os.path.join(T.NM, "chain", "engine-pqz.json")))["schedules"]
        same = lambda ss: [dict(s, pqz=[r for r in s["pqz"] if not T.priced(r)]) for s in ss]
        if same(j["engine"]["Pqz"]["schedules"]) != same(new):
            sys.exit("genesis.json and engine-pqz.json differ in another row: nothing written to genesis.json")
        j["engine"]["Pqz"]["schedules"] = new
        with open(g, "w") as o:
            o.write(json.dumps(j, indent=1) + end)
        print("chain/scaas-testnet/genesis.json: engine-pqz.json's schedules (genesis-hash.py: the hash must not move)")
    return rc


def rows():
    for step, args in steps().items():
        print(f"{step}: {' '.join(args)}")
    for r in want_rows():
        print("| {} | {} | {} |".format(*r))
    print(f"{len(want_rows())} rows")
    return 0


tax_install, T.steps, T.want_rows, T.install = T.install, steps, want_rows, install

if __name__ == "__main__":
    sys.exit(rows()) if sys.argv[1:] == ["rows"] else T.main(__doc__)
