# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The credit index and the origin of every Zether transfer (spec 2026-12-27-payment-from-state.md, PFS-0001, PFS-0002, PFS-0008): in
`entries.json`, `creditAt` in place of the tax interface's `taxedCreditAt`, `shieldAt` and `entryOrigin`, all of `IZetherToken` in module Z on
kinds 2, 3, 10 and 11 (their bodies in `ZetherLayer`). Idempotent; no other row moves. Selectors by `cast sig`.
usage (from smartcontracts/evm): python3 script/modules/add_credit_index.py; then gen_faces.py. UNAUDITED tooling."""

import json
import subprocess

PATH = "script/modules/entries.json"
KINDS = ("NormalZetherToken", "WrappedZetherToken", "NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")
# name, the ABI's types, the parameters, the returns
ROWS = [
    ("creditAt", "bytes32,uint64", ["ZetherTypes.UA ua", "uint64 pendingSeq"], "bytes32 _p0"),
    (
        "shieldAt",
        "bytes32,uint64",
        ["ZetherTypes.UA ua", "uint64 pendingSeq"],
        "bytes32 payer, uint64 amount, uint64 blockNumber",
    ),
    ("entryOrigin", "bytes32", ["bytes32 entryRef"], "bytes32 fromUA, uint64 counter"),
]


def row(name, types, params, returns):
    sig = f"{name}({types})"
    sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": "ZetherLayer",
        "kept": False,
        "mut": "view",
        "guard": "",
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": returns,
        "ifaces": ["IZetherToken"],
        "vis": "external",
        "domain": "zether",
        "group": "Z",
    }


E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
gone = {r["name"] for r in new} | {"taxedCreditAt"}
for k in KINDS:
    at = next(i for i, e in enumerate(E["kinds"][k]) if e["name"] in gone or e["name"] == "transferMemo")
    kept = [e for e in E["kinds"][k] if e["name"] not in gone]
    at -= sum(e["name"] in gone for e in E["kinds"][k][:at])
    E["kinds"][k] = kept[:at] + new + kept[at:]
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(new), "rows on", " ".join(KINDS))
