# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool's taxed payment (spec 2026-12-22-pqz-pool-taxed-payment.md §7, PPX-0040, PPX-0041): in `entries.json`,
`mtxPoolPayWithTax`, its statement view and `poolTaxPsid()` on kinds 12 and 13, in module O (their bodies in `PqzTaxLayer`,
over `PqzPoolTaxLib`). The structs' types are read from `PqzPoolTypes.sol`. Idempotent. Selectors by `cast sig`.
usage (from smartcontracts/evm): python3 script/modules/add_pool_tax.py; then gen_faces.py."""

import json
import re
import subprocess

KINDS = ("NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
I, TYPES = "IPqzPoolTax", "src/pqz/pool/PqzPoolTypes.sol"
SIG = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])"
VERDICT = f"((address,uint256,bytes32,bytes32,bytes32,uint32,uint64),{SIG})"
KNOWN = {"PqzPoolDigest": "(uint256,uint256)", "IPqzToken.PqzOpening": "(bytes,bytes32,bytes)"}


def tuple_of(name):
    """The ABI tuple of struct `name`, from its declaration."""
    body = re.search(rf"^struct {name} \{{(.*?)^\}}", open(TYPES).read(), re.S | re.M).group(1)
    types = re.findall(r"^    ([\w.]+) \w+;", body, re.M)
    return "(" + ",".join(KNOWN.get(t, t) for t in types) + ")"


B = (tuple_of("PqzPoolPayWithTax"), "PqzPoolPayWithTax calldata b")
OUT = (tuple_of("PqzPoolTaxOutput"), "PqzPoolTaxOutput calldata out")
PROOF = ("bytes", "bytes calldata proof")
V = (VERDICT, "IPqzToken.PqzSignedVerdict calldata pqzVerdict")
ROWS = [
    ("mtxPoolPayWithTax", [B, OUT, PROOF, V], "", "nonpayable"),
    ("poolPayWithTaxStatement", [B, OUT], "bytes memory _p0", "view"),
    ("poolTaxPsid", [], "bytes32 _p0", "view"),
]


def row(name, params, returns, mut):
    sig = f"{name}({','.join(t for t, _ in params)})"
    sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": "PqzTaxLayer",
        "kept": False,
        "mut": mut,
        "guard": "nonReentrant" if mut == "nonpayable" else "",
        "params": [p for _, p in params],
        "names": [p.split(" ")[-1] for _, p in params],
        "returns": returns,
        "ifaces": [I],
        "vis": "external",
        "domain": "pool",
        "group": "O",
    }


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
names = {r["name"] for r in new}
for k in KINDS:
    E["kinds"][k] = [e for e in E["kinds"][k] if e["name"] not in names] + new
    if I not in E["interfaces"][k]:
        E["interfaces"][k].append(I)
E["imports"][I] = "src/pqz/pool/IPqzPoolTax.sol"
for t in ("PqzPoolPayWithTax", "PqzPoolTaxOutput"):
    E["imports"][t] = TYPES
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", " ".join(f"{r['name']} {r['sel']}" for r in new), "on", " ".join(KINDS))
