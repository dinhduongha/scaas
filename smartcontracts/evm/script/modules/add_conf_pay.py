# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §5, PTX-0030 to PTX-0035): in `entries.json`, the two
forms of `mtxConfidentialPayWithTax` and the views of `IPqzTaxedPayment` on kinds 12 and 13, in module R (their bodies in
`PqzTaxLayer`, over `PqzTaxLib`). The argument struct's types are read from `PqzTaxLib`'s type string. Idempotent.
Selectors by `cast sig`; the enveloped form's is also `PqzTaxLayer.PAY_WITH_TAX_TWIN`.
usage (from smartcontracts/evm): python3 script/modules/add_conf_pay.py; then gen_faces.py."""

import json
import re
import subprocess

KINDS = ("NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
I = "IPqzTaxedPayment"
SIG = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])"
ENV = "(bytes32,uint256,uint256,uint256,uint32,address,uint256,address)"
VERDICT = f"((address,uint256,bytes32,bytes32,bytes32,uint32,uint64),{SIG})"

fields = re.search(r'"PqzPayWithTaxArgs\((.*?)\)', open("src/pqz/PqzTaxLib.sol").read()).group(1).split(",")
ARGS = "(" + ",".join(f.split(" ")[0] for f in fields).replace("PqzOpening", "(bytes,bytes32,bytes)") + ")"

T = (ARGS, f"{I}.PqzPayWithTaxArgs calldata t")
PROOF = ("bytes", "bytes calldata proof")
PQZ_AUTH = (SIG, "IUARegistry.UASig calldata pqzAuth")
HINT = ("bytes", "bytes calldata accHint")
V = (VERDICT, "IPqzToken.PqzSignedVerdict calldata pqzVerdict")
VIEW = f"{I}.TaxedBlobView memory"
# name, parameters, returns, mutability, in the interface
ROWS = [
    ("mtxConfidentialPayWithTax", [T, PROOF, PQZ_AUTH, HINT, V], "bytes32 _p0", "nonpayable", True),
    (
        "mtxConfidentialPayWithTax",
        [
            (ENV, "MetaTxLib.UAEnvelope calldata e"),
            T,
            PROOF,
            PQZ_AUTH,
            HINT,
            (SIG, "IUARegistry.UASig calldata auth"),
            V,
        ],
        "bytes32 _p0",
        "nonpayable",
        False,
    ),
    ("taxStatement", [T, ("bytes32", "bytes32 binding")], "bytes memory _p0", "view", True),
    ("proofSystemIdTax", [], "bytes32 _p0", "view", True),
    ("taxedBlob", [("address", "address blob")], f"{VIEW} _p0", "view", True),
    ("taxedEntry", [("bytes32", "bytes32 entryRef")], f"address blob, {VIEW} record", "view", True),
    ("taxedFeeOf", [("bytes32", "bytes32 entryRef")], "bool stored, uint64 fee, uint64 verifierFee", "view", True),
]


def row(name, params, returns, mut, declared):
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
        "ifaces": [I] if declared else [],
        "vis": "external",
        "domain": "pqz",
        "group": "R",
    }


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
names = {r["name"] for r in new}
for k in KINDS:
    E["kinds"][k] = [e for e in E["kinds"][k] if e["name"] not in names] + new
    if I not in E["interfaces"][k]:
        E["interfaces"][k].append(I)
E["imports"][I] = "src/pqz/IPqzTaxedPayment.sol"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(new), "rows on", " ".join(KINDS), "; twin", new[1]["sel"])
