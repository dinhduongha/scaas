# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The taxed confidential payment's configuration (spec 2026-12-22-pqz-taxed-payment.md §3.3, PTX-0005 to PTX-0008): in
`entries.json`, the setters and views of `IConfidentialTax` on the kinds that offer it, in module R (their bodies in
`RegulatedBase`, over `ConfTaxLib`). Idempotent. Selectors by `cast sig`.
usage (from smartcontracts/evm): python3 script/modules/add_conf_tax.py; then gen_faces.py."""

import json
import subprocess

KINDS = (
    "NormalZetherRegulatedToken",
    "WrappedZetherRegulatedToken",
    "NormalPqzRegulatedToken",
    "WrappedPqzRegulatedToken",
)
CLASS = "IConfidentialTax.ConfTaxClass"
# name, parameters, returns ("" for a setter)
ROWS = [
    (
        "setConfTaxClass",
        "uint8 taxClass,uint8 taxMode,uint32 rateMinPpm,uint32 rateMaxPpm,bool capped,uint64 floor,bytes32 chainUid_",
        "",
    ),
    ("retireConfTaxClass", "uint8 taxClass,bytes32 chainUid_", ""),
    ("confTaxClasses", "", f"{CLASS}[] memory _p0"),
    ("confTaxClass", "uint8 taxClass", f"{CLASS} memory _p0"),
    ("liveTaxClassCount", "", "uint256 _p0"),
    ("setConfMinAmt", "uint64 minAmt,bytes32 chainUid_", ""),
    ("confMinAmt", "", "uint64 minAmt, uint64 pendingMinAmt, uint64 eta"),
    ("setConfFeeFloors", "uint32 feeRatePpm,uint64 feeFloor,bytes32 chainUid_", ""),
    (
        "confFeeFloors",
        "",
        "uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta",
    ),
    ("setConfTaxAccount", "bytes32 account,bytes32 chainUid_", ""),
    ("confTaxAccount", "", "bytes32 _p0"),
    ("setTaxAccountOf", "bytes32 seller,bytes32 account,bytes32 chainUid_", ""),
    ("taxAccountOf", "bytes32 seller", "bytes32 _p0"),
]


def row(name, params, returns):
    ps = params.split(",") if params else []
    sig = f"{name}({','.join(p.split(' ')[0] for p in ps)})"
    sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": "RegulatedBase",
        "kept": False,
        "mut": "view" if returns else "nonpayable",
        "guard": "" if returns else "nonReentrant",
        "params": ps,
        "names": [p.split(" ")[-1] for p in ps],
        "returns": returns,
        "ifaces": ["IConfidentialTax"],
        "vis": "external",
        "domain": "regulated",
        "group": "R",
    }


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
for k in KINDS:
    names = {r["name"] for r in new}
    E["kinds"][k] = [e for e in E["kinds"][k] if e["name"] not in names] + new
    if "IConfidentialTax" not in E["interfaces"][k]:
        E["interfaces"][k].append("IConfidentialTax")
E["imports"]["IConfidentialTax"] = "src/regulated/IRegulatedToken.sol"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(new), "rows on", " ".join(KINDS))
