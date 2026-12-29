# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The taxed confidential payment's configuration (spec 2026-12-22-pqz-taxed-payment.md §3.3, PTX-0005 to PTX-0008) and the
views of the tax words' versions (PFS-0010, PFS-0014): in `entries.json`, the setters and views of `IConfidentialTax` on the
kinds that offer it, in module R, and `taxRateAt` of `IRegulatedToken` on the six regulated kinds, in module P beside `taxConfig`
(their bodies in `RegulatedBase`, over `ConfTaxLib` and `RegulatedLib`). Idempotent: a row keeps its place. Selectors by `cast sig`.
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
    ("confTaxClassAt", "uint8 taxClass,uint16 version", "IConfidentialTax.TaxTerms memory terms, uint64 inForceFrom"),
    ("liveTaxClassCount", "", "uint256 _p0"),
    ("setConfMinAmt", "uint64 minAmt,bytes32 chainUid_", ""),
    ("confMinAmt", "", "uint64 minAmt, uint64 pendingMinAmt, uint64 eta, uint16 version"),
    ("confMinAmtAt", "uint16 version", "uint64 minAmt, uint64 inForceFrom"),
    ("setConfFeeFloors", "uint32 feeRatePpm,uint64 feeFloor,bytes32 chainUid_", ""),
    (
        "confFeeFloors",
        "",
        "uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta, uint16 version",
    ),
    ("confFeeFloorsAt", "uint16 version", "uint32 feeRateLo, uint64 feeFloor, uint64 inForceFrom"),
    ("setConfTaxAccount", "bytes32 account,bytes32 chainUid_", ""),
    ("confTaxAccount", "", "bytes32 _p0"),
    ("setTaxAccountOf", "bytes32 seller,bytes32 account,bytes32 chainUid_", ""),
    ("taxAccountOf", "bytes32 seller", "bytes32 _p0"),
]
RATE = ("taxRateAt", "uint16 version", "uint32 ratePpm, uint64 inForceFrom")


def row(name, params, returns, iface="IConfidentialTax", domain="regulated", group="R"):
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
        "ifaces": [iface],
        "vis": "external",
        "domain": domain,
        "group": group,
    }


def put(entries, rows, after):
    """Each of `rows` in the place it has, a new one behind `after`, the row before it in `rows` or, for the first, the entry named."""
    for r in rows:
        at = next((i for i, e in enumerate(entries) if e["name"] == r["name"]), None)
        if at is not None:
            entries[at] = r
        else:
            here = next((i for i, e in enumerate(entries) if e["name"] == after), len(entries) - 1)
            entries.insert(here + 1, r)
        after = r["name"]


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
rate = row(*RATE, "IRegulatedToken", "pay", "P")
for k in E["kinds"]:
    if "Regulated" in k:
        put(E["kinds"][k], [rate], "taxConfig")
for k in KINDS:
    put(E["kinds"][k], new, "")
    if "IConfidentialTax" not in E["interfaces"][k]:
        E["interfaces"][k].append("IConfidentialTax")
E["imports"]["IConfidentialTax"] = "src/regulated/IRegulatedToken.sol"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(new), "rows on", " ".join(KINDS))
