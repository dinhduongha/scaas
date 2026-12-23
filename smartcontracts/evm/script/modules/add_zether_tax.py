# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment.md §5) on kinds 10 and 11: in
`entries.json`, the entry (its signed overload in no interface) and the views of `IZetherTaxToken` in module Z (their bodies in `ZetherLayer`, over `ZetherTaxLib`). Idempotent.
Selectors by `cast sig`. usage (from smartcontracts/evm): python3 script/modules/add_zether_tax.py; then gen_faces.py.
UNAUDITED tooling."""

import json
import subprocess

KINDS = ("NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")
G1 = "(bytes32,bytes32,bytes32,bytes32)"
LEG = f"({G1},{G1},{G1},{G1})"
PAY = (
    f"(uint64,uint64,uint256,bytes16,bytes32,{G1},{G1},{G1},bytes,{LEG},{LEG},{LEG},uint8,uint32,uint64,uint32,uint64,"
    "uint64,uint32,uint64,bytes32,bytes,uint64,bytes,uint64)"
)
ENVELOPE = "(bytes32,uint256,uint256,uint256,uint32,address,uint256,address)"
UASIG = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])"
ABI = {
    "IZetherTaxToken.ZetherTaxPay": PAY,
    "MetaTxLib.UAEnvelope": ENVELOPE,
    "IUARegistry.UASig": UASIG,
}  # a parameter's type as the selector spells it
T = "IZetherTaxToken.ZetherTaxPay calldata t"
# name, parameters, returns, guard
ROWS = [
    (
        "mtxConfidentialPayWithTax",
        ["MetaTxLib.UAEnvelope calldata e", T, "bytes calldata proof", "IUARegistry.UASig calldata auth"],
        "bytes32 _p0",
        "nonReentrant",
    ),
    ("mtxConfidentialPayWithTax", [T, "bytes calldata proof"], "bytes32 _p0", "nonReentrant"),
    ("taxedEntry", ["bytes32 entryRef"], "IZetherTaxToken.TaxedEntry memory _p0", ""),
    ("payEnvelope", ["bytes32 entryRef", "uint8 role"], "bytes memory envelope, uint64 kemVersion", ""),
    ("taxedCreditAt", ["bytes32 ua", "uint64 pendingSeq"], "bytes32 _p0", ""),
    ("proofSystemIdTax", [], "bytes32 _p0", ""),
    ("taxStatement", [T, "bytes32 envelopeBinding"], "bytes memory _p0", ""),
]


def row(name, params, returns, guard):
    types = [p.split(" ")[0] for p in params]
    sig = f"{name}({','.join(ABI.get(t, t) for t in types)})"
    sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
    return {
        "sel": sel,
        "sig": f"{name}({','.join(types)})",
        "name": name,
        "decl": "ZetherLayer",
        "kept": False,
        "mut": "nonpayable" if guard else "view",
        "guard": guard,
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": returns,
        "ifaces": [] if types[0:1] == ["MetaTxLib.UAEnvelope"] else ["IZetherTaxToken"],
        "vis": "external",
        "domain": "zether-tax",
        "group": "Z",
    }


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
for k in KINDS:
    names = {r["name"] for r in new}
    E["kinds"][k] = [e for e in E["kinds"][k] if e["name"] not in names] + new
    if "IZetherTaxToken" not in E["interfaces"][k]:
        E["interfaces"][k].append("IZetherTaxToken")
E["imports"]["IZetherTaxToken"] = "src/zether/IZetherTaxToken.sol"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(new), "rows on", " ".join(KINDS))
