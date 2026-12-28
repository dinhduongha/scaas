# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The views that find a payment from state (spec 2026-12-27-payment-from-state.md), in `entries.json`:
- PFS-0001, PFS-0002, PFS-0008: `creditAt` in place of the tax interface's `taxedCreditAt`, `shieldAt` and `entryOrigin` of
  `IZetherToken`, in module Z on kinds 2, 3, 10 and 11 (bodies in `ZetherLayer`);
- PFS-0009: `pqzShieldPayers` of `IPqzToken`, in module Q on kinds 4, 5, 12 and 13 (body in `PqzLayer`);
- PFS-0011: `taxedEntry` of `IPqzTaxedPayment` returns the landing beside the blob's record, on kinds 12 and 13;
- PFS-0015: `verifierFeeVersion` and `verifierFeeAt` of `IPqzToken`, in module Q; `taxedFeeOf` goes;
- PFS-0031: `verifierAt` of `IPqzToken`, in module Q;
- PFS-0023: `operatorRefOf` of `IRegulatedToken` on the six regulated kinds, in module W beside `operatorTransfer`; `legOf` of
  the wrapped kinds returns the reason of `disableWrap` too.
Idempotent; no other row moves. Selectors by `cast sig`.
usage (from smartcontracts/evm): python3 script/modules/add_payment_state.py; then gen_faces.py. UNAUDITED tooling."""

import json
import subprocess

PATH = "script/modules/entries.json"
SLOT = ["bytes32 ua", "uint64 keyVersion", "uint64 index"]
# the scheme, the layer, the interface, the module, the row they stand before, the rows a view replaced, then the views: name, the
# ABI's types, the parameters, the returns
TABLE = [
    (
        "Zether",
        ("ZetherLayer", "IZetherToken", "zether", "Z"),
        "transferMemo",
        {"taxedCreditAt"},
        [
            ("creditAt", "bytes32,uint64", ["ZetherTypes.UA ua", "uint64 pendingSeq"], "bytes32 _p0"),
            (
                "shieldAt",
                "bytes32,uint64",
                ["ZetherTypes.UA ua", "uint64 pendingSeq"],
                "bytes32 payer, uint64 amount, uint64 blockNumber",
            ),
            ("entryOrigin", "bytes32", ["bytes32 entryRef"], "bytes32 fromUA, uint64 counter"),
        ],
    ),
    (
        "Pqz",
        ("PqzLayer", "IPqzToken", "pqz", "Q"),
        "pqzPendingCt",
        {"taxedFeeOf"},
        [
            (
                "pqzShieldPayers",
                "bytes32,uint64,uint64,uint256,uint256",
                [*SLOT, "uint256 from", "uint256 max"],
                "IPqzToken.ShieldPayer[] memory _p0",
            ),
            ("verifierAt", "uint32", ["uint32 epoch"], "bytes32 _p0"),
            ("verifierFeeVersion", "", [], "uint16 _p0"),
            ("verifierFeeAt", "uint16", ["uint16 version"], "uint64 fee, uint64 fromBlock, uint64 inForceFrom"),
        ],
    ),
]


def row(where, name, types, params, returns):
    decl, iface, domain, group = where
    sig = f"{name}({types})"
    sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": decl,
        "kept": False,
        "mut": "view",
        "guard": "",
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": returns,
        "ifaces": [iface],
        "vis": "external",
        "domain": domain,
        "group": group,
    }


def place(k, new, before, replaced=frozenset()):
    gone = {r["name"] for r in new} | replaced
    at = next(i for i, e in enumerate(E["kinds"][k]) if e["name"] in gone or e["name"] == before)
    kept = [e for e in E["kinds"][k] if e["name"] not in gone]
    E["kinds"][k] = kept[:at] + new + kept[at:]


E = json.load(open(PATH))
for scheme, where, before, replaced, views in TABLE:
    new = [row(where, *v) for v in views]
    for k in (f"{w}{scheme}{r}Token" for w in ("Normal", "Wrapped") for r in ("", "Regulated")):
        place(k, new, before, replaced)
REF = ("operatorRefOf", "bytes32", ["bytes32 account"], "bytes32 _p0")
for k in (f"{w}{s}RegulatedToken" for w in ("Normal", "Wrapped") for s in ("", "Zether", "Pqz")):
    place(k, [row(("RegulatedBase", "IRegulatedToken", "regulated", "W"), *REF)], "operatorTransfer")
LEG = "uint96 num, uint96 den, uint256 reserve, uint8 decimals_, bool wrapEnabled, bytes32 disableReason"
for k, rows in E["kinds"].items():
    for e in rows:
        if e["name"] == "legOf":
            e["returns"] = LEG
VIEW = "IPqzTaxedPayment.TaxedBlobView memory record, IPqzTaxedPayment.TaxedLanding memory landing"
for k in ("NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"):
    next(e for e in E["kinds"][k] if e["name"] == "taxedEntry")["returns"] = f"address blob, {VIEW}"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json written")
