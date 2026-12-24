# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The auditor named by the sender (spec 2026-12-24-auditor-by-sender.md, CTR-GOV-0037) on the Zether kinds 2, 3, 10 and 11: in
`entries.json`, the list's setters and views with the shared auditor's (`setAuditorKey`, `auditorKeyOf`, `auditorState`), each
forwarded by the face straight to the linked library `ZetherAuditorLib` (the row's `lib`, no body module), and `auditorUA`,
`auditorCheck` on every payment entry; in `face_abi.json`, their events and errors. Run after `add_auditor.py zether` and
`add_zether_tax.py`; idempotent. usage (from smartcontracts/evm): python3 script/modules/add_auditor_list.py; then gen_faces.py.
UNAUDITED tooling."""

import json
import subprocess

KINDS = ("NormalZetherToken", "WrappedZetherToken", "NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")
LIB = "ZetherAuditorLib"
UID = "bytes32 chainUid_"
UA = "bytes32 auditorUA"
# name, parameters, returns; a setter returns nothing
ROWS = [
    ("setAuditorKey", ["bytes calldata newKey", "uint32 epoch", "bytes calldata pop", UID], ""),
    ("enrolAuditorKey", ["bytes calldata key", "bytes calldata pop", UID], ""),
    ("enableAuditor", [UA, UID], ""),
    ("disableAuditor", [UA, UID], ""),
    ("setUaAuditor", ["bytes32 ua", UA, UID], ""),
    ("setUaAuditorGroup", ["bytes32 ua", "uint32 group", UID], ""),
    ("setGroupAuditor", ["uint32 group", UA, UID], ""),
    ("auditorKeyOf", ["bytes32 entryRef"], "bytes memory _p0"),
    ("auditorState", [], "uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status"),
    ("auditorListed", [UA], "bool listed, bool shared"),
    ("listedAuditor", [UA], "bool enabled, uint64 eta, bytes memory key"),
    ("auditorOf", ["bytes32 ua"], "uint8 level, bytes32 auditorUA"),
    ("uaAuditorState", ["bytes32 ua"], "bytes32 auditorUA, uint32 group"),
    ("groupAuditor", ["uint32 group"], "bytes32 auditorUA"),
    ("entryAuditorUA", ["bytes32 entryRef"], "bytes32 auditorUA"),
    ("entryAuditorMeta", ["bytes32 entryRef"], "bool shared, uint8 auditorCheck, uint32 epoch"),
]
PAY = (
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxConfidentialTransferSingle",
    "mtxConfidentialPayWithTax",
    "taxStatement",
)
FIELDS = [UA, "uint8 auditorCheck"]
B32 = lambda n: {"internalType": "bytes32", "name": n, "type": "bytes32"}  # noqa: E731
U32 = lambda n: {"internalType": "uint32", "name": n, "type": "uint32"}  # noqa: E731
U64 = lambda n: {"internalType": "uint64", "name": n, "type": "uint64"}  # noqa: E731
U8 = lambda n: {"internalType": "uint8", "name": n, "type": "uint8"}  # noqa: E731
EVENTS = {
    "AuditorEnrolled": [B32("auditor"), U64("eta")],
    "AuditorEnabled": [B32("auditor"), U64("eta")],
    "AuditorDisabled": [B32("auditor")],
    "UaAuditorSet": [dict(B32("ua"), indexed=True), B32("auditor")],
    "UaAuditorGroupSet": [dict(B32("ua"), indexed=True), U32("group")],
    "GroupAuditorSet": [dict(U32("group"), indexed=True), B32("auditor")],
}
ERRORS = {
    "AuditorNotListed": [B32("auditorUA")],
    "AuditorNotAssigned": [B32("auditorUA"), B32("resolved")],
    "AuditorAlreadyListed": [B32("auditorUA")],
    "BadAuditorCheck": [U8("auditorCheck")],
    "AuditorGroupZero": [],
}


def cast_sig(sig):
    return subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]


def types(params):
    return ",".join(p.split(" ")[0] for p in params)


def row(name, params, returns):
    sig = f"{name}({types(params)})"
    setter = params[-1:] == [UID]
    return {
        "sel": cast_sig(sig),
        "sig": sig,
        "name": name,
        "decl": LIB,
        "kept": False,
        "mut": "nonpayable" if setter else "view",
        "guard": "nonReentrant" if setter else "",
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": returns,
        "ifaces": ["IZetherToken"],
        "vis": "external",
        "domain": "zether",
        "group": "Z",
        "lib": LIB,
    }


def named(e, abi):
    """A payment row with the two fields before its last bytes argument (the proof) or, in the statement view, its binding."""
    if FIELDS[0] in e["params"]:
        return e
    at = next(i for i, p in enumerate(e["params"]) if p.endswith((" proof", " envelopeBinding")))
    e = dict(e, params=e["params"][:at] + FIELDS + e["params"][at:])
    e["names"] = [p.rsplit(" ", 1)[1] for p in e["params"]]
    e["sig"] = f"{e['name']}({types(e['params'])})"
    e["sel"] = cast_sig(f"{e['name']}({','.join(abi.get(p.split(' ')[0], p.split(' ')[0]) for p in e['params'])})")
    return e


G1 = "(bytes32,bytes32,bytes32,bytes32)"
LEG = f"({G1},{G1},{G1},{G1})"
ABI = {
    "IZetherToken.ZetherSingle": f"(uint64,uint64,uint256,bytes16,bytes32,{G1},{G1},{G1},{G1},{G1},{G1})",
    "IZetherToken.ZetherMulti": f"(uint64,uint64,uint256,bytes16,bytes32,uint256,{G1},{G1},{G1},{LEG}[],bytes)",
    "IZetherTaxToken.ZetherTaxPay": f"(uint64,uint64,uint256,bytes16,bytes32,{G1},{G1},{G1},bytes,{LEG},{LEG},{LEG},uint8,uint32,uint64,uint32,uint64,"
    "uint64,uint32,uint64,bytes32,bytes,uint64,bytes,uint64)",
    "MetaTxLib.UAEnvelope": "(bytes32,uint256,uint256,uint256,uint32,address,uint256,address)",
    "IUARegistry.UASig": "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])",
}
PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
names = {r["name"] for r in new}
for k in KINDS:
    rows = [named(e, ABI) if e["name"] in PAY else e for e in E["kinds"][k] if e["name"] not in names]
    E["kinds"][k] = rows + [dict(r) for r in new]
E["imports"][LIB] = "src/zether/ZetherAuditorLib.sol"
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
PATH = "script/modules/face_abi.json"
A = json.load(open(PATH))
for k in KINDS:
    for key, items in (("event", EVENTS), ("error", ERRORS)):
        rows = [r for r in A["kinds"][k][key] if r["name"] not in items]
        for n, inputs in items.items():
            r = {"inputs": inputs, "name": n, "type": key}
            if key == "event":
                r = {"anonymous": False, **r, "inputs": [{"indexed": False, **i} for i in inputs]}
            rows.append(r)
        A["kinds"][k][key] = sorted(rows, key=lambda r: r["name"])
with open(PATH, "w") as f:
    f.write(json.dumps(A, indent=1))
print("entries.json:", len(new), "library rows on", " ".join(KINDS))
