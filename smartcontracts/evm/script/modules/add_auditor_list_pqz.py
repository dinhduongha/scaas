# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The auditor named by the sender (spec 2026-12-24-auditor-by-sender.md, CTR-GOV-0037) on the PQZ kinds 4, 5, 12 and 13: in
`entries.json`, the list's setters and views with the shared auditor's two views, each forwarded by the face straight to the
linked library `PqzAuditorLib` (the row's `lib`, no body module; `setAuditorUA` and `enrolAuditorUA` under the library's own
selector, `libsel`, for their struct), and `auditorUA`, `auditorKeyVersion`, `auditorCheck` on every payment entry and
statement view; in `face_abi.json`, their events and errors. Run after `add_auditor.py pqz` and `add_conf_pay.py`; idempotent.
usage (from smartcontracts/evm): python3 script/modules/add_auditor_list_pqz.py; then gen_faces.py. UNAUDITED tooling."""

import json
import re
import subprocess

KINDS = ("NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
LIB = "PqzAuditorLib"
UID = "bytes32 chainUid_"
UA = "bytes32 auditorUA"
# name, parameters, returns; a setter returns nothing
ROWS = [
    ("enableAuditor", [UA, UID], ""),
    ("disableAuditor", [UA, UID], ""),
    ("setUaAuditor", ["bytes32 ua", UA, UID], ""),
    ("setUaAuditorGroup", ["bytes32 ua", "uint32 group", UID], ""),
    ("setGroupAuditor", ["uint32 group", UA, UID], ""),
    ("auditorState", [], "uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status"),
    ("auditorUAOf", ["bytes32 entryRef"], "bytes32 _p0"),
    ("auditorListed", [UA], "bool listed, bool shared"),
    ("listedAuditor", [UA], "bool enabled, uint64 eta, uint64 keyVersion"),
    ("auditorOf", ["bytes32 ua"], "uint8 level, bytes32 auditorUA, uint64 keyVersion"),
    ("uaAuditorState", ["bytes32 ua"], "bytes32 auditorUA, uint32 group"),
    ("groupAuditor", ["uint32 group"], "bytes32 auditorUA"),
    ("entryAuditorUA", ["bytes32 entryRef"], "bytes32 auditorUA"),
    ("entryAuditorMeta", ["bytes32 entryRef"], "bool shared, uint8 auditorCheck, uint32 epoch"),
]
# the statement views name the three before their binding, the payments before the proof
PAY = re.compile(
    r"mtxConfidentialTransfer(Single)?(Compact)?|mtxConfidentialPayWithTax|transfer(Single)?Statement|taxStatement"
)
FIELDS = [UA, "uint64 auditorKeyVersion", "uint8 auditorCheck"]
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
    "AuditorKeyMoved": [B32("auditorUA"), U64("signedVersion"), U64("currentVersion")],
    "AuditorConsentRequired": [B32("auditorUA")],
}


def cast_sig(sig):
    return subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]


def split(sig):
    """The top-level types of `name(...)`."""
    out, depth, cur = [], 0, ""
    for c in sig[sig.index("(") + 1 : -1]:
        if c == "," and depth == 0:
            out, cur = out + [cur], ""
            continue
        depth += (c == "(") - (c == ")")
        cur += c
    return out + [cur] if cur else out


def signed(e, types):
    e["sig"] = f"{e['name']}({','.join(types)})"
    return dict(e, sel=cast_sig(e["sig"]), names=[p.rsplit(" ", 1)[1] for p in e["params"]])


def row(name, params, returns):
    setter = params[-1:] == [UID]
    e = {
        "sel": "",
        "sig": "",
        "name": name,
        "decl": LIB,
        "kept": False,
        "mut": "nonpayable" if setter else "view",
        "guard": "nonReentrant" if setter else "",
        "params": params,
        "names": [],
        "returns": returns,
        "ifaces": ["IPqzToken"],
        "vis": "external",
        "domain": "pqz",
        "group": "Q",
        "lib": LIB,
    }
    return signed(e, [p.split(" ")[0] for p in params])


def named(e):
    if FIELDS[0] in e["params"]:
        return e
    at = next(i for i, p in enumerate(e["params"]) if p in ("bytes calldata proof", "bytes32 binding"))
    types = split(e["sig"])
    e = dict(e, params=e["params"][:at] + FIELDS + e["params"][at:])
    return signed(e, types[:at] + [p.split(" ")[0] for p in FIELDS] + types[at:])


def enrol(es):
    """`setAuditorUA`'s row in the library, and `enrolAuditorUA`'s as it, without the epoch."""
    e = next(e for e in es if e["name"] == "setAuditorUA")
    e.update(decl=LIB, lib=LIB, libsel=True)
    e = dict(e, name="enrolAuditorUA")
    types = split(e["sig"])
    e["params"] = ["bytes32 auditor"] + e["params"][2:]
    return signed(e, types[:1] + types[2:])


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
new = [row(*r) for r in ROWS]
names = {r["name"] for r in new} | {"enrolAuditorUA"}
for k in KINDS:
    rows = [named(e) if PAY.fullmatch(e["name"]) else e for e in E["kinds"][k] if e["name"] not in names]
    E["kinds"][k] = rows + [enrol(rows)] + [dict(r) for r in new]
E["imports"][LIB] = "src/pqz/PqzAuditorLib.sol"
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
