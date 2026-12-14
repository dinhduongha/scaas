# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Tasks 6 and 7 (plan 2026-12-05-pqz-anonymity-l2, controller call 9; PQP-0001, PQP-0002): the pool's first rows on the
four PQZ kinds in `entries.json`, group `O` (the pool's module, id 13; `IPqzPool` declares them for callers, the face
inherits no interface of its own), and the errors a creation reverts with in each face's ABI-only interface (`face_abi.json`), sorted as the generator writes them.
Idempotent. usage (from smartcontracts/evm): python3 script/modules/add_pool.py; then gen_faces.py. UNAUDITED tooling."""

import json

PQZ = ("NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")


def row(sel, sig, name, ret):
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": "PqzPoolLayer",
        "kept": False,
        "mut": "view",
        "guard": "",
        "params": [],
        "names": [],
        "returns": ret,
        "ifaces": [],
        "vis": "external",
        "domain": "pool",
        "group": "O",
    }


ROWS = [
    row("363add85", "poolOn()", "poolOn", "bool _p0"),
    row("9695e195", "poolConfig()", "poolConfig", "IFactoryToken.PqzPoolConfig memory _p0"),
    # Task 7 (PQP-0003, PQP-0005)
    row("1c2aef86", "poolConstant()", "poolConstant", "uint256[6] memory _p0"),
    row("728ab1b4", "poolSink()", "poolSink", "bytes32 _p0, address _p1, bytes32 _p2"),
    row("91e0318f", "poolPsid()", "poolPsid", "bytes32 _p0"),
    row("bd6765c5", "poolWithdrawForm()", "poolWithdrawForm", "uint8 _p0"),
    row("e8086ae0", "poolAssocStep()", "poolAssocStep", "uint8 _p0"),
]
U256 = {"internalType": "uint256", "name": "gasLeft", "type": "uint256"}
ERRORS = [
    {"inputs": [], "name": "PoolSinkKeyMismatch", "type": "error"},
    {"inputs": [], "name": "PoolUnsupportedOnThisChain", "type": "error"},
    {"inputs": [], "name": "PoolUnsupportedSet", "type": "error"},
    {"inputs": [U256], "name": "ProbeGasLow", "type": "error"},
]

E = json.load(open("script/modules/entries.json"))
for k in PQZ:
    es = E["kinds"][k]
    have = {e["sig"] for e in es}
    es.extend(r for r in ROWS if r["sig"] not in have)
with open("script/modules/entries.json", "w") as f:
    json.dump(E, f, indent=1)
    f.write("\n")

A = json.load(open("script/modules/face_abi.json"))
for k in PQZ:
    errs = A["kinds"][k]["error"]
    names = {e["name"] for e in errs}
    errs.extend(e for e in ERRORS if e["name"] not in names)
    errs.sort(key=lambda e: e["name"])
with open("script/modules/face_abi.json", "w") as f:
    json.dump(A, f, indent=1)
