# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Tasks 6 and 7 (plan 2026-12-05-pqz-anonymity-l2, controller call 9; PQP-0001, PQP-0002): the pool's first rows on the
four PQZ kinds in `entries.json`, group `O` (the pool's module, id 13; `IPqzPool` declares them for callers, the face
inherits no interface of its own), and the errors a creation reverts with in each face's ABI-only interface (`face_abi.json`), sorted as the generator writes them.
Idempotent. usage (from smartcontracts/evm): python3 script/modules/add_pool.py; then gen_faces.py. UNAUDITED tooling."""

import json

PQZ = ("NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")


def row(sel, sig, name, ret, mut="view", guard="", params=()):
    return {
        "sel": sel,
        "sig": sig,
        "name": name,
        "decl": "PqzPoolLayer",
        "kept": False,
        "mut": mut,
        "guard": guard,
        "params": list(params),
        "names": [p.split()[-1] for p in params],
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
# Task 10 (PQP-0020): step 1, its signed twin and its statement view
ENV = "(bytes32,uint256,uint256,uint256,uint32,address,uint256,address)"
OPENING = "(bytes,bytes32,bytes)"
ARGS = f"(uint64,uint256,uint256,bytes32,uint64,bytes32,bytes32,bytes16,bytes32,bytes,bytes,bytes,bytes,bytes,bytes,{OPENING},{OPENING})"
SIG = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])"
VERDICT = f"((address,uint256,bytes32,bytes32,bytes32,uint32,uint64),{SIG})"
DIGEST, DELIVERY = "(uint256,uint256)", "(uint8,bytes,bytes,bytes)"
T, C, D = (
    "IPqzToken.PqzTransferArgs calldata t",
    "PqzPoolDigest calldata commitment",
    "PqzPoolDelivery calldata delivery",
)
PROOF, PQA, HINT = "bytes calldata proof", "IUARegistry.UASig calldata pqzAuth", "bytes calldata accHint"
V = "IPqzToken.PqzSignedVerdict calldata pqzVerdict"
DEP = "mtxPoolDepositHidden"
ROWS += [
    row(
        "5bec8e40",
        f"{DEP}({ENV},{ARGS},{DIGEST},{DELIVERY},bytes,{SIG},bytes,{SIG},{VERDICT})",
        DEP,
        "bytes32 _p0",
        "nonpayable",
        "nonReentrant",
        ("MetaTxLib.UAEnvelope calldata e", T, C, D, PROOF, PQA, HINT, "IUARegistry.UASig calldata auth", V),
    ),
    row(
        "306ef4b4",
        f"{DEP}({ARGS},{DIGEST},{DELIVERY},bytes,{SIG},bytes,{VERDICT})",
        DEP,
        "bytes32 _p0",
        "nonpayable",
        "nonReentrant",
        (T, C, D, PROOF, PQA, HINT, V),
    ),
    row(
        "fe15708b",
        f"poolDepositHiddenStatement({ARGS},{DIGEST},{DELIVERY},bytes32)",
        "poolDepositHiddenStatement",
        "bytes memory _p0",
        "view",
        "",
        (T, C, D, "bytes32 binding"),
    ),
]
U256 = {"internalType": "uint256", "name": "gasLeft", "type": "uint256"}
ERRORS = [
    {"inputs": [], "name": "PoolSinkKeyMismatch", "type": "error"},
    {"inputs": [], "name": "PoolUnsupportedOnThisChain", "type": "error"},
    {"inputs": [], "name": "PoolUnsupportedSet", "type": "error"},
    {"inputs": [U256], "name": "ProbeGasLow", "type": "error"},
    # Task 10 (PQP-0005, PQP-0007, PQP-0009, PQP-0020, PQP-0070, PQP-0081)
    {"inputs": [], "name": "DeliveryMalformed", "type": "error"},
    {"inputs": [], "name": "PoolDepositsFull", "type": "error"},
    {"inputs": [], "name": "PoolDisabled", "type": "error"},
    {"inputs": [], "name": "PoolNotCanonical", "type": "error"},
    {
        "inputs": [{"internalType": "bytes32", "name": "ua", "type": "bytes32"}],
        "name": "PoolNotAdmitted",
        "type": "error",
    },
    {"inputs": [], "name": "PoolSinkRequired", "type": "error"},
    {"inputs": [], "name": "PoolSinkReserved", "type": "error"},
    {"inputs": [], "name": "TreeFull", "type": "error"},
]

B32 = lambda n, i: {"indexed": i, "internalType": "bytes32", "name": n, "type": "bytes32"}
EVENTS = [
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "uint64", "name": "n", "type": "uint64"},
            B32("depositor", True),
            B32("entryRef", False),
        ],
        "name": "PoolDepositPending",
        "type": "event",
    },
]

E = json.load(open("script/modules/entries.json"))
for k in PQZ:
    es = E["kinds"][k]
    have = {e["sig"] for e in es}
    es.extend(r for r in ROWS if r["sig"] not in have)
for n in ("PqzPoolDelivery", "PqzPoolDigest"):  # Task 10: the step-1 rows name them
    E["imports"][n] = "src/pqz/pool/PqzPoolTypes.sol"
E["imports"] = dict(sorted(E["imports"].items()))
with open("script/modules/entries.json", "w") as f:
    json.dump(E, f, indent=1)
    f.write("\n")

A = json.load(open("script/modules/face_abi.json"))
for k in PQZ:
    errs = A["kinds"][k]["error"]
    names = {e["name"] for e in errs}
    errs.extend(e for e in ERRORS if e["name"] not in names)
    errs.sort(key=lambda e: e["name"])
    evs = A["kinds"][k]["event"]
    have = {e["name"] for e in evs}
    evs.extend(e for e in EVENTS if e["name"] not in have)
    evs.sort(key=lambda e: e["name"])
with open("script/modules/face_abi.json", "w") as f:
    json.dump(A, f, indent=1)
