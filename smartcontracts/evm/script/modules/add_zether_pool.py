# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""zether-pool L2 (anonymity contract spec ZAP-66; CTR-TOK-30's Change of 2026-12-06, controller call 10): the Zether pool's
entries and views on the four Zether kinds in `entries.json`, group `O` (module `<Kind>O`), and the pool's errors in each
face's ABI-only interface (`face_abi.json`), sorted as the generator writes them. Each entry task adds its rows here.
Idempotent. usage (from smartcontracts/evm): python3 script/modules/add_zether_pool.py; then gen_faces.py. UNAUDITED tooling."""

import json

ZETHER = ("NormalZetherToken", "WrappedZetherToken", "NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")


def row(sel, name, mut, guard, params, ret):
    return {
        "sel": sel,
        "sig": f"{name}({','.join(p.split(' ')[0] for p in params)})",
        "name": name,
        "decl": "ZetherLayer",
        "kept": False,
        "mut": mut,
        "guard": guard,
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": ret,
        "ifaces": ["IZetherPool"],
        "vis": "external",
        "domain": "zether-pool",
        "group": "O",
    }


# Task 14: the four views of the resolution (ZAP-66)
ROWS = [
    row("363add85", "poolOn", "view", "", [], "bool _p0"),
    row("9695e195", "poolConfig", "view", "", [], "IFactoryToken.ZetherPoolConfig memory _p0"),
    row("728ab1b4", "poolSink", "view", "", [], "IZetherToken.G1 memory _p0"),
    row("3e0dc34e", "poolId", "view", "", [], "uint256 _p0"),
    # Task 15: the delivery records (ZAP-11)
    row(
        "d1ffd425",
        "poolDeliveries",
        "view",
        "",
        ["uint32 from", "uint32 n"],
        "ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory _p0",
    ),
    row("7f98440f", "poolDeliveryCount", "view", "", [], "uint64 _p0"),
]
# The kinds 10 / 11 only rows (ZAP-25: `poolExclude`, `poolAssocRoots`) go here, by their tasks.
REG_ONLY = []

U8 = lambda n: {"internalType": "uint8", "name": n, "type": "uint8"}  # noqa: E731
U256 = lambda n: {"internalType": "uint256", "name": n, "type": "uint256"}  # noqa: E731


def er(name, *inputs):
    return {"inputs": list(inputs), "name": name, "type": "error"}


# what `ZetherPoolLib.init` raises (Task 14), the entries' common check, the delivery check (Task 15)
ERRORS = [
    er("DeliveryMalformed"),
    er("DepositProofSystemNotBuilt"),
    er("PoolDisabled"),
    er("PoolKeyDigest", U8("circuitId")),
    er("ProbeGasLow", U256("gasLeft")),
]


def put(rows, item, key):
    rows[:] = [r for r in rows if r[key] != item[key]] + [item]
    rows.sort(key=lambda r: r[key])


E = json.load(open("script/modules/entries.json"))
E["imports"]["ZetherPoolTypes"] = "src/zether/pool/ZetherPoolTypes.sol"  # Task 15: the delivery record type
E["imports"] = dict(sorted(E["imports"].items()))
for k in ZETHER:
    for r in ROWS + (REG_ONLY if "Regulated" in k else []):
        put(E["kinds"][k], dict(r), "name")
open("script/modules/entries.json", "w").write(json.dumps(E, indent=1))
A = json.load(open("script/modules/face_abi.json"))
for k in ZETHER:
    for e in ERRORS:
        put(A["kinds"][k]["error"], dict(e), "name")
open("script/modules/face_abi.json", "w").write(json.dumps(A, indent=1))
