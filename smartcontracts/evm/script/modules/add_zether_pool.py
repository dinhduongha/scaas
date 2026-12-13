# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""zether-pool L2 (anonymity contract spec ZAP-0066; CTR-TOK-0030's Change of 2026-12-06, controller call 10): the Zether pool's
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


# Task 14: the four views of the resolution (ZAP-0066)
ROWS = [
    row("363add85", "poolOn", "view", "", [], "bool _p0"),
    row("9695e195", "poolConfig", "view", "", [], "IFactoryToken.ZetherPoolConfig memory _p0"),
    row("728ab1b4", "poolSink", "view", "", [], "IZetherToken.G1 memory _p0"),
    row("3e0dc34e", "poolId", "view", "", [], "uint256 _p0"),
    # Task 15: the delivery records (ZAP-0011)
    row(
        "d1ffd425",
        "poolDeliveries",
        "view",
        "",
        ["uint32 from", "uint32 n"],
        "ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory _p0",
    ),
    row("7f98440f", "poolDeliveryCount", "view", "", [], "uint64 _p0"),
    # Task 17: the public deposit (ZAP-0017, ZAP-0018) and the deposit and tree views (ZAP-0066)
    row(
        "fb4a3796",
        "mtxPoolDepositPublic",
        "nonpayable",
        "nonReentrant",
        [
            "bytes32 depositor",
            "uint64 denomination",
            "bytes32 rightPair",
            "bytes16 salt",
            "uint64 nonce",
            "ZetherPoolTypes.ZetherPoolDelivery calldata delivery",
            "uint64 validUntilBlock",
            "IUARegistry.UASig calldata auth",
        ],
        "bytes32 _p0",
    ),
    # Task 18: the hidden deposit (ZAP-0015, ZAP-0016)
    row(
        "0eec98a1",
        "mtxPoolDepositHidden",
        "nonpayable",
        "nonReentrant",
        [
            "IZetherToken.ZetherMulti calldata t",
            "bytes calldata transferProof",
            "bytes32 leaf",
            "ZetherPoolTypes.ZetherPoolSigma calldata sigma",
            "bytes calldata depositProof",
            "ZetherPoolTypes.ZetherPoolDelivery calldata delivery",
            "uint64 validUntilBlock",
            "IUARegistry.UASig calldata auth",
        ],
        "bytes32 _p0",
    ),
    row("29077565", "poolDeposit", "view", "", ["bytes32 label"], "ZetherPoolTypes.ZetherPoolDepositRecord memory _p0"),
    row("b2669655", "poolNonce", "view", "", ["bytes32 ua"], "uint64 _p0"),
    row("20010585", "poolLeaves", "view", "", ["uint32 from", "uint32 n"], "bytes32[] memory _p0"),
    row("6fba79ed", "poolNextIndex", "view", "", [], "uint64 _p0"),
    row("f92b660e", "poolRoots", "view", "", [], "bytes32[30] memory _p0, uint64 _p1"),
    row("50ff3426", "poolDepositCount", "view", "", [], "uint64 _p0"),
    # Task 19: the withdraw, public amount (ZAP-0019 to ZAP-0021), unsigned; the nullifier record (ZAP-0008, ZAP-0066)
    row(
        "f69aeb82",
        "mtxPoolWithdraw",
        "nonpayable",
        "nonReentrant",
        [
            "ZetherPoolTypes.ZetherPoolWithdraw calldata w",
            "ZetherPoolTypes.ZetherPoolDelivery calldata delivery",
            "ZetherPoolTypes.ZetherPoolAuditorLink calldata link",
            "bytes calldata proof",
        ],
        "",
    ),
    row(
        "6aa20f69", "poolNullifier", "view", "", ["bytes32 nf"], "ZetherPoolTypes.ZetherPoolNullifierRecord memory _p0"
    ),
    # Task 20: the ragequit (ZAP-0022, ZAP-0023), signed by the label's depositor
    row(
        "34c9c351",
        "mtxPoolRagequit",
        "nonpayable",
        "nonReentrant",
        [
            "bytes32 label",
            "uint32 leafIndex",
            "uint64 amount",
            "bytes32 nullifier",
            "uint64 validUntilBlock",
            "bytes calldata proof",
            "IUARegistry.UASig calldata auth",
        ],
        "",
    ),
    # Task 21: the auditor link record of a withdraw (ZAP-0013, ZAP-0066)
    row(
        "e97d0754",
        "poolAuditorLink",
        "view",
        "",
        ["bytes32 nf"],
        "ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory _p0",
    ),
    # Task 22: the hidden-amount withdraw (ZAP-0061 to ZAP-0063), unsigned; its credit record (ZAP-0013, ZAP-0066)
    row(
        "e34ee4dc",
        "mtxPoolWithdrawHidden",
        "nonpayable",
        "nonReentrant",
        [
            "ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w",
            "ZetherPoolTypes.ZetherPoolCredit calldata credit",
            "ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma",
            "ZetherPoolTypes.ZetherPoolDelivery calldata delivery",
            "ZetherPoolTypes.ZetherPoolAuditorLink calldata link",
            "bytes calldata proof",
        ],
        "",
    ),
    row("0f83155c", "poolCredit", "view", "", ["bytes32 nf"], "ZetherPoolTypes.ZetherPoolCreditRecord memory _p0"),
    # Task 23: the ASP's root (ZAP-0026), signed by `aspUA`; the ASP ring (ZAP-0066)
    row(
        "18d24710",
        "mtxPoolSetAspRoot",
        "nonpayable",
        "nonReentrant",
        ["bytes32 root", "uint64 seq", "uint64 validUntilBlock", "IUARegistry.UASig calldata auth"],
        "",
    ),
    row("ff52ec64", "poolAspRoots", "view", "", [], "bytes32[30] memory _p0, uint64 _p1"),
    # Task 24: the ordered deposit pages (ZAP-0012, ZAP-0066), every kind
    row(
        "267b4191",
        "poolDeposits",
        "view",
        "",
        ["uint32 from", "uint32 n"],
        "bytes32[] memory _p0, ZetherPoolTypes.ZetherPoolDepositRecord[] memory _p1",
    ),
    # Task 26: the ordered spend pages (ZAP-0066, ZAP-0056), every kind
    row(
        "cb61d703",
        "poolSpends",
        "view",
        "",
        ["uint32 from", "uint32 n"],
        "ZetherPoolTypes.ZetherPoolSpendRecord[] memory _p0, uint64 _p1",
    ),
]
# The kinds 10 / 11 only rows (ZAP-0025: `poolExclude`, `poolAssocRoots`; Task 24), `freeze`'s guard on the exclusion
REG_ONLY = [
    row(
        "7f687dd7",
        "poolExclude",
        "nonpayable",
        "nonReentrant",
        ["bytes32 label", "bytes32 ref", "bytes32[32] calldata siblings", "bytes32 chainUid_"],
        "",
    ),
    row("ae68ca34", "poolAssocRoots", "view", "", [], "bytes32[30] memory _p0, uint32 _p1, uint32 _p2"),
]

U8 = lambda n: {"internalType": "uint8", "name": n, "type": "uint8"}  # noqa: E731
U256 = lambda n: {"internalType": "uint256", "name": n, "type": "uint256"}  # noqa: E731


def er(name, *inputs):
    return {"inputs": list(inputs), "name": name, "type": "error"}


# what `ZetherPoolLib.init` raises (Task 14), the entries' common check, the delivery check (Task 15), the public
# deposit's (Task 17), the hidden deposit's (Task 18), the withdraw's (Task 19), the ragequit's (Task 20), the auditor
# link's (Task 21), the hidden withdraw's (Task 22), the ASP root's (Task 23), the exclusion's (Task 24)
ERRORS = [
    er("AssociationPathStale"),
    er("LabelExcluded"),
    er("AspSeq"),
    er("PoolFieldForMode"),
    er("BadCredit"),
    er("BadCreditSigma"),
    er("BadOpeningPok"),
    er("PoolAuditorCopy"),
    er("AuditorLinkRequired"),
    er("BadAuditorLink"),
    er("LabelUnknown"),
    er("LeafUnknown"),
    er("AspRootForbidden"),
    er("AuditorLinkForbidden"),
    er("DeliveryForbidden"),
    er("FeeWithoutRelayer"),
    er("NullifierSpent"),
    er("PoolLeg"),
    er("PoolPayee"),
    er("TreeFull"),
    er("UnknownAspRoot"),
    er("UnknownRoot"),
    er("DeliveryMalformed"),
    er("DenominationUnknown"),
    er("DepositProofSystemNotBuilt"),
    er("Expired", U256("validUntilBlock")),
    er("LabelTaken"),
    er("NotAField"),
    er("PoolDecoyFee"),
    er("PoolDisabled"),
    er("PoolKeyDigest", U8("circuitId")),
    er("PoolNonce"),
    er("ProbeGasLow", U256("gasLeft")),
    er("PublicDepositsOff"),
]


def ev(name, *inputs):
    return {"anonymous": False, "inputs": list(inputs), "name": name, "type": "event"}


def arg(t, n, indexed):
    return {"indexed": indexed, "internalType": t, "name": n, "type": t}


# the pool's events (Task 17: ZAP-0016, ZAP-0018; Task 19: ZAP-0021; Task 20: ZAP-0023; Task 22: ZAP-0063; Task 23: ZAP-0026;
# Task 24: ZAP-0025)
EVENTS = [
    ev("PoolLabelExcluded", arg("bytes32", "label", True), arg("bytes32", "ref", False)),
    ev("PoolAspRoot", arg("bytes32", "root", False), arg("uint64", "seq", False)),
    ev(
        "PoolWithdrawnHidden",
        arg("bytes32", "nullifier", True),
        arg("bytes32", "recipient", True),
        arg("bytes32", "relayer", False),
        arg("uint64", "fee", False),
        arg("uint32", "changeIndex", False),
    ),
    ev(
        "PoolRagequit",
        arg("bytes32", "label", True),
        arg("bytes32", "depositor", True),
        arg("bytes32", "nullifier", True),
        arg("uint64", "amount", False),
    ),
    ev(
        "PoolWithdrawn",
        arg("bytes32", "nullifier", True),
        arg("uint8", "leg", False),
        arg("bytes32", "recipient", True),
        arg("uint64", "amount", False),
        arg("bytes32", "relayer", False),
        arg("uint64", "fee", False),
        arg("uint32", "changeIndex", False),
    ),
    ev(
        "PoolDeposited",
        arg("bytes32", "label", True),
        arg("bytes32", "depositor", True),
        arg("uint32", "leafIndex", False),
        arg("uint8", "source", False),
        arg("bytes32", "entryRef", False),
    ),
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
    for e in EVENTS:
        put(A["kinds"][k]["event"], dict(e), "name")
open("script/modules/face_abi.json", "w").write(json.dumps(A, indent=1))
