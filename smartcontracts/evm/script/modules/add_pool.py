# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Tasks 6, 7, 10 to 21 (plan 2026-12-05-pqz-anonymity-l2, controller call 9; PQP-0001, PQP-0002): the pool's first rows on the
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
# Task 11 (PQP-0021): step 2, unsigned, and its statement view
NOTE_IN, N = "(bytes32,address,uint64,(uint256,uint256),uint64)", "PqzPoolNoteIn calldata n"
ROWS += [
    row(
        "1a5abb1e",
        f"mtxPoolDepositComplete({NOTE_IN},bytes,{VERDICT})",
        "mtxPoolDepositComplete",
        "",
        "nonpayable",
        "nonReentrant",
        (N, PROOF, V),
    ),
    row("b331a93d", f"poolNoteInStatement({NOTE_IN})", "poolNoteInStatement", "bytes memory _p0", "view", "", (N,)),
]
# Task 12 (PQP-0024): the public deposit, signed in its arguments (`poolAuth`)
PUB = f"(bytes32,address,bytes32,uint64,uint8,{DIGEST},bytes16,{DELIVERY},uint256,uint256,uint64)"
ROWS += [
    row(
        "aa650add",
        f"mtxPoolDepositPublic({PUB},{SIG})",
        "mtxPoolDepositPublic",
        "",
        "nonpayable",
        "nonReentrant",
        ("PqzPoolPublicDeposit calldata d", "IUARegistry.UASig calldata poolAuth"),
    ),
]
# Task 13 (PQP-0026): the public withdraw, unsigned, and its statement view
WD = f"(bytes32,address,{DIGEST},{DIGEST},{DIGEST},{DIGEST},{DIGEST},bytes16,bytes32,uint64,address,uint64,bytes32,{DELIVERY},{DIGEST},uint64,uint64)"
W = "PqzPoolWithdraw calldata w"
ROWS += [
    row(
        "d7c20a13",
        f"mtxPoolWithdraw({WD},bytes,{VERDICT})",
        "mtxPoolWithdraw",
        "",
        "nonpayable",
        "nonReentrant",
        (W, PROOF, V),
    ),
    row("2a7f1cfd", f"poolWithdrawStatement({WD})", "poolWithdrawStatement", "bytes memory _p0", "view", "", (W,)),
]
# Task 14 (PQP-0027): the merged hidden withdraw, unsigned, and its statement view
WH = f"(bytes32,address,{DIGEST},{DIGEST},{DIGEST},{DIGEST},bytes16,bytes32,uint64,address,uint64,bytes32,bytes32,{DELIVERY},uint64)"
OUT = f"(bytes,bytes,bytes,{OPENING},{OPENING})"
WHP, OUTP = "PqzPoolWithdrawHidden calldata w", "PqzPoolOutput calldata out"
ROWS += [
    row(
        "576483d3",
        f"mtxPoolWithdrawHidden({WH},{OUT},bytes,{VERDICT})",
        "mtxPoolWithdrawHidden",
        "",
        "nonpayable",
        "nonReentrant",
        (WHP, OUTP, PROOF, V),
    ),
    row(
        "ae647193",
        f"poolWithdrawHiddenStatement({WH},{OUT})",
        "poolWithdrawHiddenStatement",
        "bytes memory _p0",
        "view",
        "",
        (WHP, OUTP),
    ),
]
# Task 15 (PQP-0028): the two-step hidden withdraw, both steps unsigned, and their statement views
SA = f"(bytes32,address,{DIGEST},{DIGEST},{DIGEST},{DIGEST},{DIGEST},bytes16,bytes32,{DIGEST},bytes8,address,uint64,bytes32,uint64,{DELIVERY},{DIGEST},uint64,uint64)"
SB = f"(bytes32,address,{DIGEST},uint64,bytes32,address,bytes32,uint64)"
SAP, SBP = "PqzPoolWithdrawStepA calldata w", "PqzPoolWithdrawStepB calldata b"
ROWS += [
    row(
        "a7787fc4",
        f"mtxPoolWithdrawStepA({SA},bytes,{VERDICT})",
        "mtxPoolWithdrawStepA",
        "",
        "nonpayable",
        "nonReentrant",
        (SAP, PROOF, V),
    ),
    row("f570c3f5", f"poolStepAStatement({SA})", "poolStepAStatement", "bytes memory _p0", "view", "", (SAP,)),
    row(
        "a8a42927",
        f"mtxPoolWithdrawStepB({SB},{OUT},bytes,{VERDICT})",
        "mtxPoolWithdrawStepB",
        "",
        "nonpayable",
        "nonReentrant",
        (SBP, OUTP, PROOF, V),
    ),
    row(
        "dcedb503",
        f"poolStepBStatement({SB},{OUT})",
        "poolStepBStatement",
        "bytes memory _p0",
        "view",
        "",
        (SBP, OUTP),
    ),
]
# Task 16 (PQP-0029): the link, unsigned, and its statement view
LO = f"(bytes32,address,{DIGEST},bytes32,address,bytes32,uint64)"
LK = "(bytes,bytes)"
LOP, LKP = "PqzPoolLinkOpen calldata o", "PqzPoolLink calldata link"
ROWS += [
    row(
        "dbf647e5",
        f"mtxPoolLink({LO},{LK},bytes,{VERDICT})",
        "mtxPoolLink",
        "",
        "nonpayable",
        "nonReentrant",
        (LOP, LKP, PROOF, V),
    ),
    row("f16718b0", f"poolLinkStatement({LO},{LK})", "poolLinkStatement", "bytes memory _p0", "view", "", (LOP, LKP)),
]
# Task 17 (PQP-0030): the ragequit, unsigned in its call (`poolAuth` in its arguments), and its statement view
RQ = f"(bytes32,address,bytes32,uint64,uint32,{DIGEST},uint8,uint64,uint64,bytes16,bytes32,uint64)"
RQP = "PqzPoolRagequit calldata r"
ROWS += [
    row(
        "b2e90c57",
        f"mtxPoolRagequit({RQ},{OUT},bytes,{SIG},{VERDICT})",
        "mtxPoolRagequit",
        "",
        "nonpayable",
        "nonReentrant",
        (RQP, OUTP, PROOF, "IUARegistry.UASig calldata poolAuth", V),
    ),
    row(
        "e0e9ce9b",
        f"poolRagequitStatement({RQ},{OUT})",
        "poolRagequitStatement",
        "bytes memory _p0",
        "view",
        "",
        (RQP, OUTP),
    ),
]
# Task 19 (PQP-0038): the ASP's post (`NAMED_ASP`), signed by `aspUA` in its arguments (`auth`)
ASP = f"(bytes32,address,{DIGEST},uint256,uint256,uint64)"
ROWS += [
    row(
        "138a259c",
        f"mtxPoolPostAspRoot({ASP},{SIG})",
        "mtxPoolPostAspRoot",
        "",
        "nonpayable",
        "nonReentrant",
        ("PqzPoolAspRoot calldata a", "IUARegistry.UASig calldata auth"),
    ),
]
# Task 21 (PQP-0042): the views of PQP-0009's records and the ordered pages (PqzPoolViewLib)
U64P, NFP, PG = ("uint64 from", "uint64 count"), ("PqzPoolDigest calldata nf",), "(uint64,uint64)"
ROWS += [
    row("f92b660e", "poolRoots()", "poolRoots", "PqzPoolDigest[30] memory _p0, uint64 _p1"),
    row("ccd6607e", f"poolLeaves{PG}", "poolLeaves", "PqzPoolDigest[] memory _p0", params=U64P),
    row("6fba79ed", "poolNextIndex()", "poolNextIndex", "uint64 _p0"),
    row("22fe4870", "poolReservedLeaves()", "poolReservedLeaves", "uint64 _p0"),
    row("7a23b679", f"poolNullifier({DIGEST})", "poolNullifier", "PqzPoolNullifierRecord memory _p0", params=NFP),
    row("64aa85d7", f"poolStepA({DIGEST})", "poolStepA", "PqzPoolStepARecord memory _p0", params=NFP),
    row("32bea3e7", f"poolLink({DIGEST})", "poolLink", "PqzPoolLinkRecord memory _p0", params=NFP),
    row("d2b397e1", "poolDeposit(uint64)", "poolDeposit", "PqzPoolDepositRecord memory _p0", params=("uint64 n",)),
    row("50ff3426", "poolDepositCount()", "poolDepositCount", "uint64 _p0"),
    row("aede5327", "poolDepositCount(bytes32)", "poolDepositCount", "uint64 _p0", params=("bytes32 ua",)),
    row("1b756246", "poolDepositAt(bytes32,uint64)", "poolDepositAt", "uint64 _p0", params=("bytes32 ua", "uint64 i")),
    row("f6f460ba", f"poolDeliveries{PG}", "poolDeliveries", "PqzPoolDeliveryRecord[] memory _p0", params=U64P),
    row("7f98440f", "poolDeliveryCount()", "poolDeliveryCount", "uint64 _p0"),
    row("ae68ca34", "poolAssocRoots()", "poolAssocRoots", "PqzPoolDigest[30] memory _p0, uint64 _p1, uint64 _p2"),
    row("ff52ec64", "poolAspRoots()", "poolAspRoots", "PqzPoolDigest[30] memory _p0, uint64 _p1"),
    row("6622d426", f"poolDeposits{PG}", "poolDeposits", "PqzPoolDepositRecord[] memory _p0", params=U64P),
    row("8943a7bb", f"poolCompletions{PG}", "poolCompletions", "uint64[] memory _p0, uint64 _p1", params=U64P),
    row("7b6d9490", f"poolSpends{PG}", "poolSpends", "PqzPoolSpendRecord[] memory _p0, uint64 _p1", params=U64P),
]
# Task 18 (PQP-0037, PQP-0110): the exclusion, on kinds 12 / 13 only (`CHAIN_DERIVED` exists there alone; bit 5)
REG = ("NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
REG_ROWS = [
    row(
        "034cfbb0",
        f"poolExclude(uint64,bytes32,{DIGEST}[],bytes32)",
        "poolExclude",
        "",
        "nonpayable",
        "nonReentrant",
        ("uint64 depositNo", "bytes32 ref", "PqzPoolDigest[] calldata path", "bytes32 chainUid_"),
    ),
]
REG_ERRORS = [
    {"inputs": [], "name": "PoolAlreadyExcluded", "type": "error"},
    {"inputs": [], "name": "PoolPathMismatch", "type": "error"},
    {"inputs": [], "name": "RefRequired", "type": "error"},
]
REG_EVENTS = [
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "uint64", "name": "depositNo", "type": "uint64"},
            {"indexed": False, "internalType": "bytes32", "name": "ref", "type": "bytes32"},
        ],
        "name": "PoolExcluded",
        "type": "event",
    },
]
U256 = {"internalType": "uint256", "name": "gasLeft", "type": "uint256"}
U64 = {"internalType": "uint64", "name": "depositNo", "type": "uint64"}
ERRORS = [
    # review B-4: raised in a linked library and bubbled through the face (op 13's answer; `validateEnv`'s publish order)
    {"inputs": [], "name": "PoolMerkleHashFailed", "type": "error"},
    {"inputs": [], "name": "PublishEnvVerifierNoPrecompile", "type": "error"},
    {"inputs": [], "name": "PublishPrecompileUnread", "type": "error"},
    {"inputs": [], "name": "PublishPoolScheduleNotInForce", "type": "error"},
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
    # Task 11 (PQP-0021; §6's common checks, first raised by step 2)
    {"inputs": [U64], "name": "PoolCreditConsumed", "type": "error"},
    {"inputs": [U64], "name": "PoolCreditUnknown", "type": "error"},
    {"inputs": [], "name": "PoolExpired", "type": "error"},
    {"inputs": [], "name": "PoolTokenMismatch", "type": "error"},
    # Task 12 (PQP-0024)
    {
        "inputs": [{"internalType": "uint64", "name": "denomination", "type": "uint64"}],
        "name": "PoolDenomination",
        "type": "error",
    },
    {"inputs": [], "name": "PoolFieldForMode", "type": "error"},
    # Task 13 (PQP-0026, §6's fee rules)
    {"inputs": [], "name": "NullifierSpent", "type": "error"},
    {"inputs": [], "name": "PoolAmountRange", "type": "error"},
    {"inputs": [], "name": "PoolFeeRecipient", "type": "error"},
    {"inputs": [], "name": "PoolFeeTooHigh", "type": "error"},
    {"inputs": [], "name": "PoolNotRelayer", "type": "error"},
    {"inputs": [], "name": "UnknownAspRoot", "type": "error"},
    {"inputs": [], "name": "UnknownRoot", "type": "error"},
    # Task 14 (PQP-0027)
    {
        "inputs": [{"internalType": "uint8", "name": "form", "type": "uint8"}],
        "name": "PoolWithdrawForm",
        "type": "error",
    },
    # Task 15 (PQP-0028)
    {
        "inputs": [{"internalType": "bytes32", "name": "ua", "type": "bytes32"}],
        "name": "PoolRecipientRefused",
        "type": "error",
    },
    {"inputs": [], "name": "PoolStepAConsumed", "type": "error"},
    {"inputs": [], "name": "PoolStepAUnknown", "type": "error"},
    # Task 16 (PQP-0029)
    {"inputs": [], "name": "PoolLinkDone", "type": "error"},
    {"inputs": [], "name": "PoolLinkPending", "type": "error"},
    {"inputs": [], "name": "PoolLinkUnknown", "type": "error"},
    # Task 17 (PQP-0030)
    {"inputs": [], "name": "PoolLeafUnknown", "type": "error"},
    {"inputs": [], "name": "PoolNotDepositor", "type": "error"},
    {"inputs": [], "name": "PoolPayoutKind", "type": "error"},
    # Task 21 (PQP-0042's page bound: the factory's error)
    {"inputs": [{"internalType": "uint256", "name": "n", "type": "uint256"}], "name": "PageTooLarge", "type": "error"},
]

B32 = lambda n, i: {"indexed": i, "internalType": "bytes32", "name": n, "type": "bytes32"}
NF = {
    "components": [
        {"internalType": "uint256", "name": "w0", "type": "uint256"},
        {"internalType": "uint256", "name": "w1", "type": "uint256"},
    ],
    "indexed": False,
    "internalType": "struct PqzPoolDigest",
    "name": "nf",
    "type": "tuple",
}
# Task 20 (section 6, a deferred fee redirected; PQP-0071)
REG_EVENTS.append(
    {
        "anonymous": False,
        "inputs": [
            NF,
            B32("from", False),
            B32("to", False),
            {"indexed": False, "internalType": "uint64", "name": "amount", "type": "uint64"},
        ],
        "name": "PoolFeeRedirected",
        "type": "event",
    }
)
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
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "uint64", "name": "depositNo", "type": "uint64"},
            {"indexed": False, "internalType": "uint32", "name": "leafIndex", "type": "uint32"},
            {
                "components": [
                    {"internalType": "uint256", "name": "w0", "type": "uint256"},
                    {"internalType": "uint256", "name": "w1", "type": "uint256"},
                ],
                "indexed": False,
                "internalType": "struct PqzPoolDigest",
                "name": "leaf",
                "type": "tuple",
            },
        ],
        "name": "PoolDeposited",
        "type": "event",
    },
    # Task 12 (PQP-0009, PQP-0081)
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "uint64", "name": "index", "type": "uint64"},
            {"indexed": False, "internalType": "uint32", "name": "leafIndex", "type": "uint32"},
        ],
        "name": "PoolDelivery",
        "type": "event",
    },
    # Task 13 (PQP-0026)
    {
        "anonymous": False,
        "inputs": [
            {
                "components": [
                    {"internalType": "uint256", "name": "w0", "type": "uint256"},
                    {"internalType": "uint256", "name": "w1", "type": "uint256"},
                ],
                "indexed": False,
                "internalType": "struct PqzPoolDigest",
                "name": "nf",
                "type": "tuple",
            },
            {"indexed": False, "internalType": "uint32", "name": "changeIndex", "type": "uint32"},
            B32("recipient", False),
            {"indexed": False, "internalType": "uint64", "name": "amount", "type": "uint64"},
            {"indexed": False, "internalType": "uint64", "name": "fee", "type": "uint64"},
        ],
        "name": "PoolWithdrawn",
        "type": "event",
    },
    # Task 14 (PQP-0027)
    {
        "anonymous": False,
        "inputs": [
            {
                "components": [
                    {"internalType": "uint256", "name": "w0", "type": "uint256"},
                    {"internalType": "uint256", "name": "w1", "type": "uint256"},
                ],
                "indexed": False,
                "internalType": "struct PqzPoolDigest",
                "name": "nf",
                "type": "tuple",
            },
            {"indexed": False, "internalType": "uint32", "name": "changeIndex", "type": "uint32"},
            B32("recipient", False),
            {"indexed": False, "internalType": "uint64", "name": "fee", "type": "uint64"},
        ],
        "name": "PoolWithdrawHidden",
        "type": "event",
    },
    # Task 15 (PQP-0028)
    {
        "anonymous": False,
        "inputs": [
            NF,
            {"indexed": False, "internalType": "uint32", "name": "changeIndex", "type": "uint32"},
            B32("recipient", False),
            {"indexed": False, "internalType": "uint64", "name": "fee", "type": "uint64"},
            {"indexed": False, "internalType": "uint64", "name": "feeB", "type": "uint64"},
        ],
        "name": "PoolStepA",
        "type": "event",
    },
    {
        "anonymous": False,
        "inputs": [
            NF,
            B32("recipient", False),
            {"indexed": False, "internalType": "uint64", "name": "feeB", "type": "uint64"},
        ],
        "name": "PoolStepB",
        "type": "event",
    },
    # Task 16 (PQP-0029)
    {"anonymous": False, "inputs": [NF], "name": "PoolLinked", "type": "event"},
    # Task 17 (PQP-0030)
    {
        "anonymous": False,
        "inputs": [
            NF,
            {"indexed": False, "internalType": "uint64", "name": "depositNo", "type": "uint64"},
            {"indexed": False, "internalType": "uint32", "name": "leafIndex", "type": "uint32"},
        ],
        "name": "PoolRagequit",
        "type": "event",
    },
    # Task 19 (PQP-0038)
    {
        "anonymous": False,
        "inputs": [
            dict(NF, name="root"),
            {"indexed": False, "internalType": "uint64", "name": "seq", "type": "uint64"},
        ],
        "name": "PoolAspRoot",
        "type": "event",
    },
]

# The relocation pass before Task 26 (owner 2026-12-16, CTR-TOK-0030's Change): step 1's signed twin (selector 5bec8e40)
# runs in the module that carries the kind's other UA-signed PQZ twins, Q on kinds 5, 12, 13 and P on kind 4 (its Q is full).
TWIN_GROUP = {
    "NormalPqzToken": "P",
    "WrappedPqzToken": "Q",
    "NormalPqzRegulatedToken": "Q",
    "WrappedPqzRegulatedToken": "Q",
}

E = json.load(open("script/modules/entries.json"))
for k in PQZ:
    es = E["kinds"][k]
    have = {e["sig"] for e in es}
    es.extend(dict(r) for r in ROWS + (REG_ROWS if k in REG else []) if r["sig"] not in have)
    for e in es:
        if e["sel"] == "5bec8e40":
            e["group"] = TWIN_GROUP[k]
# Tasks 10-19: the rows name them
for n in (
    "PqzPoolAspRoot",
    "PqzPoolDelivery",
    "PqzPoolDeliveryRecord",
    "PqzPoolDepositRecord",
    "PqzPoolDigest",
    "PqzPoolLink",
    "PqzPoolLinkOpen",
    "PqzPoolLinkRecord",
    "PqzPoolNullifierRecord",
    "PqzPoolNoteIn",
    "PqzPoolOutput",
    "PqzPoolPublicDeposit",
    "PqzPoolRagequit",
    "PqzPoolSpendRecord",
    "PqzPoolStepARecord",
    "PqzPoolWithdraw",
    "PqzPoolWithdrawHidden",
    "PqzPoolWithdrawStepA",
    "PqzPoolWithdrawStepB",
):
    E["imports"][n] = "src/pqz/pool/PqzPoolTypes.sol"
E["imports"] = dict(sorted(E["imports"].items()))
with open("script/modules/entries.json", "w") as f:
    json.dump(E, f, indent=1)
    f.write("\n")

A = json.load(open("script/modules/face_abi.json"))
for k in PQZ:
    errs = A["kinds"][k]["error"]
    names = {e["name"] for e in errs}
    errs.extend(e for e in ERRORS + (REG_ERRORS if k in REG else []) if e["name"] not in names)
    errs.sort(key=lambda e: e["name"])
    evs = A["kinds"][k]["event"]
    have = {e["name"] for e in evs}
    evs.extend(e for e in EVENTS + (REG_EVENTS if k in REG else []) if e["name"] not in have)
    evs.sort(key=lambda e: e["name"])
with open("script/modules/face_abi.json", "w") as f:
    json.dump(A, f, indent=1)
