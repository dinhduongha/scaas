# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Which errors a contract's caller can receive and its ABI must name, so that a client decodes them from it (metatx-split
R4). Over the built artifacts of the twelve token kinds and of OTHERS (the governance router, the mandate wallets, the DEX;
"face" below is the contract itself, "kind" its name):

- the errors of every library linked into the face or its modules (`linkReferences`, transitively) and of the modules, less
  the face's own, are exactly LEFT_OUT, kind by kind: a new error of a linked library is declared (a token's by `gen_faces.py`, the
  others' in their source) or gets a row and a reason here, and a row nothing leaves out any more is removed;
- the errors of CALLED, which a contract the token calls raises and the token passes on, are in the face. This list is kept by
  hand, and so is what assembly raises by its selector: no ABI names such an error, so the first comparison cannot see it.

Refused: other kinds than `entries.json`'s, a module without its artifact, artifacts of other sources than the tree's.

usage (from smartcontracts/evm, after the release build): FOUNDRY_OUT=out/release python3 -I script/modules/face_errors.py
[--self-test]
UNAUDITED tooling."""

import glob
import json
import os
import sys

EVM = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
sys.path.insert(0, os.path.join(EVM, "../../pqz-core/nethermind/chain"))
from eth import keccak256  # stdlib Keccak-256, as deploybook.py

NORMAL = {"NormalToken", "NormalZetherToken", "NormalPqzToken"}
NORMAL |= {k.replace("Token", "RegulatedToken") for k in NORMAL}
KINDS = NORMAL | {k.replace("Normal", "Wrapped") for k in NORMAL}
REG = {k for k in KINDS if "Regulated" in k}
ZETHER = {k for k in KINDS if "Zether" in k}
PQZ = {k for k in KINDS if "Pqz" in k}
WRAPPED = KINDS - NORMAL
WALLETS = {"MandateWallet", "HederaMandateWallet"}
# the contracts checked beside the tokens -> their body modules (source, contract), reached by DELEGATECALL
OTHERS = {
    "GovernanceRouter": [],
    "MandateWallet": [],
    "HederaMandateWallet": [],
    "SCaaSDex": [
        ("SCaaSDexAdmin", "SCaaSDexGovernanceModule"),
        ("SCaaSDexLiquidityModule", "SCaaSDexLiquidityModule"),
    ],
}

# (the kinds whose face does not name them, the errors, why no caller of these kinds can receive them)
LEFT_OUT = [
    (PQZ, ["UnknownRelation(uint8)"], "`PqzPoolStmtLib`: every relation is a constant of the code"),
    (PQZ, ["PoolSpongeLength(uint256)"], "`PqzPoolHashCore`: the callers' lengths are 1, 8 and 19"),
    (
        ZETHER,
        ["BadLength(uint256,uint256)", "DstTooLong(uint256)", "TooManyBlocks(uint256)"],
        "the hash to G1 of the pool's sink key, at `initialize` only: a constant DST and fixed lengths",
    ),
    (
        ZETHER,
        ["ModexpFailed()", "PrecompileFailed(address)"],
        (
            "the same hash: the inner-product verifier hashes its generators to G1 in its constructor, so no Zether token exists "
            "where 0x05 or 0x10 is missing; the inputs are valid, and a call that fails for gas leaves at most 1/63 of its price "
            "(8 and 87 gas) where naming the error takes 139 and 166"
        ),
    ),
    (KINDS - REG, ["FeatureNotEnableable(uint8)", "FeatureAlreadySet(uint8)"], "a plain kind has no `enableFeature`"),
    (NORMAL, ["InsufficientBalance(uint256,uint256)"], "`rescue` sends the balance it just read"),
    (
        NORMAL,
        ["AssociateFailed(int64)", "HtsQueryFailed(address,int64)"],
        "`HederaLib`: only `WrappedLib` asks HTS about an underlying and associates it",
    ),
    (
        {"NormalZetherToken", "WrappedZetherToken", "WrappedPqzToken"},
        [
            "ComplianceRegistryGasStarved(uint256,uint256)",
            "ComplianceRegistryUnavailable(address)",
            "Denied(bytes32)",
            "Frozen(bytes32)",
            "NotAllowed(bytes32)",
            "NotEligible(bytes32,uint8)",
            "TokenPaused(uint64)",
        ],
        "`FaceLedgerLib`: only a regulated face calls the functions with the regulated checks",
    ),
    ((ZETHER | PQZ) - REG, ["RefRequired()"], "the pool's exclusion is an entry of the regulated kinds only"),
    (PQZ - REG, ["PoolAlreadyExcluded()", "PoolPathMismatch()"], "the same"),
    (
        (PQZ | {"WrappedZetherRegulatedToken"}) - {"WrappedPqzToken"},
        ["PublicWrapNeedsKeyKind(uint16)"],
        "a public wrap has the factory as its creator, and the factory makes one of kinds 3 and 5 only",
    ),
    (PQZ - {"WrappedPqzToken"}, ["PublicWrapNeedsPqzl()"], "the same"),
    (
        REG & WRAPPED & (ZETHER | PQZ),
        ["PublicWrapNeedsPool()", "UnderlyingConfidential(address)"],
        "the same; `publicWrapConfig` is an entry of kinds 3 and 5 only",
    ),
    (
        {"GovernanceRouter"},
        ["MetaTxUnknownOp(bytes4)"],
        "`MtxPipelineLib._close`: `_facts` and `mtxCancelNonce` pass `uaAllowed` true and a call of four bytes or more",
    ),
    (
        {"GovernanceRouter"} | WALLETS,
        [
            "FeeRecipientIsPayee()",
            "MetaTxInsufficientForFee(uint256,uint256)",
            "PayToZero()",
            "UAKindNotAccepted(bytes32,uint16)",
        ],
        "`MtxPipelineLib._checkTransfer`, `_checkTo`: the typed transfer's (`preTransferUA`), which only a token calls",
    ),
    (
        {"GovernanceRouter"} | WALLETS,
        ["PayMetaMismatch(bytes32,bytes32)", "PayMetaShape()", "PayRecordAmount(uint256)"],
        "`MtxPipelineLib.payMeta`, `payRecord`: only a token calls them (what the token a wallet pays with raises is its own)",
    ),
    (
        {"GovernanceRouter"} | WALLETS,
        ["AssociateFailed(int64)", "HtsQueryFailed(address,int64)"],
        "`HederaLib`: `MtxPipelineLib` calls `requireValid` only, which raises neither",
    ),
    (
        WALLETS,
        ["FeeExceedsCap(uint256,uint256)", "FeeRecipientRequired()", "ModeFeeInvalid(uint32)", "TransferToSelf()"],
        "`MtxPipelineLib._callFee`: a wallet's `supportedModes()` holds no fee mode, so `_checkCall` refuses each one before it",
    ),
    (
        {"SCaaSDex"},
        ["WrongRelayer(bytes32,address)"],
        "`TradeLib.precheck`: `_calc` refuses the same submitter first, by the DEX's own `WrongRelayer(address)`",
    ),
    (
        {"SCaaSDex"},
        ["FailedCall()", "InsufficientBalance(uint256,uint256)", "RescueAssetInvalid(address)"],
        "`GovernanceLib.rescue`: the DEX's `rescue` is its own body, for ERC-20 tokens only",
    ),
    ({"SCaaSDex"}, ["NotDelegated()"], "a module's refusal of a call that is not the DEX's DELEGATECALL"),
]

# (the kinds, the errors, who raises them). Read in full on 2026-12-27: every call that a token's entry makes to the registry,
# the governance router, the compliance registry, the factory and the Zether verifiers. What else these can raise is in the
# faces already, or out of reach:
# - `UAKindUnknown`, `UAKindNotDerived` (the registry's `requireAuthorized`): the kind is the one of a stored record;
# - `NoKey` (the pool's key libraries): the circuit is one of 0 to 18 by construction;
# - `BadLength(uint256)` (the group's operations): points are encoded from a struct, read from state or of a checked length;
# - `PrecompileFailed(uint256)` (the folds' inverse at 0x05): valid input; a call that fails for gas leaves at most 64 gas
#   where naming the error takes 115.
# Calls whose failure the token judges itself pass nothing on: ERC-1271 wallets, the PQZ verifier's id, probes. The errors of an
# underlying token are its own: they pass through a wrap or an unwrap unchanged, and its ABI names them, not the face. So are
# those of a router op's target, of the token a mandate wallet pays with and of a DEX leg's token.
CALLED = [
    (
        KINDS | {"GovernanceRouter"} | WALLETS,
        ["UAUnauthorized(bytes32)", "UAKeyNotCached(bytes32)", "UAVerifyGas()"],
        "UARegistry.requireAuthorized",
    ),
    (ZETHER, ["BadProof()", "PrecompileMissing()"], "ZetherPoolVerifier.verify"),
    (PQZ, ["NonCanonical()"], "PqzPoolPermP2 and PqzPoolPermMds, in assembly"),
]


def errors(abi):
    return {f"{x['name']}({','.join(i['type'] for i in x['inputs'])})" for x in abi if x["type"] == "error"}


def links(j):
    for code in ("bytecode", "deployedBytecode"):
        for path, names in j[code].get("linkReferences", {}).items():
            yield from ((os.path.basename(path)[:-4], n) for n in names)


def reach(art, face, mods):
    """{error: where it comes from} of the modules `mods` and of every library linked into them or `face`, transitively."""
    res, seen, todo = {}, set(), [*mods, *links(face)]
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        j = art(*x)
        todo += links(j)
        for e in errors(j["abi"]):
            res.setdefault(e, x[1])
    return res


def load(out):
    """kind -> (the face's errors, {error: where it comes from} of the face's libraries and modules)."""

    sources = {}

    def art(src, name):
        with open(f"{out}/{src}.sol/{name}.json") as f:
            j = json.load(f)
        for s, v in j["metadata"]["sources"].items():
            sources.setdefault(s, set()).add(v["keccak256"])
        return j

    with open(f"{EVM}/script/modules/entries.json") as f:
        assert set(json.load(f)["kinds"]) == KINDS, "the kinds of entries.json are not this script's"
    modules = dict(OTHERS)
    for k in KINDS:
        # `<name>.via-ir.json` is the same contract from the other pipeline: `<name>.json` must be there too
        mods = {os.path.basename(p).split(".")[0] for p in glob.glob(f"{out}/{k}Modules.sol/*.json")}
        assert mods, f"{k}: no modules in {out}"
        modules[k] = [(k + "Modules", m) for m in mods]
    res = {}
    for k in sorted(modules):
        face = art(k, k)
        res[k] = (errors(face["abi"]), reach(art, face, modules[k]))
    for s, h in sources.items():
        with open(f"{EVM}/{s}", "rb") as f:
            assert h == {"0x" + keccak256(f.read()).hex()}, f"{out} was built from another {s}: build it again"
    return res


def problems(faces, left_out, called):
    left = {(k, e) for ks, es, _ in left_out for k in ks for e in es}
    found = {(k, e) for k, (own, reach) in faces.items() for e in reach if e not in own}
    res = [f"{k}: {e} of {faces[k][1][e]} is neither in the face nor left out" for k, e in found - left]
    res += [f"{k}: {e} is left out, but nothing linked raises it or the face names it" for k, e in left - found]
    res += [
        f"{k}: {e} of {who} is not in the face"
        for ks, es, who in called
        for k in ks
        for e in es
        if e not in faces[k][0]
    ]
    return sorted(res)


def self_test():
    # a library's library and a module's are followed, each error named by the first that raises it
    def fake(name, *libs):
        refs = {"linkReferences": {f"src/{x}.sol": {x: []} for x in libs}}
        return {"abi": [{"type": "error", "name": "E" + name, "inputs": []}], "bytecode": refs, "deployedBytecode": {}}

    arts = {"F": fake("F", "L"), "L": fake("L", "N"), "N": fake("N", "L"), "M": fake("M", "P"), "P": fake("P")}
    assert reach(lambda _, n: arts[n], arts["F"], [("M", "M")]) == {f"E{x}()": x for x in "LNMP"}
    assert reach(lambda _, n: arts[n], arts["F"], []) == {f"E{x}()": x for x in "LN"}
    # every row names a contract that is checked
    assert {k for rows in (LEFT_OUT, CALLED) for ks, _, _ in rows for k in ks} <= KINDS | set(OTHERS)

    faces = {"A": ({"X()", "C()"}, {"X()": "L", "Y()": "L"})}
    out, called = [({"A"}, ["Y()"], "")], [({"A"}, ["C()"], "R")]
    assert problems(faces, out, called) == []
    assert problems({"A": ({"C()"}, faces["A"][1])}, out, called) == ["A: X() of L is neither in the face nor left out"]
    assert problems(faces, [], called) == ["A: Y() of L is neither in the face nor left out"]
    assert len(problems({"A": (faces["A"][0] | {"Y()"}, faces["A"][1])}, out, called)) == 1
    assert problems({"A": ({"X()"}, faces["A"][1])}, out, called) == ["A: C() of R is not in the face"]
    print("face_errors self-test: ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
        sys.exit()
    bad = problems(load(os.environ.get("FOUNDRY_OUT", "out")), LEFT_OUT, CALLED)
    print(
        "\n".join(bad + [f"face errors: {len(KINDS)} kinds and {len(OTHERS)} other contracts, {len(bad)} problem(s)"])
    )
    sys.exit(bool(bad))
