# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""T66b task 4.1 (spec 2026-11-09-t66b-library-organisation.md §4.1, §4.4–4.6): each kind's token face and body modules,
generated from `script/modules/entries.json` (every entry of every kind: signature, mutability, guard, the module it runs in).

- `<Kind>.sol`: the token face. Every entry the token does not keep is a stub: `_forward(module)` when today's entry is
  guarded (`nonReentrant` / `governed`; S1), `_forwardRaw` otherwise, `_forwardView` / `_forwardPure` for view / pure ones
  (S2); no modifier on a stub (P1-1). The module addresses are immutables from `implArgs` (`ImplArgs` /
  `RegulatedImplArgs`, decoded once); the constructor checks each module (code, kind, group, factory, the registry code hash
  on 8–13, the PQZ set on 4, 5, 12, 13; `ModuleMissing` / `ModuleMismatch`). `modules()` lists them.
- `<Kind>Modules.sol`: one contract per module, `<Kind><Group>`: the kind's core and its group's entries, each
  `onlyDelegated` (a `pure` one cannot read `address(this)`: none) and calling its body, `moduleGroup()`.

usage (from smartcontracts/evm): python3 script/modules/gen_faces.py [--check]   (--check: the files equal what it writes)
GENERATED files: edit the entries table or this script, then regenerate. UNAUDITED tooling."""

import json
import os
import re
import subprocess
import sys

from post3 import HOOKS, hook  # the pipeline hooks of rule 4

E = json.load(open("script/modules/entries.json"))
# §4.2's splitting rule, applied where the build measured a module above 33,780 B (≈ 57 M asked; summary.txt): Q splits into
# the PQZ ops and their verdict entries (Q) and the PQZ state, setters and views (S; Q2 until owner 2026-11-10).
S_SETTERS = {
    "pqzSetVerifier",
    "pqzCancelVerifier",
    "pqzRevokeVerifier",
    "setProofStore",
    "setVerifierFee",
    "setAuditorUA",
}  # 3t: + setVerifierFee; set-auditor A4: + setAuditorUA
S_VERDICTS = {"verifyTransferAmount"}
SPLITS = {
    "WrappedPqzToken": {"Q"},
    "WrappedPqzRegulatedToken": {"Q"},
    # owner 2026-11-13 (CTR-TOK-0030 Change): kind 12 splits Q like kind 13, ahead of the notice line (headroom for 3zb / 3zc)
    "NormalPqzRegulatedToken": {"Q"},
}
# Owner 2026-11-10 (CTR-TOK-0030's Change, the body modules by function): W holds the wrap entries only and R the regulated
# layer's entries only, on every kind. R's entries are the regulated layer's (`RegulatedBase` and the kind's `disableFeature`):
# the entries.json `W` group of kind 8, whose W held nothing else. On 8, 10, 12 every W entry moves to R (W renamed R); on 9,
# 11, 13 those entries leave W for R, and the wrap bodies the regulated kind restates (`rescue`, `underlyings`) stay in W.
# The compliance hooks wrap and unwrap call are internal: compiled into W from the kind's core as before.
R_ENTRIES = {_e["name"] for _e in E["kinds"]["NormalRegulatedToken"] if _e["group"] == "W"}
for _k, _es in E["kinds"].items():
    for _e in _es:
        if "Regulated" in _k and _e["group"] == "W" and _e["name"] in R_ENTRIES:
            _e["group"] = "R"
# §11 (g), owner 2026-11-09: pay stays in P; a kind whose P passes 33,780 B splits P into the pipeline and named transfers (P)
# and pay with the relay fee (P2, the `pay` domain of entries.json, one clean cut). No kind's P passes it at 4.1 (30,783 B
# at most). T66B_SPLIT_PAY=1 splits every kind, for 4.4's per-kind pay-module comparison only (never committed output).
if os.environ.get("T66B_SPLIT_PAY") == "1":
    for _k in E["kinds"]:
        SPLITS.setdefault(_k, set()).add("P")
for _k, _gs in SPLITS.items():
    for _e in E["kinds"][_k]:
        if "P" in _gs and _e["group"] == "P" and _e["domain"] == "pay":
            _e["group"] = "P2"
        if (
            "Q" in _gs
            and _e["group"] == "Q"
            and (_e["name"] in S_SETTERS or (_e["mut"] in ("view", "pure") and _e["name"] not in S_VERDICTS))
        ):
            _e["group"] = "S"
CHECK = "--check" in sys.argv
# §4.1 rule 4: the modules that compile `MtxPipelineLib`'s code in, each overriding these hooks with the library's internal
# twins: P (and P2) the pipeline, named transfers and pay; T the trade authorisation; A the payment views. W, R, Z, Q and S
# keep the library call (their relayed named entries reach `_namedUA`: compiling the pipeline in would grow each by 3-7 KB).
PIPE = {"P": list(HOOKS), "P2": list(HOOKS), "T": ["Authorize"], "A": ["PaymentCount", "PaymentsOf"]}
# controller call T11-1 (PQZ pool L2 Task 11; owner ruling 2026-12-14 A/B): the pool hash libraries are linked by module O
# alone, which supplies their address to `PqzPoolLayer`'s bodies; no source a face imports names one (their via-IR compile
# does not fit the release build's memory cap)
POOL_HASH = lambda k: ("src/pqz/pool/PqzPoolHashMds.sol", "src/pqz/pool/PqzPoolHashP2.sol") if PQZ(k) else ()  # noqa: E731
POOL_HASH_HOOK = """
    /// controller call T11-1: the pool hash library of `matrix` (0 Cauchy MDS, 1 Poseidon2), linked by this module only
    function _poolHash(uint8 matrix) internal view override returns (address) {
        return matrix == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
    }
"""
ZTH = lambda k: "Zether" in k  # noqa: E731
# The Zether pool's libraries are linked by module O (`ZetherPoolLayer`, the entries' bodies) and module A (the pool's part
# of the init) alone: no source a face imports names one, so the via-IR face of kind 11 compiles within the memory cap
# (owner 2026-12-29, the second auditor's size probe).
ZPOOL = (
    "src/metatx/TokenStore.sol",
    "src/zether/pool/ZetherPoolLib.sol",
    "src/zether/pool/ZetherPoolLayer.sol",
)
ZPOOL_INIT = """
    /// ZAP-0002, the pool's part of the init (`_initRaw`): the linked call, in this module only
    function _initPool(bytes calldata initArgs) internal override {
        ZetherPoolLib.init(abi.decode(initArgs, (IFactoryToken.TokenConfig)).conf, TokenStore.$().kind);
    }
"""
# `ZetherPoolLayer`'s hooks, each bound to the token's function of the same name: name, parameters, mutability, return
ZPOOL_HOOKS = "\n    // `ZetherPoolLayer`'s hooks: the token's functions of the same names\n" + "".join(
    f"    function _zp{n}({p}) internal {m} override {f'returns ({r})' if r else ''} {{\n        {'return ' if r else ''}_{n[0].lower()}{n[1:]}("
    + ", ".join(x.rsplit(" ", 1)[1] for x in p.split(", ") if x)
    + ");\n    }\n"
    for n, p, m, r in (
        ("HolderOnChain", "uint8 bit, bytes32 chainUid_", "view", "bytes32"),
        ("Separator", "bytes32 chainUid_", "view", "bytes32"),
        ("Registry", "", "view", "address"),
        ("RegPoolPause", "", "view", ""),
        ("RegSender", "bytes32 a", "view", ""),
        ("RegReceiver", "bytes32 a", "view", ""),
        ("RegName", "bytes32 a", "view", ""),
        ("RegFeeTo", "bytes32 a, uint256 fee", "view", ""),
        ("RequireBeneficiary", "bytes32 a", "view", ""),
        ("WithdrawPayees", "uint8 leg, bytes32 recipient, bytes32 relayer, uint64 fee", "view", ""),
        ("RelayerPayee", "bytes32 relayer, uint64 fee", "view", ""),
        ("PoolMove", "bytes32 from, bytes32 to, uint256 value", "", ""),
        ("FromPool", "ZetherTypes.UA to, uint256 fee", "", ""),
        ("Env", "", "view", "ZetherLib.Env memory"),
        ("Lib", "address lib, bytes4 sel, bytes memory tail", "", "bytes memory"),
        ("ForwardViewAs", "address lib, bytes4 sel", "view", ""),
    )
)
KFILE = {
    "NormalToken": "src/metatx",
    "WrappedToken": "src/metatx",
    "NormalZetherToken": "src/zether",
    "WrappedZetherToken": "src/zether",
    "NormalPqzToken": "src/pqz",
    "WrappedPqzToken": "src/pqz",
    "NormalRegulatedToken": "src/regulated",
    "WrappedRegulatedToken": "src/regulated",
    "NormalZetherRegulatedToken": "src/regulated",
    "WrappedZetherRegulatedToken": "src/regulated",
    "NormalPqzRegulatedToken": "src/regulated",
    "WrappedPqzRegulatedToken": "src/regulated",
}
# O: the anonymity pools (CTR-TOK-0030's Change of 2026-12-06; the Zether kinds by zether-pool L2 Task 14, the PQZ kinds by
# their plan), last in `modules()`
# D, L: the DEX's (src/dex/SCaaSDexAdmin.sol, SCaaSDexLiquidityModule.sol); S was Q2 (id 8 kept), R new (owner 2026-11-10)
GROUP_ID = {"P": 1, "T": 2, "A": 3, "W": 4, "Z": 5, "Q": 6, "P2": 7, "S": 8, "G": 9, "D": 10, "L": 11, "R": 12, "O": 13}
GROUP_DOC = {
    "P": "the signed pipeline, named transfers and pay",
    "T": "trade",
    "A": "admin: governance, init, tables, token meta",
    "W": "wrap",
    "R": "regulated",
    "Z": "Zether",
    "Q": "PQZ",
    "P2": "pay and the relay fee",
    "S": "the PQZ state, setters and views",
    "G": "governance",
    "D": "the DEX's governance",
    "L": "the DEX's liquidity",
    "O": "the anonymity pool",
}
TOKEN_KIND = {
    "NormalToken": "NORMAL",
    "WrappedToken": "WRAPPED",
    "NormalZetherToken": "NORMAL_ZETHER",
    "WrappedZetherToken": "WRAPPED_ZETHER",
    "NormalPqzToken": "NORMAL_PQZ",
    "WrappedPqzToken": "WRAPPED_PQZ",
    "NormalRegulatedToken": "NORMAL_REGULATED",
    "WrappedRegulatedToken": "WRAPPED_REGULATED",
    "NormalZetherRegulatedToken": "NORMAL_ZETHER_REGULATED",
    "WrappedZetherRegulatedToken": "WRAPPED_ZETHER_REGULATED",
    "NormalPqzRegulatedToken": "NORMAL_PQZ_REGULATED",
    "WrappedPqzRegulatedToken": "WRAPPED_PQZ_REGULATED",
}
REG = lambda k: "Regulated" in k  # noqa: E731
# group 3l: the wrapped kinds' entries name `IWrappedToken`'s structs, which not every core imports
WRAPPED_IMPORT = lambda k: ("src/metatx/IWrappedToken.sol",) if k.startswith("Wrapped") else ()  # noqa: E731
PQZ = lambda k: "Pqz" in k  # noqa: E731
HDR = """// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

// GENERATED by script/modules/gen_faces.py from script/modules/entries.json (T66b, spec 2026-11-09-t66b-library-organisation.md
// §4.4): do not edit; regenerate.
"""


def rel(frm, to):
    r = os.path.relpath(to, os.path.dirname(frm))
    return r if r.startswith(".") else "./" + r


def kind_imports(k):
    """The files of `E["imports"]` whose name kind `k`'s entries use (merge of dev into pqz-pool-l2, owner ruling
    2026-12-14 A: a face's via-IR unit holds no source it does not use; the Zether pool's `ZetherPoolTypes`, with
    `PoseidonBls`, out of the PQZ faces')."""
    text = json.dumps(E["kinds"][k])
    return {f for n, f in E["imports"].items() if re.search(rf"\b{re.escape(n)}\b", text)}


def imports(k, path, extra=()):
    files = sorted(
        kind_imports(k)
        | {f"{KFILE[k]}/{k}Core.sol", "src/metatx/ITokenModule.sol", "src/factory/IOpenFactory.sol"}
        | ({"src/pqz/PqzSet.sol"} if PQZ(k) else set())
        | set(extra)
    )
    return "".join(f'import "{rel(path, f)}";\n' for f in files)


def groups(k):
    seen = []
    for e in E["kinds"][k]:
        if not e["kept"] and e["group"] not in seen:
            seen.append(e["group"])
    return sorted(seen, key=lambda g: GROUP_ID[g])


def mut(e):
    return "" if e["mut"] == "nonpayable" else " " + e["mut"]


def ret(e):
    return f" returns ({e['returns']})" if e["returns"] else ""


FACE_ABI = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "face_abi.json")))["kinds"]


def _abi_t(i):
    t = i.get("internalType") or i["type"]
    for p in ("struct ", "enum ", "contract "):
        t = t.removeprefix(p)
    return t


W3L_EVENTS = [
    "    event WrapLimitsSet(bytes32 indexed by, IWrappedToken.WrapLegLimits[] legs, bool netUnwrap, bool wrapList, bool unwrapList);",
    "    event WrapLimitsProposed(bytes32 indexed by, uint64 eta, IWrappedToken.WrapLegLimits[] legs, bool netUnwrap, bool wrapList, bool unwrapList);",
    "    event WrapMemberSet(bytes32 indexed account, bytes32 indexed by, bool canWrap, bool canUnwrap);",
]
W3L_ERRORS = [
    f"    error {e};"
    for e in [
        "WrapLimitExceeded(address underlying, uint8 limit, bytes32 account, uint256 amount, uint256 remaining)",
        "WrapCapExceeded(address underlying, uint8 limit, uint256 amount, uint256 remaining)",
        "UnwrapAboveNetWrapped(address underlying, bytes32 account, uint256 amount, uint256 entitlement)",
        "WrapperNotListed(bytes32 account)",
        "UnwrapperNotListed(bytes32 account)",
        "WrapLimitInvalid(address underlying, uint8 limit)",
        "WrapLegMismatch(uint256 index, address underlying)",
        "WrapUnitInvalid(address underlying, uint8 unitExp)",
        "WrapControlNeedsHybrid(uint8 bit)",
        "WrapControlActive(uint8 bit)",
        "WrapSubjectZero()",
    ]
]
# Round 3r (spec 2026-11-10-admin-not-owner.md §5.3, Fable P1-1): what `RegulatedLib.init` raises since, on 8-13
REG3R_ERRORS = ["    error ComplianceRegistryRouterMismatch(address complianceRegistry, address got);"]
# PFS-0010, PFS-0014, PFS-0015 (`Versions`): a setter whose change would need version 65,536: a tax one on 8-13, the verifier fee's on 4, 5, 12, 13
VERSION_ERRORS = ["    error VersionsExhausted();"]
# Round 3s (spec 2026-11-10-token-lists.md §7, CTR-GOV-0024): the lists' events and errors on 8-13 (`RegulatedLib`, `RegulatedBase`)
REG3S_EVENTS = [
    "    event AllowedSet(bytes32 indexed account, bytes32 indexed by, bool on);",
    "    event DeniedSet(bytes32 indexed account, bytes32 indexed by, bool on);",
]
REG3S_ERRORS = [
    f"    error {e};"
    for e in [
        "NotAllowed(bytes32 account)",
        "Denied(bytes32 account)",
        "ListBatchInvalid(uint256 length)",
        "ListAccountZero()",
        "ComplianceRegistryNotSet()",
        "ListHolderMissing(uint8 bit)",
    ]
]

# Fable recheck-2 P3-1 (owner 2026-11-12), CTR-GOV-0027: the refusal of `renounceAdmin(chainUid_)` and `transferAdmin(newAdmin,
# chainUid_)` (`IAdmin`, raised by the governance module)
GOV_P31_ERRORS = ["    error ChainUidMismatch(bytes32 expected, bytes32 got);"]
# Round 3zb + 3zc (spec 2026-11-13-burner-wrap-caps.md §1, §3.6; CTR-GOV-0029, CTR-GOV-0030): `GovernanceLib.init`'s exclusivity
# refusal on every kind; the supply caps' events and errors (`WrappedLib`) on the wrapped kinds
B3ZB_ERRORS = ["    error FeatureConflict(uint8 bit, uint8 other);"]
# The role-holder level (CTR-GOV-0038; `RoleHolderLevelLib`) on every kind
LEVEL_EVENTS = [
    "    event RoleHolderLevelSet(uint8 previousLevel, uint8 level);",
    "    event RoleHolderLevelScheduled(uint8 level, uint64 eta);",
    "    event RoleHolderLevelCancelled(uint8 level, uint64 eta);",
]
LEVEL_ERRORS = ["    error RoleHolderLevelInvalid(uint8 level);"]
W3ZC_EVENTS = [
    "    event MaxSupplyProposed(bytes32 indexed by, uint256 maxSupply, uint64 eta);",
    "    event MaxSupplySet(bytes32 indexed by, uint256 oldMaxSupply, uint256 newMaxSupply);",
    "    event MaxWrapSupplyProposed(bytes32 indexed by, uint256 maxWrapSupply, uint64 eta);",
    "    event MaxWrapSupplySet(bytes32 indexed by, uint256 oldMaxWrapSupply, uint256 newMaxWrapSupply);",
]
W3ZC_ERRORS = [
    f"    error {e};"
    for e in [
        "MaxWrapSupplyExceeded(uint256 totalWrapped, uint256 maxWrapSupply)",
        "MaxWrapSupplyInvalid()",
        "MaxSupplyBelowSupply(uint256 maxSupply, uint256 totalSupply)",
        "MaxSupplyBelowWrapCap(uint256 maxSupply, uint256 maxWrapSupply)",
        "MaxWrapSupplyBelowWrapped(uint256 maxWrapSupply, uint256 totalWrapped)",
        "MaxWrapSupplyAboveMaxSupply(uint256 maxWrapSupply, uint256 maxSupply)",
    ]
]

# The taxed confidential payment's configuration (PTX-0005 to PTX-0008; `ConfTaxLib`, `IConfidentialTax`): what the kinds
# that offer it raise and emit; the errors from `ConfTaxNotConfigured` on are the payments' own, the same on both families
CONF_TAX = (
    "NormalZetherRegulatedToken",
    "WrappedZetherRegulatedToken",
    "NormalPqzRegulatedToken",
    "WrappedPqzRegulatedToken",
)
CONF_TAX_EVENTS = [
    f"    event {e};"
    for e in [
        "ConfTaxClassSet(uint8 indexed taxClass, IConfidentialTax.TaxTerms previous, IConfidentialTax.TaxTerms next, uint64 eta)",
        "ConfTaxClassRetirementSet(uint8 indexed taxClass, uint64 previousRetiresAt, uint64 retiresAt)",
        "ConfMinAmtSet(uint64 previous, uint64 next, uint64 eta)",
        "ConfFeeFloorsSet(uint32 previousFeeRatePpm, uint64 previousFeeFloor, uint32 feeRatePpm, uint64 feeFloor, uint64 eta)",
        "ConfTaxAccountSet(bytes32 previous, bytes32 next)",
        "TaxAccountOfSet(bytes32 indexed seller, bytes32 previous, bytes32 next)",
    ]
]
CONF_TAX_ERRORS = [
    f"    error {e};"
    for e in [
        "ConfTaxClassUnknown(uint8 taxClass)",
        "ConfTaxClassRetired(uint8 taxClass)",
        "ConfTaxTermsInvalid()",
        "FeeFloorInvalid()",
        "TaxAccountInvalid(bytes32 ua)",
        "ConfTaxNotConfigured()",
        "TaxAccountMismatch(bytes32 expected, bytes32 got)",
        "TaxTermsMismatch()",
        "FeeFloorMismatch()",
        "PayEnvelopeNoKey(bytes32 ua, uint64 version)",
        "PayEnvelopeLength(uint8 role, uint256 length)",
        "PayEnvelopeWithoutPayId()",
    ]
]

# The taxed payment from the confidential balance (ZTX-0020 to ZTX-0025; `ZetherTaxLib`, `IZetherTaxToken`) and from the pool
# (ZPX-0010 to ZPX-0012; `ZetherPoolTaxLib`, `IZetherPoolTax`): what they raise and emit
ZETHER_TAX = ("NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")
ZETHER_TAX_ERRORS = ["    error BadTaxSigma();"]
ZETHER_TAX_EVENTS = [
    "    event PoolPaidWithTax(bytes32 indexed nullifier, bytes32 indexed payee, bytes32 indexed taxAccount, bytes32 feePayee, bytes32 relayer, uint64 fee, uint32 changeIndex, bytes32 payId, uint8 taxClass);",
    "    event ConfidentialPaymentTaxed(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32 indexed payee, bytes32 taxAccount, bytes32 feePayee, bytes32 beneficiary, uint256 fee, uint64 sendCounter, bytes32 payId, uint8 taxClass);",
]

# Review S3-02: what every confidential kind's libraries raise when a data contract fails (`SSTORE2`)
STORE_ERRORS = ["    error SSTORE2WriteFailed();"]
# What a contract the token calls raises and the token passes on (`CALLED` of `face_errors.py`): the registry's check of a
# derived id's signature, on every kind; the pool's proof, on the Zether kinds
REGISTRY_ERRORS = [
    f"    error {e};" for e in ["UAUnauthorized(bytes32 ua)", "UAKeyNotCached(bytes32 ua)", "UAVerifyGas()"]
]
POOL_PROOF_ERRORS = ["    error BadProof();", "    error PrecompileMissing();"]

# What the linked libraries raise on a call of a face's entry and the face did not name (what is left out, and why:
# `face_errors.py`, which compares the two over the build):
# - every kind: `disableFeature(8 | 9)`; the regulated kinds: `enableFeature` (`GovernanceLib`);
# - the four public kinds: `setGrant(32, …)` with a delegable grant, the first check for every bit (`GovernanceLib`);
# - the normal kinds: `rescue`, a refused native or ERC-20 transfer (`RescueLib` in `GovernanceLib`);
# - the PQZ kinds: `initialize` over a chain without the precompile or a verifier of another set, the two rollover forms with
#   their skip list (CTR-PQZ-0039, CTR-PQZ-0041), the verifier fee's setter (CTR-PQZ-0036) (`PqzStateLib`); a pool signature of
#   a UA without a PQZ key (`PqzPoolExitLib`);
# - the Zether kinds: a pool deposit's one leg, its key and its link, the pool's paged views (`ZetherLib`, `ZetherPoolLib`),
#   a pool spend's nullifier 0 (PFS-0007; `ZetherPoolSpendLib`, `ZetherPoolTaxLib`).
GOV_LIB_ERRORS = ["    error FeatureNotDisableable(uint8 bit);"]
GOV_LIB_REG_ERRORS = ["    error FeatureNotEnableable(uint8 bit);", "    error FeatureAlreadySet(uint8 bit);"]
GOV_LIB_PUBLIC_ERRORS = ["    error DelegableRefused(uint8 bit);"]
RESCUE_ERRORS = ["    error FailedCall();", "    error SafeERC20FailedOperation(address token);"]
PQZ_LIB_ERRORS = [
    f"    error {e};"
    for e in [
        "SelfTestFailed(address pqz)",
        "NotPqz(address pqz, bytes32 psid)",
        "UAPqzHolder(bytes32 ua)",
        "OpUnsupported()",
        "RollOverSignedOnly()",
        "SkipRange(uint256 index)",
        "SkipTrivial(uint256 index)",
        "VerifierFeeAboveMax(uint64 fee, uint64 max)",
        "VerifierFeePending(uint64 pending)",
        "VerifierFeeSame()",
        "VerifierFeeNotReady(uint64 eta)",
        "PqzProofCarryInvalid(uint8 pqzProofCarry)",  # CTR-PQZ-0082, with the next one
        "ProofStoreNeedsProof()",
        "PqzProofMissing()",
    ]
]
ZETHER_LIB_ERRORS = [
    f"    error {e};"
    for e in ["PoolDepositLegs()", "PoolSinkKey()", "BadSigma()", "PageTooLarge(uint256 n)", "NullifierZero()"]
]

# A second auditor on a Zether payment (SAU-0004, SAU-0034; the four `Zether…SecondAuditor…Lib`): what every Zether kind raises
# and emits
ZETHER_AUD2_ERRORS = [
    f"    error {e};"
    for e in [
        "SecondAuditorRequired()",
        "SecondAuditorKeyMissing(bytes32 secondAuditorUA)",
        "SecondAuditorAsParty(bytes32 secondAuditorUA)",
        "RecordModeUnsupported(uint8 recordMode)",
    ]
]
ZETHER_AUD2_EVENTS = [
    "    event SecondAuditorNamed(bytes32 indexed secondAuditorUA, bytes32 indexed ref, uint64 index, bool pool);",
]
# the same event on a PQZ payment (`PqzSecondAuditorStore`), and its refusals (`PqzSecondAuditorLib`, the view of an unknown copy's
# `PqzSecondAuditorViewLib`)
PQZ_AUD2_EVENTS = ZETHER_AUD2_EVENTS
PQZ_AUD2_ERRORS = ZETHER_AUD2_ERRORS + [
    "    error SecondAuditorKeyMoved(bytes32 secondAuditorUA, uint64 signedVersion, uint64 currentVersion);",
    "    error SecondAuditorPayeesOverCap(uint256 payees, uint256 cap);",
    "    error NoSecondAuditorCopy(uint8 leg);",
]

# The taxed PQZ payment from the confidential balance (PTX-0030; `PqzTaxLib`) and from the pool (PPX-0045; `PqzPoolTaxLib`):
# what the kinds 12 and 13 emit
PQZ_TAX = ("NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
PQZ_TAX_EVENTS = [
    "    event ConfidentialPaymentTaxed(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32 indexed payee, bytes32 taxAccount, bytes32 feePayee, bytes32 beneficiary, uint256 fee, uint64 sendCounter, bytes32 payId, uint8 taxClass, address blob, address feeBlob);",
    "    event PoolPaidWithTax(PqzPoolDigest nf, bytes32 indexed payee, bytes32 indexed taxAccount, bytes32 feePayee, uint64 feeB, bytes32 payId, uint8 taxClass, address blob, address feeBlob);",
]

# Owner 2026-12-24: what `FaceLedgerLib` raises and emits for a face since the ledger's bodies moved there; the face no
# longer names it itself (metatx-split R4: a client still decodes it from the token's ABI)
FACE_LEDGER_ERRORS = [
    "PayToZero()",
    "UAKindNotAccepted(bytes32 ua, uint16 kind)",
    "UALedgerOff()",
    "UANotRegistered(bytes32 ua)",
]
FACE_LEDGER_MOVE_ERRORS = [
    "TransferToSelf()",
    "UAInsufficientBalance(bytes32 ua, uint256 balance, uint256 needed)",
    "UAPoolNotPayable()",
]
FACE_LEDGER_REG_ERRORS = [
    "ComplianceRegistryGasStarved(uint256 cap, uint256 left)",
    "ComplianceRegistryUnavailable(address complianceRegistry)",
    "Frozen(bytes32 account)",
    "NotEligible(bytes32 account, uint8 reason)",
    "TokenPaused(uint64 until)",
]
FACE_LEDGER_ALLOWANCE_ERRORS = ["CallerNotContract(address caller)", "SpenderNotContract(address spender)"]


def abi_iface(k):
    """`I<k>Abi` (controller 2026-11-09, option B): the pre-split face's events and errors that the face does not declare
    itself (face_abi.json, from d142b57c), declarations only: the face's ABI lists them as before, its runtime is unchanged."""
    d = FACE_ABI[k]
    ev = [
        f"    event {x['name']}("
        + ", ".join(
            f"{_abi_t(i)}{' indexed' if i.get('indexed') else ''}" + (f" {i['name']}" if i["name"] else "")
            for i in x["inputs"]
        )
        + (") anonymous;" if x.get("anonymous") else ");")
        for x in d["event"]
    ]
    er = [
        f"    error {x['name']}("
        + ", ".join(_abi_t(i) + (f" {i['name']}" if i["name"] else "") for i in x["inputs"])
        + ");"
        for x in d["error"]
    ]
    if k.startswith("Wrapped"):  # group 3l (wrap limits spec §7): what `WrappedLib` raises and emits since the split
        ev += W3L_EVENTS + W3ZC_EVENTS
        er += W3L_ERRORS + W3ZC_ERRORS
    er += GOV_P31_ERRORS + B3ZB_ERRORS + LEVEL_ERRORS + GOV_LIB_ERRORS + REGISTRY_ERRORS
    ev += LEVEL_EVENTS
    if REG(k):
        er += REG3R_ERRORS + VERSION_ERRORS + REG3S_ERRORS + GOV_LIB_REG_ERRORS
        ev += REG3S_EVENTS
    if k.startswith("Normal"):
        er += RESCUE_ERRORS
    if "Zether" in k or "Pqz" in k:
        er += STORE_ERRORS
    else:
        er += GOV_LIB_PUBLIC_ERRORS
    if "Pqz" in k:
        er += PQZ_LIB_ERRORS + ([] if REG(k) else VERSION_ERRORS)  # the verifier fee's versions (PFS-0015)
        ev += PQZ_AUD2_EVENTS
        er += PQZ_AUD2_ERRORS
    if "Zether" in k:
        er += ZETHER_LIB_ERRORS + POOL_PROOF_ERRORS + ZETHER_AUD2_ERRORS
        ev += ZETHER_AUD2_EVENTS
    if k in CONF_TAX:
        er += CONF_TAX_ERRORS
        ev += CONF_TAX_EVENTS
    if k in PQZ_TAX:
        ev += PQZ_TAX_EVENTS
    if k in ZETHER_TAX:
        er += ZETHER_TAX_ERRORS
        ev += ZETHER_TAX_EVENTS
    if ledger(k):
        moved = list(FACE_LEDGER_ERRORS)
        if k in LEDGER:  # kind 10's own moves stay in the face
            moved += FACE_LEDGER_MOVE_ERRORS
            ev += ["    event UATransfer(bytes32 indexed from, bytes32 indexed to, uint256 value);"]
        if REG(k):
            moved += FACE_LEDGER_REG_ERRORS
        if k in LIB_ALLOWANCE:
            moved += FACE_LEDGER_ALLOWANCE_ERRORS
        er += [f"    error {e};" for e in moved]
    return (
        f"""
/// @notice The events and errors of `{k}` before the split (d142b57c) that its core does not declare: the face's ABI lists them
///         as before (metatx-split R4: a client decodes an error a library or a module raises), declarations only, no code.
interface I{k}Abi {{
"""
        + "\n".join(ev + er)
        + "\n}\n"
    )


# Never reached: every `_forward*` ends in RETURN or REVERT. It tells the compiler so, and the encoder of the stub's declared
# return values, dead code, leaves the face. Not on the two wrapped PQZ faces, which gain nothing by it. The release profile
# (`foundry.toml`) compiles four faces via IR; this constant names these two of them alone, for the shape of their stubs.
VIA_IR = ("WrappedPqzToken", "WrappedPqzRegulatedToken")


def in_lib(k, e):
    """A row with `lib` runs in that linked library, not in a body module: the same stub, the library's address (its external
    functions carry the entries' own selectors; `add_holder_level.py`, `add_auditor_list.py`, `add_auditor_list_pqz.py`; the second auditor's room). The
    governance libraries' rows stay in module A on the two faces of `VIA_IR`, whose lines have no room for their stubs."""
    return bool(e.get("lib")) and (k not in VIA_IR or e["lib"] not in ("GovernanceLib", "RoleHolderLevelLib"))


# Owner 2026-12-24 (ARCH-POS-0029): a face over its size line gives functions to a linked library. What the faces' own ERC-20
# and UA-ledger entries run before and in a move is `FaceLedgerLib`'s: the moves on kinds 2, 3, 5, 11 and 13, the allowance on
# 11, the checks on 10, 11 and 13, the receiver check on all six. Their modules keep the inlined bodies: the paths they run pay
# no library call.
LEDGER = ("NormalZetherToken", "WrappedZetherToken", "WrappedZetherRegulatedToken") + VIA_IR
LIB_ALLOWANCE = ("WrappedZetherRegulatedToken",)
LIB_CHECKS = ("NormalZetherRegulatedToken", "WrappedZetherRegulatedToken", "WrappedPqzRegulatedToken")
BY_POS = ("WrappedZetherRegulatedToken",) + VIA_IR
LEDGER_MOVES = """
    function _update(address from, address to, uint256 value) internal override {{
        FaceLedgerLib.{update}(from, to, value, from == MetaTxLib.UA_POOL ? _ticketSubject() : bytes32(0));
    }}

    function _poolMove(bytes32 from, bytes32 to, uint256 value) internal override {{
        FaceLedgerLib.poolMove(from, to, value);
    }}
"""
LEDGER_ALLOWANCE = """
    function approve(address spender, uint256 value) public override returns (bool) {
        FaceLedgerLib.approveRegulated(_msgSender(), _subject(), spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) public override returns (bool) {
        FaceLedgerLib.transferFromRegulated(_msgSender(), from, to, value, _ticketSubject());
        return true;
    }
"""
LEDGER_CHECKS = """
    function _regMove(bytes32 from, bytes32 to, uint256) internal view override {
        FaceLedgerLib.checkMove(from, to);
    }

    function _regSender(bytes32 a) internal view override {
        FaceLedgerLib.checkSender(a);
    }
"""
LEDGER_RECEIVER = """
    function _requireDerivedReceiver(bytes32 to) internal view override {
        FaceLedgerLib.checkDerivedReceiver(_registry(), to);
    }
"""


def ledger(k):
    if k not in LEDGER and k not in LIB_CHECKS:
        return ""
    return (
        "\n    // the moves and checks of the entries this face keeps, in a linked library (owner 2026-12-24)"
        + (LEDGER_MOVES.format(update="updateRegulated" if REG(k) else "update") if k in LEDGER else "")
        + (LEDGER_ALLOWANCE if k in LIB_ALLOWANCE else "")
        + (LEDGER_CHECKS if k in LIB_CHECKS else "")
        + LEDGER_RECEIVER
    )


END = '\n        assembly ("memory-safe") { revert(0, 0) }'


def face(k):
    gs = groups(k)
    # at the size line the module immutables (33 B a read) are read in one place, by position: `modules()` loops over it
    by_pos = k in BY_POS
    path = f"{KFILE[k]}/{k}.sol"
    imm = "\n".join(f"    address private immutable _M{g};" for g in gs)
    args = ("Regulated" if REG(k) else "") + ("PqzImplArgs" if PQZ(k) else "ImplArgs")
    core_args = "abi.encode(a.complianceRegistryCodehash)" if REG(k) else '""'
    sets = "\n".join(f"        _M{g} = _module(a.modules, {i}, {GROUP_ID[g]});" for i, g in enumerate(gs))
    lst = ", ".join(f"_M{g}" for g in gs)
    checks = ""
    if REG(k):
        checks += "\n        if (ITokenModule(m).COMPLIANCE_REGISTRY_CODEHASH() != COMPLIANCE_REGISTRY_CODEHASH) revert ModuleMismatch(i);"
    if PQZ(k):
        checks += "\n        if (ITokenModule(m).pqzSet() != PqzSet.SET_DIGEST) revert ModuleMismatch(i);"
    stubs = []
    for e in E["kinds"][k]:
        if e["kept"]:
            # PWR-0008: a kept row with `forward` is the face's declared forwarder into the kind's linked library (no
            # body module); every other kept row is the core's own
            if e.get("forward"):
                stubs.append(
                    f"    function {e['name']}({', '.join(e['params'])}) external{mut(e)}{ret(e)} {{\n"
                    f"        return {e['forward']};\n    }}"
                )
            continue
        p = ", ".join(x.rsplit(" ", 1)[0] for x in e["params"])
        if e.get("libsel"):  # its struct parameter: the library's own selector of the same function
            fwd = "_forwardAs" if e["guard"] else "_forwardViewAs"
            fn = e["libsel"] if isinstance(e["libsel"], str) else e["name"]  # a string: the library's name of it
            body = f"{fwd}(address({e['lib']}), {e['lib']}.{fn}.selector);"
        elif in_lib(k, e):
            body = f"{'_forward' if e['guard'] else '_forwardView'}(address({e['lib']}));"
        elif e["guard"]:
            body = f"_forward(_M{e['group']});"
        elif e["mut"] == "view":
            body = f"_forwardView(_M{e['group']});"
        elif e["mut"] == "pure":
            body = f"_forwardPure(_modulePure({gs.index(e['group']) if by_pos else GROUP_ID[e['group']]}));"
        else:
            body = f"_forwardRaw(_M{e['group']});"
        stubs.append(
            f"    function {e['name']}({p}) external{mut(e)}{ret(e)} {{\n        {body}{END if e['returns'] and k not in VIA_IR else ''}\n    }}"
        )
    n = len(gs)
    # SAU-0022: a PQZ release's most payees with both auditors, in the implementation alone (no module, no library)
    cap = ("", "", "", "")
    if PQZ(k):
        cap = (
            "\n    uint256 private immutable _BOTH_MAX;",
            "\n    /// @notice SAU-0022: a deployment names 1, 2, 4 or 8.\n    error SecondAuditorBothMaxPayeesInvalid(uint256 value);\n",
            "\n        uint256 cap = a.secondAuditorBothMaxPayees;"
            "\n        if (cap != 1 && cap != 2 && cap != 4 && cap != 8) revert SecondAuditorBothMaxPayeesInvalid(cap);"
            "\n        _BOTH_MAX = cap;",
            "\n    /// @notice `IPqzSecondAuditor.secondAuditorBothMaxPayees` (SAU-0022).\n    function secondAuditorBothMaxPayees() external view returns (uint256) {\n        return _BOTH_MAX;\n    }\n",
        )
    chain = (
        "\n".join(f"        if (g == {i if by_pos else GROUP_ID[g]}) return _M{g};" for i, g in enumerate(gs[:-1]))
        + f"\n        return _M{gs[-1]};"
    )
    fill = (
        f"for (uint256 i; i < {n}; ++i) m[i] = _moduleView(uint8(i));"
        if by_pos
        else f"({', '.join(f'm[{i}]' for i in range(n))}) = ({lst});"
    )
    return (
        path,
        HDR
        + "\n"
        + imports(
            k,
            path,
            (
                "src/governance/GovernanceLib.sol",
                "src/governance/IGovernance.sol",
                "src/governance/RoleHolderLevelLib.sol",
                "src/zether/ZetherTypes.sol",
            )
            + WRAPPED_IMPORT(k)
            + (("src/metatx/FaceLedgerLib.sol",) if ledger(k) else ()),
        )
        + abi_iface(k)
        + f"""
/// @title {k}: the token face (T66b, spec 2026-11-09-t66b-library-organisation.md §4.1). It keeps the ERC-20 core, the UA
///        ledger and the identity views (`{k}Core`); every other entry forwards its calldata to the module of its group by
///        DELEGATECALL ({", ".join(f"{g} {GROUP_DOC[g]}" for g in gs)}). UNAUDITED.
contract {k} is {k}Core, I{k}Abi {{
{imm}{cap[0]}
{cap[1]}
    /// @param implArgs `abi.encode({args}(...))`: the modules in the order {", ".join(gs)} (`modules()`).
    constructor(address factory_, bytes memory implArgs) {k}Core(factory_, _coreArgs(implArgs)) {{
        {args} memory a = abi.decode(implArgs, ({args}));
        if (a.modules.length != {n}) revert ModuleMissing(a.modules.length);
{sets}{cap[2]}
    }}

    function _coreArgs(bytes memory implArgs) private pure returns (bytes memory) {{
        {args} memory a = abi.decode(implArgs, ({args}));
        a;
        return {core_args};
    }}

    /// Module `i` of the list, checked (§4.5): code, this kind, its group, this factory{", the registry code hash" if REG(k) else ""}{", this PQZ set" if PQZ(k) else ""}.
    function _module(address[] memory ms, uint256 i, uint8 group) private view returns (address m) {{
        m = ms[i];
        if (m.code.length == 0) revert ModuleMissing(i);
        if (ITokenModule(m).kind() != uint8(IOpenFactory.TokenKind.{TOKEN_KIND[k]}) || ITokenModule(m).moduleGroup() != group || ITokenModule(m).factory() != FACTORY) {{
            revert ModuleMismatch(i);
        }}{checks}
    }}

    /// The module {"at position" if by_pos else "of group"} `g` inside a `pure` stub (S2): an immutable read is not `pure`, so the reader is cast, as the stubs are.
    function _moduleView(uint8 g) private view returns (address) {{
{chain}
    }}

    function _modulePure(uint8 g) private pure returns (address m) {{
        function(uint8) view returns (address) f = _moduleView;
        function(uint8) pure returns (address) p;
        assembly ("memory-safe") {{
            p := f
        }}
        m = p(g);
    }}

    function modules() external view returns (address[] memory m) {{
        m = new address[]({n});
        {fill}
    }}
{cap[3]}{ledger(k)}
"""
        + "\n\n".join(stubs)
        + "\n}\n",
    )


# Size lever of PFS-0031's task: the pool views whose body ends in `_view`, which returns `PqzPoolViewLib`'s answer as the
# call's own, byte for byte. Their module entries declare no return value, so the module carries no coder of those records;
# the face, which is the token's ABI, declares them (ARCH-POS-0029).
LIB_VIEWS = set(
    re.findall(
        r"function _(\w+)Body\([^)]*\) internal view returns [^{]*\{\s*_view\(",
        open("src/pqz/pool/PqzPoolLayer.sol").read(),
    )
)


def modules(k):
    path = f"{KFILE[k]}/{k}Modules.sol"
    out = [
        HDR
        + "\n"
        + imports(
            k, path, ("src/metatx/MtxPipelineLib.sol",) + WRAPPED_IMPORT(k) + POOL_HASH(k) + (ZPOOL if ZTH(k) else ())
        )
    ]
    for g in groups(k):
        ents = []
        for e in E["kinds"][k]:
            if e["kept"] or e["group"] != g or in_lib(k, e):
                continue
            body = f"_{e['name']}Body({', '.join(e['names'])})"
            od = "" if e["mut"] == "pure" else " onlyDelegated"
            answers = e["returns"] and not (PQZ(k) and e["name"] in LIB_VIEWS)
            ents.append(
                f"    function {e['name']}({', '.join(e['params'])}) external{mut(e)}{od}{ret(e) if answers else ''} {{\n"
                f"        {'return ' if answers else ''}{body};\n    }}"
            )
        pipe = "\n".join(hook(n, True, False) for n in PIPE.get(g, ()))
        if pipe:
            pipe = (
                "\n    // rule 4 (§4.1): `MtxPipelineLib`'s code compiled in, its internal twins in place of the library call\n"
                + pipe
            )
        if g == "O" and PQZ(k):
            pipe += POOL_HASH_HOOK
        if ZTH(k):
            pipe += {"A": ZPOOL_INIT, "O": ZPOOL_HOOKS}.get(g, "")
        out.append(
            f"""
/// @title {k}{g}: the body module {g} of {k} ({GROUP_DOC[g]}; T66b, spec 2026-11-09-t66b-library-organisation.md §4.2):
///        reached only by DELEGATECALL from the token's stubs (M2), no guard of its own (the stub's `_forward` holds it, M3),
///        storage only its core's (M6). UNAUDITED.
contract {k}{g} is {k}Core{", ZetherPoolLayer" if g == "O" and ZTH(k) else ""} {{
    /// @param args the kind's own constructor argument (`""`, or `abi.encode(complianceRegistryCodehash)` on a regulated kind; M1).
    constructor(address factory_, bytes memory args) {k}Core(factory_, args) {{}}

    function moduleGroup() external pure returns (uint8) {{
        return {GROUP_ID[g]};
    }}
{pipe}
"""
            + "\n\n".join(ents)
            + "\n}\n"
        )
    return path, "".join(out)


KIND_ID = {k: i if i < 6 else i + 2 for i, k in enumerate(KFILE)}


def helper():
    """`script/KindModules.sol`: each kind's module artifacts in its stubs' order, and their deployment (tests, DeployBase)."""
    rows = []
    for k in KFILE:
        gs = groups(k)
        names = ", ".join(f'"{k}Modules.sol:{k}{g}"' for g in gs)
        rows.append(
            f"    if (kind == {KIND_ID[k]}) {{\n        n = new string[]({len(gs)});\n"
            + "".join(f'        n[{i}] = "{k}Modules.sol:{k}{g}";\n' for i, g in enumerate(gs))
            + "        return n;\n    }"
        )
    return (
        "script/KindModules.sol",
        HDR
        + """
import {Vm} from "forge-std/Vm.sol";
import {ImplArgs, PqzImplArgs, RegulatedImplArgs, RegulatedPqzImplArgs} from "../src/metatx/ITokenModule.sol";

/// @notice The body-module artifacts of token kind `kind` (0-5, 8-13), in the order its `implArgs` lists them.
function kindModuleNames(uint8 kind) pure returns (string[] memory n) {
"""
        + "\n".join(rows)
        + """
    revert("no such token kind");
}

/// @notice The `implArgs` of a release of `kind` whose modules are at `modules` (`coreArgs`: "" on 0-5, `abi.encode(bytes32)` on 8-13).
function kindImplArgs(uint8 kind, address[] memory modules, bytes memory coreArgs) view returns (bytes memory) {
    return kindImplArgs(kind, modules, coreArgs, secondAuditorBothMaxPayees());
}

/// @notice SAU-0022: the most payees with both auditors of the PQZ releases a run deploys, `SECOND_AUDITOR_BOTH_MAX_PAYEES` (default
///         4), refused here as in the implementation unless 1, 2, 4 or 8. Eight do not fit 2^24 regular gas at n2304-kmax4096.
function secondAuditorBothMaxPayees() view returns (uint256) {
    return checkedBothMaxPayees(
        Vm(address(uint160(uint256(keccak256("hevm cheat code"))))).envOr("SECOND_AUDITOR_BOTH_MAX_PAYEES", uint256(4))
    );
}

/// @notice `n` when a release may take it (`script/deploybook.py` `both_max_payees` is the same rule for the other scripts).
function checkedBothMaxPayees(uint256 n) pure returns (uint256) {
    require(n == 1 || n == 2 || n == 4 || n == 8, "SECOND_AUDITOR_BOTH_MAX_PAYEES: 1, 2, 4 or 8 (SAU-0022)");
    return n;
}

/// @notice The same with that value named (`bothMax`, read on the PQZ kinds alone).
function kindImplArgs(uint8 kind, address[] memory modules, bytes memory coreArgs, uint256 bothMax)
    pure
    returns (bytes memory)
{
    bool pqz = kind == 4 || kind == 5 || kind == 12 || kind == 13;
    if (kind >= 8) {
        bytes32 h = abi.decode(coreArgs, (bytes32));
        return pqz ? abi.encode(RegulatedPqzImplArgs(h, modules, bothMax)) : abi.encode(RegulatedImplArgs(h, modules));
    }
    return pqz ? abi.encode(PqzImplArgs(modules, bothMax)) : abi.encode(ImplArgs(modules));
}

/// @notice Deploys `kind`'s modules for `factory` (each `vm.deployCode`, so a test contract does not embed their init code) and
///         returns them with the release's `implArgs`.
function deployKindModules(uint8 kind, address factory, bytes memory coreArgs)
    returns (address[] memory modules, bytes memory implArgs)
{
    Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string[] memory n = kindModuleNames(kind);
    modules = new address[](n.length);
    for (uint256 i; i < n.length; ++i) modules[i] = vm.deployCode(n[i], abi.encode(factory, coreArgs));
    implArgs = kindImplArgs(kind, modules, coreArgs);
}

/// @notice `deployKindModules`' `implArgs` alone (a test's `new <Kind>(factory, kindArgs(kind, factory, coreArgs))`).
function kindArgs(uint8 kind, address factory, bytes memory coreArgs) returns (bytes memory implArgs) {
    (, implArgs) = deployKindModules(kind, factory, coreArgs);
}

/// @notice Deploys the DEX's modules for `factory` (T66b §4.2; the liquidity spec §9.1): the governance module (group 10) and
///         the liquidity module (group 11), and returns them with the DEX release's `implArgs`.
function deployDexModules(address factory) returns (address[] memory modules, bytes memory implArgs) {
    Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    modules = new address[](2);
    modules[0] = vm.deployCode("SCaaSDexAdmin.sol:SCaaSDexGovernanceModule", abi.encode(factory, bytes("")));
    modules[1] = vm.deployCode("SCaaSDexLiquidityModule.sol:SCaaSDexLiquidityModule", abi.encode(factory, bytes("")));
    implArgs = abi.encode(ImplArgs(modules));
}

/// @notice `deployDexModules`' `implArgs` alone (a test's `new SCaaSDex(factory, dexArgs(factory))`).
function dexArgs(address factory) returns (bytes memory implArgs) {
    (, implArgs) = deployDexModules(factory);
}
""",
    )


def whole(
    top="MetaTokenBase",
    base=("MetaTokenBase", "ERC20MetaTx", "UAMetaTxBase", "MetaTxBase", "SaltedEIP712", "GovernanceBase"),
    src="src/metatx/MetaTokenBase.sol",
):
    """`test/helpers/<top>Whole.sol` (tests only): `<top>` with every entry of its chain as one external function calling its
    body, the guard modifier as before the split: a monolithic token for the bases' own tests."""
    ents = []
    for e in E["kinds"]["NormalToken"]:
        if e["kept"] or e["decl"] not in base:
            continue
        g = f" {e['guard']}" if e["guard"] else ""
        body = f"_{e['name']}Body({', '.join(e['names'])})"
        ents.append(
            f"    function {e['name']}({', '.join(e['params'])}) external{mut(e)}{g}{ret(e)} {{\n"
            f"        {'return ' if e['returns'] else ''}{body};\n    }}"
        )
    path = f"test/helpers/{top}Whole.sol"
    return (
        path,
        HDR
        + "\n"
        + "".join(f'import "{rel(path, f)}";\n' for f in sorted(set(E["imports"].values()) | {src}))
        + f"""
/// @notice Tests only: `{top}` with its chain's entries in one contract (no modules), for a fixture.
abstract contract {top}Whole is {top} {{
"""
        + "\n\n".join(ents)
        + "\n}\n",
    )


def fmt(txt):
    """The files as committed: forge fmt over the generated text (foundry.toml [fmt]; FORGE, default `forge` on PATH)."""
    r = subprocess.run(
        [os.environ.get("FORGE", "forge"), "fmt", "--raw", "-"], input=txt, capture_output=True, text=True
    )
    if r.returncode:
        sys.exit("forge fmt failed: " + r.stderr)
    return r.stdout


bad = 0
for path, txt in (
    helper(),
    whole(),
    whole("ERC20MetaTx", ("ERC20MetaTx", "UAMetaTxBase", "MetaTxBase", "SaltedEIP712"), "src/metatx/ERC20MetaTx.sol"),
):
    txt = fmt(txt)
    if CHECK:
        if not os.path.exists(path) or open(path).read() != txt:
            print("differs:", path)
            bad += 1
    else:
        open(path, "w").write(txt)
for k in KFILE:
    for path, txt in (face(k), modules(k)):
        txt = fmt(txt)
        if CHECK:
            if not os.path.exists(path) or open(path).read() != txt:
                print("differs:", path)
                bad += 1
        else:
            open(path, "w").write(txt)


def closure(path, seen):
    """`path` and every source of this tree it imports, at any depth."""
    if path not in seen:
        seen.add(path)
        for m in re.finditer(r'^import\s+(?:[^"\';]*from\s+)?"(\.[^"]+)"', open(path).read(), re.M):
            closure(os.path.normpath(os.path.join(os.path.dirname(path), m[1])), seen)
    return seen


# The rule of `ZPOOL` and `POOL_HASH`, held: no pool body, library or verifier is in what a face compiles. The release build
# generates via-IR code for the whole closure of kind 11's and kind 13's faces, and the default build does not show what that
# refuses (2026-12-30: six views sent from the face to two pool libraries stopped the release).
for k in KFILE:
    hit = [
        p
        for p in sorted(closure(f"{KFILE[k]}/{k}.sol", set()))
        if p in POOL_HASH(k) or re.fullmatch(r"src/zether/pool/(?!I[A-Z])\w+(Lib|Layer|Verifier)\.sol", p)
    ]
    for p in hit:
        print(f"{k}: the face's sources reach {p}: run that entry in module O")
    bad += len(hit)
print("faces", "checked" if CHECK else "written", len(KFILE) * 2 + 3, "files", bad, "differ or break a rule")
sys.exit(1 if bad else 0)
