# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The contract mutants of the L2 review's fixes (review round 2, 2026-12-18), one per new check, named by the finding's id;
the node and client rows are the list `review2`. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope.
UNAUDITED tooling."""

CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
POOL = "smartcontracts/evm/src/pqz/pool/"
W = POOL + "PqzPoolWithdrawLib.sol"
INIT = POOL + "PqzPoolInitLib.sol"
STORE = POOL + "PqzPoolStore.sol"
LAYER = POOL + "PqzPoolLayer.sol"
KINDS, LINK, TWO, RQ, HID, INI, FEES = (
    f"test/pqz/pool/{f}.t.sol"
    for f in (
        "PqzVerifierKinds",
        "PqzPoolLink",
        "PqzPoolTwoStep",
        "PqzPoolRagequit",
        "PqzPoolWithdrawHidden",
        "PqzPoolInit",
        "PqzPoolFeeRedirect",
    )
)
LINE = (
    "            w += w / 63 + SigCheck.GAS_MARGIN + (r.generation() - IUARegistry(h).generation()) * LINE_HOP_GAS;\n"
)
OWN = "            if (own != 0) w += own + VO_READ_GAS;\n"
REG, RES, VIEWS, LEDGER, RE = (
    f"test/pqz/pool/{f}.t.sol"
    for f in (
        "PqzPoolRegulated",
        "PqzPoolReserved",
        "PqzPoolViews",
        "invariant/PqzPoolLedger",
        "PqzPoolReentrancy",
    )
)
KEY = "test_verifierBound_predecessorHeldKey"
MSIG = "test_verifierBound_predecessorHeldMsig"


def m(name, f, old, new, path, test):
    return (name, [(f, old, new)], forge(path, test, "pqz/pool"), test)


# review A-6: `<entry>`'s own forward on the face made raw (no guard): each signature up to its body
FACE4 = "smartcontracts/evm/src/pqz/NormalPqzToken.sol"
FACE12 = "smartcontracts/evm/src/regulated/NormalPqzRegulatedToken.sol"
SV = "IPqzToken.PqzSignedVerdict calldata"
BY, SIG, OUT = "bytes calldata", "IUARegistry.UASig calldata", "PqzPoolOutput calldata"


def _flat(*args):
    return ", ".join(args) + ") external {\n"


def _ext(*args):
    return ", ".join(args) + ")\n        external\n    {\n"


def _long(*args, ret=""):
    return "\n" + ",\n".join(f"        {x}" for x in args) + f"\n    ) external {ret}{{\n"


OWN_GUARD = [
    (
        "mtxPoolDepositHidden",
        _long(
            "IPqzToken.PqzTransferArgs calldata",
            "PqzPoolDigest calldata",
            "PqzPoolDelivery calldata",
            BY,
            SIG,
            BY,
            SV,
            ret="returns (bytes32 _p0) ",
        ),
        None,
    ),
    ("mtxPoolDepositComplete", _ext("PqzPoolNoteIn calldata", BY, SV), None),
    ("mtxPoolDepositPublic", _flat("PqzPoolPublicDeposit calldata", SIG), None),
    ("mtxPoolWithdraw", _flat("PqzPoolWithdraw calldata", BY, SV), None),
    ("mtxPoolWithdrawHidden", _long("PqzPoolWithdrawHidden calldata", OUT, BY, SV), None),
    ("mtxPoolWithdrawStepA", _ext("PqzPoolWithdrawStepA calldata", BY, SV), "mtxPoolWithdrawSteps"),
    ("mtxPoolWithdrawStepB", _long("PqzPoolWithdrawStepB calldata", OUT, BY, SV), "mtxPoolWithdrawSteps"),
    ("mtxPoolLink", _long("PqzPoolLinkOpen calldata", "PqzPoolLink calldata", BY, SV), None),
    ("mtxPoolRagequit", _long("PqzPoolRagequit calldata", OUT, BY, SIG, SV), None),
    ("mtxPoolPostAspRoot", _flat("PqzPoolAspRoot calldata", SIG), None),
    ("poolExclude", _flat("uint64", "bytes32", "PqzPoolDigest[] calldata", "bytes32"), None),
]


def own(entry, sig, test):
    old = f"    function {entry}({sig}        _forward(_MO);\n"
    face = FACE12 if entry == "poolExclude" else FACE4
    new = old.replace("_forward(", "_forwardRaw(")
    return m(f"a6-{entry}-own-guard-dropped", face, old, new, RE, f"test_ownReentry_{test or entry}")


MUTANTS = [
    m("e1-holder-ignored", CORE, "if (h != address(0) && h != address(r)) {", "if (false) {", KINDS, KEY),
    m("e1-no-hold", CORE, LINE, LINE.replace("w / 63 + SigCheck.GAS_MARGIN + ", ""), KINDS, KEY),
    m("e1-no-hop", CORE, LINE, LINE.replace(" * LINE_HOP_GAS", " * 0"), KINDS, KEY),
    m("e1-own-cap-dropped", CORE, OWN, "", KINDS, KEY),
    m("e1-own-reads-dropped", CORE, OWN, OWN.replace(" + VO_READ_GAS", ""), KINDS, KEY),
    m(
        "e1-msig-members-here",
        CORE,
        "(w, a) = _verifierWorst(IUARegistry(h), v, k);",
        "(w, a) = k == UAKinds.MSIG ? (uint256(0), uint256(0)) : _verifierWorst(IUARegistry(h), v, k);",
        KINDS,
        MSIG,
    ),
    m(
        "e2-withdraw-key-unread",
        W,
        "        if (l.config.auditorLink) _auditorKey();\n",
        "",
        LINK,
        "test_auditorKeyLength_checkedBeforeTheSpend",
    ),
    m(
        "e2-step-a-key-unread",
        W,
        "w.recipient == _auditorKey()",
        "w.recipient == PqzCore.auditorAt(c.auditorEpoch)",
        LINK,
        "test_auditorKeyLength_checkedBeforeTheSpend",
    ),
    m(
        "e3-zero-amount-unchecked",
        LAYER,
        "if (w.amount != 0 || link) _regReceiver",
        "if (w.amount != 0) _regReceiver",
        FEES,
        "test_linkedWithdraw_zeroAmount_recipientChecked",
    ),
    m(
        "a1-ragequit-key-reused",
        W,
        "            if (kr.codehash == ka.codehash) revert IPqzToken.KeyReused(aud);\n",
        "",
        RQ,
        "test_payout2_keyReused",
    ),
    m(
        "a2-all-zero-linked",
        W,
        "l.config.auditorLink ? 1 : w.amount",
        "l.config.auditorLink ? w.amount + w.fee + w.feeL : w.amount",
        LINK,
        "test_linkedWithdraw_zeroRecipient_refused_allZero",
    ),
    m("a3-fee-b-unchecked", W, "        _feeAmounts(0, feeB, 0);\n", "", TWO, "test_stepB_feeB_aboveMax"),
    m("a3-fee-l-unchecked", W, "        _feeAmounts(0, 0, feeL);\n", "", LINK, "test_link_feeL_aboveMax_atLink"),
    m(
        "a4-failed-read-as-word",
        INIT,
        "if and(ok, eq(returndatasize(), 0x20)) { w := mload(0) }",
        "w := mload(0)",
        INI,
        "test_assocStep_readRows",
    ),
    m(
        "a5-length-after-zero",
        W,
        "        if (out.u.length != PqzCt.PKP) revert IPqzToken.BadPayload(out.u.length);",
        "       ",
        TWO,
        "test_stepB_uLength_beforeZeroU",
    ),
    m(
        "f1-derived-payee-unchecked",
        W,
        "        if (!UAKinds.inNativeSpace(to)) MtxPipelineLib._checkTo(ChainEnvCode.registry(), to);\n",
        "",
        LINK,
        "test_derivedPayee_existsAndSigns_everyEntry",
    ),
    m(
        "f2-first-byte-skipped",
        STORE,
        'return ptr.codehash == keccak256(bytes.concat(hex"00", sinkKey(sinkSeed(chainUid))));',
        "bytes memory c = ptr.code;\n        if (c.length == 0) return false;\n        c[0] = 0;\n"
        '        return keccak256(c) == keccak256(bytes.concat(hex"00", sinkKey(sinkSeed(chainUid))));',
        INI,
        "test_sinkCheck_firstByteAndLength",
    ),
    m(
        "b2-sender-rows-first",
        LAYER,
        "        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);\n        _regSender(ua);\n",
        "        _regSender(ua);\n        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);\n",
        REG,
        "test_step1_notAdmitted_table",
    ),
    m(
        "b3-burn-view-takes-sink",
        CORE,
        "            _notSink(e.recipient);\n",
        "",
        RES,
        "test_mtxUnshield_toSink_refused",
    ),
    m(
        "b3-unwrap-takes-sink",
        "smartcontracts/evm/src/pqz/WrappedPqzTokenCore.sol",
        "        PqzCore._notSink(x.recipient);\n",
        "",
        RES,
        "test_mtxUnshieldUnwrap_toSink_refused",
    ),
    m(
        "f3-view-takes-noncanonical",
        POOL + "PqzPoolViewLib.sol",
        "        PqzPoolTyped.canonical(nf);\n",
        "",
        VIEWS,
        "test_view_nullifierNotCanonical_refused",
    ),
    m(
        "e4-payout-credit-omitted",
        W,
        "        PqzCore._credit(to, kv, ptr, 16, 16 + PqzCt.PKP, ref);\n",
        "",
        LEDGER,
        "test_handlerReachesEveryEntry",
    ),
    *(own(e, sig, t) for e, sig, t in OWN_GUARD),
]
