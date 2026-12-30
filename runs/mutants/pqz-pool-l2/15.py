# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 15's mutants (plan 2026-12-05-pqz-anonymity-l2): the two-step hidden withdraw (PQP-0028), step B's packed `out`
(PQP-0027, PQP-0061). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

Not run: `stepA-auditor-as-party-current-not-epoch` (controller call T15-2): step A fixes the current epoch, and
`PqzCore.auditorAt` of the current epoch is `auditorUA` (`PqzStateLib` swaps `auditorUA` and `auditorEpoch` in one call), so
step A's site reading `auditorUA` directly is an equivalent mutant; the epoch rule at step A is killed by
`stepA-auditor-history-only`, the replacement between the steps by step B's two."""

WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
ST = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
TY = "smartcontracts/evm/src/pqz/pool/PqzPoolTypes.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolTwoStep.t.sol"

CTX_NF = "WITHDRAW_STEP_B_TYPEHASH, s.chainUid, s.token, hashDigest(s.nullifier), s.recipientKeyVersion"
CTX_OPEN = "abi.encode(s.openingsHash, s.relayer, s.feeRecipient, s.validUntilBlock)"
B_CREDIT = "        _creditChecks(to, b.recipientKeyVersion, aud, out, b.openingsHash);\n"
B_AUD = "        bytes32 aud = PqzCore.auditorAt(r.auditorEpoch);\n"
A_AUD = "w.recipient == _auditorKey()"
CONSUMED = "        r.consumed = true;\n"
A_FEES = "        _feeAmounts(w.fee, w.feeB, w.feeL);\n"
B_FEE = "        _payFee(b.nullifier, b.feeRecipient, feeB, to, r);\n"
A_DELIVERY = "        PqzPoolDepositLib.requireDelivery(w.delivery);\n"
A_VERIFY = "        _keepSpendProof(\n            w.nullifier, _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.stepA(w), proof, pqzVerdict)\n        );\n"
B_OUT = "        s = bytes.concat(s, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));\n"
C1 = "    /// `C1`'s words (PQP-0008, PQP-0033)"
# the expansion without the length and the canonical checks
RAW = (
    "    function _raw(bytes calldata f) internal pure returns (bytes memory c) {\n"
    "        uint256 k = f.length / PqzCt.GROUP;\n"
    "        c = new bytes(32 * k);\n"
    "        uint256 p;\n"
    '        assembly ("memory-safe") {\n'
    "            p := add(c, 32)\n"
    "            calldatacopy(p, f.offset, f.length)\n"
    "        }\n"
    "        PqzCt.expandAt(p, k);\n"
    "    }\n\n"
)
B_VIEW = (
    "_poolStepBStatementBody(PqzPoolWithdrawStepB calldata, PqzPoolOutput calldata)\n"
    "        internal\n        view\n        returns (bytes memory)\n    {\n        _poolOn();\n"
    "        _lib(address(PqzPoolStmtLib), PqzPoolStmtLib.stepB.selector);\n"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "stepB-ctx-omits-openingsHash",
        (TY, CTX_OPEN, CTX_OPEN.replace("s.openingsHash", "bytes32(0)")),
        "test_stepB_ctxIsItsStruct",
    ),
    m(
        "stepB-ctx-omits-nullifier",
        (TY, CTX_NF, CTX_NF.replace("hashDigest(s.nullifier)", "bytes32(0)")),
        "test_stepB_ctxIsItsStruct",
    ),
    m(
        "stepB-keyversion-from-stepA",  # the version not checked at step B: the recipient's current one passed for it
        (
            WD,
            B_CREDIT,
            "        (, uint64 cur) = PqzCore._creditKey(ChainEnvCode.registry(), to);\n"
            "        _creditChecks(to, cur, aud, out, b.openingsHash);\n",
        ),
        "test_rotationBetweenSteps_reprovedLands",
    ),
    m(
        "stepB-auditor-current-epoch",
        (WD, B_AUD, "        bytes32 aud = PqzCore.$().auditorUA;\n"),
        "test_auditorReplacedBetweenSteps",
    ),
    m(
        "stepB-auditor-history-only",
        (WD, B_AUD, "        bytes32 aud = PqzCore.$().auditorUAs[r.auditorEpoch];\n"),
        "test_epochAuditor_rows",
    ),
    m(
        "stepA-auditor-history-only",
        (WD, A_AUD, "w.recipient == c.auditorUAs[c.auditorEpoch]"),
        "test_epochAuditor_rows",
    ),
    m("stepB-consumed-not-set", (WD, CONSUMED, ""), "test_stepB_consumedTwice"),
    m("stepA-feeB-unbounded", (WD, A_FEES, A_FEES.replace("w.feeB", "0")), "test_stepA_feeRules_fee_feeB_feeL"),
    m(
        "stepB-feeB-from-sender",
        (
            LAYER,
            B_FEE,
            "        _poolMove(MetaTxLib.pad(msg.sender), b.feeRecipient, feeB * PqzCore.$().shieldScale);\n",
        ),
        "test_stepB_paysFeeB_fromShieldPool",
    ),
    m(
        "stepA-delivery-after-proof",
        [(LAYER, A_DELIVERY + A_VERIFY, A_VERIFY + A_DELIVERY)],
        "test_stepA_malformedDelivery_noVerifierCall",
    ),
    m(
        "stepB-out-decoder-skipped",
        [
            (ST, B_OUT, "        s = bytes.concat(s, _raw(out.u), _raw(out.vRecipient), _raw(out.vAuditor));\n"),
            (ST, C1, RAW + C1),
        ],
        "test_packed_cases",
    ),
    m(
        "view-stepB-skips-decoder",
        (
            LAYER,
            B_VIEW,
            B_VIEW.replace("StepB calldata,", "StepB calldata b,")
            .replace("Output calldata)", "Output calldata out)")
            .replace(
                "_lib(address(PqzPoolStmtLib), PqzPoolStmtLib.stepB.selector);",
                "return bytes.concat(abi.encode(b.nullifier), out.u, out.vRecipient, out.vAuditor);",
            ),
        ),
        "test_packed_cases",
    ),
]
