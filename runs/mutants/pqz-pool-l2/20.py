# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 20's mutants (PQP-0070, PQP-0071, §6's deferred fee, ruling 16): the admission, the payout's receiver check, the
fee-recipient decision and the redirect on kinds 12 / 13. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its
helpers in scope. UNAUDITED tooling.

`reg-payout-freeze-checked` runs the sender rows (a freeze check) on a public payout's recipient;
`reg-outage-read-as-decision` reads a failed registry call as "not eligible"; `reg-starved-read-as-decision` reads a
starved one so; `reg-deferred-frozen-bypass-dropped` refuses a frozen, listed recipient of a deferred payout (ruling 16)."""

LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
RB = "smartcontracts/evm/src/regulated/RegulatedBase.sol"
TR = "test/pqz/pool/PqzPoolRegulated.t.sol"
TF = "test/pqz/pool/PqzPoolFeeRedirect.t.sol"

CALL = (
    "        uint256 w =\n"
    "            _regCall(reg, abi.encodeCall(IComplianceRegistry.hasFlags, (a, r.requiredFlags, r.deniedFlags)), 32)[0];\n"
    "        if (w > 1) revert IRegulatedToken.ComplianceRegistryUnavailable(reg);\n"
    "        return w == 1;\n"
)
SOFT = (
    "        (bool ok, bytes memory ret) =\n"
    "            reg.staticcall(abi.encodeCall(IComplianceRegistry.hasFlags, (a, r.requiredFlags, r.deniedFlags)));\n"
    "        uint256 w = ok && ret.length == 32 ? abi.decode(ret, (uint256)) : 0;\n"
    "        return w == 1;\n"
)
REG = "return true;\n        address reg = r.complianceRegistry;\n"
STARVED = "        if (gasleft() < COMPLIANCE_REGISTRY_GAS * 64 / 63 + COMPLIANCE_REGISTRY_GAS_MARGIN) return false;\n"


def m(name, edits, test, path):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("reg-step1-no-admission", (LAYER, "        _poolAdmit(t.fromUA);\n", ""), "test_step1_notAdmitted_table", TR),
    m(
        "reg-public-no-admission",
        (LAYER, "        _poolAdmit(d.depositor);\n", ""),
        "test_publicDeposit_notAdmitted_table",
        TR,
    ),
    m(
        "reg-payout-freeze-checked",
        (
            LAYER,
            "if (w.amount != 0 || link) _regReceiver(w.recipient);",
            "if (w.amount != 0 || link) _regSender(w.recipient);",
        ),
        "test_frozenRecipient_receives",
        TR,
    ),
    m(
        "reg-fee-recipient-unchecked",
        (RB, "return (true, !RegulatedLib.frozen(feeTo) && _regReceives(feeTo, false));", "return (true, true);"),
        "test_linkFeeRecipient_refusedByDecision_redirects_public",
        TF,
    ),
    m("reg-outage-read-as-decision", (RB, CALL, SOFT), "test_registryUnavailable_reverts_nothingConsumed", TF),
    m(
        "reg-starved-read-as-decision",
        (RB, REG, "return true;\n" + STARVED + REG[len("return true;\n") :]),
        "test_hookGasStarved_reverts_nothingConsumed",
        TF,
    ),
    m(
        "reg-redirect-skips-receiver",
        (LAYER, "if ((pays || r) && !_regReceives(to, true))", "if (pays && !_regReceives(to, true))"),
        "test_redirect_needsPayoutRecipientAllowed",
        TF,
    ),
    m(
        "reg-stepB-no-recheck",
        (
            LAYER,
            "PqzPoolWithdrawLib.checkStepB(b, out);\n        bool r = _deferred(to, true, b.feeRecipient, feeB);",
            "PqzPoolWithdrawLib.checkStepB(b, out);\n        bool r = _deferred(to, false, b.feeRecipient, feeB);",
        ),
        "test_stepB_recipientDeniedBetween",
        TF,
    ),
    m(
        "reg-redirect-burns",
        (LAYER, "        _fromPool(to, fee);\n        emit", "        _fromPool(bytes32(0), fee);\n        emit"),
        "test_linkFeeRecipient_refusedByDecision_redirects_public",
        TF,
    ),
    m(
        "reg-deferred-frozen-bypass-dropped",
        (RB, "        if (frozenReceives && RegulatedLib.frozen(a)) return true;\n", ""),
        "test_redirect_needsPayoutRecipientAllowed",
        TF,
    ),
]
