# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z7: the taxed payment with a second auditor on kinds 10 and 11: the checks in SAU-0004's order, the twin's hooks, what the
statement and the envelope hold, the record a built view never answers."""

_T7 = "test/zether/ZetherSecondAuditorTaxed.t.sol"
_CORES = "smartcontracts/evm/src/zether"

_land7 = forge(_T7, "test_lands_everyForm")
_modes7 = forge(_T7, "test_modes")
_party7 = forge(_T7, "test_cIsAParty_refused")
_hooks7 = forge(_T7, "test_twinHooks")
_field7 = forge(_T7, "test_fields_refused")
_direct7 = forge(_T7, "test_direct_changedField_refused")
_signed7 = forge(_T7, "test_signedEntry_andItsFields")
_shared7 = forge(_T7, "test_auditorOrFrozenAsC_lands")
_built7 = forge(_T7, "test_builtProof_refusedBothWays")


def _tp7(old, new):
    return [(f"{_EVM}/ZetherTaxLib.sol", old, new)]


_choice7 = forge(_T7, "test_auditorChoice_refused")
_BADSIG7 = "MetaTxBadSignature()] test_signedEntry_andItsFields"
# without its check the call lands: the refusal the test expects never comes
_LANDS7 = "next call did not revert as expected] test_twinHooks"
_LANDS7S = "next call did not revert as expected] test_signedEntry_andItsFields"
_hook7 = _hooks(
    f"{_EVM}/ZetherLayer.sol",
    """ZetherSecondAuditorTaxLib.payOpen.selector, ""), (bytes32, bytes32));
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        _regName(taxAccount);
        _regName(feePayee);
""",
)

TASKS["Z7"] = [
    ("payer-not-asked", _hook7("        _regZetherSender(t.yFrom);\n"), _hooks7, "test_twinHooks"),
    ("beneficiary-frozen", _hook7("        _regName(t.beneficiaryUA);\n"), _hooks7, "test_twinHooks"),
    (
        "beneficiary-any",
        _hook7("        _requireBeneficiary(t.beneficiaryUA);\n"),
        _self6,
        "test_beneficiaryTokenItself_everyEntry",
    ),
    ("tax-account-frozen", _hook7("        _regName(taxAccount);\n"), _hooks7, "test_twinHooks"),
    ("fee-payee-frozen", _hook7("        _regName(feePayee);\n"), _hooks7, "test_twinHooks"),
    (
        "auditor-named-not-the-copies",
        _t5(
            "ZetherLib._auditorOn(c, ZetherTaxLib._audOff(t, m), m, a.auditorUA, a.auditorCheck)",
            "ZetherLib._auditorPoint(c, ZetherTaxLib._audOff(t, m), m)",
        ),
        _choice7,
        _ERR,
    ),
    (
        "record-versions-swapped",
        _t5(
            "(o.termsVersion, o.minAmtVersion, o.feeFloorsVersion)",
            "(o.minAmtVersion, o.termsVersion, o.feeFloorsVersion)",
        ),
        _land7,
        "the terms it was proven against",
    ),
    (
        "envelope-without-the-states-auditor",
        _t5("hashTaxPay(t), a.auditorUA, a.auditorCheck", "hashTaxPay(t), bytes32(0), a.auditorCheck"),
        _signed7,
        _BADSIG7,
    ),
    (
        "envelope-without-the-flag",
        _t5("hashTaxPay(t), a.auditorUA, a.auditorCheck", "hashTaxPay(t), a.auditorUA, uint8(0)"),
        _signed7,
        _LANDS7S,
    ),
    ("c-the-payer", _t5("        A2._notParty(ua, ZetherTypes.UA.unwrap(from));\n", ""), _party7, _ERR),
    (
        "c-the-payee",
        _t5("        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.net.yTo)));\n", ""),
        _party7,
        _ERR,
    ),
    (
        "c-the-tax-account",
        _t5("        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo)));\n", ""),
        _party7,
        _ERR,
    ),
    (
        "c-the-fee-payee",
        _t5("        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.relayFee.yTo)));\n", ""),
        _party7,
        _ERR,
    ),
    (
        "c-the-states-auditor",
        _t5("        if (ZetherTaxLib._audOff(t, m) != m) A2._notParty(ua, a.auditorUA);\n", ""),
        _party7,
        _ERR,
    ),
    (
        "c-the-shared-auditor-refused-without-its-copies",
        _t5(
            "if (ZetherTaxLib._audOff(t, m) != m) A2._notParty(ua, a.auditorUA);",
            "A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherTypes.toUA(ZetherLib.$().auditorKey)));",
        ),
        _shared7,
        "SecondAuditorAsParty",
    ),
    (
        "the-states-auditor-a-party",
        _t5("        ZetherTaxLib._auditorNoParty(c, pp.from, pp.to);\n", ""),
        forge(_T7, "test_stateAuditorAsParty_refused"),
        _ERR,
    ),
    (
        "the-states-auditor-a-party-without-its-copies",
        _t5(
            "        ZetherTaxLib._auditorNoParty(c, pp.from, pp.to);\n",
            "        if (ZetherTaxLib._audOff(t, m) == 0) ZetherTaxLib._auditorNoParty(c, pp.from, pp.to);\n",
        ),
        forge(_T7, "test_stateAuditorAsParty_refused"),
        _ERR,
    ),
    (
        "feature-23-not-asked-for",
        _t5(
            "        if (GovernanceLib.$().features & (uint256(1) << GovernanceBits.TAX) == 0) {\n            revert IGovernance.FeatureNotSet(GovernanceBits.TAX);\n        }\n",
            "",
        ),
        _hooks7,
        _LANDS7,
    ),
    (
        "no-live-class",
        _t5("        if (ConfTaxLib.liveCount() == 0) revert IConfidentialTax.ConfTaxNotConfigured();\n", ""),
        _hooks7,
        _ERR,
    ),
    ("terms-not-checked", _t5("        ZetherTaxLib._config(t);\n", ""), _hooks7, _LANDS7),
    (
        "fee-payee-not-seated",
        _t5("            feePayee = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.relayFee.yTo));\n", ""),
        _hooks7,
        _LANDS7,
    ),
    (
        "tax-account-not-seated",
        _t5("        taxAccount = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo));\n", ""),
        _hooks7,
        _LANDS7,
    ),
    ("auditor-choice-not-checked", _t5("        ZetherAuditorLib.select(s, c, a.auditorUA);\n", ""), _choice7, _ERR),
    (
        "full-mode-without-the-copies",
        _t5(
            "ZetherLib._auditorOn(c, ZetherTaxLib._audOff(t, m), m, a.auditorUA, a.auditorCheck)",
            "ZetherTaxLib._audOff(t, m) == m ? new bytes(128) : ZetherLib._auditorOn(c, ZetherTaxLib._audOff(t, m), m, a.auditorUA, a.auditorCheck)",
        ),
        _modes7,
        _ERR,
    ),
    (
        "memo-length-any",
        _t5(
            "        if (t.sealedMemo.length != 1 + 40 * m) revert IZetherToken.BadPayload(t.sealedMemo.length);\n", ""
        ),
        _field7,
        _ERR,
    ),
    ("deadline-word-unbounded", _t5("        A2._deadline(t.validUntilBlock);\n", ""), _field7, _ERR),
    (
        "the-shared-auditors-key-for-c",
        _t5("yC = A2._key(ZetherLib.$(), c.registry, ua);", "yC = ZetherLib.$().auditorKey;"),
        _direct7,
        "test_direct_changedField_refused",
    ),
    (
        "direct-binding-the-twins",
        _t5("c.binding = A2._binding(a.auditorUA, a.auditorCheck);", "c.binding = bytes32(0);"),
        _direct7,
        "test_direct_changedField_refused",
    ),
    (
        "envelope-without-c",
        _t5("a.auditorCheck, a.secondAuditorUA, keccak256(proof)", "a.auditorCheck, bytes32(0), keccak256(proof)"),
        _signed7,
        _BADSIG7,
    ),
    ("record-the-twins", _t5("s.secondAuditorPtrs[ref] = o;", "s.entryPtrs[ref] = o;"), _land7, "test_lands_everyForm"),
    (
        "built-view-answers-a-record-with-c",
        _tp7(
            "(e.fromUA, e.sendCounter, e.taxClass) = (o.fromUA, o.sendCounter, o.taxClass);",
            "(e.fromUA, e.sendCounter, e.taxClass) = (o.fromUA, o.sendCounter, o.taxClass | ZetherLib.$().secondAuditorTaxRecords[entryRef].taxClass);",
        ),
        _land7,
        "test_lands_everyForm",
    ),
    (
        "copy-not-in-the-statement",
        _t5(
            "abi.encode(t.net), abi.encode(a.cAud2), abi.encode(t.tax)",
            "abi.encode(t.net), abi.encode(t.net.cOut), abi.encode(t.tax)",
        ),
        _land7,
        "test_lands_everyForm",
    ),
    (
        "proof-not-asked-for",
        _t5(
            "        if (!ZetherSecondAuditorVerifier.verifyTransferTax(\n                IZetherTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_TAX)).innerProduct(), pp.statement, proof\n            )) {\n            revert IZetherToken.ProofRejected();\n        }\n",
            "",
        ),
        _built7,
        "did not revert as expected",
    ),
]
