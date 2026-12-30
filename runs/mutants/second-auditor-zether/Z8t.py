# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z8t: the taxed payment from the pool with a second auditor (kinds 10 and 11)."""


def _q8(old, new):
    return [(f"{_EVM}/pool/ZetherPoolSecondAuditorTaxLib.sol", old, new)]


_land8t = _tax8("test_lands_perForm")
_credit8t = _tax8("test_credit_refusals")
_c8t = _tax8("test_c_refusals")
_field8t = _tax8("test_changedField_refused")
_hook8t = _tax8("test_twinHooks")

_body8t = _hooks(
    f"{_EVM}/pool/ZetherPoolLayer.sol",
    """        address lib = address(ZetherPoolSecondAuditorTaxLib);
        ZetherPoolSpendLib.withdrawOpen(p.chainUid, p.validUntilBlock);
        _zpRegPoolPause();
        _zpLib(address(ZetherPoolTaxLib), ZetherPoolTaxLib.payTerms.selector, "");
        _zpLib(lib, ZetherPoolSecondAuditorTaxLib.payParties.selector, "");
        _zpRelayerPayee(p.relayer, p.fee);
        bytes memory digest = _zpLib(
            lib, ZetherPoolSecondAuditorTaxLib.payChecks.selector, abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
        );
        _zpRegFeeTo(p.relayer, p.fee);
        _zpRegName(p.taxAccount);
        _zpRegName(p.feePayee);
""",
)

TASKS["Z8t"] = [
    ("pause-not-asked", _body8t("        _zpRegPoolPause();\n"), _hook8t, "test_twinHooks"),
    (
        "terms-not-asked",
        _body8t('        _zpLib(address(ZetherPoolTaxLib), ZetherPoolTaxLib.payTerms.selector, "");\n'),
        _hook8t,
        "test_twinHooks",
    ),
    ("relayer-any", _body8t("        _zpRelayerPayee(p.relayer, p.fee);\n"), _hook8t, "test_twinHooks"),
    ("relayer-frozen", _body8t("        _zpRegFeeTo(p.relayer, p.fee);\n"), _hook8t, "test_twinHooks"),
    ("tax-account-frozen", _body8t("        _zpRegName(p.taxAccount);\n"), _hook8t, "test_twinHooks"),
    ("fee-payee-frozen", _body8t("        _zpRegName(p.feePayee);\n"), _hook8t, "test_twinHooks"),
    (
        "record-versions-swapped",
        _q8(
            "(o.termsVersion, o.minAmtVersion, o.feeFloorsVersion)",
            "(o.minAmtVersion, o.termsVersion, o.feeFloorsVersion)",
        ),
        _land8t,
        "test_lands_perForm",
    ),
    (
        "no-fee-leg-a-credit",
        _q8(
            "        if (!fee && !ZetherPoolTaxLib._zero(abi.encode(credit.relayFee))) revert IZetherToken.BadPayload(0);\n",
            "",
        ),
        _credit8t,
        _ERR,
    ),
    (
        "no-fee-leg-a-link",
        _q8("p.feePayee == 0 && !ZetherPoolTaxLib._zero(abi.encode(sigma.relayFee))", "false"),
        _credit8t,
        _ERR,
    ),
    (
        "nullifier-kind-4",
        _q8("ZetherPoolTypes.SPEND_PAY_WITH_TAX_SECOND_AUDITOR", "ZetherPoolTypes.SPEND_PAY_WITH_TAX"),
        _land8t,
        "test_lands_perForm",
    ),
    (
        "ctx-without-c",
        _q8("abi.decode(abi.encode(p, a.secondAuditorUA)", "abi.decode(abi.encode(p, bytes32(0))"),
        _field8t,
        "test_changedField_refused",
    ),
    (
        "presence-from-the-shared-point",
        _q8("uint256 n = _there(credit.net.cA) + ", "uint256 n = _there(credit.net.dA) + "),
        _land8t,
        "PoolAuditorCopy",
    ),
    (
        "presence-of-the-record-from-the-shared-point",
        _q8(
            "            !ZetherPoolTaxLib._isO(credit.net.cA),\n",
            "            !ZetherPoolTaxLib._isO(credit.net.dA),\n",
        ),
        _land8t,
        "test_lands_perForm",
    ),
    ("c-the-payee", _q8("        A2._notParty(ua, p.payee);\n", ""), _c8t, _ERR),
    ("c-the-tax-account", _q8("        A2._notParty(ua, p.taxAccount);\n", ""), _c8t, _ERR),
    ("c-the-fee-payee", _q8("        A2._notParty(ua, p.feePayee);\n", ""), _c8t, _ERR),
    (
        "c-the-states-auditor",
        _q8("            A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherTypes.toUA(z.auditorKey)));\n", ""),
        _c8t,
        _ERR,
    ),
    ("c-without-a-key", _q8("        A2._key(z, ChainEnvCode.registry(), ua);\n", ""), _c8t, _ERR),
    (
        "points-of-the-copy-zero",
        _q8(
            "_there(credit.dW) + _there(credit.cCpW) + _there(credit.net.dA) + _there(a.cA2) != 4",
            "_there(credit.dW) + _there(credit.cCpW) != 2",
        ),
        _credit8t,
        _ERR,
    ),
    ("copies-some", _q8("n != 0 && n != all", "false"), _tax8("test_optionalCopies_allOrNone"), _ERR),
    (
        "the-states-auditor-a-party",
        _q8(
            "            if (p.payee == aud || p.taxAccount == aud || p.feePayee == aud) revert IZetherToken.AuditorKeyAsParty();\n",
            "",
        ),
        _tax8("test_stateAuditorAsParty_refused"),
        _ERR,
    ),
    ("full-without-copies", _q8("? n != all\n", "? n != 0 && n != all\n"), _credit8t, _ERR),
    (
        "split-memo-length-any",
        _q8(
            "        if (a.splitMemo.length != ZetherPoolTaxLib.SPLIT_MEMO_BYTES) {\n            revert IZetherToken.BadPayload(a.splitMemo.length);\n        }\n",
            "",
        ),
        _hook8t,
        "test_twinHooks",
    ),
    (
        "spend-checks-dropped",
        _q8(
            "        ZetherPoolTaxLib._spendChecks(p, delivery, link);\n        _creditChecks(p, credit, a);\n        if (",
            "        _creditChecks(p, credit, a);\n        if (",
        ),
        _hook8t,
        "test_twinHooks",
    ),
    (
        "note-proof-not-asked-for",
        _q8("        ZetherPoolTaxLib._verifyNote(p, credit.cCpW, link, proof);\n", ""),
        _field8t,
        _ERR,
    ),
    (
        "tax-link-not-asked-for",
        _q8("        _verifyCredit(p, credit, a, sigma, rangeProofs, b);\n", ""),
        _tax8("test_wrongCopy_refused"),
        "did not revert as expected",
    ),
    (
        "opening-proof-not-asked-for",
        _q8("        ZetherPoolTaxLib._verifyPok(2, ph, b, credit.cCpW, sigma.pok);\n", ""),
        _field8t,
        "did not revert as expected",
    ),
    (
        "page-at-another-position",
        _q8("poolTaxedSecondAuditor(l.spends[from + i])", "poolTaxedSecondAuditor(l.spends[i])"),
        _tax8("test_pages_byPosition"),
        "test_pages_byPosition",
    ),
    (
        "copy-not-stored",
        _q8(
            "            abi.encode(cA2),\n            ZetherPoolTaxLib._creditLeg(p.taxAccount",
            "            abi.encode(credit.net.c),\n            ZetherPoolTaxLib._creditLeg(p.taxAccount",
        ),
        _land8t,
        "C: the payee's amount",
    ),
    (
        "tax-record-the-twins",
        _q8(
            "ZetherPoolStore.$().poolTaxRecordsSecondAuditor[p.nullifier];",
            "ZetherPoolStore.$().poolTaxRecords[p.nullifier];",
        ),
        _land8t,
        "test_lands_perForm",
    ),
    (
        "reference-not-stored",
        _q8("(p.payId, bytes24(a.splitMemo))", "(bytes32(0), bytes24(a.splitMemo))"),
        _land8t,
        "test_lands_perForm",
    ),
    (
        "key-without-the-copies",
        _q8('        if (!r.tax.auditorOn) r.auditorKey = "";\n', ""),
        _land8t,
        "test_lands_perForm",
    ),
    (
        "the-page-forwarded-to-the-single-view",
        [
            (
                f"{_EVM}/pool/ZetherPoolLayer.sol",
                "ZetherPoolSecondAuditorTaxLib.poolTaxedSecondAuditorSpends.selector",
                "ZetherPoolSecondAuditorTaxLib.poolTaxedSecondAuditor.selector",
            )
        ],
        _tax8("test_pages_byPosition"),
        "test_pages_byPosition",
    ),
]
