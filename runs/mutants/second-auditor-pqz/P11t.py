# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P11t: the pool's taxed step B with a second auditor. P11tc: the checks; P11ts: the shape and the statement; P11te: what the
landing writes; P11th: the token's hooks. The record's checks are P11's (`_obligation`), killed here by the taxed entry too."""

_L11T = f"{_PQZ}/pool/PqzPoolSecondAuditorTaxLib.sol"
_Y11T = f"{_PQZ}/PqzTaxLayer.sol"
_T11T = "test/pqz/pool/PqzPoolSecondAuditorTax.t.sol"


def _l11t(old, new):
    return [(_L11T, old, new)]


def _y11t(old, new):
    return [(_Y11T, old, new)]


def _m11t(name, change, test, says=None, path=_T11T):
    return (name, change, forge(path, test), says or test)


TASKS["P11tc"] = [
    _m11t(
        "taxed-takes-a-built-step-a",
        [
            (
                f"{_PQZ}/pool/PqzPoolSecondAuditorLib.sol",
                "        if (l.spends[k].kind != KIND_STEP_A) revert IPqzPool.PoolStepAUnknown();\n",
                "        if (l.spends[k].kind != 3 && l.spends[k].kind != KIND_STEP_A) revert IPqzPool.PoolStepAUnknown();\n",
            )
        ],
        "test_kindsApart",
    ),
    _m11t("class-not-asked-for", _l11t("        ConfTaxLib.requireLive(b.taxClass);\n", ""), "test_terms_refused"),
    _m11t("terms-not-compared", _l11t("        ConfTaxLib.requireTerms(p);\n", ""), "test_terms_refused"),
    _m11t(
        "fee-leg-beside-fee-b",
        _l11t("        if (b.feePayee != 0 && feeB != 0) revert IPqzPool.PoolFieldForMode();\n", ""),
        "test_record_refused",
    ),
    _m11t(
        "c-may-be-the-tax-account-or-the-fee-payee",
        _l11t("            PqzSecondAuditorLib.notParty(ua[4], ua[j]); // an absent party is 0, which C is not\n", ""),
        "test_parties_refused",
    ),
    _m11t(
        "tax-account-left-out-of-the-parties",
        _l11t(
            "            PqzSecondAuditorLib.notParty(ua[4], ua[j]); // an absent party is 0, which C is not\n",
            "            if (j != 1) PqzSecondAuditorLib.notParty(ua[4], ua[j]);\n",
        ),
        "test_parties_refused",
    ),
    _m11t("cs-key-bytes-not-compared", _l11t("        h[4] = kc.codehash;\n", "        kc;\n"), "test_keys_refused"),
    _m11t("auditors-key-bytes-not-compared", _l11t("            h[3] = ka.codehash;\n", "            ka;\n"), "test_keys_refused"),
    _m11t(
        "a-legs-version-not-compared",
        _l11t("            if (v[j] != cur) revert IPqzToken.StaleKeyVersion(ua[j], v[j], cur);\n", "            cur;\n"),
        "test_keys_refused",
    ),
    _m11t(
        "auditor-as-a-party",
        _l11t("            if (aud && ua[j] == ua[3]) revert IPqzToken.AuditorAsParty(ua[j]);\n", ""),
        "test_parties_refused",
    ),
    _m11t(
        "openings-hash-without-cs",
        _l11t(
            "                x.openingAuditor,\n                x.openingSecondAuditor,\n                x.openingFee,\n",
            "                x.openingAuditor,\n                x.openingFee,\n",
        ),
        "test_openings_refused",
    ),
    _m11t(
        "cs-opening-on-a-plain-token",
        _l11t("                    || _given(x.openingSecondAuditor) || ", "                    || "),
        "test_openings_refused",
    ),
    _m11t(
        "fee-words-without-a-fee-leg",
        _l11t("            if (w != 0) revert IPqzToken.BadPayload(w);\n", "            w;\n"),
        "test_fields_refused",
    ),
    _m11t(
        "sealed-reference-of-0",
        _l11t("            if (o.payId == 0) revert IPqzTaxedPayment.PayEnvelopeWithoutPayId();\n", ""),
        "test_noReference_noEnvelope",
    ),
]

TASKS["P11ts"] = [
    _m11t(
        "u-tax-not-refused",
        _l11t("PqzPoolStmtLib.unpack(x.uTax, o.split ? pk : 0)", "PqzPoolStmtLib.unpack(x.uTax, x.uTax.length == 0 ? 0 : pk)"),
        "test_fields_refused",
    ),
    _m11t(
        "u-fee-not-refused",
        _l11t("PqzPoolStmtLib.unpack(x.uFee, o.feeOwn ? pk : 0)", "PqzPoolStmtLib.unpack(x.uFee, x.uFee.length == 0 ? 0 : pk)"),
        "test_fields_refused",
    ),
    _m11t(
        "fee-leg-shared-over-the-hint-count",
        _l11t("(!o.aud || 32 * PqzSet.S_AUD >= THREE_LEGS_HINTS)", "true"),
        "test_everyShape_precompile",
    ),
    _m11t(
        "fee-leg-shared-on-an-opening-token",
        _l11t("o.feeShared = !o.open && (", "o.feeShared = ("),
        "test_everyShape_opening",
    ),
    _m11t(
        "reference-not-in-the-block",
        _l11t("abi.encode(b.minAmt, b.feeRateLo, b.feeFloor, o.payId, _envHash(b, out, o))", "abi.encode(b.minAmt, b.feeRateLo, b.feeFloor, bytes32(0), _envHash(b, out, o))"),
        "test_everyShape_precompile",
        "the statement",
    ),
    _m11t(
        "cs-key-not-in-the-statement",
        _l11t("_key(x, reg, o.secondAuditorUA, b.secondAuditorKeyVersion)", "_key(x, reg, o.payee, b.payeeKeyVersion)"),
        "test_everyShape_precompile",
        "the statement",
    ),
    _m11t(
        "ciphertexts-refused-after-the-fields",
        _l11t(
            "        _ciphertexts(x, out, o);\n        assert(x.at == end);\n        _fields(b, out, o);\n",
            "        _fields(b, out, o);\n        _ciphertexts(x, out, o);\n        assert(x.at == end);\n",
        ),
        "test_taxed_asTheJoinedOne",
        None,
        "test/pqz/pool/PqzPoolSecondAuditorStatement.t.sol",
    ),
    _m11t(
        "cs-copy-not-in-the-statement",
        _l11t("PqzPoolStmtLib.unpack(x.vNetSecondAuditor, v)", "PqzPoolStmtLib.unpack(x.vNet, v)"),
        "test_everyShape_precompile",
        "the statement",
    ),
    _m11t(
        "verdict-of-the-twins-id",
        _l11t("_verify(x, psid(),", "_verify(x, PqzPoolStore.layout().psid,"),
        "test_verdict_idOfTheForm",
    ),
    _m11t(
        "one-id-for-both-matrices",
        _l11t("            : PqzSet.PQZH_POOL_TAX_AUD2_ID_P2;", "            : PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS;"),
        "test_everyShape_noAuditor",
        "the statement",
    ),
    _m11t(
        "auditor-of-today",
        _l11t("o.auditorUA = PqzCore.auditorAt(o.epoch);", "o.auditorUA = PqzCore.$().auditorUA;"),
        "test_between_auditorReplaced",
    ),
]

TASKS["P11te"] = [
    _m11t("form-4-written", _l11t("PqzSecondAuditorStore.POOL_TAXED, address(0)", "PqzSecondAuditorStore.POOL, address(0)"), "test_everyShape_precompile"),
    _m11t("fee-leg-not-counted", _l11t("o.feeLeg ? 3 : 2, PqzSecondAuditorStore", "2, PqzSecondAuditorStore"), "test_everyShape_precompile"),
    _m11t(
        "cs-copy-not-in-the-blob",
        _l11t("bytes.concat(m, x.vNetAuditor, x.vNetSecondAuditor, o.payee);", "bytes.concat(m, x.vNetAuditor, x.vNet, o.payee);"),
        "test_everyShape_precompile",
        "the main blob",
    ),
    _m11t("reference-not-in-the-blob", _l11t("bytes.concat(m, o.payId, _terms(b));", "bytes.concat(m, bytes32(0), _terms(b));"), "test_everyShape_precompile", "the main blob"),
    _m11t(
        "cs-version-not-in-the-blob",
        _l11t("        kv[n++] = b.secondAuditorKeyVersion;\n", "        kv[n++] = 77;\n"),
        "test_everyShape_precompile",
        "the main blob",
    ),
    _m11t(
        "cs-opening-not-in-the-blob",
        _l11t("            PqzCore._opening(x.openingSecondAuditor, o.open)\n", "            PqzCore._opening(x.openingPayee, o.open)\n"),
        "test_everyShape_opening",
        "the main blob",
    ),
    _m11t(
        "tax-legs-place-of-the-twin",
        _l11t("        v += leg + PqzCt.VP;\n", "        v += leg;\n"),
        "test_everyShape_precompile",
        "the credit's pending slot",
    ),
    _m11t(
        "second-blob-not-in-the-record",
        _l11t("            second,\n            o.aud ? o.epoch : 0,\n", "            address(0),\n            o.aud ? o.epoch : 0,\n"),
        "test_everyShape_precompile",
        "the second blob",
    ),
    _m11t(
        "record-not-consumed",
        _l11t(
            "        uint64 feeB = PqzPoolSecondAuditorLib._consume(PqzPoolDigestLib.nfKey(b.nullifier), proofHash, EVENT);\n",
            "        uint64 feeB = 0 * uint64(uint256(proofHash)) * EVENT;\n",
        ),
        "test_everyShape_precompile",
    ),
]

TASKS["P11th"] = [
    _m11t(
        "tax-accounts-seat",
        _y11t(
            "PqzPoolSecondAuditorTaxLib.check.selector);\n        _regName(b.taxAccount);\n",
            "PqzPoolSecondAuditorTaxLib.check.selector);\n",
        ),
        "test_seats",
    ),
    _m11t(
        "fee-payees-seat",
        _y11t(
            "        _regName(b.feePayee);\n        bool r = _deferred(payee, true, b.feeRecipient, feeB);\n        _poolFinish",
            "        bool r = _deferred(payee, true, b.feeRecipient, feeB);\n        _poolFinish",
        ),
        "test_seats",
    ),
    _m11t(
        "payee-not-checked",
        _y11t(
            "        bool r = _deferred(payee, true, b.feeRecipient, feeB);\n        _poolFinish",
            "        bool r = _deferred(payee, false, b.feeRecipient, feeB);\n        _poolFinish",
        ),
        "test_seats",
    ),
    _m11t(
        "entry-in-a-batch",
        _y11t("            && sel != IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector && super", "            && super"),
        "test_batch_refused",
    ),
]
