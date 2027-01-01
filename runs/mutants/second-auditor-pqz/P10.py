# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P10: the taxed PQZ payment with a second auditor. P10c: the checks before the proof; P10s: the statement, the signed words and
the proof; P10l: the landing, its blobs and its record; P10h: the token's hooks and the allowlist. `uTax` and the second group
(`TAX_AUD2_TWO_GROUPS`, n2048-kmax1024 alone) have rows that only that set's run can kill: none here."""

_L10 = f"{_PQZ}/PqzSecondAuditorTaxLib.sol"
_Y10 = f"{_PQZ}/PqzTaxLayer.sol"
_T10 = "test/as/confidential/PqzSecondAuditorTax.t.sol"


def _l10(old, new):
    return [(_L10, old, new)]


def _t10(name):
    return forge(_T10, name)


# the hooks of the entry with C, up to the call that its twin does not make: the twin has the same lines
_HOOKS10 = """        GovernanceLib.requireFeature(GovernanceBits.TAX);
        ConfTaxLib.requireLive(t.taxClass);
        if (block.number > t.validUntilBlock) revert IPqzToken.Expired(t.validUntilBlock);
        _regSender(t.fromUA);
        if (t.shieldIn != 0) _regPayer();
        _regName(t.beneficiaryUA);
        _regName(PqzCore.verifierPayee());
        _regName(t.taxAccount);
        _regName(t.feePayee);
        _requireTerms();
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = PqzSecondAuditorTaxLib.paySecondAuditor(_env(), t, a, accHint, proof, pqzAuth, pqzVerdict);
        _payFees(f, f.fee - f.verifierFee);
"""


def _h10(old, new):
    assert _HOOKS10.count(old) == 1, old
    return [(_Y10, _HOOKS10, _HOOKS10.replace(old, new))]


_plain10 = _t10("test_everyForm_precompile")
_open10 = _t10("test_everyForm_opening")
_party10 = _t10("test_cIsAParty_refused")
_bytes10 = _t10("test_cKeyBytesOfAParty_refused")
_order10 = _t10("test_theOrderOfTheChecks")
_field10 = _t10("test_fields_refused")
_word10 = _t10("test_eachAddedWordIsSigned")
_signed10 = _t10("test_signedEntry_andItsFields")
_hooks10 = _t10("test_theTwinsRefusals")

TASKS["P10c"] = [
    ("c-may-be-the-buyer", _l10("        PqzSecondAuditorLib.notParty(c.ua, t.fromUA);\n", ""), _party10, "test_cIsAParty_refused"),
    ("c-may-be-the-payee", _l10("        PqzSecondAuditorLib.notParty(c.ua, t.payee);\n", ""), _party10, "test_cIsAParty_refused"),
    (
        "c-may-be-the-tax-account",
        _l10("        PqzSecondAuditorLib.notParty(c.ua, t.taxAccount);\n", ""),
        _party10,
        "test_cIsAParty_refused",
    ),
    (
        "c-may-be-the-fee-payee",
        _l10("        PqzSecondAuditorLib.notParty(c.ua, t.feePayee);", "        //"),
        _party10,
        "test_cIsAParty_refused",
    ),
    (
        "c-may-be-the-states-auditor",
        _l10("        if (o.auditorOn == 1) PqzSecondAuditorLib.notParty(c.ua, a.auditorUA);\n", ""),
        _party10,
        "test_cIsAParty_refused",
    ),
    (
        "c-checked-after-the-states-auditor",
        _l10(
            "        _second(o, c, t, a);\n        PqzTaxLib._parties(o, e, f, t);\n",
            "        PqzTaxLib._parties(o, e, f, t);\n        _second(o, c, t, a);\n",
        ),
        _order10,
        "test_theOrderOfTheChecks",
    ),
    (
        "a-partys-key-bytes-as-c",
        _l10("        PqzSecondAuditorLib._distinct(o, c);\n", ""),
        _bytes10,
        "test_cKeyBytesOfAParty_refused",
    ),
    (
        "cs-copy-not-checked",
        _l10("        PqzTaxLib._part(a.vNetSecondAuditor, PqzCt.V);\n", ""),
        _field10,
        "test_fields_refused",
    ),
    (
        "second-u-in-every-form",
        _l10("        PqzTaxLib._part(a.uTax, two ? PqzCt.PK : 0);\n", ""),
        _field10,
        "test_fields_refused",
    ),
    (
        "zero-u",
        _l10("        if (PqzCt.isZero(t.uPay) || ", "        if ("),
        _field10,
        "test_fields_refused",
    ),
    (
        "fee-terms-without-a-fee-leg",
        _l10("        if (!f.feeLeg && (t.feeRateLo != 0", "        if (false && (t.feeRateLo != 0"),
        _field10,
        "test_fields_refused",
    ),
    (
        "cs-opening-not-asked-for",
        _l10("PqzCore._opening(a.openingSecondAuditor, f.open)", 'f.open ? PqzCore._opening(a.openingSecondAuditor, true) : bytes("")'),
        _t10("test_theOpeningFormOnATokenWithoutIt_refused"),
        "test_theOpeningFormOnATokenWithoutIt_refused",
    ),
    (
        "views-terms-not-in-force",
        _l10("        PqzTaxLib._requireTerms(t);\n", ""),
        _hooks10,
        "test_theTwinsRefusals",
    ),
]

TASKS["P10s"] = [
    ("tokens-own-id", _l10("        PqzCore._mem(buf, 32, abi.encode(x.c.id));", "        //"), _plain10, "the statement"),
    (
        "one-id-for-both-forms",
        _l10("c.open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID", "PqzSet.PQZL_AUD2_ID"),
        _open10,
        "the statement",
    ),
    ("twins-op-tag", _l10("PqzSet.TAX_AUD2_OP_TAG", "PqzSet.TAX_OP_TAG"), _plain10, "the statement"),
    ("cs-key-not-in-the-statement", _l10("        PqzCore._key(buf, off, x.c.key);\n", ""), _plain10, "the statement"),
    (
        "cs-copy-not-in-the-statement",
        _l10("        PqzTaxLib._cat(buf, _values(buf, off, t), a.vNetSecondAuditor);\n", "        _values(buf, off, t);\n"),
        _plain10,
        "the statement",
    ),
    ("c-not-signed", _l10("o.named, c.ua, c.v)", "o.named, bytes32(0), c.v)"), _word10, "test_eachAddedWordIsSigned"),
    ("cs-version-not-signed", _l10("o.named, c.ua, c.v)", "o.named, c.ua, uint64(0))"), _word10, "test_eachAddedWordIsSigned"),
    (
        "class-not-signed",
        _l10("abi.encode(taxClass, body,", "abi.encode(uint8(1), body,"),
        _plain10,
        "AuthRejected",
    ),
    (
        "another-purpose",
        _l10("PqzTaxLib.PURPOSE_PQZ_TAX_AUTH", 'keccak256("scaas.ua.purpose.pqz-auth.v1")'),
        _t10("test_separation"),
        "test_separation",
    ),
    (
        "relayed-without-cs-copy",
        _l10("                keccak256(a.vNetSecondAuditor),\n", "                bytes32(0),\n"),
        _signed10,
        "test_signedEntry_andItsFields",
    ),
    (
        "relayed-without-the-second-u",
        _l10("                keccak256(a.uTax),\n", "                keccak256(msg.data[0:0]),\n"),
        _signed10,
        "test_signedEntry_andItsFields",
    ),
    (
        "openings-not-in-the-memo-hash",
        _l10("f.open ? keccak256(abi.encodePacked(pre, keccak256(bytes.concat(os, fee)))) : keccak256(pre)", "keccak256(pre)"),
        _open10,
        "the statement",
    ),
    (
        "refused-proof-lands",
        _l10("        else PqzSecondAuditorLib._proof(buf);\n", ""),
        _order10,
        "test_theOrderOfTheChecks",
    ),
    (
        "verdict-of-the-twins-id",
        _l10("_verdict(o, x.c.id, buf", "_verdict(o, PqzTaxLib.taxId(), buf"),
        _t10("test_verdictOfAnotherForm_refused"),
        "test_verdictOfAnotherForm_refused",
    ),
    (
        "proofs-hash-not-kept",
        _l10("        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;\n", ""),
        _plain10,
        "the proof's hash",
    ),
]

TASKS["P10l"] = [
    ("salt-not-in-the-blob", _l10("        PqzCore._put(r, 0, abi.encodePacked(o.salt));\n", ""), _plain10, "the main blob"),
    (
        "cs-version-not-in-the-blob",
        _l10("        kv[k + o.auditorOn] = c.v;\n", "        kv[k + o.auditorOn] = c.v + 1;\n"),
        _plain10,
        "the main blob",
    ),
    (
        "cs-opening-not-in-the-blob",
        _l10(
            "            _openings(f, t, a), o.ownTag, PqzSecondAuditorStore.tail",
            "            PqzTaxLib._mainOpenings(f, t), o.ownTag, PqzSecondAuditorStore.tail",
        ),
        _open10,
        "the main blob",
    ),
    (
        "senders-u-is-the-payees",
        _l10("PqzCore._debit(o, main, f.open ? z : 16,", "PqzCore._debit(o, main, 16,"),
        _open10,
        "the sender's acc, from state",
    ),
    (
        "tax-credit-at-the-twins-offset",
        _l10("main, 16, v0 + leg + PqzCt.VP, ref);", "main, 16, v0 + leg, ref);"),
        _plain10,
        "the credit's pending slot",
    ),
    (
        "fee-blob-not-marked",
        _l10("        r[r.length - 1] |= bytes1(uint8(PqzSecondAuditorStore.MARK));\n", ""),
        _plain10,
        "the second blob",
    ),
    (
        "hash-mode-keeps-no-memo",
        _l10("            PqzCore.$().secondAuditorMemos[ref] = abi.encodePacked(o.salt, t.sealedMemo);\n", ""),
        _t10("test_everyForm_compact"),
        "the memo",
    ),
    (
        "auditors-record-not-written",
        _l10("        if (f.aud) PqzCore._recordAuditor(ref, o.auditorUA, uint8(uint256(o.named[2])));\n", ""),
        _t10("test_theNamedAuditorIsKept"),
        "test_theNamedAuditorIsKept",
    ),
    (
        "auditors-flag-not-in-the-record",
        _l10("1 | uint8(uint256(o.named[2])) << PqzCore.PART_CHECK", "1"),
        _t10("test_theNamedAuditorIsKept"),
        "test_theNamedAuditorIsKept",
    ),
    (
        "terms-version-not-kept",
        _l10(
            "        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = ConfTaxLib.versionsNow(t.taxClass, f.feeLeg);\n",
            "",
        ),
        _t10("test_theWordsOfTheLanding"),
        "test_theWordsOfTheLanding",
    ),
    (
        "public-fee-not-kept",
        _l10("        e.publicFee = t.beneficiaryUA != 0;\n", ""),
        _t10("test_theWordsOfTheLanding"),
        "test_theWordsOfTheLanding",
    ),
    (
        "verifiers-fee-version-not-kept",
        _l10(
            "        if (s.pqzVerifyMode == PqzCore.OFFCHAIN) e.verifierFeeVersion = s.verifierFeeVersion;\n",
            "",
        ),
        _t10("test_theVerifiersFeeOfTheLanding"),
        "test_theVerifiersFeeOfTheLanding",
    ),
]

TASKS["P10h"] = [
    ("feature-not-read", _h10("        GovernanceLib.requireFeature(GovernanceBits.TAX);\n", ""), _t10("test_feature23_off_refused"), "test_feature23_off_refused"),
    ("class-not-read", _h10("        ConfTaxLib.requireLive(t.taxClass);\n", ""), _hooks10, "test_theTwinsRefusals"),
    (
        "expired-call-lands",
        _h10("        if (block.number > t.validUntilBlock) revert IPqzToken.Expired(t.validUntilBlock);\n", ""),
        _hooks10,
        "test_theTwinsRefusals",
    ),
    ("sender-not-checked", _h10("        _regSender(t.fromUA);\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("payer-not-checked", _h10("        if (t.shieldIn != 0) _regPayer();\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("beneficiary-not-checked", _h10("        _regName(t.beneficiaryUA);\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("tax-account-not-checked", _h10("        _regName(t.taxAccount);\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("fee-payee-not-checked", _h10("        _regName(t.feePayee);\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("terms-not-read", _h10("        _requireTerms();\n", ""), _hooks10, "test_theTwinsRefusals"),
    ("shield-in-not-pulled", _h10("        _pullShieldIn(t.shieldIn);\n", ""), _t10("test_shieldInAndTheFee"), "test_shieldInAndTheFee"),
    ("fee-not-paid", _h10("        _payFees(f, f.fee - f.verifierFee);\n", ""), _t10("test_shieldInAndTheFee"), "test_shieldInAndTheFee"),
    (
        "entry-in-a-batch",
        [
            (
                _Y10,
                "\n            || sel == IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector;",
                ";",
            )
        ],
        _t10("test_executeAndBatch"),
        "test_executeAndBatch",
    ),
    (
        "signed-twin-in-a-batch",
        [(_Y10, " && sel != PAY_WITH_TAX_SECOND_AUDITOR_TWIN\n            && ", " && ")],
        _t10("test_executeAndBatch"),
        "test_executeAndBatch",
    ),
]

_O10 = "test/as/confidential/PqzSecondAuditorTaxOneBuffer.t.sol"

# one buffer, as P9b, whose functions these call
TASKS["P10b"] = [
    (
        "the-header-given-back",
        _l10("PqzSecondAuditorLib._shrink(x.buf, PqzTaxLib.HEAD);", "PqzSecondAuditorLib._shrink(x.buf, 640);"),
        forge(_O10, "test_everyForm_logged"),
        "logged 0",
    ),
    (
        "the-sum-at-another-place",
        _l10("OP, o.stLen, proofLen, at);", "OP, o.stLen, proofLen, at + 32);"),
        forge(_O10, "test_everyForm"),
        "plain 0",
    ),
]

# the error a refusal names (review D-4): each refusal still stops the call, under another error, which a bare `expectRevert()` took
TASKS["P10d"] = [
    (
        "another-verdict-word",
        [(f"{_PQZ}/PqzCore.sol", "PqzVerdictMismatch(uint8(r - 16))", "PqzVerdictMismatch(uint8(r - 15))")],
        _t10("test_verdictOfAnotherForm_refused"),
        "PqzVerdictMismatch(3) != PqzVerdictMismatch(2)",
    ),
    (
        "another-error-for-an-unlisted-auditor",
        [
            (
                f"{_PQZ}/PqzAuditorLib.sol",
                "if (auditorUA != s.auditorUA && !_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);",
                "if (auditorUA != s.auditorUA && !_enabled(s, auditorUA)) revert IPqzToken.KeyReused(auditorUA);",
            )
        ],
        _order10,
        "KeyReused",
    ),
    (
        "another-error-for-an-unknown-class",
        [
            (
                "smartcontracts/evm/src/regulated/ConfTaxLib.sol",
                "r.usedTaxClasses & _bit(id) == 0) revert IConfidentialTax.ConfTaxClassUnknown(id);",
                "r.usedTaxClasses & _bit(id) == 0) revert IConfidentialTax.ConfTaxTermsInvalid();",
            )
        ],
        _hooks10,
        "ConfTaxTermsInvalid",
    ),
    (
        "another-error-for-other-terms",
        [
            (
                "smartcontracts/evm/src/regulated/ConfTaxLib.sol",
                "revert IConfidentialTax.TaxTermsMismatch();",
                "revert IConfidentialTax.ConfTaxTermsInvalid();",
            )
        ],
        _hooks10,
        "ConfTaxTermsInvalid",
    ),
]
