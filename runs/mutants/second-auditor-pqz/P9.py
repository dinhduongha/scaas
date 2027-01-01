# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P9: the PQZ transfer with a second auditor. P9c: the checks before the proof and the release's cap; P9s: the statement, the
signed words and the proof; P9l: the landing and its two blobs; P9h: the token's hooks and payments."""

_L9 = f"{_PQZ}/PqzSecondAuditorLib.sol"
_T9 = "test/pqz/PqzSecondAuditor.t.sol"
_K9 = "test/as/confidential/PqzSecondAuditorKinds.t.sol"


def _l9(old, new):
    return [(_L9, old, new)]


def _c9(old, new):
    return [(f"{_PQZ}/PqzCore.sol", old, new)]


def _y9(old, new):
    return [(f"{_PQZ}/PqzLayer.sol", old, new)]


def _t9(name):
    return forge(_T9, name)


_all9 = _t9("test_everyShapeLands")
_order9 = _t9("test_theOrderOfTheChecks")
_party9 = _t9("test_cIsAParty_refused")
_key9 = _t9("test_cKey")
_bytes9 = _t9("test_cKeyBytesOfAParty_refused")
_cap9 = _t9("test_theCapOfARelease")
_word9 = _t9("test_eachAddedWordIsSigned")
_signed9 = _t9("test_signedEntry_andItsFields")
_field9 = _t9("test_fields_refused")
_off9 = _t9("test_theOpeningsAreAskedForAndSigned")
_decoy9 = _t9("test_onePayee_noDecoyFee")
_bound9 = forge("test/pqz/PqzBlobBounds.t.sol", "test_theOffsetGuard")
_state9 = forge(_T8, "test_transfer")
_hooks9 = forge(_K9, "test_theTwinsRefusals")

TASKS["P9c"] = [
    ("c-not-required", _l9("        if (ua == 0) revert IPqzSecondAuditor.SecondAuditorRequired();\n", ""), _key9, "test_cKey"),
    (
        "c-key-class-not-asked",
        _l9("        if (!PqzCore._usable(proven, ptr)) revert", "        if (ptr == address(0)) revert"),
        _key9,
        "test_cKey",
    ),
    (
        "c-key-version-not-compared",
        _l9(
            "        if (v != signed) revert IPqzSecondAuditor.SecondAuditorKeyMoved(ua, signed, v);\n",
            "",
        ),
        _key9,
        "test_cKey",
    ),
    ("c-may-be-the-sender", _l9("        notParty(c.ua, o.from);\n", ""), _party9, "test_cIsAParty_refused"),
    ("c-may-be-a-payee", _l9("            notParty(c.ua, o.rec[j]);\n", ""), _party9, "test_cIsAParty_refused"),
    (
        "c-may-be-the-states-auditor",
        _l9("        if (o.auditorOn == 1) notParty(c.ua, a.auditorUA);\n", ""),
        _party9,
        "test_cIsAParty_refused",
    ),
    (
        "c-checked-after-the-states-auditor",
        _l9(
            "        _second(o, c, a);\n        PqzCore._legs(o, e);\n",
            "        PqzCore._legs(o, e);\n        _second(o, c, a);\n",
        ),
        _order9,
        "test_theOrderOfTheChecks",
    ),
    (
        "senders-key-bytes-as-c",
        _l9("bool same = h == o.keyF.codehash || (", "bool same = ("),
        _bytes9,
        "test_cKeyBytesOfAParty_refused",
    ),
    (
        "auditors-key-bytes-as-c",
        _l9(" || (o.auditorOn == 1 && h == o.keyA.codehash);", ";"),
        _bytes9,
        "test_cKeyBytesOfAParty_refused",
    ),
    (
        "payees-key-bytes-as-c",
        _l9("            same = same || h == o.keys[j].codehash;\n", ""),
        _bytes9,
        "test_cKeyBytesOfAParty_refused",
    ),
    ("cap-not-checked", _l9("        if (on == 1 && m != 1) _payees(m);\n", ""), _cap9, "test_theCapOfARelease"),
    (
        "cap-without-the-states-auditor",
        _l9("        if (on == 1 && m != 1) _payees(m);\n", "        if (m != 1) _payees(m);\n"),
        _cap9,
        "SecondAuditorPayeesOverCap",
    ),
    (
        "several-on-an-opening-token",
        _l9("(c.open && t.legs.length != 1) || ", ""),
        _t9("test_severalOnAnOpeningToken_refused"),
        "test_severalOnAnOpeningToken_refused",
    ),
    (
        "full-record-on-a-compact-token",
        _l9(
            "                    && s.disclosureMode == ZetherTypes.DisclosureMode.COMPACT)",
            "                    && s.disclosureMode == ZetherTypes.DisclosureMode.COMPACT && t.legs.length > 8)",
        ),
        _t9("test_recordMode"),
        "test_recordMode",
    ),
    (
        "auditor-in-the-none-mode",
        _l9(
            "        if (on == 1 && s.auditorMode == ZetherTypes.AuditorMode.NONE) revert IPqzToken.AuditorForbidden();\n",
            "",
        ),
        _t9("test_auditorModes"),
        "test_auditorModes",
    ),
    (
        "no-auditor-in-the-full-mode",
        _l9(
            "        if (on == 0 && s.auditorMode == ZetherTypes.AuditorMode.FULL) revert IPqzToken.AuditorRequired();\n",
            "",
        ),
        _t9("test_auditorModes"),
        "test_auditorModes",
    ),
    ("one-payee-pays-the-decoy-fee", _l9("o.legs == 1 ? 0 : PqzCore.$().minDecoyFee", "PqzCore.$().minDecoyFee"), _decoy9, "DecoyFeeOutOfRange"),
    ("one-payee-may-pay-a-decoy-fee", _l9(" || (o.legs == 1 && d != 0)", ""), _decoy9, "test_onePayee_noDecoyFee"),
    (
        "split-fields-on-a-precompile-token",
        _l9("        _len(a.uFrom, open ? PqzCt.PK : 0);\n", "        if (open) _len(a.uFrom, PqzCt.PK);\n"),
        _field9,
        "test_fields_refused",
    ),
    (
        "copies-not-counted",
        _l9("        if (a.vSecondAuditor.length != m) revert IPqzToken.BadPayload(a.vSecondAuditor.length);\n", ""),
        _field9,
        "test_fields_refused",
    ),
    (
        "cs-copy-not-canonical",
        _l9("            PqzCore._canon(a.vSecondAuditor[j]);\n", ""),
        _field9,
        "test_fields_refused",
    ),
    (
        "deployed-with-any-cap",
        [
            (
                f"{_PQZ}/NormalPqzToken.sol",
                "revert SecondAuditorBothMaxPayeesInvalid(",
                "if (false) revert SecondAuditorBothMaxPayeesInvalid(",
            )
        ],
        _t9("test_theCapAtTheDeployment"),
        "test_theCapAtTheDeployment",
    ),
]

TASKS["P9s"] = [
    (
        "reference-not-in-the-statement",
        _l9("        PqzCore._mem(buf, PqzCore.HEADER, abi.encode(c.payId));\n", ""),
        _all9,
        "the header and payId",
    ),
    ("tokens-own-id", _l9("        PqzCore._mem(buf, 32, abi.encode(c.id));", "        //"), _all9, "the header and payId"),
    (
        "one-id-for-both-forms",
        _l9("c.open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID", "PqzSet.PQZL_AUD2_ID"),
        _t9("test_openingForm"),
        "test_openingForm",
    ),
    ("c-not-signed", _l9("o.named, c.ua, c.v,", "o.named, bytes32(0), c.v,"), _word9, "test_eachAddedWordIsSigned"),
    ("cs-version-not-signed", _l9("o.named, c.ua, c.v,", "o.named, c.ua, uint64(0),"), _word9, "test_eachAddedWordIsSigned"),
    ("reference-not-signed", _l9("c.v, c.payId, uint8(o.mode)", "c.v, bytes32(0), uint8(o.mode)"), _word9, "test_eachAddedWordIsSigned"),
    ("record-mode-not-signed", _l9("c.payId, uint8(o.mode))", "c.payId, uint8(1))"), _word9, "test_eachAddedWordIsSigned"),
    (
        "relayed-without-cs-copies",
        _l9("                    PqzViewLib.hashParts(a.vSecondAuditor),\n", "                    bytes32(0),\n"),
        _signed9,
        "test_signedEntry_andItsFields",
    ),
    (
        "openings-not-in-the-memo-hash",
        _l9("open ? keccak256(abi.encodePacked(pre, keccak256(os))) : keccak256(pre)", "keccak256(pre)"),
        _off9,
        "test_theOpeningsAreAskedForAndSigned",
    ),
    (
        "refused-proof-lands",
        _l9("        if (!PqzCore.verdict(PqzCore.$().pqz, buf)) revert IPqzToken.ProofRejected();\n", "        PqzCore.verdict(PqzCore.$().pqz, buf);\n"),
        _order9,
        "test_theOrderOfTheChecks",
    ),
    (
        "verdict-of-the-tokens-own-id",
        _l9("_verdict(o, c.id, buf", "_verdict(o, PqzCore.$().psid, buf"),
        _t9("test_verdictOfAnotherForm_refused"),
        "test_verdictOfAnotherForm_refused",
    ),
    (
        "proofs-hash-not-kept",
        _l9("        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;\n", ""),
        _all9,
        "SAU-0076",
    ),
]

TASKS["P9l"] = [
    ("credit-offset-not-checked", _c9("        _offsets(uOff, vOff);\n        Account storage b", "        Account storage b"), _bound9, "test_theOffsetGuard"),
    ("debit-offset-not-checked", _c9("        _offsets(uOff, vOff);\n        PqzStorage storage s", "        PqzStorage storage s"), _bound9, "test_theOffsetGuard"),
    (
        "split-point-one-group-late",
        [(f"{_PQZ}/PqzSecondAuditorStore.sol", "        return (g + 1) / 2;", "        return g / 2 + 1;")],
        _t9("test_theSplitPoint"),
        "test_theSplitPoint",
    ),
    (
        "bound-one-byte-short",
        [(f"{_PQZ}/PqzSecondAuditorStore.sol", "return one > max ?", "return one >= max ?")],
        _t9("test_theSplitPoint"),
        "test_theSplitPoint",
    ),
    ("bound-one-byte-long", _c9("PQZ_BLOB_MAX = 65_534;", "PQZ_BLOB_MAX = 65_535;"), _t9("test_theSplitPoint"), "test_theSplitPoint"),
    (
        "second-pointer-not-written",
        [
            (
                f"{_PQZ}/PqzSecondAuditorStore.sol",
                "        if (other != address(0)) s.secondAuditorOther[ref] = other;\n",
                "",
            )
        ],
        _state9,
        "test_transfer",
    ),
    (
        "split-not-marked",
        [(f"{_PQZ}/PqzSecondAuditorStore.sol", " | (other != address(0) ? SPLIT : 0);", ";")],
        _state9,
        "test_transfer",
    ),
    (
        "split-read-from-the-other-pointer",
        [
            (
                f"{_PQZ}/PqzSecondAuditorStore.sol",
                "            if (w & SPLIT != 0) {",
                "            if (s.secondAuditorOther[ref] != address(0)) {",
            )
        ],
        forge(_T8, "test_twoBlobs_onlyTheExactForm"),
        "test_twoBlobs_onlyTheExactForm",
    ),
    ("salt-not-in-the-blob", _l9("        if (g0 == 0) PqzCore._put(r, 0, abi.encodePacked(o.salt));\n", ""), _all9, "the main blob"),
    ("cs-version-not-in-the-blob", _l9("        kv[n + o.auditorOn] = c.v;\n", ""), _key9, "test_cKey"),
    (
        "senders-u-is-the-payees",
        _l9("PqzCore._debit(o, main, c.open ? end : 16,", "PqzCore._debit(o, main, 16,"),
        _t9("test_openingForm"),
        "the sender's reference",
    ),
    (
        "hash-mode-keeps-no-memo",
        _l9("            s.secondAuditorMemos[ref] = abi.encodePacked(o.salt, sealedMemo);\n", ""),
        _all9,
        "R2, or its hash and the memo",
    ),
    ("reference-not-kept", _l9("        PqzSecondAuditorStore.storePayId(ref, c.payId);\n", ""), _all9, "test_everyShapeLands"),
    (
        "auditors-record-not-written",
        _l9("        if (o.auditorOn == 1) PqzCore._recordAuditor(ref, o.auditorUA, uint8(uint256(o.named[2])));\n", ""),
        _t9("test_theNamedAuditorsRules"),
        "test_theNamedAuditorsRules",
    ),
]

TASKS["P9h"] = [
    ("sender-not-checked", _y9("        _regSender(t.fromUA);\n        if (t.shieldIn != 0) _regPayer();\n        _regName(t.beneficiaryUA);\n        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }", "        if (t.shieldIn != 0) _regPayer();\n        _regName(t.beneficiaryUA);\n        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }"), _hooks9, "test_theTwinsRefusals"),
    ("payer-not-checked", _y9("        if (t.shieldIn != 0) _regPayer();\n        _regName(t.beneficiaryUA);\n        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }", "        _regName(t.beneficiaryUA);\n        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }"), _hooks9, "test_theTwinsRefusals"),
    ("beneficiary-not-checked", _y9("        _regName(t.beneficiaryUA);\n        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }", "        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }"), _hooks9, "test_theTwinsRefusals"),
    ("shield-in-not-pulled", _y9("        _regName(PqzCore.verifierPayee());\n        _pullShieldIn(t.shieldIn);\n    }", "        _regName(PqzCore.verifierPayee());\n    }"), _decoy9, "test_onePayee_noDecoyFee"),
    ("payees-not-paid-their-fee", _y9("        if (f.decoyFee != 0) {\n            for (uint256 j; j < f.legs; ++j) {", "        if (f.decoyFee != 0) {\n            for (uint256 j = 1; j < f.legs; ++j) {"), _decoy9, "test_onePayee_noDecoyFee"),
    ("entry-in-a-batch", _y9("            || sel == IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector;", ";"), _t9("test_executeAndBatch"), "test_executeAndBatch"),
]

_O9 = "test/pqz/PqzSecondAuditorOneBuffer.t.sol"

# one buffer for the sum, the statement, the proof and the blobs; the relayed call held once
TASKS["P9b"] = [
    (
        "the-sum-not-moved",
        _l9("            mcopy(add(add(buf, 37), off), add(sum, 32), mload(sum))", "            //"),
        forge(_O9, "test_everyShape"),
        "1 C alone",
    ),
    (
        "the-sum-moved-a-word-too-far",
        _l9("mcopy(add(add(buf, 37), off), add(sum, 32)", "mcopy(add(add(buf, 69), off), add(sum, 32)"),
        forge(_O9, "test_everyShape"),
        "1 C alone",
    ),
    (
        "the-header-given-back",
        _l9("        _shrink(buf, PqzCore.HEADER);", "        _shrink(buf, 0);"),
        forge(_O9, "test_logged"),
        "logged",
    ),
    (
        "the-buffer-not-given-back",
        _l9("        _shrink(buf, PqzCore.HEADER);\n", ""),
        forge("test/pqz/PqzSecondAuditorGas.t.sol", "test_4_both_direct"),
        "regular",
    ),
    (
        "the-hash-of-another-part",
        _l9("            h := keccak256(p, proof.length)", "            h := keccak256(add(p, 1), proof.length)"),
        forge(_O9, "test_everyShape"),
        "1 C alone",
    ),
    (
        "the-hash-token-asked-for-its-proof",
        _l9("offchain && proof.length == 0\n", "offchain && proof.length == 1\n"),
        _t9("test_hashTokenNeedsNoProof"),
        "test_hashTokenNeedsNoProof",
    ),
    (
        "the-words-from-another-place",
        _y9("            words := add(p, mload(add(p, 0x20)))", "            words := add(p, mload(add(p, 0x40)))"),
        _signed9,
        "test_signedEntry_andItsFields",
    ),
    (
        "the-answers-words-swapped",
        _l9("uint256(0x80), a, b, c, d)", "uint256(0x80), b, a, c, d)"),
        forge(_O9, "test_everyShape"),
        "the answer",
    ),
]
