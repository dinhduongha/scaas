# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P12: the disclosure of an entry with a second auditor (SAU-0050). P12s: the statement, its leg, window, key and id; P12v: the
verdict and its refusals."""

_V12 = f"{_PQZ}/PqzSecondAuditorViewLib.sol"
_S12 = f"{_PQZ}/PqzSecondAuditorStore.sol"
_T12 = "test/pqz/PqzSecondAuditorDisclosure.t.sol"


def _v12(old, new):
    return [(_V12, old, new)]


def _s12(old, new):
    return [(_S12, old, new)]


def _t12(name):
    return forge(_T12, name)


_transfer12 = _t12("test_transfer")
_two12 = _t12("test_taxedInTwoGroups")
_taxed12 = _t12("test_taxed")
_keys12 = _t12("test_keyVersions")
_answer12 = _t12("test_thePrecompilesAnswer")
_false12 = _t12("test_falseAndReverts")
_fields12 = _t12("test_fieldsRefused")
_ids12 = forge("test/as/confidential/PqzSecondAuditorDisclosureToken.t.sol", "test_verdictIds_withoutTheOpening")
_LEG12 = "        PqzSecondAuditorStore.Leg memory l = PqzSecondAuditorStore.legOf(entryRef, leg);\n        (uint256 v,"

TASKS["P12s"] = [
    # the built rule: `j mod S_AUD` whatever the form
    (
        "window-of-the-built-entry",
        _s12("m.taxed ? j : j % groupLegs(m.a)", "m.taxed ? j : j % PqzSet.S_AUD"),
        _t12("test_theWindowIsOfTheFormsOwnGroup"),
        "assertion failed",
    ),
    (
        "window-of-a-second-blob-from-0",
        _s12("(l.blob, l.window) = (x.blob, i % groupLegs(x.a));", "l.blob = x.blob;"),
        _transfer12,
        "the words",
    ),
    (
        "window-of-a-second-group-from-0",
        _s12("(l.blob, l.window) = (m.t.other, i);", "l.blob = m.t.other;"),
        _two12,
        "the words",
    ),
    ("window-of-a-taxed-leg-from-0", _s12("m.taxed ? j :", "m.taxed ? 0 :"), _taxed12, "the words"),
    # the built leg finder on this spec's blob: it takes the shape from a length and refuses
    (
        "the-built-leg-finder",
        _v12(
            _LEG12,
            _LEG12.replace(
                "        (uint256 v,",
                "        (l.u, l.v,) = PqzCore._legOf(SSTORE2.read(l.blob), entryRef, leg, 0);\n        (uint256 v,",
            ),
        ),
        _transfer12,
        "BadPayload",
    ),
    ("c-under-the-built-tag-and-id", _v12("        if (kind == SECOND_AUDITOR) PqzCore._mem(", "        if (false) PqzCore._mem("), _transfer12, "the words"),
    ("c-under-the-tokens-id", _v12("PqzSet.AUD2_DISCLOSE_TAG, PqzSet.PQZL_AUD2_ID", "PqzSet.AUD2_DISCLOSE_TAG, s.psid"), _transfer12, "the words"),
    ("c-with-the-payees-copy", _v12("(l.vSecondAuditor, s.entrySecondAuditor[entryRef])", "(l.v, s.entrySecondAuditor[entryRef])"), _transfer12, "the copy"),
    ("the-states-auditor-with-cs-copy", _v12("(l.vAuditor, PqzCore.auditorUAOf(entryRef))", "(l.vSecondAuditor, PqzCore.auditorUAOf(entryRef))"), _transfer12, "the copy"),
    (
        "any-version-of-cs-key",
        _v12("if (keyVersion != _version(l.blob, l.kvSecondAuditor)) {", "if (false) {"),
        _keys12,
        "did not revert",
    ),
    ("a-leg-without-cs-copy", _v12("if (l.vSecondAuditor == 0) revert IPqzSecondAuditor.NoSecondAuditorCopy(uint8(leg));\n", ""), _taxed12, "Error != expected error"),
    ("an-entry-without-the-states-copy", _v12("            if (l.vAuditor == 0) revert IPqzToken.BadPayload(leg);\n", ""), _transfer12, "expected"),
    ("an-opening-token-opens-every-kind", _v12("        if (kind != 0 && s.pqzOpening) revert IPqzToken.OpUnsupported();\n", ""), _t12("test_openingTokenAndPoolPayout"), "expected"),
    ("a-kind-above-3", _v12("kind > SECOND_AUDITOR || amount", "amount"), _fields12, "expected"),
    ("an-amount-over-64-bits", _v12("kind > SECOND_AUDITOR || amount > type(uint64).max", "kind > SECOND_AUDITOR"), _fields12, "did not revert"),
]

TASKS["P12v"] = [
    ("op-5-for-the-senders-kind", _v12("return kind == 0 ? 4 : 5;", "return 5;"), _answer12, "its own"),
    ("an-offchain-token-answers-false", _v12("        if (PqzCore.$().pqzVerifyMode != PqzCore.PRECOMPILE) revert IPqzToken.PqzVerdictRequired();\n", ""), _false12, "did not revert"),
    ("no-proof-is-asked", _v12("        if (proof.length == 0) return st;\n", ""), _false12, "no proof"),
    ("a-malformed-question-asks-the-precompile", _v12("return st.length != 0 && _precompile(", "return _precompile("), _false12, "no such leg"),
    ("the-missing-copy-reads-false", _v12("\n                    || e == IPqzSecondAuditor.NoSecondAuditorCopy.selector", ""), _false12, "did not revert"),
    ("the-unknown-version-reads-false", _v12("e == IPqzToken.KeyVersionUnknown.selector || ", ""), _keys12, "did not revert"),
    ("the-unopened-kind-reads-false", _v12("|| e == IPqzToken.OpUnsupported.selector", ""), _false12, "did not revert"),
    # the ids of an `OFFCHAIN` token's verdicts, each way round
    ("cs-verdict-under-the-tokens-id", _v12("kind == SECOND_AUDITOR ? PqzSet.PQZL_AUD2_ID : s.psid", "s.psid"), _ids12, "the verdict's id"),
    ("every-verdict-under-cs-id", _v12("kind == SECOND_AUDITOR ? PqzSet.PQZL_AUD2_ID : s.psid", "PqzSet.PQZL_AUD2_ID"), _ids12, "the verdict's id"),
]
