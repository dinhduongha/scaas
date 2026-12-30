# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P8: what state keeps of a PQZ payment with a second auditor (SAU-0034, SAU-0035, SAU-0038). P8w: the words, the list, the
tail; P8l: the layouts; P8v: the views."""

_PQZ = "smartcontracts/evm/src/pqz"
_T8 = "test/pqz/PqzSecondAuditorState.t.sol"


def _s8(old, new):
    return [(f"{_PQZ}/PqzSecondAuditorStore.sol", old, new)]


def _v8(old, new):
    return [(f"{_PQZ}/PqzSecondAuditorViewLib.sol", old, new)]


_transfer8 = forge(_T8, "test_transfer")
_open8 = forge(_T8, "test_transferOnAnOpeningTokenAndPoolPayout")
_tax8 = forge(_T8, "test_taxedFromABalance")
_pool8 = forge(_T8, "test_taxedFromThePool")
_two8 = forge(_T8, "test_taxedInTwoGroups")
_exact8 = forge(_T8, "test_onlyTheExactForm")
_words8 = forge(_T8, "test_theWordsOfALanding")
_list8 = forge(_T8, "test_theListAndItsEvent")
_tail8 = forge(_T8, "test_theTail")
_memo8 = forge(_T8, "test_theMemo")
_empty8 = forge(_T8, "test_anEntryWithoutCAnswersEmpty")
_step8 = forge(_T8, "test_theStepARecords")
_ids8 = forge(_T8, "test_theIds")

TASKS["P8w"] = [
    ("count-byte-unmarked", _s8("bytes1(uint8(MARK | kv.length))", "bytes1(uint8(kv.length))"), _tail8, "test_theTail"),
    (
        "origin-left-out-of-the-tail",
        _s8("t = bytes.concat(t, origin, bytes1(", "t = bytes.concat(t, bytes1("),
        _tail8,
        "test_theTail",
    ),
    (
        "record-word-not-written",
        _s8("        s.entrySecondAuditor[ref] = secondAuditorUA;\n", ""),
        _words8,
        "slots written",
    ),
    (
        "meta-word-not-written",
        _s8("        s.entrySecondAuditorMeta[ref] = uint256(index)", "        uint256(index)"),
        _words8,
        "slots written",
    ),
    ("list-not-written", _s8("        list.push(ref);\n", ""), _words8, "slots written"),
    (
        "reference-word-for-0",
        _s8("        if (payId != 0) PqzCore.$()", "        PqzCore.$()"),
        _words8,
        "slots written",
    ),
    (
        "list-index-off-by-one",
        _s8("uint64 index = uint64(list.length);", "uint64 index = uint64(list.length + 1);"),
        _list8,
        "test_theListAndItsEvent",
    ),
    (
        "event-without-the-pool-flag",
        _s8("ref, index, pool);", "ref, index, false);"),
        _list8,
        "test_theListAndItsEvent",
    ),
    ("state-copy-bit-dropped", _s8(" | (stateCopy ? 1 << 64 : 0)", ""), _transfer8, "form 1"),
    ("pool-bit-dropped", _s8(" | (pool ? 1 << 65 : 0)", ""), _open8, "BadPayload"),
    (
        "block-dropped",
        _s8("\n            | (form << 74) | (uint256(uint64(block.number)) << 82)", " | (form << 74)"),
        _transfer8,
        "form 1",
    ),
]

TASKS["P8l"] = [
    (
        "an-entry-without-c-read",
        _s8("        if (s.entrySecondAuditor[ref] == 0) revert IPqzToken.UnknownEntry(ref);\n", ""),
        _empty8,
        "test_anEntryWithoutCAnswersEmpty",
    ),
    (
        "built-group-size",
        _s8("a == 1 ? PqzSet.S_AUD2 : PqzSet.S_AUD", "a == 1 ? PqzSet.S_AUD : PqzSet.S_AUD"),
        _transfer8,
        "BadPayload",
    ),
    (
        "length-unchecked",
        _s8("        if (code != len + 1) revert IPqzToken.BadPayload(code);\n", ""),
        _exact8,
        "test_onlyTheExactForm",
    ),
    (
        "mark-unchecked",
        _s8("last := and(mload(0), 0xffff)", "last := and(mload(0), 0xff7f)")
        + _s8("PqzCore.ORIGIN_BALANCE) << 8 | MARK | n) {", "PqzCore.ORIGIN_BALANCE) << 8 | n) {"),
        _exact8,
        "test_onlyTheExactForm",
    ),
    (
        "origin-kind-unchecked",
        _s8(
            "if (last != uint256(pool ? PqzCore.ORIGIN_POOL : PqzCore.ORIGIN_BALANCE) << 8 | MARK | n)",
            "if (last & 0xff != (MARK | n))",
        ),
        _exact8,
        "test_onlyTheExactForm",
    ),
    (
        "a-leg-past-the-payment-read",
        _s8("        if (j >= m.legs) revert IPqzToken.BadPayload(j);\n", ""),
        _transfer8,
        "test_transfer",
    ),
    ("c-version-first", _s8("l.kvSecondAuditor = m.kv + 8 * (m.n - 1)", "l.kvSecondAuditor = m.kv"), _transfer8, "kvc"),
    (
        "c-opening-first",
        _s8("l.oSecondAuditor = m.o + PqzCore.OPEN * (m.n - 1)", "l.oSecondAuditor = m.o"),
        _open8,
        "oc",
    ),
    ("c-copy-on-every-taxed-leg", _s8("bool c = !m.taxed || j == 0;", "bool c = true;"), _tax8, "vc"),
    ("token-auditor-opening-first", _s8("l.oAuditor = o + PqzCore.OPEN * k;", "l.oAuditor = o;"), _open8, "oa"),
    ("token-auditor-version-first", _s8("(l.v + PqzCt.VP, kv + 8 * k)", "(l.v + PqzCt.VP, kv)"), _transfer8, "kva"),
    ("pool-terms-left-out", _s8("(m.pool ? TERMS : 0)", "0"), _pool8, "BadPayload"),
    (
        "split-flipped",
        _s8("m.t.part & PqzCore.PART_SPLIT != 0 ? 1 :", "m.t.part & PqzCore.PART_SPLIT == 0 ? 1 :"),
        _two8,
        "BadPayload",
    ),
    (
        "second-blob-unchecked",
        _s8("        _end(m.t.other, kv, n, m.pool);\n", ""),
        forge(_T8, "test_aTaxedFlagFlippedIsRefused"),
        "test_aTaxedFlagFlippedIsRefused",
    ),
]

TASKS["P8v"] = [
    (
        "c-version-not-the-last",
        _v8("r.keyVersion = _version(m.blob, m.kv + 8 * (m.n - 1));", "r.keyVersion = _version(m.blob, m.kv);"),
        _transfer8,
        "C's version",
    ),
    (
        "taxed-reference-not-read-from-r",
        _v8(
            "        if (r.form == PqzSecondAuditorStore.TAXED) r.payId = bytes32(SSTORE2.read(m.blob, m.payId, 32));\n",
            "",
        ),
        _tax8,
        "the reference",
    ),
    (
        "memo-not-behind-the-hash",
        _v8("memo.length == 0 ? r : abi.encodePacked(keccak256(r), memo)", "r"),
        _memo8,
        "test_theMemo",
    ),
    ("split-not-told", _v8("(e.blob, t.part & PqzCore.PART_SPLIT != 0)", "(e.blob, false)"), _two8, "form 3"),
    (
        "token-auditor-not-from-the-record",
        _v8("        if (t.auditorOn) v.auditorUA = PqzCore.auditorUAOf(ref);\n", ""),
        _tax8,
        "form 3",
    ),
    (
        "page-reference-from-the-spend-key",
        _v8("PqzCore.$().entrySecondAuditorPayId[s.entryRef]", "PqzCore.$().entrySecondAuditorPayId[k]"),
        _step8,
        "the reference, through the record's own entryRef",
    ),
    (
        "page-from-position-0",
        _v8("r[i] = _stepA(l.spendKey[from + i]);", "r[i] = _stepA(l.spendKey[i]);"),
        _step8,
        "test_theStepARecords",
    ),
    (
        "page-uncapped",
        _v8("        if (count > MAX_PAGE) revert IOpenFactory.PageTooLarge(count);\n", ""),
        _list8,
        "test_theListAndItsEvent",
    ),
    (
        "one-id-for-both-token-forms",
        _v8("s.pqzOpening ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID", "PqzSet.PQZL_AUD2_ID"),
        _ids8,
        "test_theIds",
    ),
    (
        "built-id-on-a-token-without-the-relation",
        _v8("        if (s.psid == PqzSet.PQZH_ID) return 0;\n", ""),
        _ids8,
        "test_theIds",
    ),
    ("pool-id-with-the-pool-off", _v8("!l.on ? bytes32(0) : ", ""), _ids8, "test_theIds"),
    (
        "built-view-reaches-the-new-mapping",
        [
            (
                f"{_PQZ}/PqzCore.sol",
                "        address p = $().entryPtr[ref].blob;\n        if (p != address(0)) h",
                "        address p = $().entryPtr[ref].blob;\n        if (p == address(0)) p = $().secondAuditorPtrs[ref].blob;\n        if (p != address(0)) h",
            )
        ],
        _transfer8,
        "form 1",
    ),
]
