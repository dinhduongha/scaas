# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z5: what state keeps of a payment with a second auditor: the two record words, C's list, the reference's word, the stored
forms of their own (SAU-0034, SAU-0035, SAU-0038)."""

_EVM = "smartcontracts/evm/src/zether"
_T5 = "test/zether/ZetherSecondAuditorState.t.sol"
_NOREVERT = "did not revert as expected"


def _s5(old, new):
    return [(f"{_EVM}/ZetherSecondAuditorLib.sol", old, new)]


def _t5(old, new):
    return [(f"{_EVM}/ZetherSecondAuditorTaxLib.sol", old, new)]


def _p5(old, new):
    return [(f"{_EVM}/pool/ZetherPoolSecondAuditorLib.sol", old, new)]


_name5 = forge(_T5, "test_name_wordsListAndEvent")
_rec5 = forge(_T5, "test_transferRecord_bothModes")
_len5 = forge(_T5, "test_transferRecord_noBuiltLength")
_tax5 = forge(_T5, "test_taxedRecord_everyForm")
_slot5 = forge(_T5, "test_taxedRecord_slots")
_ref5 = forge(_T5, "test_payId_word")
_page5 = forge(_T5, "test_list_pages")
_cred5 = forge(_T5, "test_poolCredit_bothDisclosureModes")
_cpage5 = forge(_T5, "test_poolCredit_page")

TASKS["Z5"] = [
    (
        "record-word-not-written",
        _s5("        s.entrySecondAuditor[ref] = secondAuditorUA;\n", ""),
        _name5,
        "two words, the list's entry and its count",
    ),
    (
        "meta-word-not-written",
        _s5("        s.entrySecondAuditorMeta[ref] = uint256(index)", "        uint256(index)"),
        _name5,
        "two words, the list's entry and its count",
    ),
    (
        "list-index-off-by-one",
        _s5("uint64 index = uint64(list.length);", "uint64 index = uint64(list.length + 1);"),
        _name5,
        "test_name_wordsListAndEvent",
    ),
    ("list-not-written", _s5("        list.push(ref);\n", ""), _name5, "test_name_wordsListAndEvent"),
    ("block-not-in-the-meta-word", _s5(" | (uint256(uint64(block.number)) << 82)", ""), _name5, "the landing's block"),
    (
        "form-byte-dropped",
        _s5("abi.encodePacked(t.salt, RECORD_TRANSFER)", "abi.encodePacked(t.salt)"),
        _len5,
        "test_transferRecord_noBuiltLength",
    ),
    (
        "record-in-a-built-mapping",
        _s5("s.secondAuditorRecords[ref] = r;", "s.entries[ref] = r;"),
        _rec5,
        "test_transferRecord_bothModes",
    ),
    (
        "memo-not-written",
        _s5("            s.secondAuditorMemos[ref] = bytes.concat(t.salt, t.sealedMemo);\n", ""),
        _rec5,
        "test_transferRecord_bothModes",
    ),
    ("reference-word-for-zero", _s5("if (payId != 0) ZetherLib", "ZetherLib"), _ref5, "no word for 0"),
    (
        "page-without-a-bound",
        _s5("        if (limit > MAX_PAGE) revert IOpenFactory.PageTooLarge(limit);\n", ""),
        _page5,
        _NOREVERT,
    ),
    (
        "tax-reference-from-the-transfers-word",
        _s5("r.payId = r.form == FORM_TAXED\n", "r.payId = r.form == 0\n"),
        _tax5,
        "the reference from the tax record",
    ),
    (
        "tax-form-byte-the-transfers",
        _t5("abi.encodePacked(t.salt, A2.RECORD_TAXED)", "abi.encodePacked(t.salt, A2.RECORD_TRANSFER)"),
        _tax5,
        "test_taxedRecord_everyForm",
    ),
    (
        "tax-copy-after-the-tax-leg",
        _t5(
            "            abi.encode(cAud2),\n            _leg(t.tax, t.dOut),\n",
            "            _leg(t.tax, t.dOut),\n            abi.encode(cAud2),\n",
        ),
        _tax5,
        "test_taxedRecord_everyForm",
    ),
    (
        "tax-reference-word-for-zero",
        _t5("if (t.payId != 0) o.payId = t.payId;", "o.payId = t.payId;"),
        _slot5,
        "test_taxedRecord_slots",
    ),
    (
        "tax-payer-not-the-origins",
        _t5("(e.fromUA, e.sendCounter) = (s.entryRecords[ref].fromUA, s.entryRecords[ref].sendCounter);", ""),
        _tax5,
        "test_taxedRecord_everyForm",
    ),
    (
        "credit-copy-dropped",
        _p5("credit.cWa, credit.dWa, cWa2);", "credit.cWa, credit.dWa, credit.dWa);"),
        _cred5,
        "test_poolCredit_bothDisclosureModes",
    ),
    (
        "credit-key-of-today",
        _p5("e == z.auditorEpoch ? z.auditorKey : z.auditorKeys[e]", "z.auditorKey"),
        _cred5,
        "test_poolCredit_bothDisclosureModes",
    ),
    (
        "credit-key-without-the-copy",
        _p5("if (!ZetherPoolLib._isO(r.cWa)) r.auditorKey", "r.auditorKey"),
        _cred5,
        "test_poolCredit_bothDisclosureModes",
    ),
    (
        "credit-page-at-another-position",
        _p5("poolCreditSecondAuditor(l.spends[from + i])", "poolCreditSecondAuditor(l.spends[i])"),
        _cpage5,
        "at its position, another kind empty",
    ),
]
