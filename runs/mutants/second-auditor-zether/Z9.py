# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z9: the second auditor opens its own copy in `ZetherDisclosure` (SAU-0050)."""

_T9 = "test/zether/ZetherSecondAuditorDisclosure.t.sol"


def _d9(old, new):
    return [(f"{_EVM}/ZetherDisclosure.sol", old, new)]


_each9 = forge(_T9, "test_eachLeg_andWhatItBinds")
_kinds9 = forge(_T9, "test_builtKinds_onAnEntryWithC")
_taxed9 = forge(_T7, "test_disclosure_taxed")

_form9 = forge(_T9, "test_formAndRecordByte_agree")

TASKS["Z9"] = [
    (
        "the-form-from-the-records-byte",
        _d9("bool taxed = c.form == 3;", "bool taxed = all.length > 16 && all[16] == 0x03;"),
        _form9,
        "did not revert as expected",
    ),
    (
        "the-records-byte-not-read",
        _d9("                || all[16] != (taxed ? bytes1(0x03) : bytes1(0x02))\n", ""),
        _form9,
        "did not revert as expected",
    ),
    (
        "key-of-the-opening-not-held",
        _d9("        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(yc)) != l.secondAuditorUA) return false;\n", ""),
        _each9,
        "a key made for another amount",
    ),
    (
        "a-key-source-of-today-read",
        _d9(
            "            if (l.secondAuditorUA == 0) return false;\n",
            "            if (l.secondAuditorUA != ZetherTypes.UA.unwrap(ZetherTypes.toUA(IZetherToken(token).auditorKey()))) return false;\n",
        ),
        forge(_T9, "test_sharedKeyReplaced_oldEntryOpens"),
        "no key source is read",
    ),
    (
        "leg-not-in-the-challenge",
        _d9(
            "                    DISCLOSE_TAG, block.chainid, IMetaTx(token).chainUid(), token, entryRef, index, amount, uint8(kind)\n                ),\n",
            "                    DISCLOSE_TAG, block.chainid, IMetaTx(token).chainUid(), token, entryRef, uint256(0), amount, uint8(kind)\n                ),\n",
        ),
        _each9,
        "test_eachLeg_andWhatItBinds",
    ),
    (
        "the-states-copy-for-cs",
        _d9("(l.k, l.m, l.b) = (yc, l.cAud2, l.dAud);", "(l.k, l.m, l.b) = (yc, l.cAud, l.dAud);"),
        _each9,
        "test_eachLeg_andWhatItBinds",
    ),
    (
        "a-leg-without-a-copy",
        _d9(
            "            if (l.cAud2.length == 0) revert NoSecondAuditorCopy(uint8(index)); // `index` is below the record's three legs\n",
            "",
        ),
        _taxed9,
        "did not revert as expected",
    ),
    (
        "an-entry-without-c",
        _d9("            if (l.secondAuditorUA == 0) return false;\n", ""),
        forge(_T9, "test_entryWithoutC"),
        "NoSecondAuditorCopy",
    ),
    (
        "a-leg-past-the-last",
        _d9("        if (index >= c.legs) revert BadRecipientIndex(index);\n", ""),
        _kinds9,
        "did not revert as expected",
    ),
    (
        "a-taxed-leg-at-a-transfers-place",
        _d9("(!taxed ? 6 * index : index == 0 ? 0 : 5 * index + 1)", "(6 * index)"),
        _taxed9,
        "test_disclosure_taxed",
    ),
]
