# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""fndsa512-multi revision 2026-12-15, plan 2026-12-13-fndsa-multi-l01 Task 21 (the list of member keys, CTR-UA-0077): each
mutant of `UAMemberKeysLib` must fail its named test (runs/mutants_lib.py on scripts/mutant_guard.py). Run from the root:
  python3 runs/2026-12-15-fndsa-multi-t21-mutants.py check | run [name...]
forge on PATH; CAPPED_SLOT in the environment pins the capped slot."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

LIB = "smartcontracts/evm/src/ua/UAMemberKeysLib.sol"


def t(test, path="test/ua/UAMemberKeys.t.sol"):
    return (
        f"cd smartcontracts/evm && ../../scripts/capped forge test --match-path {path} --match-test '^{test}\\b'",
        f"] {test}()",
    )


def m(name, edits, test, path="test/ua/UAMemberKeys.t.sol"):
    cmd, expect = t(test, path)
    return (name, [(LIB, a, b) for a, b in edits], cmd, expect)


LINE = "test/ua/UAMemberKeysLine.t.sol"
PAGES = "    // ----- pages -----\n"
LEAVE_MOVE = (
    "            if (op != _LEAVE) {\n                (key, pred) = _keyPtr(uas[k], pred);\n            } else {\n"
    "                key = _at(img[p], (n[p] - 1) * 20);\n                _put(img[p], (n[p] - 1) * 20, address(0));\n"
    "            }"
)

MUTANTS = [
    m(
        "the kind check dropped",
        [("        if (r.kind != UAKinds.FNDSA512) revert MemberKind(ua, r.kind);\n", "")],
        "test_join_otherKind_refused",
    ),
    m(
        "another registered UA's record taken (the call's first)",
        [("(key, pred) = _keyPtr(uas[k], pred);", "(key, pred) = _keyPtr(uas[0], pred);")],
        "test_join_entryIsTheRecordsKeyPtr",
    ),
    m(
        "the record read in the list's generation only",
        [("        if (r.kind == 0) {\n            if (pred", "        if (false) {\n            if (pred")],
        "test_twoGenerations",
        LINE,
    ),
    m(
        "the kind from the local record, the pointer from the holder's",
        [
            (
                "        IUARegistry.Record memory r = UAStore.layout().records[ua];\n",
                "        IUARegistry.Record memory r = UAStore.layout().records[ua];\n        uint16 local = r.kind;\n",
            ),
            ("        if (r.kind != UAKinds.FNDSA512) revert", "        if (local != UAKinds.FNDSA512) revert"),
        ],
        "test_twoGenerations",
        LINE,
    ),
    m(
        "the duplicate scan skipped",
        [("        if (op != _LEAVE) _once(l, img, len);", "        if (false) _once(l, img, len);")],
        "test_join_keyAtAnotherIndex_refused",
    ),
    m(
        "the scan over the stored list only, not the call's entries",
        [
            (
                "                if (page.length == 0) {\n                    if (stored",
                "                if (true) {\n                    if (stored",
            )
        ],
        "test_call_twoEntriesOneBlob_refused",
    ),
    m(
        "the scan skipped for a replacement",
        [("        if (op != _LEAVE) _once(l, img, len);", "        if (op == _JOIN) _once(l, img, len);")],
        "test_replace_keyAtAnotherIndex_refused",
    ),
    m(
        "a refused call that leaves a page written",
        [
            (
                "                if (cur != address(0)) revert MemberIndexTaken(i);",
                "                if (cur != address(0)) {\n                    _leak(l);\n                    return;\n                }",
            ),
            (
                PAGES,
                "    function _leak(List storage l) private {\n        l.pages[0] = address(1);\n    }\n\n" + PAGES,
            ),
        ],
        "test_join_indexTaken_refused",
    ),
    m(
        "the scan stopping one entry early",
        [
            (
                "        for (uint256 i; i < len; ++i) {\n            if (i & 127 == 0) {",
                "        for (uint256 i; i + 1 < len; ++i) {\n            if (i & 127 == 0) {",
            )
        ],
        "test_join_lastEntryOfTheList_refused",
    ),
    m(
        "a leave that moves the page's last entry into the gap",
        [
            (
                "            if (op != _LEAVE) (key, pred) = _keyPtr(uas[k], pred);",
                LEAVE_MOVE,
            )
        ],
        "test_leave_vacatesNoIndexMoves",
    ),
    m(
        "a page of 129 entries",
        [
            (
                "            uint256 p = i >> 7;\n            if (img[p]",
                "            uint256 p = i / 129;\n            if (img[p]",
            )
        ],
        "test_call_severalPages_eachWrittenOnce",
    ),
    m(
        "a touched page written twice in one call",
        [
            (
                "            _put(img[p], o, key);\n",
                "            _put(img[p], o, key);\n            _again(l, img[p], p);\n",
            ),
            (
                PAGES,
                "    function _again(List storage l, bytes memory b, uint256 p) private {\n"
                "        l.pages[p] = SSTORE2.write(b);\n    }\n\n" + PAGES,
            ),
        ],
        "test_call_severalPages_eachWrittenOnce",
    ),
    m(
        "the copy starting at code offset 0 (the STOP byte enters keys)",
        [("extcodecopy(a, dst, 1, KEY_BYTES)", "extcodecopy(a, dst, 0, KEY_BYTES)")],
        "test_use_keysInAscendingOrder",
    ),
    m(
        "the copy of 896 bytes",
        [("extcodecopy(a, dst, 1, KEY_BYTES)", "extcodecopy(a, dst, 1, 896)")],
        "test_use_keysInAscendingOrder",
    ),
    m(
        "the bitmap read in descending order",
        [("let low := and(bits, sub(0, bits))", "let low := shl(sub(255, clz(bits)), 1)")],
        "test_use_keysInAscendingOrder",
    ),
    m(
        "a vacant selected entry skipped instead of refused",
        [
            (
                "                    if iszero(a) {\n                        mstore(0, vacant)\n                        mstore(4, i)\n                        revert(0, 36)\n                    }",
                "                    if iszero(a) { continue }",
            )
        ],
        "test_use_vacantSelected_refused",
    ),
    m(
        "an untouched page rewritten",
        [
            (
                "            if (img[p].length != 0) l.pages[p] = _write(img[p], n[p]);",
                "            if (img[p].length != 0 || l.pages[p] != address(0)) l.pages[p] = _write(img[p], n[p]);",
            )
        ],
        "test_change_touchesItsPagesOnly",
    ),
    m(
        "the index bound at 1,025",
        [("if (i >= MAX_MEMBERS) revert", "if (i > MAX_MEMBERS) revert")],
        "test_join_index1024_refused",
    ),
    m(
        "a selected bit at the length accepted",
        [("if iszero(lt(i, len)) {", "if gt(i, len) {")],
        "test_use_bitAtOrAboveLength_refused",
    ),
    m(
        "the holder's record not read (the kind from the walk, the pointer 0)",
        [
            (
                "            (r,) = IUARegistry(h).recordOf(ua);\n",
                "            (, r.kind,) = IUARegistry(pred).holderOf(ua);\n",
            )
        ],
        "test_deepestLine",
        LINE,
    ),
]

if __name__ == "__main__":
    main("t21", MUTANTS, prefix="2026-12-15-fndsa-multi")
