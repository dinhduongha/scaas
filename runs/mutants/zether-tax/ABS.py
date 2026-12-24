# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The auditor by sender, the Zether contract (docs/superpowers/plans/2026-12-24-auditor-by-sender.md, Task 2): the list check,
the flag, its side, the levels, an entry not in force, the direct binding."""

AUD = f"{EVM}/src/zether/ZetherAuditorLib.sol"
ZLIB = f"{EVM}/src/zether/ZetherLib.sol"
ZTAX = f"{EVM}/src/zether/ZetherTaxLib.sol"
LIST = "test/zether/ZetherAuditorList.t.sol"

TASKS["ABS"] = [
    (
        "list-check-dropped",  # an entry disabled after signing: its key is still stored
        [(AUD, "if (!_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);", "")],
        forge(LIST, "test_disabledBeforeTheLanding"),
        "[FAIL",
    ),
    (
        "sender-flag-read-as-0",
        [(ZLIB, "if (auditorCheck == ZetherAuditorLib.CHECK_SENDER) ZetherAuditorLib", "if (false) ZetherAuditorLib")],
        forge(LIST, "test_flag1_senderAtEachLevel"),
        "[FAIL",
    ),
    (
        "taxed-other-side-checked",
        [
            (
                ZTAX,
                "auditorCheck == ZetherAuditorLib.CHECK_SENDER ? pp",
                "auditorCheck != ZetherAuditorLib.CHECK_SENDER ? pp",
            )
        ],
        forge("test/zether/ZetherTax.t.sol", "test_auditorCheck_sides"),
        "[FAIL",
    ),
    (
        "own-level-skipped",
        [(AUD, "if (_enabled(s, a)) return (LEVEL_OWN, a);", "")],
        forge(LIST, "test_auditorOf_order"),
        "[FAIL",
    ),
    (
        "disabled-entry-in-force",
        [(AUD, "return l.enabled && block.timestamp >= l.eta;", "return block.timestamp >= l.eta;")],
        forge(LIST, "test_auditorOf_order"),
        "[FAIL",
    ),
    (
        "direct-binding-without-the-flag",
        [(ZLIB, "abi.encode(TAG_AUDITOR, auditorUA, auditorCheck)", "abi.encode(TAG_AUDITOR, auditorUA, uint8(0))")],
        forge(LIST, "test_direct_bindingWord"),
        "[FAIL",
    ),
]
