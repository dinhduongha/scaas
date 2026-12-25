# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 1 of docs/superpowers/plans/2026-12-24-auditor-by-sender.md (CTR-GOV-0037): the auditor the sender names, on PQZ."""

_LST = "test/pqz/PqzAuditorList.t.sol"
_AUD = f"{EVM}/src/pqz/PqzAuditorLib.sol"


def _m(name, old, new, test):
    return (name, [(_AUD, old, new)], forge(_LST, test), test)


TASKS["ABS1"] = [
    _m(
        "list-check-dropped",
        "        if (auditorUA != s.auditorUA && !_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);\n"
        "        (uint64 v,",
        "        (uint64 v,",
        "test_unlisted_refused",
    ),
    _m("version-comparison-dropped", "if (v != signed) revert", "if (false) revert", "test_keyRotatedBeforeTheLanding"),
    _m("flag-read-as-0", "uint8(uint256(named[2]))", "uint8(0)", "test_flag1_senderAtEachLevel"),
    _m(
        "other-side-checked",
        "_requireAssigned(s, auditorUA, from)",
        "_requireAssigned(s, auditorUA, to[0])",
        "test_flag1_senderAtEachLevel",
    ),
    _m("group-level-skipped", "if (_enabled(s, a)) return (LEVEL_GROUP, a);", "", "test_auditorOf_order"),
    _m(
        "disabled-auditor-not-skipped",
        "if (_enabled(s, a)) return (LEVEL_OWN, a);",
        "if (a != 0) return (LEVEL_OWN, a);",
        "test_auditorOf_order",
    ),
    _m("key-word-not-read", "if (owner != 0 && owner != a)", "if (false && owner != a)", "test_keyReused_refused"),
]
