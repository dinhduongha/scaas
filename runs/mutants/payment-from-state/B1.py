# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task B1 (PFS-0010, PFS-0014): the versions of the tax words: the rule (`Versions`), then each subject's use of it."""

VER = f"{EVM}/src/common/Versions.sol"
TAXLIB = f"{EVM}/src/regulated/ConfTaxLib.sol"
REG = f"{EVM}/src/regulated/RegulatedLib.sol"
CONF_T = "test/as/confidential/ZetherTaxConfig.t.sol"
RATE_T = forge("test/as/Tax.t.sol", "test_versions_rate")


def _rule(name, old, new, expect, test="test_versions_rate"):
    return (name, [(VER, old, new)], forge("test/as/Tax.t.sol", test), expect)


def _conf(name, old, new, subject, expect):
    return (name, [(TAXLIB, old, new)], forge(CONF_T, f"test_versions_{subject}"), expect)


# a change that forgets that the waiting one matured: the number stays, and the row in force is written again
STALE = "the version in force"
SHOWN = "no words"

TASKS["B1"] = [
    _rule("a-row-written-again-in-force", "row = store + 1;", "row = store == 0 ? 1 : store;", "the version in force"),
    _rule(
        "a-matured-change-keeps-the-number", "store = inForce(stored, eta);", "store = stored;", "the version in force"
    ),
    _rule("the-time-of-the-call", ": (store, newEta);", ": (store, uint64(block.timestamp));", "the time of a version"),
    _rule("matured-a-second-late", "block.timestamp >= eta ?", "block.timestamp > eta ?", "the version in force"),
    _rule(
        "no-end-of-the-numbers",
        "        if (store == type(uint16).max) revert VersionsExhausted();\n",
        "",
        "assertion failed",
        "test_versionsEnd_rate",
    ),
    _conf(
        "a-waiting-row-kept-class",
        "        RegulatedLib.$().taxClassRows[id][row] =",
        "        if (RegulatedLib.$().taxClassRows[id][row].inForceFrom == 0) RegulatedLib.$().taxClassRows[id][row] =",
        "class",
        "the words of a version",
    ),
    _conf(
        "a-waiting-row-kept-min-amt",
        "        r.minAmtRows[row] =",
        "        if (r.minAmtRows[row].inForceFrom == 0) r.minAmtRows[row] =",
        "minAmt",
        "the words of a version",
    ),
    _conf(
        "a-waiting-row-kept-floors",
        "        r.feeFloorsRows[row] =",
        "        if (r.feeFloorsRows[row].inForceFrom == 0) r.feeFloorsRows[row] =",
        "feeFloors",
        "the words of a version",
    ),
    (
        "a-waiting-row-kept-rate",
        [
            (
                REG,
                "        $().taxRateRows[row] =",
                "        if ($().taxRateRows[row].inForceFrom == 0) $().taxRateRows[row] =",
            )
        ],
        RATE_T,
        "the words of a version",
    ),
    _conf("no-eta-class", "Versions.next(c.version, c.eta, eta)", "Versions.next(c.version, 0, eta)", "class", STALE),
    _conf(
        "no-eta-min-amt",
        "Versions.next(r.minAmtVersion, r.minAmtEta, eta)",
        "Versions.next(r.minAmtVersion, 0, eta)",
        "minAmt",
        STALE,
    ),
    _conf(
        "no-eta-floors",
        "Versions.next(r.feeFloorsVersion, r.feeFloorsEta, eta)",
        "Versions.next(r.feeFloorsVersion, 0, eta)",
        "feeFloors",
        STALE,
    ),
    _conf(
        "a-waiting-row-shown-class",
        "        if (version > Versions.inForce(c.version, c.eta)) return (t, 0);\n",
        "",
        "class",
        SHOWN,
    ),
    _conf(
        "a-waiting-row-shown-min-amt",
        "        if (version > Versions.inForce(r.minAmtVersion, r.minAmtEta)) return (0, 0);\n",
        "",
        "minAmt",
        SHOWN,
    ),
    _conf(
        "a-waiting-row-shown-floors",
        "        if (version > Versions.inForce(r.feeFloorsVersion, r.feeFloorsEta)) return (0, 0, 0);\n",
        "",
        "feeFloors",
        SHOWN,
    ),
    (
        "a-waiting-row-shown-rate",
        [(REG, "        if (version > Versions.inForce(t.version, t.eta)) return (0, 0);\n", "")],
        RATE_T,
        SHOWN,
    ),
]
