# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task RH1 (docs/superpowers/plans/2026-12-24-role-holder-level.md, CTR-GOV-0038): the role-holder level."""

_LVL = "test/governance/GovHolderLevel.t.sol"
_GOV = f"{EVM}/src/governance/GovernanceLib.sol"
_LIB = f"{EVM}/src/governance/RoleHolderLevelLib.sol"


def _m(name, file, old, new, test):
    return (name, [(file, old, new)], forge(_LVL, test), test)


TASKS["RH1"] = [
    _m("level-clause-dropped", _GOV, "uint8 level = levelOf(s);", "uint8 level = 0;", "test_everyGrantPath_kind8_bit5"),
    _m(
        "leaf-beside-the-check",
        _GOV,
        "        _check($(), bit, holder, roleBits, uaRegistry);",
        "        if (!leaf) _check($(), bit, holder, roleBits, uaRegistry);",
        "test_everyGrantPath_kind8_bit5",
    ),
    _m(
        "kind-comparison-dropped",
        _GOV,
        "|| IUARegistry(uaRegistry).kindOf(account) != UAKinds.MSIG",
        "",
        "test_everyGrantPath_kind8_bit5",
    ),
    _m(
        "lower-in-force-before-its-eta",
        _GOV,
        "return block.timestamp < s.levelEta ?",
        "return block.timestamp + 1 < s.levelEta ?",
        "test_lowerAtItsEta",
    ),
    _m(
        "level-in-force-leaves-the-pending-lower",
        _LIB,
        "        (s.holderLevel, s.pendingLevel, s.levelEta) = (level, level, 0);",
        "        if (level == current) return;\n        (s.holderLevel, s.pendingLevel, s.levelEta) = (level, level, 0);",
        "test_pendingLower_everyRow",
    ),
]
