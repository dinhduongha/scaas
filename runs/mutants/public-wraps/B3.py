# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B3's mutants (plan 2026-12-04-public-wraps: the kind 3 hook, PWR-0008 ... PWR-0011, PWR-0013), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`). M10-M14, M16, M30, M31 (its kind 3 form),
M34 (kind 3), each killed by its row of test/zether/pool/PublicWrapsKind3.t.sol. M13's whole-copy form widens the copy
to 1 MiB (the call's output region is expanded whatever the callee returns). M34's "measured with the reservoir filled"
form is a measurement, not a source edit: the pin reads regular + state, so a reserve of 1.25 x regular (2.65 M) is the
first form's. UNAUDITED tooling."""

PWC = "smartcontracts/evm/src/factory/PublicWrapConfig.sol"
ZWL = "smartcontracts/evm/src/zether/ZetherWrappedLib.sol"
T = "test/zether/pool/PublicWrapsKind3.t.sol"

LEG = "        c.legs[0] = IFactoryToken.Leg(u, 1, 10 ** (big - d));\n"
FEAT = "        (c.features, c.lockedFeatures) = (FEATURES, FEATURES);\n"
CONF = "        if ((kind >= 2 && kind <= 5) || (kind >= 10 && kind <= 13)) revert UnderlyingConfidential(u);\n"
GUARD = "        if (left < SYMBOL_GAS * 64 / 63 + SYMBOL_GAS_MARGIN) revert IOpenFactory.ProbeGasLow(left);\n"
ACCEPT = '        if (off != 0x20 || len == 0 || len > SYMBOL_MAX || size < 64 + len) return "TOKEN";\n'
COPY = "    uint256 internal constant SYMBOL_COPY = 128;\n"
EXP = "    uint256 internal constant MAX_EXP = 28;\n"
KEY = "        if (pub && IUARegistry(registry).kindHome(UAKinds.ZETHER_BLS12381) == address(0)) {\n"
CORE = "smartcontracts/evm/src/zether/WrappedZetherTokenCore.sol"  # the check runs once the pool is resolved
POOL = """        if (TokenStore.$().creator == msg.sender && !ZetherPoolStore.$().poolOn) {
            revert IZetherToken.PublicWrapNeedsPool();
        }
"""
GAS = "    uint256 internal constant PUBLIC_WRAP_GAS = 7_880_000;\n"


def m(name, edits, test):
    return (name, edits, forge(T, test, "zether"), test)


MUTANTS = [
    m(
        "M10-exponent-plus-one",
        [(PWC, LEG, LEG.replace("(big - d)", "(big - d + 1)"))],
        "test13_config_fieldsArePwr0009",
    ),
    m(
        "M10-num-den-swapped",
        [(PWC, LEG, LEG.replace("Leg(u, 1, 10 ** (big - d))", "Leg(u, 10 ** (big - d), 1)"))],
        "test13_config_fieldsArePwr0009",
    ),
    m(
        "M11-locked-zero",
        [(PWC, FEAT, FEAT.replace("(FEATURES, FEATURES)", "(FEATURES, 0)"))],
        "test13_config_fieldsArePwr0009",
    ),
    m(
        "M11-one-bit-more",
        [(PWC, FEAT, FEAT.replace("(FEATURES, FEATURES)", "(FEATURES | 2, FEATURES)"))],
        "test13_config_fieldsArePwr0009",
    ),
    m(
        "M12-admin-set",
        [(PWC, FEAT, FEAT + "        c.admin = bytes32(uint256(1));\n")],
        "test13_config_fieldsArePwr0009",
    ),
    m(
        "M12-role-set",
        [(PWC, FEAT, FEAT + "        c.roles.minter = bytes32(uint256(1));\n")],
        "test13_config_fieldsArePwr0009",
    ),
    m("M13-no-stipend-guard", [(PWC, GUARD, "        left;\n")], "test16_starved_ProbeGasLow"),
    m("M13-offset-unchecked", [(PWC, ACCEPT, ACCEPT.replace("off != 0x20 || ", "off == 0 && "))], "test16_symbolRules"),
    m("M13-length-unbounded", [(PWC, ACCEPT, ACCEPT.replace(" || len > SYMBOL_MAX", ""))], "test16_symbolRules"),
    m("M13-whole-copy", [(PWC, COPY, COPY.replace("128", "1 << 20"))], "test16_copyBound_memoryDoesNotGrow"),
    m("M14-needs-pool-dropped", [(CORE, POOL, "")], "test18_poolOff_PublicWrapNeedsPool"),
    m("M14-needs-pool-every-creator", [(CORE, POOL, POOL.replace("TokenStore.$().creator == msg.sender && ", ""))], "test18_poolOff_PublicWrapNeedsPool"),
    m(
        "M16-kind2-dropped",
        [(PWC, CONF, CONF.replace("(kind >= 2 && kind <= 5)", "(kind >= 3 && kind <= 5)"))],
        "test17_underlyingConfidential_eachKind",
    ),
    m(
        "M16-kind5-dropped",
        [(PWC, CONF, CONF.replace("(kind >= 2 && kind <= 5)", "(kind >= 2 && kind <= 4)"))],
        "test17_underlyingConfidential_eachKind",
    ),
    m(
        "M16-kind13-dropped",
        [(PWC, CONF, CONF.replace("(kind >= 10 && kind <= 13)", "(kind >= 10 && kind <= 12)"))],
        "test17_underlyingConfidential_eachKind",
    ),
    m("M30-bound-27", [(PWC, EXP, EXP.replace("28", "27"))], "test4_D34_then_D35"),
    m("M30-bound-29", [(PWC, EXP, EXP.replace("28", "29"))], "test4_D34_then_D35"),
    m(
        "M31-kind3-key-kind-dropped",
        [(ZWL, KEY, KEY.replace("pub && IUARegistry", "false && IUARegistry"))],
        "test18_noZetherKind_PublicWrapNeedsKeyKind",
    ),
    m(
        "M31-kind3-key-kind-every-creator",
        [(ZWL, KEY, KEY.replace("pub && ", ""))],
        "test18_noZetherKind_PublicWrapNeedsKeyKind",
    ),
    m("M34-reserve-under-margin", [(ZWL, GAS, GAS.replace("7_880_000", "7_000_000"))], "test13_reserve_pin"),
    m("M34-reserve-over-ceiling", [(ZWL, GAS, GAS.replace("7_880_000", "16_500_000"))], "test13_reserve_pin"),
]
