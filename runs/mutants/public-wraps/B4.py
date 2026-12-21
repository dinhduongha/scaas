# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B4's mutants (plan 2026-12-04-public-wraps: the kind 5 hook, PWR-0008 ... PWR-0011, PWR-0013, PWR-0019), loaded
by runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`). M10-M14, M16, M30 in their kind 5 forms
(the config's PQZ column and the shared rules read through the kind 5 hook), M31 (the `0x0142` forms: dropped, every
creator, the set not compared), M34 (kind 5: under the margin, over the ceiling, the last arm, a set's literal answering
another set's), M43 (at n2048-kmax1024, the one set where the row is reachable: its command runs that set's lane), each
killed by its row of test/pqz/pool/PublicWrapsKind5.t.sol. UNAUDITED tooling."""

PWC = "smartcontracts/evm/src/factory/PublicWrapConfig.sol"
PWL = "smartcontracts/evm/src/pqz/PqzWrappedLib.sol"
PSL = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
T = "test/pqz/pool/PublicWrapsKind5.t.sol"

LEG = "        c.legs[0] = IFactoryToken.Leg(u, 1, 10 ** (big - d));\n"
FEAT = "        (c.features, c.lockedFeatures) = (FEATURES, FEATURES);\n"
CAP = "        c.conf.maxShielded = pqz ? uint256(1) << 62 : uint256(1) << 54;\n"
SYM = '        c.symbol = string.concat(pqz ? "pq" : "zt", s, ".", ds);\n'
CONF = "        if ((kind >= 2 && kind <= 5) || (kind >= 10 && kind <= 13)) revert UnderlyingConfidential(u);\n"
EXP = "    uint256 internal constant MAX_EXP = 28;\n"
POOL = "        if (TokenStore.$().creator == msg.sender && !PqzPoolStore.layout().on) revert IPqzToken.PublicWrapNeedsPool();\n"
KEY = "        if (pub && !_keyKindOfSet(registry)) revert IPqzToken.PublicWrapNeedsKeyKind(UAKinds.PQZ_MLWE);\n"
SET = "        return ok && r.length == 32 && bytes32(r) == PqzSet.PQZL_ID;\n"
PQZL = "        if (pub && s.psid != PqzSet.PQZL_ID) revert IPqzToken.PublicWrapNeedsPqzl();\n"
LAST = "        return type(uint256).max;\n"
ARM = '        if (h == keccak256("n2560-kmax16384")) return GAS_N2560;\n'


def gas(name, literal):
    return f"    uint256 internal constant {name} = {literal};\n"


def m(name, edits, test):
    return (name, edits, forge(T, test, "pqz"), test)


def m2048(name, edits, test):
    """M43: the n2048-kmax1024 lane (the work tree's edit synced into it)."""
    cmd = (
        "FOUNDRY_TEST=test/pqz FOUNDRY_OUT=out/t-pqz FOUNDRY_CACHE_PATH=cache/t-pqz "
        f"smartcontracts/evm/script/pqz/at-set.sh n2048-kmax1024 test --match-path {T} --match-test {test}"
    )
    return (name, edits, cmd, test)


MUTANTS = [
    m("M10-exponent-plus-one", [(PWC, LEG, LEG.replace("(big - d)", "(big - d + 1)"))], "test13_config_fieldsArePwr0009"),
    m("M10-pqz-cap-zether", [(PWC, CAP, CAP.replace("<< 62", "<< 54"))], "test13_config_fieldsArePwr0009"),
    m("M11-locked-zero", [(PWC, FEAT, FEAT.replace("(FEATURES, FEATURES)", "(FEATURES, 0)"))], "test13_config_fieldsArePwr0009"),
    m("M12-admin-set", [(PWC, FEAT, FEAT + "        c.admin = bytes32(uint256(1));\n")], "test13_config_fieldsArePwr0009"),
    m("M13-pqz-symbol-prefix", [(PWC, SYM, SYM.replace('"pq"', '"zt"'))], "test13_config_fieldsArePwr0009"),
    m("M14-needs-pool-dropped", [(PWL, POOL, "")], "test19_op15Zero_PublicWrapNeedsPool"),
    m(
        "M14-needs-pool-every-creator",
        [(PWL, POOL, POOL.replace("TokenStore.$().creator == msg.sender && ", ""))],
        "test19_op15Zero_PublicWrapNeedsPool",
    ),
    m(
        "M16-kind5-dropped",
        [(PWC, CONF, CONF.replace("(kind >= 2 && kind <= 5)", "(kind >= 2 && kind <= 4)"))],
        "test17_underlyingConfidential",
    ),
    m("M30-bound-27", [(PWC, EXP, EXP.replace("28", "27"))], "test4_D34_then_D35"),
    m("M30-bound-29", [(PWC, EXP, EXP.replace("28", "29"))], "test4_D34_then_D35"),
    m("M31-kind5-key-kind-dropped", [(PSL, KEY, KEY.replace("pub && ", "false && "))], "test19_noKeyKind_PublicWrapNeedsKeyKind"),
    m(
        "M31-kind5-key-kind-every-creator",
        [(PSL, KEY, KEY.replace("pub && ", ""))],
        "test19_noKeyKind_PublicWrapNeedsKeyKind",
    ),
    m(
        "M31-kind5-set-not-compared",
        [(PSL, SET, "        return ok;\n")],
        "test19_keyVerifierOfAnotherSet_PublicWrapNeedsKeyKind",
    ),
    m("M34-reserve-under-margin", [(PWL, gas("GAS_N2304", "12_292_000"), gas("GAS_N2304", "9_833_000"))], "test13_reserve_pin"),
    m("M34-reserve-over-ceiling", [(PWL, gas("GAS_N2304", "12_292_000"), gas("GAS_N2304", "16_500_000"))], "test13_reserve_pin"),
    m("M34-last-arm-literal", [(PWL, LAST, "        return GAS_N2816;\n")], "test13_reserveSelection_perSetAndLastArm"),
    m(
        "M34-set-answers-another",
        [(PWL, ARM, ARM.replace("GAS_N2560", "GAS_N2304"))],
        "test13_reserveSelection_perSetAndLastArm",
    ),
    m2048("M43-pqzl-dropped", [(PSL, PQZL, PQZL.replace("pub && ", "false && "))], "test19_pqzhVerifier_perSet"),
    m2048(
        "M43-pqzl-every-creator",
        [(PSL, PQZL, PQZL.replace("pub && ", ""))],
        "test19_pqzhVerifier_perSet",
    ),
]
