# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A3's mutants (plan 2026-12-04-public-wraps: PWR-0003 ... PWR-0007, PWR-0013's contract half; `createPublicWraps`
and `publicWraps`), loaded by runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`L`, `forge`, `FAC`,
`LIB`). The spec's M1-M9, M18, M21-M29, M38, M39, M41, M42 (section 10), each form killed by the test the spec's table
names, on the stub release of test/v2/PublicWraps.t.sol (M4-M9 and M29 there too). UNAUDITED tooling."""

T = "test/v2/PublicWraps.t.sol"


def t(name):
    return forge(T, name, "v2")


TK = "        TokenKind tk = kind == PublicWrapKind.ZETHER ? TokenKind.WRAPPED_ZETHER : TokenKind.WRAPPED_PQZ;\n"
SALT = "            bytes32 salt = keccak256(abi.encode(underlying, d));\n"
EXISTS = (
    "            if (_ix._rec[a].contractClass == CLASS_TOKEN) {\n"
    "                wraps[i] = a;\n"
    "                continue;\n"
    "            }\n"
)
STOPPED = "            if (stopped) continue; // stopped for gas: later records only\n"
RESERVE = "            if (version == 0) (version, reserve) = _publicReserve(tk);\n"
GAS = "            if (gasleft() < reserve) {\n"
GASLOW = "                if (!created) revert PublicWrapGasLow(reserve);\n"
CREATE = "            a = _publicCreate(tk, version, underlying, d, salt, !created);\n"
CREATED = "            if (a != address(0)) (wraps[i], created) = (a, true);\n"
COMPLETE = "        if (!created) revert PublicWrapsComplete();\n"
LOOP = "        bool stopped;\n        for (uint256 i; i < 3; ++i) {\n"
CREATOR = "        return _create(tk, version, r.implementation, r.envVersion, initArgs, salt, _publicCreator());\n"
CONFIG = "        bytes memory initArgs = _publicConfig(tk, version, r.implementation, underlying, d);\n"
EMPTY = "        if (initArgs.length == 0) return address(0);\n"
STATE = (
    "        if (first) {\n"
    "            if (r.deprecated) revert VersionDeprecated(tk, version);\n"
    "            _checkPublicNotice(tk, version);\n"
    "            if (!tokenKindEnabled(tk)) revert KindDisabled(tk);\n"
    "        }\n"
)
NOTICE = "            _checkPublicNotice(tk, version);\n"
VIEW_REC = "            if (_ix._rec[a].contractClass == CLASS_TOKEN) wraps[i] = a;\n"
VIEW_KIND = "                i < 3 ? TokenKind.WRAPPED_ZETHER : TokenKind.WRAPPED_PQZ,\n"
VIEW_D = "                keccak256(abi.encode(underlying, uint8(j * (j + 1))))\n"
GUARD = "        if (left < _PROBE_GAS * 64 / 63 + 5_000) revert ProbeGasLow(left);\n"
RES_READ = "        (bool ok, bytes memory ret) = _releases[tk][version].implementation.staticcall{gas: _PROBE_GAS}(\n"
CFG_CALL = '            impl.staticcall(abi.encodeWithSignature("publicWrapConfig(address,uint8)", underlying, d));\n'
CFG_VIEW = (
    "    function _publicConfig(TokenKind tk, uint64 version, address impl, address underlying, uint8 d)\n"
    "        private\n"
    "        view\n"
)
BUBBLE = (
    "        if (!ok && ret.length != 0) {\n"
    '            assembly ("memory-safe") {\n'
    "                revert(add(ret, 32), mload(ret))\n"
    "            }\n"
    "        }\n"
)
SHAPE = "            if (offset == 32 && len <= ret.length && ret.length == 64 + (len + 31) / 32 * 32) {\n"
FAILED = "        revert PublicWrapConfigFailed(tk, version, d);\n"
CT_USABLE = "        if (block.timestamp < r.usableFrom) revert VersionNotYetUsable(kind, version, r.usableFrom);\n"

MUTANTS = [
    ("M1-creator-msg-sender", [(FAC, CREATOR, CREATOR.replace("_publicCreator()", "bytes32(uint256(uint160(msg.sender)))"))],
     t("test_1_ampleGas_createsThree_bothKinds"), "test_1_ampleGas_createsThree_bothKinds"),
    ("M2-salt-without-d", [(FAC, SALT, SALT.replace("(underlying, d)", "(underlying, uint8(0))"))],
     t("test_1_ampleGas_createsThree_bothKinds"), "test_1_ampleGas_createsThree_bothKinds"),
    ("M2-salt-without-underlying", [(FAC, SALT, SALT.replace("(underlying, d)", "(address(0), d)"))],
     t("test_1_ampleGas_createsThree_bothKinds"), "test_1_ampleGas_createsThree_bothKinds"),
    ("M3-kinds-swapped",
     [(FAC, TK, "        TokenKind tk = kind == PublicWrapKind.ZETHER ? TokenKind.WRAPPED_PQZ : TokenKind.WRAPPED_ZETHER;\n")],
     t("test_1_ampleGas_createsThree_bothKinds"), "test_1_ampleGas_createsThree_bothKinds"),
    ("M4-existing-reverts", [(FAC, EXISTS, "            if (_ix._rec[a].contractClass == CLASS_TOKEN) revert SaltAlreadyUsed(a);\n")],
     t("test_3_partialRelease_thenFullCreatesTheMissing"), "test_3_partialRelease_thenFullCreatesTheMissing"),
    ("M5-state-before-existence",
     [(FAC, LOOP, "        bool stopped;\n        if (_releases[tk][_latest[tk]].deprecated) revert VersionDeprecated(tk, _latest[tk]);\n"
       "        for (uint256 i; i < 3; ++i) {\n")],
     t("test_2_threeExist_complete_whateverTheReleaseState"), "test_2_threeExist_complete_whateverTheReleaseState"),
    ("M5-state-before-hook", [(FAC, CONFIG + EMPTY + STATE, STATE + CONFIG + EMPTY)],
     t("test_2_twoDecimals_complete_afterTwo"), "test_2_twoDecimals_complete_afterTwo"),
    ("M6-empty-config-creates", [(FAC, EMPTY, "")],
     t("test_4_decimalsPlaces_andTheBound"), "test_4_decimalsPlaces_andTheBound"),
    ("M7-no-data-skipped", [(FAC, FAILED, '        return "";\n')],
     t("test_7_hookFailsWithoutData_configFailed"), "test_7_hookFailsWithoutData_configFailed"),
    ("M7-no-data-unsupported", [(FAC, FAILED, "        revert PublicWrapUnsupported(tk, version);\n")],
     t("test_7_hookFailsWithoutData_configFailed"), "test_7_hookFailsWithoutData_configFailed"),
    ("M8-view-predicted", [(FAC, VIEW_REC, "            wraps[i] = a;\n")],
     t("test_5_publicWraps_orderAndRecords"), "test_5_publicWraps_orderAndRecords"),
    ("M9-view-kinds-permuted", [(FAC, VIEW_KIND, VIEW_KIND.replace("WRAPPED_ZETHER : TokenKind.WRAPPED_PQZ", "WRAPPED_PQZ : TokenKind.WRAPPED_ZETHER"))],
     t("test_5_publicWraps_orderAndRecords"), "test_5_publicWraps_orderAndRecords"),
    ("M9-view-d-permuted", [(FAC, VIEW_D, VIEW_D.replace("uint8(j * (j + 1))", "uint8((2 - j) * (3 - j))"))],
     t("test_5_publicWraps_orderAndRecords"), "test_5_publicWraps_orderAndRecords"),
    ("M18-notice-on-createToken", [(FAC, CT_USABLE, "        _checkPublicNotice(kind, version);\n")],
     t("test_8_publicNotice_throughTheEntry"), "test_8_publicNotice_throughTheEntry"),
    ("M18-usableFrom-on-entry",
     [(FAC, NOTICE, "            if (block.timestamp < r.usableFrom) revert VersionNotYetUsable(tk, version, r.usableFrom);\n")],
     t("test_8_publicNotice_throughTheEntry"), "test_8_publicNotice_throughTheEntry"),
    ("M21-gas-check-dropped", [(FAC, GAS, "            if (false && gasleft() < reserve) {\n")],
     forge(T, "test_10f_sweep_kind5Priced", "v2"), "test_10f_sweep_kind5Priced"),
    ("M22-stop-reverts-after-creation", [(FAC, GASLOW, "                revert PublicWrapGasLow(reserve);\n")],
     t("test_10b_gasForOneAndForTwo"), "test_10b_gasForOneAndForTwo"),
    ("M23-nothing-created-returns", [(FAC, GASLOW, "                if (!created) return wraps;\n")],
     t("test_2_missingUnderReserve_gasLowNotComplete"), "test_2_missingUnderReserve_gasLowNotComplete"),
    ("M23-nothing-created-complete", [(FAC, GASLOW, "                if (!created) revert PublicWrapsComplete();\n")],
     t("test_2_missingUnderReserve_gasLowNotComplete"), "test_2_missingUnderReserve_gasLowNotComplete"),
    ("M24-later-record-zero-after-stop", [(FAC, EXISTS + STOPPED, STOPPED + EXISTS)],
     t("test_10e_stopAnswersALaterRecord"), "test_10e_stopAnswersALaterRecord"),
    ("M24-later-d-created-after-stop",
     [(FAC, STOPPED, ""), (FAC, GAS, "            if (!stopped && gasleft() < reserve) {\n")],
     forge(T, "test_10f_sweep_kind5Priced", "v2"), "test_10f_sweep_kind5Priced"),
    ("M25-reserve-constant",
     [(FAC, RESERVE, "            if (version == 0) (version,) = _publicReserve(tk);\n            reserve = 2_600_000;\n")],
     t("test_10g_reserveOfTheLatest"), "test_10g_reserveOfTheLatest"),
    ("M25-reserve-not-latest",
     [(FAC, RES_READ, RES_READ.replace("_releases[tk][version]", "_releases[tk][_firstVersion[tk]]"))],
     t("test_10g_reserveOfTheLatest"), "test_10g_reserveOfTheLatest"),
    ("M26-no-stipend-guard", [(FAC, GUARD, "")],
     t("test_7_reserveReadStarved_probeGasLow"), "test_7_reserveReadStarved_probeGasLow"),
    ("M27-hook-by-call",
     [(FAC, CFG_CALL, CFG_CALL.replace("impl.staticcall(", "impl.call(")),
      (FAC, CFG_VIEW, CFG_VIEW.replace("        view\n", ""))],
     t("test_7_hookWritesState_configFailed"), "test_7_hookWritesState_configFailed"),
    ("M28-revert-data-skipped", [(FAC, BUBBLE, '        if (!ok && ret.length != 0) return "";\n')],
     t("test_7_hookRevertsWithData_bubbled"), "test_7_hookRevertsWithData_bubbled"),
    ("M28-revert-data-other-error",
     [(FAC, BUBBLE, "        if (!ok && ret.length != 0) revert PublicWrapConfigFailed(tk, version, d);\n")],
     t("test_7_hookRevertsWithData_bubbled"), "test_7_hookRevertsWithData_bubbled"),
    ("M29-existence-hoisted",
     [(FAC, LOOP, "        bool stopped;\n        uint256 pre;\n        for (uint256 j; j < 3; ++j) {\n"
       "            address p = _publicAt(tk, keccak256(abi.encode(underlying, uint8(j * (j + 1)))));\n"
       "            if (_ix._rec[p].contractClass == CLASS_TOKEN) pre |= 1 << j;\n"
       "        }\n        for (uint256 i; i < 3; ++i) {\n"),
      (FAC, EXISTS, EXISTS.replace("_ix._rec[a].contractClass == CLASS_TOKEN", "pre & (1 << i) != 0"))],
     t("test_11_reentry_threeRecordsOnce"), "test_11_reentry_threeRecordsOnce"),
    ("M38-offset-unchecked", [(FAC, SHAPE, SHAPE.replace("offset == 32 && ", "offset != 0 && "))],
     t("test_7_hookBadOffset_configFailed"), "test_7_hookBadOffset_configFailed"),
    ("M38-trailing-accepted", [(FAC, SHAPE, SHAPE.replace("ret.length == 64 +", "ret.length >= 64 +"))],
     t("test_7_hookTrailingBytes_configFailed"), "test_7_hookTrailingBytes_configFailed"),
    ("M39-reserve-per-d", [(FAC, RESERVE, "            (version, reserve) = _publicReserve(tk);\n")],
     t("test_10h_gasOfThree_pinned"), "test_10h_gasOfThree_pinned"),
    ("M39-state-per-d", [(FAC, CREATE, CREATE.replace("!created", "true"))],
     t("test_10h_gasOfThree_pinned"), "test_10h_gasOfThree_pinned"),
    ("M41-three-present-returns", [(FAC, COMPLETE, "")],
     t("test_2_threeExist_complete_whateverTheReleaseState"), "test_2_threeExist_complete_whateverTheReleaseState"),
    ("M41-impossible-only-returns", [(FAC, COMPLETE, "")],
     t("test_2_allImpossible_completeOnFirstCall"), "test_2_allImpossible_completeOnFirstCall"),
    ("M42-complete-although-created", [(FAC, COMPLETE, "        revert PublicWrapsComplete();\n")],
     t("test_1_ampleGas_createsThree_bothKinds"), "test_1_ampleGas_createsThree_bothKinds"),
    ("M42-complete-although-creatable", [(FAC, CREATED, "            if (a != address(0)) wraps[i] = a;\n")],
     t("test_3_partialRelease_thenFullCreatesTheMissing"), "test_3_partialRelease_thenFullCreatesTheMissing"),
]
