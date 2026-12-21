# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (DeployBase under pqPaths): the plan's mutants, each killed by its forge case (one forge build per mutant, the
# test directory test/ua only, its own out directory).
_DB = "smartcontracts/evm/script/DeployBase.sol"
_ST = "smartcontracts/evm/test/helpers/FndsaTestPrecompile.sol"


def _f(path, test):
    return (
        "cd smartcontracts/evm && FOUNDRY_TEST=test/ua FOUNDRY_OUT=out/mutants-pkp ../../scripts/capped forge test "
        f"--ffi --match-path {path} --match-test {test}"
    )


_U = "test/ua/UADeploy.t.sol"
_K = "[FAIL"


def _d(name, old, new, test, path=_U):
    return (name, [(_DB, old, new)], _f(path, test), _K)


def _no(name, call):
    """One forge refusal of KP-2 removed: its `_pqPathsNo` call made a no-op."""
    return _d(name, call, "{}" if call.startswith("{") else "", "test_kp2_profile_refusals_in_forge")


TASKS["12"] = [
    _d(
        "flag-read-restored",
        "        (address c, uint256 activation, bool listed) = declared\n",
        "        (address c, uint256 activation, bool listed) = declared && mldsaPrecompile\n",
        "test_kp_declared_one_wrapper",
    ),
    (
        "standin-length-check-bypassed",
        [(_ST, "        r = new bytes(LEN);", "        r = new bytes(32);")],
        _f("test/ua/MlDsa.t.sol", "test_kp10_probe_at_declared_address"),
        _K,
    ),
    _d(
        "software-after-missing-wrapper",
        "        if (listed && block.timestamp >= activation) {",
        "        if (listed && block.timestamp >= activation && _pqWrapper(j, c, _pqPrecompileCap(j)).code.length != 0) {",
        "test_kp4_declared_wrapper_missing",
    ),
    _d(
        "own-address-for-declared",
        "            ? (at[j], 0, pre[j])",
        "            ? (_pqOwn(j), 0, pre[j])",
        "test_kp_declared_one_wrapper",
    ),
    _d(
        "code-requirement-removed",
        "        return a.code.length != 0;",
        "        return false;",
        "test_kp21_declared_address_with_code_refused",
    ),
    _d(
        "kp7-refusal-removed",
        "            bytes(set).length == 0,",
        "            true,",
        "test_kp7_flag_with_paths_refused",
    ),
    _d(
        "not-installed-not-written",
        '                vm.serializeString("deploy", string.concat(_pqName(j), "_path"), "not installed");\n',
        "",
        "test_kp_json_on_profile",
    ),
    _d("path-source-fixed-flags", 'declared ? "profile" : "flags");', '"flags");', "test_kp_json_on_profile"),
    _no("kp2-not-object", '            _pqPathsNo(row, "pqPaths is not an object");'),
    _no("kp2-beside-own", '            _pqPathsNo(row, "pqPaths beside keepsOwnPrecompiles or ownPrecompiles");'),
    _no(
        "kp2-unknown-key",
        '                _pqPathsNo(row, string.concat(keys[i], " is no kind (mldsa44, mldsa65, mldsa87, fndsa512, fndsa1024)"));',
    ),
    _no("kp2-kind-missing", '_pqPathsNo(row, string.concat(n, " missing (a row declares all five kinds)"));'),
    _d(
        "kp2-kind-not-object",
        '        catch {\n            _pqPathsNo(row, string.concat(n, " is not an object"));\n        }\n        string memory path',
        "        catch {}\n        string memory path",
        "test_kp2_profile_refusals_in_forge",
    ),
    _no(
        "kp2-wrong-path",
        '            _pqPathsNo(row, string.concat(n, ".path ", path, " is not precompile or ", soft));',
    ),
    _no(
        "kp2-software-address",
        '                _pqPathsNo(row, string.concat(n, ": the software path ", soft, " with an address"));',
    ),
    _no(
        "kp2-no-address",
        '            _pqPathsNo(row, string.concat(n, ": precompile without a 20-byte non-zero address"));',
    ),
    _no("kp2-no-source", '            _pqPathsNo(row, string.concat(n, ": precompile without its source"));'),
    _no(
        "kp2-shared-address",
        '                    _pqPathsNo(\n                        row, string.concat(_pqName(i), " and ", _pqName(j), " at one address ", vm.toString(at[j]))\n                    );',
    ),
]
