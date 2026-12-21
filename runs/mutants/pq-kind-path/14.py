# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 14 (the other readers of the rule and of the deploy JSON): the plan's mutants. e2e.py --self-test reads forge's
# out directory (a default build first); the onchain readers' cases are test_mldsa_on.py's.
_E2E = f"{S}/pqz/e2e.py"
_ALT = f"{S}/onchain/mldsaalt.py"
_ON = f"{S}/onchain/mldsa_on.py"
_VF = f"{S}/onchain/verifiers.py"
_SELF = "cd smartcontracts/evm && python3 -I script/pqz/e2e.py --self-test"
_ONT = "cd smartcontracts/evm && python3 -I script/onchain/test_mldsa_on.py"
TASKS["14"] = [
    (
        "ml-path-flag-restored",
        [(_E2E, "    if dec is not None:\n        e = dec[", "    if dec is not None and flag_on:\n        e = dec[")],
        _SELF,
        "FAIL  declared_paths_decide",
    ),
    (
        "mldsaalt-missing-read-on",
        [(_ALT, "        v = dep.get(field)\n", '        v = dep.get(field, "on")\n')],
        _ONT,
        "FAIL  mldsaalt_refuses_fields",
    ),
    (
        "mldsa-on-missing-read-on",
        [(_ON, "        mode = d.get(field)\n", '        mode = d.get(field, "on")\n')],
        _ONT,
        "FAIL  set_entries: every row",
    ),
    (
        "mldsaalt-refusal-removed",
        [
            (
                _ALT,
                '        if v == "profile":\n            raise SystemExit(',
                '        if v == "profile":\n            continue\n            raise SystemExit(',
            )
        ],
        _ONT,
        "FAIL  mldsaalt_refuses_fields",
    ),
    (
        "verifiers-not-installed-bad",
        [(_VF, '            if dep.get(f"{name}_path") == "not installed":', "            if False:")],
        "cd smartcontracts/evm && python3 -I script/onchain/verifiers.py --self-check",
        "BAD self-check not installed",
    ),
]
