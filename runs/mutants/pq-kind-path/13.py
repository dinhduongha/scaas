# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (ZETHER_NO_EIP2537): the plan's mutants, killed by test_kp17_zether_no_eip2537_named.
_DB = "smartcontracts/evm/script/DeployBase.sol"
_C13 = (
    "cd smartcontracts/evm && FOUNDRY_TEST=test/ua FOUNDRY_OUT=out/mutants-pkp ../../scripts/capped forge test "
    "--match-path test/ua/UADeploy.t.sol --match-test test_kp17_zether_no_eip2537_named"
)
_REQ = "            require( // pq-kind-path KP-17: by name, before any creation of the run\n                bls,\n"
TASKS["13"] = [
    ("probe-ignored", [(_DB, _REQ, _REQ.replace("                bls,\n", "                true,\n"))], _C13, "[FAIL"),
    (
        "zether-kind-whatever-probe",
        [
            (
                _DB,
                "        if (bls && !isHedera) {\n            // never on Hedera: no Zether token can exist there",
                "        if (!isHedera) {\n            // never on Hedera: no Zether token can exist there",
            )
        ],
        _C13,
        "[FAIL",
    ),
    (
        "refusal-after-factory",
        [
            (
                _DB,
                _REQ,
                _REQ.replace(
                    "                bls,\n",
                    "                bls || address(new OpenFactory{salt: salt}(MetaTxLib.pad(registrar))) == address(0),\n",
                ),
            )
        ],
        _C13,
        "[FAIL",
    ),
]
