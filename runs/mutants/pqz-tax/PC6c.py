# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pre-merge review of Tasks PC1 to PC6: the tax credit's key version, the auditor's version in the blob's tail, the epoch
in the fee blob's record, the fee blob of an opening token's disclosure, two equal-typed terms swapped, a pool's id as the
hidden fee payee."""

_LIB = f"{EVM}/src/pqz/pool/PqzPoolTaxLib.sol"
_CORE = f"{EVM}/src/pqz/PqzCore.sol"
_T = "test/pqz/pool/PqzPoolTax.t.sol"
_ROT = (forge(_T, "test_between_keyRotated"), "test_between_keyRotated")

TASKS["PC6c"] = [
    (
        "tax-credit-at-the-payees-version",
        [(_LIB, "_credit(b.taxAccount, b.taxKeyVersion,", "_credit(b.taxAccount, b.payeeKeyVersion,")],
        *_ROT,
    ),
    (
        "the-auditors-version-left-0",
        [(_LIB, "        if (f.aud) (, va) = PqzCore._keyPtrV(ChainEnvCode.registry(), _auditor(b));\n", "")],
        *_ROT,
    ),
    (
        "rates-swapped-in-the-stored-terms",
        [
            (
                _LIB,
                "abi.encodePacked(b.taxRateLo, b.taxFloor, b.taxRateHi,",
                "abi.encodePacked(b.taxRateHi, b.taxFloor, b.taxRateLo,",
            )
        ],
        *_ROT,
    ),
    (
        "no-epoch-in-the-fee-blobs-record",
        [
            (
                _LIB,
                "(r.other, r.part) = (main, 2 | aud | PqzCore.PART_POOL);",
                "(r.other, r.part, r.auditorEpoch) = (main, 2 | aud | PqzCore.PART_POOL, 0);",
            )
        ],
        forge(_T, "test_between_auditorReplaced_feeBlob"),
        "test_between_auditorReplaced_feeBlob",
    ),
    (
        "a-pool-fee-leg-looked-for-in-the-main-blob",
        [(_CORE, "j == 2 && t.part & PART_FEE_SHARED == 0;", "j == 2 && t.part & PART_POOL == 0;")],
        forge(_T, "test_everyForm_opening"),
        "test_everyForm_opening",
    ),
    (
        "ua-pool-as-the-fee-payee",
        [
            (
                _LIB,
                "        if (b.feePayee == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();\n",
                "",
            )
        ],
        forge(_T, "test_parties_refused"),
        "test_parties_refused",
    ),
]
