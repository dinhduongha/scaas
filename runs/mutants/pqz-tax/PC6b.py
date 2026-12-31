# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks PC1 to PC6, the parts built last: the verdict check of the taxed entry, a class id's retirement for good, the setters
open after feature 23 was disabled, the obligation paid once, step A's public fee beside a hidden one in the scripted rows."""

_LIB = f"{EVM}/src/pqz/pool/PqzPoolTaxLib.sol"
_LAYER = f"{EVM}/src/pqz/PqzTaxLayer.sol"
_CONF = f"{EVM}/src/regulated/ConfTaxLib.sol"
_T = "test/pqz/pool/PqzPoolTax.t.sol"

TASKS["PC6b"] = [
    (
        "taxed-entry-skips-the-verdict",
        [(_LAYER, "        _keepStepAProof(b.nullifier, _poolVerify(PqzPoolTaxLib.OP, st, proof, pqzVerdict));\n", "")],
        forge(_T, "test_between_verifierRevoked_bothFormsHeld"),
        "test_between_verifierRevoked_bothFormsHeld",
    ),
    (
        "a-retired-class-id-set-again",
        [
            (
                _CONF,
                "= r.taxClasses[id];\n        if (_retired(c)) revert IConfidentialTax.ConfTaxClassRetired(id);\n",
                "= r.taxClasses[id];\n",
            )
        ],
        forge(_T, "test_between_allClassIdsUsed_taxedClosed"),
        "test_between_allClassIdsUsed_taxedClosed",
    ),
    (
        "the-remap-under-feature-23",
        [
            (
                _CONF,
                "        GovernanceUse.use(GovernanceBits.TAX_ACCOUNT, subject, 0);\n        if (account != 0) {",
                "        GovernanceUse.use(GovernanceBits.TAX, subject, 0);\n        if (account != 0) {",
            )
        ],
        forge(_T, "test_between_featureDisabled_otherSettersOpen"),
        "test_between_featureDisabled_otherSettersOpen",
    ),
    (
        "an-obligation-paid-twice",
        [(_LIB, "        r.consumed = true;\n", "")],
        forge("test/pqz/pool/invariant/PqzPoolTaxInvariants.t.sol", "test_taxedFormsReached"),
        "test_taxedFormsReached",
    ),
    (
        "scripted-step-a-keeps-feeB",
        [("pqz-core/ffi/src/bin/pqz-pool-vectors.rs", "                    b.fee += std::mem::take(fee_b);\n", "")],
        f"cd {PC}/ffi && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --release --offline --locked -j 2"
        " --features prove,test-hooks,pqzh --test pool_entries entries_taxed_step_b_completes_step_a",
        "the committed rows",
    ),
]
