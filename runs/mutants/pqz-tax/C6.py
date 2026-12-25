# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C6: the tax account: who maps, which account is valid, when the default may be 0."""

_CFG = "test/as/confidential/PqzTaxConfig.t.sol"
_TAX = f"{EVM}/src/regulated/ConfTaxLib.sol"
_BASE = f"{EVM}/src/regulated/RegulatedBase.sol"
_K12 = f"{EVM}/src/regulated/NormalPqzRegulatedTokenCore.sol"


def _t(name, edits, test):
    return (name, edits, forge(_CFG, test), test)


TASKS["C6"] = [
    _t(
        "bit-23-maps",
        [
            (_TAX, "GovernanceUse.use(GovernanceBits.TAX_ACCOUNT, subject, 0);", "GovernanceUse.use(GovernanceBits.TAX, subject, 0);"),
            (
                _BASE,
                "_holderOnChain(GovernanceBits.TAX_ACCOUNT, chainUid_)",
                "_holderOnChain(GovernanceBits.TAX, chainUid_)",
            ),
        ],
        "test_taxAccount_bit34Only",
    ),
    _t(
        "an-eoa-holds-bit-34",
        [
            # the grant refused at level 2 (CTR-GOV-0038; the mask it replaced before)
            (f"{EVM}/src/governance/GovernanceLib.sol", "uint8 level = levelOf(s);", "uint8 level = 0;")
        ],
        "test_taxAccount_bit34Only",
    ),
    _t("the-auditor-accepted", [(_K12, " && a != PqzCore.$().auditorUA", "")], "test_taxAccount_invalid"),
    _t(
        "the-seller-as-its-own-account",
        [(_TAX, "if (account == seller) revert IConfidentialTax.TaxAccountInvalid(account);", "")],
        "test_taxAccount_invalid",
    ),
    _t(
        "default-zero-while-a-class-exists",
        [(_TAX, "else if (r.usedTaxClasses != 0) revert IConfidentialTax.TaxAccountInvalid(0);", "")],
        "test_defaultAccount_zeroWhileClassExists_refused",
    ),
    # the controller's ruling of 2026-12-23: a retired class still exists
    _t(
        "default-zero-once-every-class-is-retired",
        [(_TAX, "else if (r.usedTaxClasses != 0)", "else if (liveCount() != 0)")],
        "test_defaultAccount_zeroWithRetiredClassOnly_refused",
    ),
]
