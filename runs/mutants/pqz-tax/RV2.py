# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the pre-merge review of pqz-tax-contract (2026-12-25): the consent's key version (A-1), the key word bound by the
confirmation alone (A-3), the record by the creation's bit (A-4), the taxed digest's version word (C-4), the level's view on a
face (G-1), the reader's proof offset (M-3)."""

_LST = "test/pqz/PqzAuditorList.t.sol"
_AUD = f"{EVM}/src/pqz/PqzAuditorLib.sol"
_CORE = f"{EVM}/src/pqz/PqzCore.sol"


def _m(name, file, old, new, path, test):
    return (name, [(file, old, new)], forge(path, test), test)


TASKS["RV2"] = [
    _m(
        "consent-with-a-fixed-version",
        _AUD,
        "_domain(chainUid_), auditor, v, chainUid_)",
        "_domain(chainUid_), auditor, 0, chainUid_)",
        _LST,
        "test_enable_keyChanged_needsConsent",
    ),
    _m(
        "key-word-bound-by-the-proposal",
        _AUD,
        "        if (!live) {\n            uint64 delay",
        "        s.auditorKeyOwner[h] = newAuditor;\n        if (!live) {\n            uint64 delay",
        _LST,
        "test_keyOwner_sharedLine_atTheConfirmation",
    ),
    (
        "record-by-the-live-feature-bit",
        [
            (
                _CORE,
                'import {PqzAuditorLib} from "./PqzAuditorLib.sol";\n',
                'import {PqzAuditorLib} from "./PqzAuditorLib.sol";\nimport {GovernanceLib} from "../governance/GovernanceLib.sol";\n',
            ),
            (
                _CORE,
                "        bool list = s.auditorList;\n        if (list || epoch",
                "        bool list = GovernanceLib.$().features >> 32 & 1 != 0;\n        if (list || epoch",
            ),
        ],
        forge(_LST, "test_featureDisabled_listStays"),
        "test_featureDisabled_listStays",
    ),
    _m(
        "tax-digest-without-the-version",
        f"{EVM}/src/pqz/PqzTaxLib.sol",
        "taxClass, ph, o.named, o.domainSeparator);",
        "taxClass, ph, [o.named[0], bytes32(0), o.named[2]], o.domainSeparator);",
        "test/as/confidential/PqzTax.t.sol",
        "test_auth_namedVersionAndFlag",
    ),
    _m(
        "level-view-forwarded-elsewhere",
        f"{EVM}/src/regulated/NormalPqzRegulatedToken.sol",
        "(uint8 level, uint8 pendingLevel, uint64 eta) {\n        _forwardView(address(RoleHolderLevelLib));",
        "(uint8 level, uint8 pendingLevel, uint64 eta) {\n        _forwardView(address(GovernanceLib));",
        "test/governance/GovProofBit.t.sol",
        "test_bit24_validKinds_12",
    ),
    (
        "proof-offset-of-the-old-call",
        [("clients/ua-rs/src/bin/pqz-read.rs", "            32 * 12,\n", "            32 * 9,\n")],
        ua("--test pqz_read balance_proven_against_anvil -- --include-ignored"),
        "FAILED",
    ),
]
