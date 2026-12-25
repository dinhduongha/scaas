# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""ABS-0006: the key version in `AuditorListConsent` (review row A-1/C-3/S-1 of pqz-tax-contract, 2026-12-25), on PQZ, on Zether,
in the prover and in clientkeys."""

_LST = "test/pqz/PqzAuditorList.t.sol"
_AUD = f"{EVM}/src/pqz/PqzAuditorLib.sol"
_NEW = "bytes32 auditor,uint64 keyVersion,bytes32 chainUid"
_OLD = "bytes32 auditor,bytes32 chainUid"
_CHK = "(uint64 v, bytes32 h) = _keyChecks(s, auditor);"

TASKS["ACV"] = [
    (
        "consent-with-a-fixed-version",
        [(_AUD, "_domain(chainUid_), auditor, v, chainUid_)", "_domain(chainUid_), auditor, 0, chainUid_)")],
        forge(_LST, "test_enable_keyChanged_needsConsent"),
        "test_enable_keyChanged_needsConsent",
    ),
    (
        "entry-with-a-fixed-version",
        [(_AUD, "AuditorEnrolled(auditor, _enable(l, v))", "AuditorEnrolled(auditor, _enable(l, 0))")],
        forge(_LST, "test_enable_keyChanged_needsConsent"),
        "test_enable_keyChanged_needsConsent",
    ),
    (
        "typehash-of-the-old-struct",
        [
            (
                f"{EVM}/src/confidential/AuditorRules.sol",
                f'keccak256("AuditorListConsent(address token,{_NEW})")',
                f'keccak256("AuditorListConsent(address token,{_OLD})")',
            )
        ],
        forge("test/governance/GovRouterTypehash.t.sol", "test_auditorListTypehashesArePinned"),
        "test_auditorListTypehashesArePinned",
    ),
    (
        "zether-consent-of-version-1",
        [
            (
                f"{EVM}/src/zether/ZetherAuditorLib.sol",
                "listConsentDigest(_domain(chainUid_), a, 0, chainUid_)",
                "listConsentDigest(_domain(chainUid_), a, 1, chainUid_)",
            )
        ],
        forge("test/zether/ZetherAuditorList.t.sol", "test_enrol_refusals"),
        "test_enrol_refusals",
    ),
    (
        "prover-signs-version-1",
        [("clients/zether-prover/src/api.rs", 'm["keyVersion"] = json!(0);', 'm["keyVersion"] = json!(1);')],
        "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features hazmat"
        " --test auditor_named the_list_consent_has_its_own_proof_of_possession",
        "the_list_consent_has_its_own_proof_of_possession",
    ),
    (
        "clientkeys-old-struct",
        [(f"{CK}/src/evm.js", f'raw: "address token,{_NEW}"', f'raw: "address token,{_OLD}"')],
        ck("typed-ops.test.js", "."),
        "AuditorListConsent",
    ),
    # the pre-merge review's P3 rows (A-1, C-1, K-1; ACV-1)
    (
        "enrol-with-the-registry-keys-version",
        [(_AUD, _CHK, f"{_CHK}\n        (v,,,) = IUARegistry(ChainEnvCode.registry()).pqzKeyOf(auditor);")],
        forge(_LST, "test_offchainToken_scopedKeyRotated_needsConsent"),
        "test_offchainToken_scopedKeyRotated_needsConsent",
    ),
    (
        "enable-with-the-registry-keys-version",
        [
            (
                _AUD,
                "(uint64 v,,) = PqzCore._keyOf(ChainEnvCode.registry(), auditorUA);\n        if (v != l.keyVersion)",
                "(uint64 v,,,) = IUARegistry(ChainEnvCode.registry()).pqzKeyOf(auditorUA);\n        if (v != l.keyVersion)",
            )
        ],
        forge(_LST, "test_offchainToken_scopedKeyRotated_needsConsent"),
        "test_offchainToken_scopedKeyRotated_needsConsent",
    ),
    (
        "enrol-with-the-latest-version",
        [(_AUD, _CHK, f"{_CHK}\n        v = IUARegistry(ChainEnvCode.registry()).pqzKeyLatest(auditor);")],
        forge(_LST, "test_enable_keyChanged_needsConsent"),
        "test_enable_keyChanged_needsConsent",
    ),
    (
        "node-old-struct",
        [("scaas-node/src/typed.rs", f'ZP, "address token,{_NEW}"', f'ZP, "address token,{_OLD}"')],
        "cd scaas-node && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --locked --lib typed_ops_kat_every_entry",
        "typed_ops_kat_every_entry",
    ),
    (
        "ua-rs-old-struct",
        [("clients/ua-rs/src/wallet/eip712.rs", f'"address token,{_NEW}"', f'"address token,{_OLD}"')],
        ua("--offline --features vectors --test wallet_typed typed_ops_json"),
        "typed_ops_json",
    ),
]
