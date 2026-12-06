# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25a's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

PAY = "smartcontracts/evm/src/ua/UARegistryPayLib.sol"  # as in 25-0.py

UAPK = "smartcontracts/evm/src/ua/UAPayKem.sol"
PK = "test/ua/PaymentKem.t.sol"
SDKREG = "test/gas/SdkGasRegistry.t.sol"
SDKGAS = "smartcontracts/evm/test/vectors/sdk_gas.json"
LATEST = "        return list.length == 0 ? 0 : uint64(list[list.length - 1]);\n"
HIGHEST = (
    "        uint256 m;\n        for (uint256 i; i < list.length; ++i) {\n            if (list[i] > m) m = list[i];\n"
    "        }\n        return uint64(m);\n"
)
FAM = "        if ((UAKinds.PAYMENT_KEM_FAMILIES >> f) & 1 == 0) revert IUARegistry.PaymentKemFamily(f);\n"

MUTANTS = [
    (
        "pk-version-reusable",
        [(UAPK, "        if (UAStore.layout().payKemHash[ua][f][version] != 0) revert IUARegistry.UAKemVersion(ua, version);\n", "")],
        forge(PK, "test_versions_outOfOrder_sparse_writeOnce", "ua"),
        "test_versions_outOfOrder_sparse_writeOnce",
    ),
    (
        "pk-family-zero-ok",
        [(UAPK, FAM, FAM.replace("if (", "if (f != 0 && "))],
        forge(PK, "test_family0_and_unlisted_refused", "ua"),
        "test_family0_and_unlisted_refused",
    ),
    (
        "pk-family-unlisted-ok",
        [(UAPK, FAM, "        if (f == 0) revert IUARegistry.PaymentKemFamily(f);\n")],
        forge(PK, "test_family0_and_unlisted_refused", "ua"),
        "test_family0_and_unlisted_refused",
    ),
    (
        "pk-sig-not-stored",
        [(UAPK, "SSTORE2.writeChunks(bytes.concat(kemPk, sig))", "SSTORE2.writeChunks(kemPk)")],
        forge(PK, "test_msigSignature_40KB_storedAndReadWhole", "ua"),
        "test_msigSignature_40KB_storedAndReadWhole",
    ),
    (
        "pk-latest-is-highest",
        [(PAY, LATEST, HIGHEST)],
        forge(PK, "test_latest_isLastPublished_notHighest", "ua"),
        "test_latest_isLastPublished_notHighest",
    ),
    (
        "pk-purpose-chat",
        [(PAY, "UAKinds.PURPOSE_PAYMENT_KEM, rd, sig", "UAKinds.PURPOSE_KEM, rd, sig")],
        forge(PK, "test_writeChecks_inOrder", "ua"),
        "test_writeChecks_inOrder",
    ),
    (
        "pk-families-share-versions",
        [
            (UAPK, "UAStore.layout().payKemHash[ua][f][version] != 0", "UAStore.layout().payKemHash[ua][0][version] != 0"),
            (UAPK, "s.payKemHash[ua][f][version] = h;", "s.payKemHash[ua][0][version] = h;"),
        ],
        forge(PK, "test_perFamilyVersions_independent", "ua"),
        "test_perFamilyVersions_independent",
    ),
    (
        "pk-msig-members-unchecked",
        [(PAY, "            if (sig.members.length == 0) revert IUARegistry.UAUnauthorized(ua);\n", "")],
        forge(PK, "test_classicalMsig_refused", "ua"),
        "test_classicalMsig_refused",
    ),
    (
        "gas-row-family1-missing",
        [(SDKGAS, '  "payment-kem-family1_setPaymentKemKey_fresh_mldsa87": 10491389,\n', "")],
        forge(SDKREG, "test_gas_setPaymentKemKey_family1", "gas"),
        "test_gas_setPaymentKemKey_family1",
    ),
]
