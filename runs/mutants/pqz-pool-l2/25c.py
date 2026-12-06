# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25c's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

ROOM = "test/ua/UARegistryRoom.t.sol"  # as in 25-0.py

# Task 25c: the payment KEM entries at registration (ZAP-54); aux-decode-drops-field's killer is
# test_registrationOf_oldFieldsEqualPreSplit from this commit on (the plan's 25-0 note)
REG = "smartcontracts/evm/src/ua/UARegistryRegLib.sol"
AUX = "smartcontracts/evm/src/ua/UARegistryAuxLib.sol"
PKR = "test/ua/PaymentKemRegister.t.sol"
MUTANTS = [
    (
        "rk-entries-inside-pop",
        [
            (
                REG,
                "UAKinds.registrationHash(record, attrs.pqzPopHash));",
                "UAKinds.registrationHash(record, attrs.paymentKems.length == 0 ? attrs.pqzPopHash : bytes32(uint256(1))));",
            )
        ],
        forge(PKR, "test_entriesOutsidePop", "ua"),
        "test_entriesOutsidePop",
    ),
    (
        "rk-registrationof-returns-entries",
        [
            (
                AUX,
                "        if (kind == 0) return (kind, keyData, attrs, pop, pqzPop);\n",
                "        attrs.paymentKems = new bytes32[](1);\n        if (kind == 0) return (kind, keyData, attrs, pop, pqzPop);\n",
            )
        ],
        forge(PKR, "test_registrationOf_returnsEntriesEmpty", "ua"),
        "test_registrationOf_returnsEntriesEmpty",
    ),
    (
        "rk-two-per-family",
        [(REG, "            if ((seen >> f) & 1 != 0) revert IUARegistry.PaymentKemFamily(f);\n", "")],
        forge(PKR, "test_badEntry_revertsWholeRegistration", "ua"),
        "test_badEntry_revertsWholeRegistration",
    ),
    (
        "rk-refusal-does-not-revert-registration",
        [(REG, "        if (!abi.decode(ok, (bool))) revert IUARegistry.UAUnauthorized(ua);", "        if (!abi.decode(ok, (bool))) return;")],
        forge(PKR, "test_badEntry_revertsWholeRegistration", "ua"),
        "test_badEntry_revertsWholeRegistration",
    ),
    (
        "aux-decode-drops-field",
        [
            (
                AUX,
                "(attrs.pqzKey, attrs.pqzPopHash) = (SSTORE2.read(k.ptr), UAStore.layout().pqzPopHash[ua][0]);",
                "attrs.pqzPopHash = UAStore.layout().pqzPopHash[ua][0];",
            )
        ],
        forge(ROOM, "test_registrationOf_oldFieldsEqualPreSplit", "ua"),
        "test_registrationOf_oldFieldsEqualPreSplit",
    ),
]
