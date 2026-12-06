# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25-0's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

ROOM = "test/ua/UARegistryRoom.t.sol"
FACE = "smartcontracts/evm/src/ua/UARegistry.sol"
PAY = "smartcontracts/evm/src/ua/UARegistryPayLib.sol"
# Task 25-0 (the room): aux-decode-drops-field waits for 25c, where the field and AuxLib's decode of it arrive; at 25-0 the
# decode the byte identity guards is the moved bodies' (paylib-body-drops-field)
MUTANTS = [
    (
        "paylib-body-drops-field",
        [(PAY, "            m.z = bytes32(UAStore.word(d, o + (t + 1) * size));\n", "")],
        forge(ROOM, "test_registrationOf_bytesEqualPreSplit", "ua"),
        "test_registrationOf_bytesEqualPreSplit",
    ),
    (
        "paylib-forwarder-wrong-lib",
        [(FACE, "_libView(address(UARegistryPayLib), UARegistryPayLib.keyOf.selector, 0);", "_libView(address(UARegistryAuxLib), UARegistryPayLib.keyOf.selector, 0);")],
        forge(ROOM, "test_everySelector_unchanged", "ua"),
        "test_everySelector_unchanged",
    ),
    (
        "paylib-code-unchecked",
        [(FACE, " || address(UARegistryPayLib).code.length == 0", "")],
        forge(ROOM, "test_payLib_missingCode_refused", "ua"),
        "test_payLib_missingCode_refused",
    ),
]
