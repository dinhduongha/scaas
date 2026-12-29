# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A4's mutants (plan 2026-12-04-public-wraps: the address vector and the relay rows), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`, `FAC`). M41's positive control on the built
`RelayFeeRouter` (plan A4 step 1: with the entry returning instead of `PublicWrapsComplete`, a new signature after
completion pays one fee), the gas-low form (a call that creates nothing returning, so a relay under the reserve pays),
and the vector's answer columns against the factory (a salt without `d`). UNAUDITED tooling."""

RELAY = "test/metatx/PublicWrapsRelay.t.sol"
KAT = "test/v2/PublicWrapsKat.t.sol"
COMPLETE = "        if (!created) revert PublicWrapsComplete();\n"
GASLOW = "                if (!created) revert PublicWrapGasLow(reserve);\n"
SALT = "            bytes32 salt = keccak256(abi.encode(underlying, d));\n"

MUTANTS = [
    ("M41-relay-new-signature-pays", [(FAC, COMPLETE, "")],
     forge(RELAY, "test_relay_newSignatureAfterCompletion_completeNoFee", "metatx"),
     "test_relay_newSignatureAfterCompletion_completeNoFee"),
    ("M23-relay-under-reserve-pays", [(FAC, GASLOW, "                if (!created) return wraps;\n")],
     forge(RELAY, "test_relay_underTheReserve_gasLowNoFee", "metatx"), "test_relay_underTheReserve_gasLowNoFee"),
    ("M2-kat-salt-without-d", [(FAC, SALT, SALT.replace("(underlying, d)", "(underlying, uint8(0))"))],
     forge(KAT, "test_publicWrapsKat", "v2"), "test_publicWrapsKat"),
]
