# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Python twin of `PqUA.probeGas` (fndsa-precompile spec FP-6, §0 item 7 (c): the cap in the address): the gas each
probe call of a precompile-backed `FndsaVerifier` / `MldsaVerifier` gets is the kind's registry cap less the wrapper's
own overhead, a constant per kind. Read by the Python callers of the two constructors (`script/pq_verifiers.py`,
`script/pqz/e2e.py`, `pqz-core/nethermind/chain/e2e.py`); the values equal `PqUA.OVERHEAD_*` (the sender's address test
compares the two). UNAUDITED tooling."""

# kind -> PqUA.OVERHEAD_<kind>
OVERHEAD = {
    0x0130: 11_000,  # mldsa44
    0x0131: 12_000,  # mldsa65
    0x0134: 13_000,  # mldsa87
    0x0132: 45_000,  # fndsa512
    0x0135: 88_000,  # fndsa1024
}


def probe_gas(kind, cap):
    """`PqUA.probeGas(kind, cap)`: a kind without a precompile path is refused (KeyError), as the Solidity reverts."""
    if cap < OVERHEAD[kind]:
        raise ValueError(f"probe_gas: cap {cap:,} below the overhead of kind {kind:#06x}")
    return cap - OVERHEAD[kind]
