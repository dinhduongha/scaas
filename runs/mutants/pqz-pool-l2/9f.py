# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9's follow-up T10-7 (coordinator 2026-12-14): an OFFCHAIN fixture token's holder keys. The fixture writer and the
stage `entries` read the key the token reads (PqzCore._keyOf, CTR-PQZ-0037: the scoped record on an OFFCHAIN token);
each mutant puts the registry key back on an OFFCHAIN row. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its
helpers in scope. UNAUDITED tooling."""

GEN = "pqz-core/ffi/src/bin/pqz-pool-vectors.rs"
WRITER = "smartcontracts/evm/test/pqz/pool/PqzPoolEntriesFixture.t.sol"


def e(name, old, new, test):
    """A stage `entries` mutant: the one test of pqz-ffi's tests/pool_entries.rs at the default set."""
    cmd = (
        'cd pqz-core/ffi && "$CAPPED" cargo test --release --offline -j2 --no-default-features --features '
        f"pqzl-rust,set-n2304-kmax4096,prove,test-hooks,pqzh --test pool_entries -- {test} --exact"
    )
    return (name, [(GEN, old, new)], cmd, test)


MUTANTS = [
    e(
        "stage-offchain-registry-key",
        "        let table = if t.off { &t.keys } else { &self.uas };\n",
        "        let table = &self.uas;\n",
        "entries_offchain_reads_holder_keys",
    ),
    (
        "writer-offchain-registry-key",
        [
            (
                WRITER,
                "        if (_off(t)) (kv, ptr,,) = IUARegistry(address(reg)).pqzScopedKeyOf(ua, _scope(t));\n",
                "        if (_off(t)) (kv, ptr,,) = reg.pqzKeyOf(ua);\n",
            )
        ],
        forge("test/pqz/pool/PqzPoolEntriesFixture.t.sol", "test_fixtureFile_equalsTokens", "pqz/pool"),
        "test_fixtureFile_equalsTokens",
    ),
]
