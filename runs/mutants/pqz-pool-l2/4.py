# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 4's mutants (plan 2026-12-05-pqz-anonymity-l2): the pool hash libraries, PQP-0008's digest packing, and
controller call 22's IV output of gen_pool_hash.py; loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers
in scope. UNAUDITED tooling."""

CORE = "smartcontracts/evm/src/pqz/pool/PqzPoolHashCore.sol"
TYPES = "smartcontracts/evm/src/pqz/pool/PqzPoolTypes.sol"
GEN = "pqz-core/params/sets/gen_pool_hash.py"
HL = "test/pqz/pool/PqzPoolHashLib.t.sol"
MUTANTS = [
    (
        "hash-sponge-len-word",
        [(CORE, "        (k[0], k[1]) = (tag, len);", "        (k[0], k[1]) = (tag, 16);")],
        forge(HL, "test_spongeRows_perTag", "pqz/pool"),
        "test_spongeRows_perTag",
    ),
    (
        "hash-tcompress-kappa-on-x",
        [
            (CORE, "yk[i] = addmod(_canon(y[i], q), k[i], q);", "yk[i] = addmod(_canon(x[i], q), k[i], q);"),
            (CORE, "return compress(x, yk, q, perm);", "return compress(yk, y, q, perm);"),
        ],
        forge(HL, "test_tcompressRows_perTag", "pqz/pool"),
        "test_tcompressRows_perTag",
    ),
    (
        "hash-compress-no-feedforward",
        [(CORE, "o[i] = addmod(s[i], l[i], q);", "o[i] = s[i];")],
        forge(HL, "test_compressRows", "pqz/pool"),
        "test_compressRows",
    ),
    (
        "hash-dom-canonical-dropped",
        [(CORE, "k[i + 2] = addmod(iv[i], _canon(dom[i], q), q);", "k[i + 2] = addmod(iv[i], dom[i], q);")],
        forge(HL, "test_hashInput_laneQ_reverts", "pqz/pool"),
        "test_hashInput_laneQ_reverts",
    ),
    (
        "digest-lane-bound-off-by-one",
        [
            (
                TYPES,
                "            e[i + 4] = uint64(d.w1 >> s);\n        }\n        for (uint256 i; i < 8; ++i) {\n"
                "            if (e[i] >= PqzSet.Q) revert PoolNotCanonical();",
                "            e[i + 4] = uint64(d.w1 >> s);\n        }\n        for (uint256 i; i < 8; ++i) {\n"
                "            if (e[i] > PqzSet.Q) revert PoolNotCanonical();",
            )
        ],
        forge(HL, "test_unpack_laneQ_reverts", "pqz/pool"),
        "test_unpack_laneQ_reverts",
    ),
    (
        "digest-pack-lane-order",
        [
            (
                TYPES,
                "d.w0 = e[0] << 192 | e[1] << 128 | e[2] << 64 | e[3];",
                "d.w0 = e[0] << 192 | e[2] << 128 | e[1] << 64 | e[3];",
            )
        ],
        forge(HL, "test_pack_isCanonical", "pqz/pool"),
        "test_pack_isCanonical",
    ),
    (
        "gen-sol-iv-zero",
        [(GEN, 'for i, x in enumerate((h or stub_consts())["IV"]):', 'for i, x in enumerate(stub_consts()["IV"]):')],
        "python3 -I pqz-core/params/sets/test_gen_pool_hash.py GenPoolHash.test_solidity_iv_equals_rust",
        "test_solidity_iv_equals_rust",
    ),
]
