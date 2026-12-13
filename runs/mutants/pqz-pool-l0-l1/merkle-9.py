# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 9 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-9): the
plugin's op 13 prices, schedule check and returned length (PQP-0051 with PQP-0054). Run in the group-1 batch (controller
call 16), with the design set's artifacts exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS, PQZ_HOOKS_DIR).
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import run_tests

SPEC = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
PRE = "pqz-core/nethermind/Nethermind.Pqz/PqzPrecompile.cs"
COMPLETE = " && s.MerklePrices.All(p => p is not null) && lib.IsSubsetOf(rows);"
MENTIONS = (
    "                bool holds = rows.Count > 0 || s.PoolSelftestGas is not null || s.MerklePrices.Any(p => p is not null);\n"
)

MUTANTS = [
    # complete ignores the four prices
    (
        "pl-merkle-complete-without-merkle",
        [(SPEC, COMPLETE, " && lib.IsSubsetOf(rows);")],
        run_tests("Each_merkle_hash_price_missing_refused"),
        "Each_merkle_hash_price_missing_refused",
    ),
    # a price alone does not mention the pool
    (
        "pl-merkle-mentions-without-merkle",
        [(SPEC, MENTIONS, "                bool holds = rows.Count > 0 || s.PoolSelftestGas is not null;\n")],
        run_tests("One_merkle_hash_price_alone_refused"),
        "One_merkle_hash_price_alone_refused",
    ),
    # an ordinary row naming op 13 accepted
    (
        "pl-merkle-row-merkle-allowed",
        [(SPEC, "r.Op is < 1 or > 255 || r.Op == OpPoolMerkleHash || r.Op == 6", "r.Op is < 1 or > 255 || r.Op == 6")],
        run_tests("Ordinary_row_naming_merkle_hash_refused"),
        "Ordinary_row_naming_merkle_hash_refused",
    ),
    # the selected price plus the length term
    (
        "pl-merkle-length-term",
        [
            (
                PRE,
                "if (s.MerkleGas(input) is { } merkle) return (ulong)merkle;",
                "if (s.MerkleGas(input) is { } merkle) return (ulong)(merkle + 3L * ((input.Length + 31) / 32));",
            )
        ],
        run_tests("MerkleHash_selected_price_good_and_bad_body"),
        "MerkleHash_selected_price_good_and_bad_body",
    ),
    # an op 13 miss reaches the library
    (
        "pl-merkle-miss-calls-native",
        [
            (
                PRE,
                "if (!selftest && !merkle && s.RowGas(input) is null) return new byte[32];",
                "if (!selftest && !merkle && input is not [13, ..] && s.RowGas(input) is null) return new byte[32];",
            )
        ],
        run_tests("MerkleHash_miss_cases_price_and_no_native_call"),
        "MerkleHash_miss_cases_price_and_no_native_call",
    ),
    # the whole buffer returned
    (
        "pl-merkle-return-buffer",
        [(PRE, "return written == output.Length ? output : output[..written];", "return output;")],
        run_tests("MerkleHash_refused_path_returns_32_bytes"),
        "MerkleHash_refused_path_returns_32_bytes",
    ),
    # MinGas takes the four prices
    (
        "pl-merkle-mingas-takes-merkle",
        [
            (
                SPEC,
                "        MinGas = Pqz.Min(r => r.Gas);\n",
                "        MinGas = Math.Min(Pqz.Min(r => r.Gas), MerklePrices.Min(p => p ?? long.MaxValue));\n",
            )
        ],
        run_tests("MinGas_and_selftest_price_ignore_merkle_hash"),
        "MinGas_and_selftest_price_ignore_merkle_hash",
    ),
]
