# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (the edge rows, KP-22): the plan's mutants. The generator's are killed by gen_pq_edge.mjs --check (its own
# throws, or the file differing); the file's by PqPrecompileEdge.t.sol.
_G = "smartcontracts/vectors/ua/gen_pq_edge.mjs"
_J = "smartcontracts/vectors/ua/pq_precompile_edge.json"
_GC = "cd smartcontracts/vectors/ua && node gen_pq_edge.mjs --check"


def _f(test):
    return (
        "cd smartcontracts/evm && FOUNDRY_TEST=test/ua FOUNDRY_OUT=out/mutants-pkp ../../scripts/capped forge test "
        f"--match-path test/ua/PqPrecompileEdge.t.sol --match-test {test}"
    )


TASKS["10"] = [
    (
        "class-dropped",
        [(_G, '  rows.push(row(name, "hint-order", 0, "hint-valid", cat(pk, order, msg)));\n', "")],
        _GC,
        "generated: mldsa44: class hint-order missing",
    ),
    (
        "loop-standard-bound",
        [
            (
                _G,
                "      if (want === null ? zn >= G1 - BETA : zn !== want) continue;",
                "      if (zn >= G1 - BETA) continue;",
            )
        ],
        _GC,
        "the row expects 0",
    ),
    (
        "expect-flipped",
        [
            (
                _J,
                '   "id": "mldsa44-z-valid",\n   "kind": "mldsa44",\n   "class": "z-valid",\n   "expect": 1,',
                '   "id": "mldsa44-z-valid",\n   "kind": "mldsa44",\n   "class": "z-valid",\n   "expect": 0,',
            )
        ],
        _f("test_rows_software_path"),
        "[FAIL",
    ),
    (
        "message-33",
        [
            (
                _J,
                '   "class": "z-over-pos",\n   "expect": 0,\n   "twin": "mldsa44-z-valid",\n   "zInf": 130995,\n   "input": "0x',
                '   "class": "z-over-pos",\n   "expect": 0,\n   "twin": "mldsa44-z-valid",\n   "zInf": 130995,\n   "input": "0x00',
            )
        ],
        _f("test_rows_lengths"),
        "[FAIL",
    ),
    (
        "second-defect",
        [
            (
                _G,
                "  const padding = changed((b) => (b[y + m.OMEGA - 1] = 0x01));",
                "  const padding = changed((b) => ((b[y + m.OMEGA - 1] = 0x01), (b[0] ^= 1)));",
            )
        ],
        _GC,
        "a second defect",
    ),
    (
        "expand-mask-byte",
        [
            (
                _G,
                "y.push(ZC.decode(x256.get(kappa & 0xff, kappa >> 8)()));",
                "y.push(ZC.decode(x256.get((kappa + 1) & 0xff, kappa >> 8)()));",
            )
        ],
        _GC,
        "the rebuilt signing loop differs from noble's sign",
    ),
]
