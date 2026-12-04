# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""ICP T1 (spec 2026-12-03-ua-icp-design §5 "Native kind", NET-ICP-05): each mutant breaks the native kind `icp-principal`
(0x0019) in one place, the EVM native range's upper bound, or a client's length bound (29 bytes) or its refusal of the
empty or the anonymous principal, and must fail that language's reader of smartcontracts/vectors/ua/kinds.json (runs/mutants_lib.py on
scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from HEAD refused):
python3 runs/2026-12-03-icp-t1-mutants.py check | run [name ...]"""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SOL = "smartcontracts/evm/src/ua/UAKinds.sol"
RS = "clients/ua-rs/src/lib.rs"
JS = "clients/clientkeys/src/ua.js"
PY = "clients/ua-py/scaas_ua/__init__.py"
GO = "clients/ua-go/ua.go"
CS = "clients/ua-cs/Scaas.Ua/Ua.cs"
DART = "clients/ua-dart/lib/src/ua.dart"
DART_TABLE = "clients/ua-dart/lib/src/table.dart"
# the pinned Dart SDK beside the main checkout (as runs/2026-12-03-icp-t1-gates.sh)
_MAIN = Path(
    subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], text=True).strip()
).parent
DART_BIN = _MAIN / "scratchpad/deps-bump-20261129/langs-tools/dart-3.14.1/bin"
FORGE = (
    "cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped forge test "
    "--match-path test/ua/UAKinds.t.sol --match-test test_icpPrincipalNative"
)
CARGO = "cd clients/ua-rs && ../../scripts/capped cargo test --locked --features vectors --test vectors natives"
NODE = "cd clients/clientkeys && ../../scripts/capped node --test test/ua.test.js"
# no bytecode cache: a mutant of the source's own size restored within the second it was compiled leaves its .pyc valid
PYT = "cd clients/ua-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_vectors.Vectors.test_natives_native_space_canonical_ids"
GOT = "cd clients/ua-go && ../../scripts/capped go test -count=1 -run TestNativesNativeSpaceCanonicalIDs ."
DOTNET = (
    "cd clients/ua-cs && ../../scripts/capped dotnet test Scaas.Ua.Tests --filter "
    "FullyQualifiedName~NativesNativeSpaceCanonicalIds; r=$?; dotnet build-server shutdown >/dev/null 2>&1; exit $r"
)
DARTT = (
    f"cd clients/ua-dart && export PATH={DART_BIN}:$PATH && ../../scripts/capped dart test test/vectors_test.dart "
    "--plain-name 'natives, nativeInvalid, nativeSpace, canonicalIds'"
)
RANGE = "(kind >= 0x0010 && kind <= 0x0019)"

MUTANTS = [
    (
        "sol: native range ends at 0x0018",
        [(SOL, RANGE, "(kind >= 0x0010 && kind <= 0x0018)")],
        FORGE,
        "test_icpPrincipalNative",
    ),
    (
        "sol: native range ends at 0x001a",
        [(SOL, RANGE, "(kind >= 0x0010 && kind <= 0x001a)")],
        FORGE,
        "test_icpPrincipalNative",
    ),
    (
        "rs: anonymous principal accepted",
        [(RS, "        if raw == [0x04] {\n", "        if false {\n")],
        CARGO,
        "natives_native_space_canonical_ids",
    ),
    (
        "rs: empty principal accepted",
        [
            (
                RS,
                "if !k.lengths.contains(&raw.len()) {",
                "if !k.lengths.contains(&raw.len()) && !(kind == 0x0019 && raw.is_empty()) {",
            )
        ],
        CARGO,
        "natives_native_space_canonical_ids",
    ),
    (
        "js: anonymous principal accepted",
        [(JS, '    need(!(b.length === 1 && b[0] === 0x04), "anonymous principal");\n', "")],
        NODE,
        "accepted",
    ),
    (
        "js: empty principal accepted",
        [
            (
                JS,
                'need(k.lengths.includes(b.length), "length");',
                'need(k.lengths.includes(b.length) || (kind === 0x0019 && b.length === 0), "length");',
            )
        ],
        NODE,
        "accepted",
    ),
    (
        "py: anonymous principal accepted",
        [(PY, '        _need(raw != b"\\x04", "anonymous principal")\n', "")],
        PYT,
        "test_natives_native_space_canonical_ids",
    ),
    (
        "py: empty principal accepted",
        [
            (
                PY,
                '_need(len(raw) in k[3], "length")',
                '_need(len(raw) in k[3] or (kind == 0x0019 and not raw), "length")',
            )
        ],
        PYT,
        "test_natives_native_space_canonical_ids",
    ),
    (
        "go: anonymous principal accepted",
        [(GO, "if n == 1 && raw[0] == 0x04 {", "if false {")],
        GOT,
        "TestNativesNativeSpaceCanonicalIDs",
    ),
    (
        "go: empty principal accepted",
        [(GO, "for _, n := range k.Lengths {", "for _, n := range append(append([]int{}, k.Lengths...), 0) {")],
        GOT,
        "TestNativesNativeSpaceCanonicalIDs",
    ),
    (
        "rs: a 30-byte principal accepted",
        [(RS, "            25, 26, 27, 28, 29,\n", "            25, 26, 27, 28, 29, 30,\n")],
        CARGO,
        "natives_native_space_canonical_ids",
    ),
    (
        "js: a 30-byte principal accepted",
        [(JS, "Array.from({ length: 29 }, (_, i) => i + 1)", "Array.from({ length: 30 }, (_, i) => i + 1)")],
        NODE,
        "accepted",
    ),
    (
        "py: a 30-byte principal accepted",
        [(PY, "tuple(range(1, 30))", "tuple(range(1, 31))")],
        PYT,
        "test_natives_native_space_canonical_ids",
    ),
    (
        "go: a 30-byte principal accepted",
        [(GO, '27, 28, 29}, ""}', '27, 28, 29, 30}, ""}')],
        GOT,
        "TestNativesNativeSpaceCanonicalIDs",
    ),
    (
        "cs: a 30-byte principal accepted",
        [(CS, "27, 28, 29], null)", "27, 28, 29, 30], null)")],
        DOTNET,
        "NativesNativeSpaceCanonicalIds",
    ),
    (
        "cs: anonymous principal accepted",
        [(CS, "if (raw.Length == 1 && raw[0] == 0x04) throw", "if (false) throw")],
        DOTNET,
        "NativesNativeSpaceCanonicalIds",
    ),
    (
        "cs: empty principal accepted",
        [
            (
                CS,
                "if (Array.IndexOf(k.Lengths, raw.Length) < 0) throw",
                "if (Array.IndexOf(k.Lengths, raw.Length) < 0 && !(kind == 0x0019 && raw.Length == 0)) throw",
            )
        ],
        DOTNET,
        "NativesNativeSpaceCanonicalIds",
    ),
    (
        "dart: a 30-byte principal accepted",
        [(DART_TABLE, "    28,\n    29,\n  ], null),", "    28,\n    29,\n    30,\n  ], null),")],
        DARTT,
        "natives, nativeInvalid, nativeSpace, canonicalIds",
    ),
    (
        "dart: anonymous principal accepted",
        [(DART, "if (r.length == 1 && r[0] == 0x04) throw", "if (false) throw")],
        DARTT,
        "natives, nativeInvalid, nativeSpace, canonicalIds",
    ),
    (
        "dart: empty principal accepted",
        [
            (
                DART,
                "if (!k.lengths.contains(r.length)) throw",
                "if (!k.lengths.contains(r.length) && !(kind == 0x0019 && r.isEmpty)) throw",
            )
        ],
        DARTT,
        "natives, nativeInvalid, nativeSpace, canonicalIds",
    ),
]

if __name__ == "__main__":
    main("t1", MUTANTS, prefix="2026-12-03-icp")
