# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The round-end review's fixes (scratchpad STATUS rows, branch zether-pool-l3-fix-vectors): each check a fix added or a
# shared row now holds, removed or weakened, killed by the named reader with that row's name in its failure text.
_ZP = "clients/clientkeys/src/zether-pool.js"
_DLV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-delivery.test.js"
_DRV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-derive.test.js"
_RSD = "clients/ua-rs/src/wallet/pool/delivery.rs"
_DART = "clients/ua-dart/lib/src/pool.dart"


def _dart(name):
    return (
        f"cd clients/ua-dart && ../../scripts/capped dart test test/pool_test.dart --reporter expanded"
        f" --plain-name '{name}'"
    )


TASKS["rv"] = [
    # C-1: the JS reference refuses what ua-rs refuses
    (
        "c1-js-passed-byte-kept",
        [(_ZP, '  if (p[72] > 1) fail("LeafMismatch", "a passed byte other than 0 or 1");\n', "")],
        _DLV,
        "passed/2",
    ),
    (
        "c1-js-hash2-reduces",
        [(_ZP, '  if (x < 0n || x >= R || y < 0n || y >= R) fail("Argument", "a word >= r");\n', "")],
        _DLV,
        "label/+r",
    ),
    (
        "c1-js-leaf-unchecked",
        [(_ZP, '  if (typeof leaf !== "bigint" || leaf < 0n || leaf >= R) fail("Argument", "leaf >= r");\n', "")],
        _DLV,
        "leaf/r",
    ),
    (
        "c1-js-memo-passed-kept",
        [(_ZP, '  if (p[32] > 1) fail("Aead", "a passed byte other than 0 or 1");', "")],
        _DLV,
        "memo/passed2",
    ),
    (
        "c1-rs-passed-byte-kept",
        [(_RSD, "        if passed > 1 {\n            return Err(Error::LeafMismatch);\n        }\n", "")],
        ua_test("--features zether --test zether_pool_delivery opening_rows"),
        "passed/2",
    ),
    # C-3: family 1 only
    (
        "c3-js-family-2",
        [
            (
                _ZP,
                'if (fields.family[0] !== 1) fail("Argument", "family");',
                'if (fields.family[0] > 2) fail("Argument", "family");',
            )
        ],
        _DLV,
        "family/2",
    ),
    (
        "c3-rs-family-2",
        [
            (
                "clients/ua-rs/src/facade/zether_pool/wire.rs",
                "if family[0] != 1 || arr::<32>(&a) >= R {",
                "if family[0] > 2 || arr::<32>(&a) >= R {",
            )
        ],
        ua_test("--features zether --test zether_pool_wire request_rows"),
        "family/2",
    ),
    # C-4: tier and scope
    (
        "c4-js-tier-scope",
        [
            (
                _ZP,
                "if (!((k.tier === 1 && (k.scope === 0 || k.scope === 1)) || (k.tier === 2 && k.scope === 0)))",
                "if (!(k.tier >= 0 && (k.scope === 0 || k.scope === 1)))",
            )
        ],
        _DRV,
        "tier/0",
    ),
    (
        "c4-rs-tier-scope",
        [
            (
                "clients/ua-rs/src/wallet/pool/view.rs",
                "matches!((tier, scope), (1, 0) | (1, 1) | (2, 0))",
                "matches!((tier, scope), (_, 0) | (_, 1))",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_view malformed_rows"),
        "tier/0",
    ),
    # cx-F-9: a built struct is a snapshot
    (
        "cxf9-dart-not-frozen",
        [
            (
                _DART,
                "  Uint8List b => Uint8List.fromList(b).asUnmodifiableView(),\n  Map m => Map.unmodifiable({for (final e in m.entries) e.key: _frozen(e.value)}),\n",
                "",
            )
        ],
        _dart("built_structs_are_snapshots"),
        "built_structs_are_snapshots [E]",
    ),
]
