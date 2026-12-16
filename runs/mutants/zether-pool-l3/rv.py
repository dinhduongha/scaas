# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The round-end review's fixes (scratchpad STATUS rows, branch zether-pool-l3-fix-vectors): each check a fix added or a
# shared row now holds, removed or weakened, killed by the named reader with that row's name in its failure text.
_ZP = "clients/clientkeys/src/zether-pool.js"
_DLV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-delivery.test.js"
_DRV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-derive.test.js"
_RSD = "clients/ua-rs/src/wallet/pool/delivery.rs"
_DART = "clients/ua-dart/lib/src/pool.dart"
_DV = "smartcontracts/vectors/zether-pool/derivations.json"
_IMPORT_ROW = '"error": "Argument"\n    },\n    {\n      "name": "substituted/seed-key"'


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
        ua_test("--features zether,vectors --test zether_pool_delivery opening_rows"),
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
    # C-2: the key data hashed whole against the payee's id (11b), held by a shared row now
    (
        "c2-rs-key-data-not-hashed",
        [
            (
                "clients/ua-rs/src/ua_portable.rs",
                "    if !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
                "    if false && !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
            )
        ],
        ua_test("--features zether --test zether_pool_published every_row_with_its_outcome"),
        "secp256k1/another-key-signs-for-the-payee",
    ),
    # D-1: every reader of a path starts
    (
        "d1-ua-dart-not-a-reader",
        [
            (
                ".github/ci_changes.py",
                '        "ua-rs-fndsa-wasm",\n        "ua-dart",\n    ]\n',
                '        "ua-rs-fndsa-wasm",\n    ]\n',
            )
        ],
        "EVENT=workflow_dispatch FULL= python3 .github/ci_changes.py",
        "AssertionError",
    ),
    # D-2: ua-qt's build runs the spend/view lists through ua-cxx's C++ test
    (
        "d2-qt-cxx-test-dropped",
        [
            (
                "clients/ua-qt/CMakeLists.txt",
                "foreach(t derivation_secret_rows view_key_rows delivery_secret_rows custody_attest_rows state_read)",
                "foreach(t derivation_secret_rows view_key_rows delivery_secret_rows state_read)",
            )
        ],
        "python3 scripts/vector_refusals.py --check",
        "ua-qt: reader 'custody_attest_rows' does not occur",
    ),
    # C-7: point 4 matches a definition, word lists are closed
    (
        "c7-reader-by-substring",
        [
            (
                "scripts/vector_refusals.py",
                "            elif not defined(test, src.read_text()):",
                "            elif test not in src.read_text():",
            )
        ],
        "python3 scripts/test_vector_refusals.py",
        "test_reader_named_only_in_passing",
    ),
    (
        "c7-words-open",
        [
            (
                "scripts/vector_refusals.py",
                '"fields": {"outcome": vocab(codes=False, words=("verified", "notVerified", "Argument"))},',
                '"fields": {"outcome": vocab(words=("verified", "notVerified"))},',
            )
        ],
        "python3 scripts/test_vector_refusals.py",
        "test_closed_words_are_closed",
    ),
    # B-6 / B-7: the Python door, one call and typed slots
    (
        "b6-py-door-retries",
        [
            (
                "clients/ua-py/scaas_ua/wallet.py",
                "        _ok(fn(*lead, _text(cmd), _text(request), C.byref(hc), buf, C.byref(n)))\n"
                "        return buf.raw[: n.value - 1].decode()  # *out_len counts the NUL",
                "        return _str(fn, *lead, _text(cmd), _text(request), C.byref(hc), cap=POOL_OUT)",
            )
        ],
        "cd clients/ua-py && python3 -m unittest tests.test_pool.WalletPool.test_door_one_call_and_typed_slots",
        "('UABuffer', 2) != ('UABuffer', 1)",
    ),
    (
        "b7-py-slot-untyped",
        [
            (
                "clients/ua-py/scaas_ua/wallet.py",
                "    if v is not None and not isinstance(v, kind):",
                "    if False:",
            )
        ],
        "cd clients/ua-py && python3 -m unittest tests.test_pool.WalletPool.test_door_one_call_and_typed_slots",
        "test_door_one_call_and_typed_slots",
    ),
    (
        "b7-go-nil-signer",
        [
            (
                "clients/ua-go/wallet/wallet.go",
                "\t\tif k == nil { // review B-7",
                "\t\tif k == nil && false { // review B-7",
            )
        ],
        "cd clients/ua-go && LD_LIBRARY_PATH=$PWD/../ua-c/target/release ../../scripts/capped"
        " go test -count=1 -run TestPoolNilSignerRefused ./wallet/",
        "--- FAIL: TestPoolNilSignerRefused",
    ),
    # B-4: the test feature builds a debug library only
    (
        "b4-release-with-vectors",
        [
            (
                "clients/ua-c/src/lib.rs",
                '#[cfg(all(feature = "vectors", not(debug_assertions)))]\ncompile_error!',
                '#[cfg(all(feature = "vectors", not(debug_assertions), any()))]\ncompile_error!',
            )
        ],
        "cd clients/ua-c && ../../scripts/capped cargo test --locked --test refuse_vectors release_build_refuses_the_test_feature",
        "a release build with the test feature `vectors` compiled",
    ),
    # F-5: the bytes entries refuse an evaluation word >= r
    (
        "f5-proof-reduced",
        [
            (
                "clients/zether-prover/pool/src/strict.rs",
                "        .any(|w| fr_from_be32(w).is_none())\n    {\n        return Err(Check::Scalar);\n    }\n    proof_from(proof)",
                "        .any(|w| fr_from_be32(w).is_none() && false)\n    {\n        return Err(Check::Scalar);\n    }\n    proof_from(proof)",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_deposit_hidden signed_after_proving"),
        "proof: a scalar",
    ),
    # C-6: trees.json asp.rows through the door (the duplicate-position refusal, the label's path)
    (
        "c6-duplicate-position-kept",
        [
            (
                "clients/zether-prover/pool/src/tree.rs",
                "        if level.windows(2).any(|w| w[0].0 == w[1].0) {",
                "        if level.windows(2).any(|w| w[0].0 == w[1].0 && false) {",
            )
        ],
        ua_test("--features zether --test zether_pool_cmd asp_rows_through_the_door"),
        "duplicate",
    ),
    (
        "c6-door-path-position",
        [
            (
                "clients/ua-rs/src/facade/zether_pool/cmd.rs",
                'json!({"position": p.position,',
                'json!({"position": p.position & 0xffff,',
            )
        ],
        ua_test("--features zether --test zether_pool_cmd asp_rows_through_the_door"),
        "lastPosition",
    ),
    # D-4: the histories by name; CREATOR on both layouts through recovery
    (
        "d4-history-renamed",
        [(f"smartcontracts/vectors/zether-pool/state.json", '"name":"creator_compact"', '"name":"creator_compacted"')],
        ua_test("--features zether,vectors --test zether_pool_recover state_histories_and_page_sets"),
        "creator_compacted",
    ),
    (
        "d4-ragequit-end-dropped",
        [
            (
                "clients/ua-rs/src/wallet/pool/recover.rs",
                "                line.end = LineEnd::Ragequit;",
                "                line.end = LineEnd::NotFollowed;",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_recover creator_lines_on_bundle_and_compact"),
        "creator_bundle",
    ),
    # zether_pool_view.rs isolation: import_rows unlocks the test door itself (run alone and in the whole file)
    (
        "view-import-outcome-alone",
        [(_DV, _IMPORT_ROW, _IMPORT_ROW.replace('"Argument"', '"Aead"'))],
        ua_test("--features zether,vectors --test zether_pool_view -- --exact import_rows"),
        "kemRecords/version-missing",
    ),
    (
        "view-import-outcome-whole",
        [(_DV, _IMPORT_ROW, _IMPORT_ROW.replace('"Argument"', '"Aead"'))],
        ua_test("--features zether,vectors --test zether_pool_view"),
        "kemRecords/version-missing",
    ),
]

# C-10: state.json's `expect` read by every signer (each reader red, with the history's name, when one note's field, one
# published nullifier, or one handle of a page set is changed); the wrappers' commands are 25.py's
_ST = "smartcontracts/vectors/zether-pool/state.json"
_C10_READERS = [
    ("rs", ua_test("--features zether,vectors --test zether_pool_scan every_page_set_answers_its_expect")),
    ("c", uac_test("PoolStateRead")),
    ("py", uapy_test("PoolStateRead")),
    ("go", uago_test("TestPoolStateRead$")),
    ("cs", uacs_test("StateRead")),
    ("cxx", uacxx_test("state_read")),
    (
        "qt",
        f"cd {_QT} && export QMAKE=\"$QT_ROOT_DIR/bin/qmake6\" && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release"
        " -DCMAKE_PREFIX_PATH=\"$QT_ROOT_DIR\" >/dev/null && ../../scripts/capped cmake --build build"
        " && cd build && ctest -R pool_cxx_state_read --output-on-failure",
    ),
    ("frb", uafrb_test("state_read")),
]
_C10_NOTE = (
    '{"position":5,"v":800,"label":"0x40fd5badec3a26a1f5c8dce6cb77c5955082d30beebbe68f998b6a6450b79471","k":3,'
    '"kemVersion":1,"passed":true,"nullifier":null}'
)
_C10_NF = '"passed":false,"nullifier":"0x0d5e967845d105651db93d499772d2315c32a07c3aac04b87a7ae48f628fd156"'
_C10_HANDLE = (
    '"deliveryEnd":1025,"expect":[{"seed":"pq_kat",'
    '"ua":"0x6b2c3a205a304e7d0e102bcfcf8c44bbc144ac4af9fb025303e7af50bdfaec06","notes":[]},'
)
for _r, _cmd in _C10_READERS:
    TASKS["rv"] += [
        (f"c10-{_r}-passed-flipped", [(_ST, _C10_NOTE, _C10_NOTE.replace('"passed":true', '"passed":false'))], _cmd,
         "memo_unopened"),
        (f"c10-{_r}-nullifier-moved", [(_ST, _C10_NF, _C10_NF[:-2] + '7"')], _cmd, "creator_bundle"),
        (f"c10-{_r}-handle-dropped", [(_ST, _C10_HANDLE, '"deliveryEnd":1025,"expect":[')], _cmd,
         "1061" if _r != "rs" else "118"),
    ]
