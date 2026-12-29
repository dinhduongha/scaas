# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 23 (PQP-0115, PQP-0119, RFP-0004): what a wrapper owns. A row's code replaced by another valid one and a refusal row
# removed (the vectors file restored byte for byte), a command dropped from a wrapper's list, a view key's bytes left in the
# caller's buffer, a scoped key's version past u64 passed to frb's 64-bit encoding.
_V23 = "smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json"
_L23 = (
    "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
    " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
    " --target-dir target/vectors && "
)


def _cxx23(name):
    return (
        f"{_L23}cd ../ua-cxx && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release"
        " -DSCAAS_UA_CARGO_TARGET_DIR=$PWD/target >/dev/null && ../../scripts/capped cmake --build build --target pool_test"
        f" && ./build/pool_test {name}"
    )


_ROW23 = '"requestId":"0xbd34c66a8a75e10d936ff43bf2596f43537c2a6ab6139fd27cfe7784836ad3e0","error":"Argument","twin":"request/exact"},\n'
_REMOVED23 = '    {"name":"requestId/other","of":"complete/depositor","class":"poolNoteIn",' + _ROW23
TASKS["23"] = [
    (
        "uac-refusal-code-replaced",
        [(_V23, _ROW23, _ROW23.replace('"error":"Argument"', '"error":"PolicyRefused"'))],
        f"{_L23}python3 -m unittest tests.test_vectors.PqzPool.test_typed_rows",
        "('Argument', None) != ('PolicyRefused', None)",
    ),
    (
        "uago-refusal-row-removed",
        [(_V23, _REMOVED23, "")],
        f"{_L23}cd ../ua-go && UC=$PWD/../ua-c/target/debug && CGO_LDFLAGS=-L$UC LD_LIBRARY_PATH=$UC"
        " ../../scripts/capped go test -count=1 -run '^TestPqzPoolTypedRows$' ./wallet/",
        "verifyRefusals: count",
    ),
    (
        "uacxx-command-dropped",
        [("clients/ua-cxx/src/wallet.rs", "    qpool::pqz_pool_commands_json()\n",
          '    qpool::pqz_pool_commands_json().replace("\\"name\\":\\"poolScan\\"", "\\"name\\":\\"poolScanDropped\\"")\n')],
        _cxx23("pqz_surface_is_full"),
        "the list",
    ),
    (
        "uacxx-view-key-not-wiped",
        [("clients/ua-cxx/src/wallet.rs",
          "            view: Box::new(PqzPoolView(v, Live::new())),\n            json,\n        })\n    });\n    wipe(&mut [key]);\n",
          "            view: Box::new(PqzPoolView(v, Live::new())),\n            json,\n        })\n    });\n")],
        _cxx23("pqz_view_key_rows"),
        "not wiped",
    ),
    (
        "uafrb-scoped-version-wrapped",
        [("clients/ua-dart-frb/lib/src/wallet.dart", "    token: token,\n    version: _u64(version),\n",
          "    token: token,\n    version: version,\n")],
        f"{_L23}cd ../ua-dart-frb && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
        " --manifest-path rust/Cargo.toml && ../../scripts/capped dart test test/pqz_pool_test.dart --reporter expanded"
        " --plain-name refusals_at_the_door",
        "a version outside u64",
    ),
    (
        "uac-view-import-keeps-a-slot-without-room",
        [("clients/ua-c/src/lib.rs", "                str_room(out_json, out_len)?,\n", "                str_room(out_json, out_len)?.max(usize::MAX),\n")],
        f"{_L23}python3 -m unittest tests.test_vectors.PqzPool.test_view_import_without_room_keeps_nothing",
        "a size query keeps no slot",
    ),
    (
        "uadart-error-echoes-the-set",
        [("clients/ua-dart/lib/src/pqz_pool.dart", "(throw _arg('set'))", "(throw _arg('set $set'))")],
        "cd clients/ua-dart && ../../scripts/capped dart test test/pqz_pool_test.dart --reporter expanded"
        " --plain-name errors_hold_no_caller_text",
        "UAArgument: set caller-text",
    ),
]
