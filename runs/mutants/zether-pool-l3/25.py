# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25 (ZAP-0079's wrapper rows; S6 §6): each wrapper's readers and its surface, one wrapper at a time. A row's
# outcome replaced by another valid code (the vectors file restored after, byte for byte): the reader goes red; one pool
# command dropped from the wrapper: surface_is_full goes red; a test-door answer or a product answer changed: the
# entry-row and proving readers go red.
_V = "smartcontracts/vectors"
_UC = "clients/ua-c"


def uac_test(cls):
    """ua-c's product and test-only libraries built, then one class of tests/test_vectors.py (worktree root)."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
            " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            f" --target-dir target/vectors && python3 -m unittest tests.test_vectors.{cls}")


TASKS["25"] = [
    (
        "uac-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uac_test("PoolDelivery"),
        "'KemHashMismatch' != 'AnonRequestForeign'",
    ),
    (
        "uac-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uac_test("PoolDelivery"),
        "'LeafMismatch' != 'Aead'",
    ),
    (
        "uac-custody-check-outcome-replaced",
        [(f"{_V}/zether-pool/typed.json",
          '    "kept": null,\n'
          '    "registeredKemPkHash": "0x075370e967f4e63ba0766b2ddbd3ca29d0e90da0aa19ac6c4a849b08a69b856f",\n'
          '    "outcome": "notVerified"',
          '    "kept": null,\n'
          '    "registeredKemPkHash": "0x075370e967f4e63ba0766b2ddbd3ca29d0e90da0aa19ac6c4a849b08a69b856f",\n'
          '    "outcome": "Argument"')],
        uac_test("PoolTyped"),
        "('', 'notVerified') != ('UAArgument', None)",
    ),
    (
        "uac-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uac_test("PoolPayment"),
        "'AnonRequestUnverified' != 'KemHashMismatch'",
    ),
    (
        # one pool command dropped from the wrapper's list
        "uac-command-dropped",
        [(f"{_UC}/src/lib.rs",
          "    let list: Vec<String> = ua::facade::zether_pool::cmd::POOL_COMMANDS\n        .iter()\n",
          "    let list: Vec<String> = ua::facade::zether_pool::cmd::POOL_COMMANDS\n        .iter()\n"
          '        .filter(|c| c.name != "poolScan")\n')],
        uac_test("WalletPool.test_pool_commands_are_the_facade_list"),
        "Lists differ",
    ),
    (
        # the test door's withdraw row answers the digest as its ctx
        "uac-entry-row-ctx",
        [("clients/ua-rs/src/facade/zether_pool/cmd/vectors.rs",
          '        "digest": hx(&o.digest), "ctx": hx(&o.ctx), "proof": hx(&o.proof)});',
          '        "digest": hx(&o.digest), "ctx": hx(&o.digest), "proof": hx(&o.proof)});')],
        uac_test("PoolEntryRows.test_withdraw_rows"),
        "'ctx'",
    ),
    (
        # the product ragequit's public words lose their first word
        "uac-ragequit-public-short",
        [("clients/ua-rs/src/facade/zether_pool/cmd.rs",
          'json!({"circuitId": r.circuit_id, "fields": r.fields, "public": hx(&r.public)})',
          'json!({"circuitId": r.circuit_id, "fields": r.fields, "public": hx(&r.public[32..])})')],
        uac_test("WalletPoolRelease.test_proving_end_to_end"),
        "('UAPoolProof', None) != ('', {'verified': True})",
    ),
]

# --- ua-py (scaas_ua.wallet over libscaas_ua_c; the secret rows through ua-c's test-only library) ---
_PY = "clients/ua-py"


def uapy_test(cls):
    """ua-c's product (debug) and test-only libraries built, then one class of ua-py's tests/test_pool.py."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
            " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            f" --target-dir target/vectors && cd ../ua-py && SCAAS_UA_C_LIB=$PWD/../ua-c/target/debug/libscaas_ua_c.so"
            f" ../../scripts/capped python3 -m unittest tests.test_pool.{cls}")


TASKS["25"] += [
    (
        "uapy-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uapy_test("PoolDelivery.test_request_rows"),
        "'KemHashMismatch' != 'AnonRequestForeign'",
    ),
    (
        # a row read through ua-c's test-only library
        "uapy-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uapy_test("PoolDelivery.test_opening_rows"),
        "'LeafMismatch' != 'Aead'",
    ),
    (
        "uapy-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uapy_test("PoolPayment"),
        "'AnonRequestUnverified' != 'KemHashMismatch'",
    ),
    (
        # one pool command dropped from the binding's list
        "uapy-command-dropped",
        [(f"{_PY}/scaas_ua/wallet.py",
          '    return _str(_c("pool_commands"), cap=1 << 16)',
          '    return json.dumps([c for c in json.loads(_str(_c("pool_commands"), cap=1 << 16)) if c["name"] != "poolScan"])')],
        uapy_test("WalletPool.test_pool_commands_are_the_facade_list"),
        "Lists differ",
    ),
]

# --- ua-go (cgo over libscaas_ua_c; the secret rows through ua-c's test-only library, wallet/internal/testdoor) ---
_GO = "clients/ua-go"


def uago_test(run):
    """ua-c's product (debug) and test-only libraries built, then ua-go's pool tests matching `run`."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
            " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            " --target-dir target/vectors && cd ../ua-go && UC=$PWD/../ua-c/target/debug"
            f" && CGO_LDFLAGS=-L$UC LD_LIBRARY_PATH=$UC ../../scripts/capped go test -count=1 -run '{run}' ./wallet/")


TASKS["25"] += [
    (
        "uago-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uago_test("TestPoolDeliveryRows$"),
        'got "KemHashMismatch", want "AnonRequestForeign"',
    ),
    (
        # a row read through ua-c's test-only library
        "uago-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uago_test("TestPoolDeliverySecretRows$"),
        'got "LeafMismatch", want "Aead"',
    ),
    (
        "uago-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uago_test("TestPoolPaymentRows$"),
        'got "AnonRequestUnverified", want "KemHashMismatch"',
    ),
    (
        # one pool command dropped from the binding's list (renamed in its JSON: the list no longer names it)
        "uago-command-dropped",
        [(f"{_GO}/wallet/wallet.go",
          "\treturn outStr(1<<16, func(o unsafe.Pointer, n *C.size_t) C.ScaasUaStatus { return C.scaas_ua_pool_commands((*C.char)(o), n) })",
          "\ts, err := outStr(1<<16, func(o unsafe.Pointer, n *C.size_t) C.ScaasUaStatus { return C.scaas_ua_pool_commands((*C.char)(o), n) })\n"
          "\treturn strings.Replace(s, `{\"name\":\"poolScan\",`, `{\"name\":\"poolScanDropped\",`, 1), err")],
        uago_test("TestPoolCommandsAreTheFacadeList$"),
        "the list: got",
    ),
]

# --- ua-cs (P/Invoke over libscaas_ua_c; the secret rows through ua-c's test-only library, PoolTests' TestDoor) ---
_CS = "clients/ua-cs"


def uacs_test(name):
    """ua-c's product (debug) and test-only libraries built, then ua-cs's PoolTests.`name`."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
            " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            " --target-dir target/vectors && cd ../ua-cs && SCAAS_UA_C_LIB=$PWD/../ua-c/target/debug/libscaas_ua_c.so"
            f" ../../scripts/capped dotnet test Scaas.Ua.Tests --filter FullyQualifiedName~PoolTests.{name};"
            " rc=$?; dotnet build-server shutdown >/dev/null 2>&1; exit $rc")


TASKS["25"] += [
    (
        "uacs-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uacs_test("DeliveryRows"),
        "got KemHashMismatch, want AnonRequestForeign",
    ),
    (
        # a row read through ua-c's test-only library
        "uacs-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uacs_test("DeliverySecretRows"),
        "got LeafMismatch, want Aead",
    ),
    (
        "uacs-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uacs_test("PaymentRows"),
        "got AnonRequestUnverified, want KemHashMismatch",
    ),
    (
        # one pool command dropped from the binding's list (renamed in its JSON: the list no longer names it)
        "uacs-command-dropped",
        [(f"{_CS}/Scaas.Ua/Wallet.cs",
          "        return UaLib.OutStr(1 << 16, (o, ref n) => Native.scaas_ua_pool_commands(o, ref n));",
          "        return UaLib.OutStr(1 << 16, (o, ref n) => Native.scaas_ua_pool_commands(o, ref n))"
          ".Replace(\"{\\\"name\\\":\\\"poolScan\\\",\", \"{\\\"name\\\":\\\"poolScanDropped\\\",\");")],
        uacs_test("CommandsAreTheFacadeList"),
        "Collections differ",
    ),
]

# --- ua-cxx (cxx bridge over ua-rs; the secret rows through ua-c's test-only library, dlopen in tests/pool_test.cpp) ---
_CXX = "clients/ua-cxx"


def uacxx_test(name):
    """ua-c's test-only library built, ua-cxx configured and built (CMake, Ninja), then one pool_test case."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            " --target-dir target/vectors && cd ../ua-cxx"
            " && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSCAAS_UA_CARGO_TARGET_DIR=$PWD/target >/dev/null"
            f" && ../../scripts/capped cmake --build build && ./build/pool_test {name}")


TASKS["25"] += [
    (
        "uacxx-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uacxx_test("delivery_rows"),
        'got "KemHashMismatch", want "AnonRequestForeign"',
    ),
    (
        # a row read through ua-c's test-only library
        "uacxx-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uacxx_test("delivery_secret_rows"),
        'got "LeafMismatch", want "Aead"',
    ),
    (
        "uacxx-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uacxx_test("payment_rows"),
        'got "AnonRequestUnverified", want "KemHashMismatch"',
    ),
    (
        # one pool command dropped from the bridge's list (renamed in its JSON: the list no longer names it)
        "uacxx-command-dropped",
        [(f"{_CXX}/src/wallet.rs",
          '    format!("[{}]", list.join(","))',
          '    format!("[{}]", list.join(",")).replace("{\\"name\\":\\"poolScan\\",", "{\\"name\\":\\"poolScanDropped\\",")')],
        uacxx_test("commands_are_the_facade_list"),
        "the list: got",
    ),
]


# ua-qt (Task 25): the QML singleton's free door (tests/tst_pool.qml through tst_ua); Qt from $QT_ROOT_DIR (the CI job's
# install-qt-action sets it; set it locally to the Qt kit)
_QT = "clients/ua-qt"


def uaqt_test(name):
    """ua-qt configured and built (CMake, Ninja, Qt at $QT_ROOT_DIR), then one test function of tst_pool.qml."""
    return (f"cd {_QT} && export QMAKE=\"$QT_ROOT_DIR/bin/qmake6\""
            " && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=\"$QT_ROOT_DIR\" >/dev/null"
            " && ../../scripts/capped cmake --build build"
            f" && cd build && QT_QPA_PLATFORM=offscreen ./tst_ua -input ../tests/tst_pool.qml UaPool::{name}")


TASKS["25"] += [
    (
        "uaqt-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uaqt_test("test_delivery_rows"),
        'got "KemHashMismatch", want "AnonRequestForeign"',
    ),
    (
        # the cosigner's check: a request attestation with no kept attestation is not verified
        "uaqt-custody-check-outcome-replaced",
        [(f"{_V}/zether-pool/typed.json",
          '"kept": null,\n    "registeredKemPkHash": "0x075370e967f4e63ba0766b2ddbd3ca29d0e90da0aa19ac6c4a849b08a69b856f",'
          '\n    "outcome": "notVerified"',
          '"kept": null,\n    "registeredKemPkHash": "0x075370e967f4e63ba0766b2ddbd3ca29d0e90da0aa19ac6c4a849b08a69b856f",'
          '\n    "outcome": "verified"')],
        uaqt_test("test_custody_rows"),
        'got ["","notVerified"], want ["",{"verified":',
    ),
    (
        "uaqt-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uaqt_test("test_payment_rows"),
        'got "AnonRequestUnverified", want "KemHashMismatch"',
    ),
    (
        # one pool command dropped from the singleton's list (renamed in its JSON: the list no longer names it)
        "uaqt-command-dropped",
        [(f"{_QT}/src/ua_wallet.rs",
          "self.text(|| Ok(scaas_ua_cxx::wallet::pool_commands()))",
          'self.text(|| Ok(scaas_ua_cxx::wallet::pool_commands().replace("{\\"name\\":\\"poolScan\\",", '
          '"{\\"name\\":\\"poolScanDropped\\",")))')],
        uaqt_test("test_commands_are_the_facade_list"),
        "the list: got",
    ),
]


# ua-dart-frb (Task 25): the frb bridge over ua-rs (test/pool_test.dart; dart on PATH, the package's dependencies fetched)
_FRB = "clients/ua-dart-frb"


def uafrb_test(name):
    """ua-c's test-only library built, the bridge's library built, then one pool_test.dart test."""
    return (f"cd {_UC} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
            " --target-dir target/vectors && cd ../ua-dart-frb"
            " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --manifest-path rust/Cargo.toml"
            f" && ../../scripts/capped dart test test/pool_test.dart --plain-name '{name}'")


TASKS["25"] += [
    (
        "uafrb-request-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        uafrb_test("delivery_rows"),
        'got "KemHashMismatch", want "AnonRequestForeign"',
    ),
    (
        # a row read through ua-c's test-only library
        "uafrb-opening-outcome-replaced",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "LeafMismatch"', '"outcome": "Aead"')],
        uafrb_test("delivery_secret_rows"),
        'got "LeafMismatch", want "Aead"',
    ),
    (
        "uafrb-published-outcome-replaced",
        [(f"{_V}/ua/payment_request_state.json",
          '"name": "secp256k1/substituted-aK", "outcome": "AnonRequestUnverified"',
          '"name": "secp256k1/substituted-aK", "outcome": "KemHashMismatch"')],
        uafrb_test("payment_rows"),
        'got "AnonRequestUnverified", want "KemHashMismatch"',
    ),
    (
        # one pool command dropped from the bridge's list (renamed in its JSON: the list no longer names it)
        "uafrb-command-dropped",
        [(f"{_FRB}/rust/src/api/wallet.rs",
          '    format!("[{}]", list.join(","))',
          '    format!("[{}]", list.join(",")).replace("{\\"name\\":\\"poolScan\\",", "{\\"name\\":\\"poolScanDropped\\",")')],
        uafrb_test("commands_are_the_facade_list"),
        "the list: got",
    ),
]
