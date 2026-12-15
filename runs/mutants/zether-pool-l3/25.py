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
