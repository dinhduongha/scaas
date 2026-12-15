# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25b (ZAP-0076's Change of 2026-12-14, ZAP-0075; S6 §6): ua-dart's builders, both digests and the display check,
# each mutant on clients/ua-dart/lib/src/pool.dart (or one row of a vectors list, restored byte for byte), killed by one
# test of clients/ua-dart/test/pool_test.dart with that test's own failure text.
_P = "clients/ua-dart/lib/src/pool.dart"


def uadart_test(name):
    """One test of ua-dart's pool_test.dart, on the VM (Dart on PATH, the package's dependencies fetched). The reporter
    pinned: on CI dart test picks the GitHub one (`❌ <name> (failed)`), where the kill texts `<name> [E]` never occur."""
    return (f"cd clients/ua-dart && ../../scripts/capped dart test test/pool_test.dart --reporter expanded"
            f" --plain-name '{name}'")


def _disp(row, old, new, why):
    return (f"disp-{row}-unchecked", [(_P, old, new)], uadart_test("display_rows"), why)


TASKS["25b"] = [
    (
        "typehash-field-order-swapped",
        [(_P, "'bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock'",
          "'bytes32 chainUid,uint64 seq,bytes32 root,uint64 validUntilBlock'")],
        uadart_test("typed_rows"),
        "ZetherPoolAspRoot",
    ),
    (
        "exclude-unbound-relayer-kept",
        [(_P, "if (mode & 1 == 0) m['relayer'] = '0x${'00' * 20}';", "")],
        uadart_test("exclusion_row"),
        "exclusion_row [E]",
    ),
    (
        "ctx-unreduced",
        [(_P, "BigInt.parse(_hex(statementDigest).substring(2), radix: 16) % _r;",
          "BigInt.parse(_hex(statementDigest).substring(2), radix: 16);")],
        uadart_test("typed_rows"),
        "typed_rows [E]",
    ),
    (
        "nested-delivery-hash-taken-from-caller",
        [(_P, "final m = _strict(d, 'ZetherPoolDelivery');",
          "if (d is String) return _sized(d, 32);\n  final m = _strict(d, 'ZetherPoolDelivery');")],
        uadart_test("typed_rows"),
        "delivery as a hash",
    ),
    (
        "custody-digest-under-token-domain",
        [(_P, "signedDigest: _digest(portableDomainSeparator, sh),",
          "signedDigest: _digest(_salted('SCaaS ZetherToken', Uint8List(20), BigInt.one, Uint8List(32)), sh),")],
        uadart_test("custody_rows"),
        "custody_rows [E]",
    ),
    (
        "custody-ua-message-under-another-purpose",
        [(_P, "{'msig': _hex(msig), 'member': _hex(member), 'role': role, 'recordDigest': _hex(recordDigest)},\n"
              "  purposeTag('zether-pool'),",
          "{'msig': _hex(msig), 'member': _hex(member), 'role': role, 'recordDigest': _hex(recordDigest)},\n"
              "  purposeTag('metatx'),")],
        uadart_test("custody_rows"),
        "custody_rows [E]",
    ),
    _disp("hiddenDeposit", "'hiddenDeposit' =>", "'hiddenDeposit' => true ||", "hiddenDeposit: "),
    _disp("publicDeposit", "'publicDeposit' =>", "'publicDeposit' => true ||", "publicDeposit: "),
    _disp("ragequit", "'ragequit' =>", "'ragequit' => true ||", "ragequit: "),
    _disp("aspRoot", "'aspRoot' =>", "'aspRoot' => true ||", "aspRoot: "),
    _disp("aspRoot-token", "_same(_sized(s['token'], 20), t.token!)", "s['token'] is String", "aspRoot: token"),
    _disp("exclusion", "'exclusion' =>", "'exclusion' => true ||", "exclusion: "),
    _disp("paymentKemVersion", "'paymentKemVersion' =>", "'paymentKemVersion' => true ||", "paymentKemVersion: "),
    _disp("registration", "records.length == shown.length && ", "", "registration: entry for entry"),
    _disp("groupPaymentKemVersion", "'groupPaymentKemVersion' =>", "'groupPaymentKemVersion' => true ||",
          "groupPaymentKemVersion: "),
    _disp("groupPaymentKemVersion-terms", "s['custodyTerms'] == true,", "s['custodyTerms'] is bool,",
          "groupPaymentKemVersion: no custody terms"),
    _disp("publishedRequest", "'publishedRequest' =>", "'publishedRequest' => true ||", "publishedRequest: "),
    _disp("publishedRequest-zeroLimit", "s['zeroLimit'] == _sized(t.signed!['kemPkHash'], 32).every((x) => x == 0),",
          "s['zeroLimit'] is bool,", "publishedRequest: the zero word without its stated limit"),
    _disp("custody", "'custody' =>", "'custody' => true ||", "custody: "),
    _disp("custody-payee", "_same(h(p == null ? _noPayee : _named(p, _payeeNames)), h(const {}))", "true",
          "custody: payee"),
    (
        "digest-beside-refusal",
        [(_P, "(digest: null, refusal: 'UAArgument')", "(digest: t.signedDigest, refusal: 'UAArgument')")],
        uadart_test("display_rows"),
        "a digest beside the refusal",
    ),
    (
        "signing-call-exported",
        [(_P, "/// A display check's answer: the digest to sign",
          "Uint8List signPoolDigest(Uint8List key, Uint8List digest) => digest;\n\n"
          "/// A display check's answer: the digest to sign")],
        uadart_test("dart_holds_no_secret"),
        "dart_holds_no_secret [E]",
    ),
    (
        "list-row-replaced",
        [("smartcontracts/vectors/zether-pool/typed.json",
          '"0xc0b29b56420793028577ea930b346289a469d0bfcf9c6a3eba1b8e28d1b75f6d"',
          '"0xc0b29b56420793028577ea930b346289a469d0bfcf9c6a3eba1b8e28d1b75f6e"')],
        uadart_test("custody_rows"),
        "role2/native",
    ),
    (
        "request-kemPkHash-word-zeroed",
        [(_P, "return _portable('UAPaymentRequestRecord', Map.of(r), paymentKemPurpose);",
          "return _portable('UAPaymentRequestRecord', {...r, 'kemPkHash': '0x${'00' * 32}'}, paymentKemPurpose);")],
        uadart_test("payment_record_digests_built_in_dart"),
        "payment_record_digests_built_in_dart [E]",
    ),
]
