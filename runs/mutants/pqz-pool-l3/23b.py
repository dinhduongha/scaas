# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 23b (PQP-0115's Change of 2026-12-14, PQP-0114): ua-dart's PQZ builders, both digests and the display check, each
# mutant on clients/ua-dart/lib/src/pqz_pool.dart, killed by one test of clients/ua-dart/test/pqz_pool_test.dart.
_P23b = "clients/ua-dart/lib/src/pqz_pool.dart"


def _t23b(name):
    """On the VM, Dart on PATH; the reporter pinned (the GitHub one never prints `<name> [E]`)."""
    return (
        "cd clients/ua-dart && ../../scripts/capped dart test test/pqz_pool_test.dart --reporter expanded"
        f" --plain-name '{name}'"
    )


TASKS["23b"] = [
    (
        "typehash-field-order-swapped",
        [(_P23b, "'bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock'",
          "'bytes32 chainUid,address token,PqzPoolDigest root,uint256 nonce,uint256 batch,uint64 validUntilBlock'")],
        _t23b("pqz_typed_rows"),
        "PqzPoolAspRoot",
    ),
    (
        "unbound-relayer-kept",
        [(_P23b, "  if (mode & 1 == 0) m['relayer'] = '0x${'00' * 20}';\n", "")],
        _t23b("pqz_unbound_relayer_zeroed"),
        "an unbound relayer and fee recipient",
    ),
    (
        "step1-memo-hash-taken-from-caller",
        [(_P23b, "    'memoHash': _hex(_pqzFold(f['opMemoHash'], f['commitment'], f['delivery'])),\n",
          "    'memoHash': f['opMemoHash'],\n")],
        _t23b("pqz_custody_rows"),
        "A/hidden/self",
    ),
    (
        "custody-under-another-purpose",
        [(_P23b, "  pqzPoolPurpose,\n  record: record,\n", "  purposeTag('metatx'),\n  record: record,\n")],
        _t23b("pqz_custody_rows"),
        "A/public/self",
    ),
    (
        "display-fields-unchecked",
        [(_P23b, "    _ => t.signedType == structs[row] && _only(s, const ['fields']) && _fieldsShown(t, s),\n",
          "    _ => t.signedType == structs[row] && _only(s, const ['fields']),\n")],
        _t23b("pqz_display_rows"),
        "hiddenDeposit: fee",
    ),
]
