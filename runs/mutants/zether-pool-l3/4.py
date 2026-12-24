# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (pool struct builders and both digests, ZAP-0076): each killed by its row of tests/zether_pool_typed.rs.
_TY = f"{UA}/src/facade/zether_pool/typed.rs"
_E7 = f"{UA}/src/wallet/eip712.rs"
_T4 = ua_test("--no-default-features --features wallet,zether,mlock --test zether_pool_typed")
TASKS["4"] = [
    ("typ-ctx-unreduced", [(_TY, "    while x >= R {", "    while false && x >= R {")], _T4, "pool_digest_rows"),
    (
        "typ-unbound-relayer-kept",
        [(_E7, "                if mode & 1 == 0 {", "                if false {")],
        _T4,
        "exclusion_relayed_digest",
    ),
    (
        "typ-custody-under-token-domain",
        [
            (
                _E7,
                'f("recordDigest", "bytes32")]},\n        "primaryType": name,\n        "domain": {"name": crate::ua_portable::PORTABLE_DOMAIN_NAME,',
                'f("recordDigest", "bytes32")]},\n        "primaryType": name,\n        "domain": {"name": "SCaaS ZetherToken",',
            )
        ],
        _T4,
        "custody_role1_rows",
    ),
]
