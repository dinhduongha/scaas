# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (derivation rows, clientkeys): each killed by its row of clients/clientkeys/test/zether-pool-derive.test.js.
_ZP = "clients/clientkeys/src/zether-pool.js"
_T5 = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-derive.test.js"
_SEED = "one seed's branches, F_s"
TASKS["5"] = [
    ("drv-expand-32", [(_ZP, "H(s, EMPTY, info, 64);", "H(s, EMPTY, info, 32);")], _T5, _SEED),
    ("drv-no-redraw", [(_ZP, "    if (v !== 0n) return v;", "    return v;")], _T5, "the module's re-draw"),
    (
        "drv-rho-without-owner",
        [(_ZP, 'sized(salt, 16, "salt"), fr32(a)),', 'sized(salt, 16, "salt")),')],
        _T5,
        "the module's ρ: own",
    ),
    (
        "drv-dk-from-ivkseed",
        [(_ZP, "diversifier(k === 0 ? ivk : ivkSeedV(ivk, v), k);", "diversifier(ivk, k);")],
        _T5,
        "the module's d_k",
    ),
    (
        "drv-version-little-endian",
        [(_ZP, "export const u64be = (v) => be(v, 8);", "export const u64be = (v) => be(v, 8).reverse();")],
        _T5,
        "0x0102030405060708",
    ),
    (
        "drv-check-without-dedications",
        [
            (
                _ZP,
                "export const viewKeyCheck = (body) => sha256(concatBytes(CHECK_TAG, body));",
                "export const viewKeyCheck = (body) => sha256(concatBytes(CHECK_TAG, body.subarray(0, HEAD + tail(body[1]))));",
            )
        ],
        _T5,
        "the import's rows",
    ),
    # the V2 rows (ZAP-0087's second Change of 2026-12-14, controller call 297)
    (
        "drv-check-v1",
        [(_ZP, 'const CHECK_TAG = u("SCAAS-ZAP-VIEWKEY-V2");', 'const CHECK_TAG = u("SCAAS-ZAP-VIEWKEY-V1");')],
        _T5,
        "the view-key wire form",
    ),
    (
        "drv-known-unordered",
        [
            (
                _ZP,
                '      if (i > 0 && k.knownVersions[i - 1] >= v) fail("Argument", "knownVersions not strictly ascending");\n',
                "",
            )
        ],
        _T5,
        "known/out-of-order",
    ),
]
