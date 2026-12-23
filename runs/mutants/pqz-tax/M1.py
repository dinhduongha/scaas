# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""MOK-0002 (spec 2026-12-23-pqz-msig-opening-keys; plan 2026-12-23-pqz-msig-opening M1, its pqz-core and clientkeys part):
the held key's opening KEM seed. Run at the group's end (A14)."""

_OPEN = f"{PC}/ffi/src/opening.rs"
_JS = f"{CK}/src/pqzopen.js"
_HELD = ck("pqz-three-keys.test.js", "MOK-0002")

TASKS["M1"] = [
    (
        "token-out-of-the-info",
        [(_OPEN, "        token.map_or(&[][..], |t| &t[..]),\n", "        &[][..],\n")],
        ffi("opening", "held_kem_seed_rows"),
        "held_kem_seed_rows",
    ),
    (
        "held-label-the-single-keys",
        [(_OPEN, 'b"scaas.kem.pqz-opening-held.1"', 'b"scaas.kem.pqz-opening.1"')],
        ffi("opening", "held_kem_seed_rows"),
        "the single-key label",
    ),
    (
        "js-token-out-of-the-info",
        [
            (
                _JS,
                '    asBytes(ua, 32, "ua"),\n    asBytes(chainUid, 32, "chainUid"),\n    token === undefined ? new Uint8Array(0) : asBytes(token, 20, "token"),\n',
                '    asBytes(ua, 32, "ua"),\n    asBytes(chainUid, 32, "chainUid"),\n    new Uint8Array(0),\n',
            )
        ],
        _HELD,
        "MOK-0002",
    ),
    (
        "js-held-label-the-single-keys",
        [(_JS, '"scaas.kem.pqz-opening-held-token.1"', '"scaas.kem.pqz-opening-token.1"')],
        _HELD,
        "MOK-0002",
    ),
]
