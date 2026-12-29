# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11 (ZAP-0076's wire forms, the payer's checks; first commit): each killed by its row of tests/zether_pool_wire.rs
# (delivery.json's sealing.requests / resends; feature vectors for the decode counter).
_W = f"{UA}/src/facade/zether_pool/wire.rs"
_T11 = ua_test("--features vectors --test zether_pool_wire")
TASKS["11"] = [
    (
        # each field's length checked only after it is decoded
        "wire-length-after-parse",
        [
            (
                _W,
                '        if s[i].len() != 2 + 2 * len || !s[i].starts_with("0x") {',
                '        if !s[i].starts_with("0x") {',
            ),
            (
                _W,
                "        out[i] = from_hex(s[i]).ok_or(Error::Argument)?;",
                "        out[i] = from_hex(s[i]).filter(|b| b.len() == form[i].1).ok_or(Error::Argument)?;",
            ),
        ],
        _T11,
        "a field decoded before its length",
    ),
    (
        "req-chainword-unchecked",
        [(_W, "    if arr::<32>(&c) != *chain_uid || arr::<20>(&t) != *token {", "    if arr::<20>(&t) != *token {")],
        _T11,
        "foreign/chain",
    ),
    (
        "req-kemhash-unchecked",
        [(_W, "    if crate::keccak256(&pk) != arr::<32>(&h) {", "    if false {")],
        _T11,
        "kemPk/not-its-hash",
    ),
]
