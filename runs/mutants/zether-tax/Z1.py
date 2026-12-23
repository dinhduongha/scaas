# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z1: Bulletproofs at 128 bits, the generator extension."""

BP = f"{ZP}/src/bulletproofs.rs"

TASKS["Z1"] = [
    (
        "width-not-absorbed",
        [(BP, "    let mut d = (n as u32).to_be_bytes().to_vec();\n", "    let _ = n;\n    let mut d = Vec::new();\n")],
        zp("--lib", "range_width_in_transcript"),
        "the width is absorbed",
    ),
    (
        "stores-read-end-to-end",
        [
            (
                BP,
                "            gs: [&b[2..2 + NMAX], e_g].concat(),\n            hs: [&b[2 + NMAX..], e_h].concat(),\n",
                "            gs: b[2..].to_vec(),\n            hs: [e_g, e_h].concat(),\n",
            )
        ],
        zp("--lib", "tax_generators_slot_order"),
        "H_0",
    ),
    (
        "seven-rounds-at-64",
        [
            (
                BP,
                "    n.trailing_zeros() as usize\n",
                "    if n == 64 {\n        7\n    } else {\n        n.trailing_zeros() as usize\n    }\n",
            )
        ],
        zp("--lib", "range_128_roundtrip"),
        "right: 2208",
    ),
    (
        "extension-in-blob",
        [(BP, "            .chain(self.gs.iter().take(NMAX))\n", "            .chain(self.gs.iter())\n")],
        zp("--lib", "tax_generators_prefix"),
        "blob() is the built one",
    ),
    (
        "low-bits-without-the-check",
        [(BP, "    if !in_range::<C>(v, n) {\n", "    if n < 128 && !in_range::<C>(v, n) {\n")],
        zp("--lib", "range_128_rejects_2pow128"),
        "OutOfRange",
    ),
]
