# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA2: op 17's names, tags, ids, lengths, builder and decoder in pqz-stmt."""

POOL = f"{PC}/stmt/src/pool.rs"


def sp(name):
    return (
        f"CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path {PC}/stmt/Cargo.toml --release --offline -j2"
        f" --features set-{SET} --test pool_decode {name}"
    )


TASKS["PA2"] = [
    (
        "a-rate-and-a-party-swapped-in-the-encoder",
        [
            (
                POOL,
                "                words.iter().for_each(|x| w.word(x));",
                "                [0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11].iter().for_each(|&i: &usize| w.word(&words[i]));",
            )
        ],
        sp("pool_tax_block_order"),
        "taxAccount",
    ),
    (
        "fee-words-without-a-fee-leg",
        [(f"{PC}/stmt/src/tax.rs", "        if !b.fee_leg() {", "        if false {")],
        sp("pool_tax_every_rule_rejects"),
        "feeRateLo",
    ),
    (
        "fee-payee-not-the-tags",
        [(POOL, "    if b.fee_leg() != fee_leg {", "    if false && b.fee_leg() != fee_leg {")],
        sp("pool_tax_every_rule_rejects"),
        "feePayee",
    ),
    (
        "op-17-under-the-pool-id",
        [
            (
                POOL,
                "        OP_POOL_NOTE_OUT_TAX => is_pool_tax_id(id),",
                "        OP_POOL_NOTE_OUT_TAX => is_pool_tax_id(id) || is_pool_id(id),",
            )
        ],
        sp("pool_tax_id_serves_only_tax"),
        "Err(Id)",
    ),
    (
        "the-tax-id-under-every-op",
        [
            (
                POOL,
                "        _ => is_pool_id(id),",
                "        _ => is_pool_tax_id(id) || is_pool_id(id),",
            )
        ],
        sp("pool_tax_id_serves_only_tax"),
        "Err(Id)",
    ),
    (
        "groups-left-out-of-the-length",
        [(POOL, "nv * (legs + a + c + g.len())", "nv * (legs + a + c + g.len() * 0 + 1)")],
        sp("pool_tax_len"),
        "pool_tax_len",
    ),
]
