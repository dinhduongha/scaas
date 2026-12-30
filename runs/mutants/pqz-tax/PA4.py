# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA4: op 17 over the pool circuit cache: per rate word a cache that leaves that word's terms out, the others there."""

RL = f"{PC}/pqzh/ligero/src/pool/rel.rs"
_W = "        Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _) => [\n            x.block.tax_rate_lo,\n            x.block.tax_rate_hi,\n            x.block.fee_rate_lo,\n        ],"

TASKS["PA4"] = [
    (
        f"no-terms-of-{w}",
        [(RL, _W, _W.replace(f"x.block.{w}", "0"))],
        ph("pool_tax_cache_equals_rebuild", "pool_tax_cache"),
        "word ",
    )
    for i, w in enumerate(("tax_rate_lo", "tax_rate_hi", "fee_rate_lo"))
]
