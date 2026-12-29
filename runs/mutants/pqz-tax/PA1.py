# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA1: gen_set.py's tax pool ids, tags, layouts and hint budget. The killing tests are test_gen_set.py's controls."""

GEN = f"{PC}/params/sets/gen_set.py"


def gs(name):
    return f"python3 -I {PC}/params/sets/test_gen_set.py '{name}'"


TASKS["PA1"] = [
    (
        "p2-label-for-the-mds-id",
        [
            (
                GEN,
                'lab = lab.replace("/pqzh-pool/", "/pqzh-pool-tax/")\n',
                'lab = lab.replace("/pqzh-pool/", "/pqzh-pool-tax/").replace("-mds-", "-p2-")\n',
            )
        ],
        gs("pool tax: the ids"),
        "BAD  pool tax: the ids",
    ),
    (
        "no-hint-budget",
        [(GEN, "        if pool_tax_hints(name, F, G, U)[0] <= pool_tax_hints(name, F, G, U)[1]\n", "")],
        gs("pool_tax_hint_budget"),
        "BAD  pool_tax_hint_budget",
    ),
    (
        "the-copies-carry-no-hints",
        [(GEN, "    return 16 * legs * (1 + U), 32", "    return 16 * legs, 32")],
        gs("pool_tax_hint_budget"),
        "BAD  pool_tax_hint_budget",
    ),
    (
        "a-tax-tag-in-the-pool-row",
        [
            (
                GEN,
                '        "layout": pool_layouts(c["N"]),',
                '        "layout": pool_layouts(c["N"]) + pool_tax_layouts(name)[:1],',
            )
        ],
        gs("pool tax: a layout edited"),
        "BAD  pool tax: a layout edited",
    ),
    (
        "U-left-out-of-a-preimage",
        [(GEN, '(nm, f"A0C0L0U{U}", F, G, U)', '(nm, "A0C0L0U0", F, G, U)')],
        gs("pool tax: the six tags"),
        "BAD  pool tax: the six tags",
    ),
    (
        "the-fee-group-without-its-u",
        [(GEN, '("u_pay", "u_fee")[:G]]', '("u_pay", "u_fee")[:1]]')],
        gs("pool tax: the six tags"),
        "BAD  pool tax: the six tags",
    ),
    (
        "the-tax-row-without-its-layouts",
        [(GEN, 'pool_digest_input(name, m) | {"tax_layout": pool_tax_layouts(name)}', "pool_digest_input(name, m)")],
        gs("pool tax: a layout edited"),
        "BAD  pool tax: a layout edited",
    ),
]
