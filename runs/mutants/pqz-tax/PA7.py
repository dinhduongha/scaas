# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA7: the taxed payout's vector rows: one changed cell per reader, a stale input, op 17 out of the exported table."""

import re

_V = f"smartcontracts/vectors/pqz-pool/{SET}"
_TYPED = "pqz-pool-typed.test.js"


def _cell(file, need, key):
    """The first line of `file` that holds `need`, with the last hex digit of its value `key` changed."""
    line = next(x for x in Path(f"{_V}/{file}").read_text().splitlines() if need in x and f'"{key}":"0x' in x)
    new = re.sub(
        rf'("{key}":"0x[0-9a-f]*)([0-9a-f])"', lambda m: f'{m[1]}{"1" if m[2] == "0" else "0"}"', line, count=1
    )
    return (f"{_V}/{file}", line, new)


_PAY = _cell("derive.json", '"auditor":null', "seedPay")
_GRP = _cell("derive.json", '"g":2', "seedGrp")
_CTX = _cell("typed.json", '"struct":"PqzPoolPayWithTax"', "ctx")
_KAT = f"python3 smartcontracts/vectors/pqz/pqz_kat.py --check --pool {SET}"
_FORGE = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path 'test/pqz/pool/PqzPoolTyped.t.sol' --match-test"

TASKS["PA7"] = [
    ("derive-seedPay-js", [_PAY], ck("tax.pool-seeds.test.js", f"{SET}: every"), "seed"),
    ("derive-seedGrp-js", [_GRP], ck("tax.pool-seeds.test.js", f"{SET}: every"), "seed"),
    ("derive-seedPay-rust", [_PAY], ffi("pool_tax_groups", "derive_rows"), "pool_tax_groups.rs"),
    ("derive-seedGrp-rust", [_GRP], ffi("pool_tax_groups", "derive_rows"), "pool_tax_groups.rs"),
    ("typed-ctx-js", [_CTX], ck(_TYPED, "a taxed payout"), "NOTE-OUT-TAX"),
    ("typed-ctx-forge", [_CTX], f"{_FORGE} test_payWithTax_ctxRows", "FAIL"),
    ("typed-ctx-kat", [_CTX], _KAT, "NOTE-OUT-TAX"),
    (
        "stmt-word-kat",
        [_cell("stmts.json", '"relation":"NOTE-OUT-TAX"', "stmt")],
        _KAT,
        "NOTE-OUT-TAX",
    ),
    (
        "stmt-word-rust",
        [_cell("stmts.json", '"relation":"NOTE-OUT-TAX"', "stmt")],
        ffi("pool_vectors", "proofs_check"),
        "pool_vectors.rs",
    ),
    ("stale-input", [_PAY], f"cd {CK} && node scripts/pqz-pool-vectors.mjs --check typed", "STALE_INPUT"),
    (
        "op-17-out-of-the-table",
        [
            (
                f"{PC}/ffi/src/lib.rs",
                "    pool::rows()\n        .iter()\n",
                "    pool::rows()\n        .iter()\n        .filter(|r| r.op != 17)\n",
            )
        ],
        ffi("pool_vectors", "exported_rows_are_the_vector_keys"),
        "pool_vectors.rs",
    ),
]
