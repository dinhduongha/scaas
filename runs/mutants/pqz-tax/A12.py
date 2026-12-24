# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A12: the taxed payment's vector rows and their checkers: a changed row, and a negative row that verifies."""

import re

_DIR = "smartcontracts/vectors/pqz/n2304-kmax4096"
_KAT = "PQZ_SET=n2304-kmax4096 python3 smartcontracts/vectors/pqz/pqz_kat.py --check"
_OFF = (
    f"cd {PC}/ffi/offchain && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test --release --offline -j2"
    " --test offchain negative_rows_reject"
)


def _last(file, key, after=""):
    """The first line `"key": "0x…"` of `file` after the text `after`, its last hex digit changed."""
    s = Path(f"{_DIR}/{file}").read_text()
    i = s.index(after) if after else 0
    m = re.compile(rf'"{key}": "(?:0x)?[0-9a-f]+"').search(s, i)
    d = m[0][-2]
    old = s[i : m.end()] if after else m[0]
    return (f"{_DIR}/{file}", old, old[:-2] + ("1" if d == "0" else "0") + '"')


def _harmless():
    """The first row of negative.json's tax_rows with no edit left: its honest case, which verifies."""
    s = Path(f"{_DIR}/negative.json").read_text()
    i = s.index('"name": "S0F0A0: opTag of op 1"')
    j = s.index('"input_bytes"', i)
    k = s.index('"edits": [', i)
    end = s.rindex("]", k, j)
    return (f"{_DIR}/negative.json", s[i : end + 1], s[i:k] + '"edits": []')


TASKS["A12"] = [
    ("statement-byte", [_last("proof_pqzl_tax.json", "stmt")], _KAT, "S0F0A0"),
    ("group-seed-of-an-opening", [_last("opening.json", "coins", '"tax": {')], _KAT, "coins"),
    ("a-negative-row-that-verifies", [_harmless()], _OFF, "offchain.rs"),
]
