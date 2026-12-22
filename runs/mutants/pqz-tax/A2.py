# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A2: gen_set.py's tax ids, digests, lengths and codes. The killing tests are test_gen_set.py's `tax:` controls."""

GEN = f"{PC}/params/sets/gen_set.py"


def gs(name):
    return f"python3 -I {PC}/params/sets/test_gen_set.py '{name}'"


_ids = '        assert re.fullmatch(rf"{pre}\\d+", out[s].rsplit("/", 1)[1])'
TASKS["A2"] = [
    (
        "split-label-for-the-unsplit-id",
        [
            (
                GEN,
                "    return {s: (lab, keccak256(lab.encode())) for s, lab in out.items()}",
                '    return {s: (lab, keccak256(out["pqzl_tax_split" if s == "pqzl_tax" else s].encode())) for s, lab in out.items()}',
            )
        ],
        gs("tax: the two labels of a set (control)"),
        "BAD  tax: the two labels",
    ),
    (
        "tax-header-in-the-built-digest",
        [(GEN, "    d = pqzl(RELS)\n", '    d = pqzl(RELS + ("tax000",))\n')],
        gs("tax: a tax header edited"),
        "BAD  tax: a tax header edited",
    ),
    (
        "split-id-in-PqzSetIds",
        [(GEN, 'PqzlTaxId = "{ids(s)["pqzl_tax"][1].hex()}"', 'PqzlTaxId = "{ids(s)["pqzl_tax_split"][1].hex()}"')],
        gs("tax: the two labels of a set (control)"),
        "BAD  tax: the two labels",
    ),
    (
        "F-dropped-from-the-length",
        [(GEN, "128 * (4 + F + A * (2 + F))", "128 * (4 + A * (2 + F))")],
        gs("tax: the op tag"),
        "BAD  tax: the op tag",
    ),
    (
        "A-dropped-from-the-length",
        [(GEN, "pk * (5 + 2 * F + A + S)", "pk * (5 + 2 * F + S)")],
        gs("tax: the op tag"),
        "BAD  tax: the op tag",
    ),
    (
        "two-forms-one-code",
        [(GEN, "return 0x10 | S << 2 | F << 1 | A", "return 0x10 | S << 2 | F << 1")],
        gs("tax: the op tag"),
        "BAD  tax: the op tag",
    ),
    (
        "a-built-code",
        [(GEN, "return 0x10 | S << 2 | F << 1 | A", "return S << 2 | F << 1 | A")],
        gs("tax: the op tag"),
        "BAD  tax: the op tag",
    ),
    (
        "label-version-unchecked",
        [(GEN, _ids, "        assert True")],
        gs("a label without its version"),
        "BAD  tax: the two labels of a set: a label without its version",
    ),
    (
        "a-carry-too-many",
        [(GEN, "(2 + F) * (22 * 4 + 21 * 22)", "(2 + F) * (22 * 4 + 22 * 22)")],
        gs("tax: the bound rows"),
        "BAD  tax: the bound rows' bits",
    ),
]
