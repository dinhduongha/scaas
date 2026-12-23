# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z4: the reference verifier without a leg's range proof, the decoder without a bound."""

_skip = "        if skip == Some(Check::Range(r.row)) {\n"


def neg(name):
    return zp("--test tax_negative", name)


def bound(name, line):
    return (name, [(TAX, line, line.replace("PPM,", "u128::MAX,").replace("W64 - 1,", "u128::MAX,"))])


TASKS["Z4"] = [
    *(
        (
            f"verifier-without-proof-{row}",
            [(PROOF, _skip, _skip.replace("(r.row)) {", f"(r.row)) || r.row == {row} {{"))],
            neg("tax_wrap_rows"),
            f"{leg}*: ACCEPTED",
        )
        for row, leg in ((1, "N"), (2, "T"), (3, "F"))
    ),
    (
        *bound("decoder-without-the-rate-bound", '            (Check::TaxRateLo, self.tax_rate_lo, PPM, "tax: taxRateLo"),\n'),
        neg("tax_decoder_fixtures"),
        "TaxRateLo 1: ACCEPTED",
    ),
    (
        "decoder-without-the-fee-bound",
        [(TAX, "        if fee >= W64 && skip != Some(Check::Fee) {\n", "        if false && fee >= W64 && skip != Some(Check::Fee) {\n")],
        neg("tax_decoder_fixtures"),
        "Fee: ACCEPTED",
    ),
    (
        *bound("decoder-without-the-floor-bound", '            (Check::TaxFloor, self.tax_floor, W64 - 1, "tax: taxFloor"),\n'),
        neg("tax_decoder_fixtures"),
        "TaxFloor 2: ACCEPTED",
    ),
    (
        "header-fee-out-of-the-balance",
        [(PROOF, "        (g, m.z_b + c * Fr::<C>::from(fee)),\n", "        (g, m.z_b + c * Fr::<C>::from(st.header.fee)),\n")],
        neg("tax_decoder_fixtures"),
        "Fee: not accepted without Fee",
    ),
]
