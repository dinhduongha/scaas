# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z7: the taxed inner-product verifier, its slot order and its width."""

IPA = "smartcontracts/evm/src/zether/ZetherTaxInnerProduct.sol"


def fg(path, name):
    """One forge test of `smartcontracts/evm`, by its file and name."""
    return f"cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH {CAPPED}forge test --match-path {path} --match-test {name}"


_wide = (
    "            _copy(pts, 67 * p, e, 0, 64 * p); // G_64 … G_127: slots 67 to 130\n"
    "            _copy(pts, 131 * p, b, 66 * p, 64 * p); // H_0 … H_63: slots 131 to 194\n"
    "            _copy(pts, 195 * p, e, 64 * p, 64 * p); // H_64 … H_127: slots 195 to 258\n"
)

TASKS["Z7"] = [
    (
        "the-two-blobs-end-to-end",
        [(IPA, _wide, "            _copy(pts, 67 * p, b, 66 * p, 64 * p);\n            _copy(pts, 131 * p, e, 0, 128 * p);\n")],
        fg("test/zether/ZetherTaxIpa.t.sol", "test_tax_generators_slot_order"),
        "G_i, i >= 64",
    ),
    (
        "the-width-from-the-proof-length",
        [
            (
                IPA,
                "        uint256 ext = 3 + 2 * width;\n",
                "        width = proof.length == _len(N128, _pointBytes()) ? N128 : N64;\n        uint256 ext = 3 + 2 * width;\n",
            )
        ],
        fg("test/zether/ZetherTaxIpa.t.sol", "test_proof128_alone"),
        "a 128-bit proof at width 64",
    ),
]
