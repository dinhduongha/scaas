# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P1: the taxed credit's link."""

SIGMA = f"{PL}/src/tax_sigma.rs"

TASKS["P1"] = [
    (
        "L5-over-leg-0-alone",
        [(SIGMA, "s.legs.iter().map(|l| l.z_v).sum()\n    };", "s.legs[0].z_v\n    };")],
        pool("tax_link", "tax_link_sum_binding"),
        "tax_link_sum_binding",
    ),
    (
        "L4-removed",
        [
            (
                SIGMA,
                "eqs.retain(|(name, _)| skip.eq != Some(name.0));",
                "eqs.retain(|(name, _)| skip.eq != Some(name.0) && name.0 != TaxEq::L4);",
            )
        ],
        pool("tax_link", "tax_link_each_equation"),
        "tax_link_each_equation",
    ),
    (
        "one-gamma-for-every-leg",
        [
            (
                SIGMA,
                'Zeroizing::new((0..m).map(|_| Fr::rand(rng)).collect());\n        tr.log("tax credit", 2, &GAMMA',
                'Zeroizing::new(vec![Fr::rand(rng); m]);\n        tr.log("tax credit", 2, &GAMMA',
            )
        ],
        pool("tax_link", "tax_link_draws_recorded"),
        "tax_link_draws_recorded",
    ),
    (
        "the-recipient-comparison-removed",
        [
            (
                SIGMA,
                "if self.legs.iter().any(|(y, ua)| zether_ua(y) != *ua) {",
                "if self.legs.iter().any(|(y, ua)| zether_ua(y) != *ua && y.is_zero()) {",
            )
        ],
        pool("tax_link", "tax_recipient_key_each_leg"),
        "tax_recipient_key_each_leg",
    ),
    (
        "equal-keys-between-neighbours-only",
        [
            (
                SIGMA,
                "self.legs[..i].iter().any(|l| l.0 == self.legs[i].0)",
                "i > 0 && self.legs[i - 1].0 == self.legs[i].0",
            )
        ],
        pool("tax_link", "tax_equal_keys_each_pair"),
        "tax_equal_keys_each_pair",
    ),
]
