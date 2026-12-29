# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks D1 and D7 (the group's end): the class mapping, and the checked member call."""

_TAX = "clients/ua-rs/src/tax.rs"
_POLICY = "clients/ua-rs/src/wallet/policy.rs"
_UASIG = "clients/ua-rs/src/wallet/uasig.rs"

TASKS["D1"] = [
    (
        "first-match-taken",
        [
            (
                _TAX,
                "        (None, [_, ..], _) | (None, [], StatedTax::Nothing) => Err(TaxRefusal::ClassRequired),",
                "        (None, [id, ..], _) => live(*id).ok_or(TaxRefusal::ClassNotLive),\n"
                "        (None, [], StatedTax::Nothing) => Err(TaxRefusal::ClassRequired),",
            )
        ],
        ua("--offline --no-default-features --test tax_rule an_invoice_maps"),
        "an_invoice_maps_to_the_classes_it_matches",
    ),
    (
        "exact-class-inexact-amount",
        [(_TAX, "        if u128::from(self.rate_hi) * n + PPM * u128::from(self.cap) < t {", "        if false {")],
        ua("--offline --no-default-features --test tax_rule an_invoice_maps"),
        "an_invoice_maps_to_the_classes_it_matches",
    ),
]
TASKS["D7"] = [
    (
        "a-leaf-signs-for-the-outer-structure",
        [(_UASIG, "sig: leaf(*key, m, &p.member.id, &inner_msg)?,", "sig: leaf(*key, m, ua, &inner_msg)?,")],
        ua("--offline --features vectors --test wallet_uasig tax_member_checked_call"),
        "tax_member_checked_call",
    ),
    (
        "tax-class-not-compared",
        [(_POLICY, '                ("taxClass", (*tax_class).into()),\n', "")],
        ua("--offline --features vectors --test wallet_uasig tax_member_checked_call"),
        "taxClass",
    ),
]
