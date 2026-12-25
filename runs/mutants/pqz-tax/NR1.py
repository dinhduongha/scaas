# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the review of the node round's part 1 (rows M-1 to M-10, S-1 to S-5)."""

_CEILING = "match s.ceiling.filter(|_| live.is_some()) {"
_STAYS = node("a_renewed_taxed_debit_stays_under_its_fee_ceiling")
TASKS["NR1"] = [
    (
        "m1-the-ceiling-ends-with-the-verdict",
        [
            (
                f"{NODE}/submit.rs",
                _CEILING,
                "match s.ceiling.filter(|_| live.as_ref().is_some_and(|w| w.valid_until >= now())) {",
            )
        ],
        _STAYS,
        "replaced, never above",
    ),
    ("m1-the-gap-fill-keeps-the-ceiling", [(f"{NODE}/submit.rs", _CEILING, "match s.ceiling {")], _STAYS, "the gap-fill"),
]
