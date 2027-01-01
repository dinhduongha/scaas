# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A handed request is reviewed before it is signed (PQP-0172): the comparison, the times, where the terms come from, the key."""

_F = f"{POOL}/handoff.rs"
_A = f"{POOL}/auth.rs"
_PAYOUT = "a_handed_payout_is_shown_before_it_is_signed"
_STEP = "a_handed_step_two_is_shown_before_it_is_signed"
_SAME = "            Act::Sign(Some(shown)) if *shown != now => Err(SdkError::HandoffMismatch),\n"
_WHOLE = "            Act::Sign(Some(shown)) if shown.handoff_hash != hash => Err(SdkError::HandoffMismatch),\n"


def _guard(line, cond):
    """The guard of `line` replaced by `cond`."""
    a, b = line.index(" if ") + 4, line.index(" => ")
    return line[:a] + cond + line[b:]


TASKS["review"] = [
    (
        "review-not-compared",
        [
            (_F, _WHOLE, _guard(_WHOLE, "shown.handoff_hash.is_empty()")),
            (_F, _SAME, _guard(_SAME, "shown.handoff_hash.is_empty() && now.terms.is_empty()")),
        ],
        sdk(_PAYOUT),
        "signed over another",
    ),
    (
        "only-the-times-compared",
        [
            (
                _F,
                _SAME,
                _guard(
                    _SAME, "(shown.expires_at, shown.verdict_valid_until) != (now.expires_at, now.verdict_valid_until)"
                ),
            )
        ],
        sdk(_STEP),
        "signed over another review's",
    ),
    (
        "terms-from-the-handoff",
        [
            (
                _A,
                '    let now = review(("poolNoteOut", &parties, t.opening), &asked, times, hash)?;\n',
                '    let mut now = review(("poolNoteOut", &parties, t.opening), &asked, times, hash)?;\n'
                "    now.terms = now.terms.replace(&hex(&scaas_ua::keccak256(&about.statement)), &h.statement_hash);\n",
            )
        ],
        sdk(_PAYOUT),
        "a signed field that is not shown: statementHash",
    ),
    (
        "review-signs",
        [
            (_F, "                match sign(&none) {\n", "                match sign(key) {\n"),
            (
                _F,
                "                    Ok(_) => Err(SdkError::Internal),\n",
                "                    Ok(_) => Ok(None),\n",
            ),
        ],
        sdk(_STEP),
        "the review used a key",
    ),
    (
        "signed-with-times-never-shown",
        [
            (
                _F,
                "        let Act::Sign(Some(r)) = self else {\n",
                "        let (Act::Sign(Some(r)), true) = (self, head == 0) else {\n",
            )
        ],
        sdk("the_times_shown_stand_or_are_refused"),
        "the times shown",
    ),
    (
        "handed-payout-signed-without-a-review",
        [
            (
                _A,
                "                let act = Act::Sign(Some(&review));\n",
                "                drop(review);\n                let act = Act::Sign(None);\n",
            )
        ],
        sdk(_PAYOUT),
        "signed with no review shown",
    ),
    (
        "handed-step-two-signed-without-a-review",
        [
            (
                _F,
                "                let act = Act::Sign(Some(&review));\n",
                "                drop(review);\n                let act = Act::Sign(None);\n",
            )
        ],
        sdk(_STEP),
        "signed with no review shown",
    ),
]
