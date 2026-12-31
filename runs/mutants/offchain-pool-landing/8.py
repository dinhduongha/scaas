# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 8: the public withdraw and the step A on an `OFFCHAIN` token (PQP-0143 points 1 and 4, VS-0003)."""

_SPEND = "an_offchain_first_spend_is_asked_by_its_party"
_MERGED = "no_merged_spend_is_built_for_an_offchain_token"

TASKS["8"] = [
    (
        "merged-form-on-offchain",
        [
            (
                f"{POOL}/spend.rs",
                "    if t.offchain && form == Form::Merged {\n",
                "    if false && t.offchain && form == Form::Merged {\n",
            )
        ],
        sdk(_MERGED),
        "merged",
    ),
    (
        "spend-sent-without-a-verdict",
        [
            (
                f"{POOL}/spend.rs",
                "    let verdict = super::auth::verdict((&at, &t), of_entry, &built, (&subject, Some(by)), None)?;\n",
                "    let verdict = super::auth::verdict((&at, &t), of_entry, &built, (&subject, Some(by)), None)?.filter(|_| false);\n",
            )
        ],
        sdk(_SPEND),
        _SPEND,
    ),
    (
        "spend-asked-by-the-notes-owner",
        [
            (
                f"{POOL}/spend.rs",
                "    let (subject, by) = party(!by_gateway, &o.relayer, &word(&recipient)?, &r.scan)?;\n",
                "    let (subject, by) = party(!by_gateway, &o.relayer, &word(&r.scan.ua)?, &r.scan)?;\n",
            )
        ],
        sdk(_SPEND),
        "Handed",
    ),
    (
        "own-account-not-the-party",
        [(f"{POOL}/spend.rs", "party(!by_gateway, &o.relayer,", "party(false, &o.relayer,")],
        sdk(_SPEND),
        "Own",
    ),
]
