# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 4: who signs a request, the first one and every renewal (PQP-0104, PQP-0143 point 4). `sdk` is 3.py's."""

TASKS["4"] = [
    (
        "request-signed-by-the-notes-owner",
        [(f"{POOL}/auth.rs", "if *subject != recipient && *subject != relayer {", "if false && *subject != recipient && *subject != relayer {")],
        sdk("a_payout_is_signed_by_a_party_of_it_alone"),
        "a_payout_is_signed_by_a_party_of_it_alone",
    ),
    (
        "renewal-proves-again",
        [
            (
                f"{POOL}/ask.rs",
                "let (about, head) = (self.about()?, self.head);\n        let (expires, until)",
                "let (mut about, head) = (self.about()?, self.head);\n"
                "        if !self.kept.lives.is_empty() {\n            about.proof.push(0);\n        }\n        let (expires, until)",
            )
        ],
        sdk("a_late_signature_asks_nothing_and_the_next_one_lands"),
        "a_late_signature_asks_nothing_and_the_next_one_lands",
    ),
    (
        "handed-signature-not-checked",
        [
            (
                f"{POOL}/ask.rs",
                "if !on.asked_by((sdk, &self.chain), &l, &about.subject).await? {",
                "if on.asked_by((sdk, &self.chain), &l, &about.subject).await.is_err() {",
            )
        ],
        sdk("a_handed_signature_is_checked_by_the_sender"),
        "a_handed_signature_is_checked_by_the_sender",
    ),
    (
        "late-handoff-asked",
        [(f"{POOL}/ask.rs", "expires > head && expires <= head.saturating_add(least.0),", "expires <= head.saturating_add(least.0),")],
        sdk("a_handed_signature_is_checked_by_the_sender"),
        "a_handed_signature_is_checked_by_the_sender",
    ),
    (
        "parts-of-two-requests-assembled",
        [
            (
                f"{POOL}/verifier.rs",
                ".filter(|l| l.expected == *v && l.verifier == newest.verifier)",
                ".filter(|l| l.verifier == newest.verifier)",
            ),
            (
                f"{POOL}/verifier.rs",
                "let prefix = self.assembled(v, &parts)?;",
                "let prefix = (self.assembled(v, &parts)?).or(Some(UASig {\n                key_data: vec![],\n"
                "                signature: vec![],\n                members: parts.clone(),\n            }));",
            ),
        ],
        sdk("parts_of_two_valid_until_never_combine"),
        "parts_of_two_valid_until_never_combine",
    ),
]
