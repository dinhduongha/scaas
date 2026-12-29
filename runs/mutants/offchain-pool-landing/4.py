# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 4: who signs a request, the first one and every renewal (PQP-0104, PQP-0143 point 4)."""

TASKS["4"] = [
    (
        "request-signed-by-the-notes-owner",
        [
            (
                f"{POOL}/auth.rs",
                "if *subject != recipient && *subject != relayer {",
                "if false && *subject != recipient && *subject != relayer {",
            )
        ],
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
        "new-verdict-ends-with-its-request",
        [(f"{POOL}/ask.rs", "saturating_add(if tight { 0 } else { 60 });", "saturating_add(0);")],
        sdk("a_handed_signature_is_checked_by_the_sender"),
        "a_handed_signature_is_checked_by_the_sender",
    ),
    (
        "tight-caps-not-served",
        [(f"{POOL}/ask.rs", "saturating_add(if tight { 0 } else { 60 });", "saturating_add(60);")],
        sdk("a_new_verdict_ends_with_its_request_under_tight_caps_alone"),
        "a_new_verdict_ends_with_its_request_under_tight_caps_alone",
    ),
    (
        "handed-signature-kept-in-memory-alone",
        [
            (
                f"{SDK}/src/op/submit.rs",
                "    keep_asked(sdk, a.kept()?, [&mut row, &mut copy], &mut read).await?;\n    resumed(sdk, row).await;",
                "    let kept = a.kept()?;\n    for r in [&mut row, &mut copy, &mut read] {\n"
                '        let v = r.verdict.as_mut().and_then(Value::as_object_mut);\n        v.map(|v| v.insert("asked".into(), kept.clone()));\n    }\n'
                "    resumed(sdk, row).await;",
            )
        ],
        sdk("a_handed_signature_is_on_the_row_before_it_is_used"),
        "a_handed_signature_is_on_the_row_before_it_is_used",
    ),
    (
        "late-handoff-asked",
        [
            (
                f"{POOL}/ask.rs",
                "expires > head && expires <= head.saturating_add(least.0),",
                "expires <= head.saturating_add(least.0),",
            )
        ],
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
