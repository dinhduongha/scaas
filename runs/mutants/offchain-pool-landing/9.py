# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9: the step B and the auditor's link on an `OFFCHAIN` token (PQP-0143 point 4, VS-0003)."""

_OWED = "an_owed_step_is_asked_by_whom_the_verifier_admits"
_OTHER = "a_verdict_of_another_thing_sends_nothing"

TASKS["9"] = [
    (
        "step-b-asked-by-the-spender",
        [
            (
                f"{POOL}/owed.rs",
                "    let (subject, by) = party(!door, &o.relayer, &to, &r)?;\n",
                "    let (subject, by) = party(!door, &o.relayer, &on.who.ua, &r)?;\n",
            )
        ],
        sdk(_OWED),
        _OWED,
    ),
    (
        "link-hash-not-compared",
        [(f"{SDK}/src/confidential/verdict.rs", "        || a.proof_hash != hex(&scaas_ua::keccak256(proof))\n", "")],
        sdk(_OTHER),
        "another proofHash",
    ),
    (
        "owed-sent-without-a-verdict",
        [
            (
                f"{POOL}/owed.rs",
                "    let verdict = verdict((&at, &t), of_entry, &built, (&subject, Some(by)))?;\n",
                "    let verdict = verdict((&at, &t), of_entry, &built, (&subject, Some(by)))?.filter(|_| false);\n",
            )
        ],
        sdk(_OWED),
        _OWED,
    ),
]
