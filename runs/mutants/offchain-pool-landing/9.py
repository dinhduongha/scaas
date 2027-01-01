# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9: the step B and the auditor's link on an `OFFCHAIN` token (PQP-0143 point 4, VS-0003)."""

_OWED = "an_owed_step_is_asked_by_whom_the_verifier_admits"
_OTHER = "a_verdict_of_another_thing_sends_nothing"
_WIRE = "verdict_checked_before_attach"

TASKS["9"] = [
    (
        "step-b-asked-by-the-spender",
        [
            (
                f"{POOL}/owed.rs",
                "    let signer = KeyRef::Signed { signer: recipient };\n",
                "    let signer = KeyRef::Signed { signer: recipient };\n    let to = (on.who.ua, to).0;\n",
            )
        ],
        sdk(_OWED),
        _OWED,
    ),
    (
        "link-hash-not-compared",
        [
            (
                f"{POOL}/verifier.rs",
                "            proof_hash: v.proof_hash,\n",
                "            proof_hash: self.proof_hash,\n",
            )
        ],
        sdk(_OTHER),
        "another proofHash",
    ),
    (
        "asked-hash-not-compared",
        [(f"{SDK}/src/confidential/verdict.rs", "        || a.proof_hash != hex(&scaas_ua::keccak256(proof))\n", "")],
        sdk(_WIRE, "--test confidential_pqz"),
        "proofHash",
    ),
    (
        "owed-sent-without-a-verdict",
        [
            (
                f"{POOL}/owed.rs",
                "    let verdict = verdict((&at, &t), of_entry, &built, (&subject, Some(by)), Some(&to))?;\n",
                "    let verdict = verdict((&at, &t), of_entry, &built, (&subject, Some(by)), Some(&to))?.filter(|_| false);\n",
            )
        ],
        sdk(_OWED),
        _OWED,
    ),
]
