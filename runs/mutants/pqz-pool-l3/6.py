# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (PQP-0090's issuance check and published record, PQP-0092's payer checks): each mutant killed by its named test
# of tests/pqz_pool_request.rs, run alone (feature vectors: its derivation, proving and signature counters), with that
# test's own failure text. The shared check is wallet/pool/issue.rs (one for both families, controller call 6).
_REQ = f"{UA}/src/facade/pqz_pool/request.rs"
_ISSUE = f"{UA}/src/wallet/pool/issue.rs"
_PORTABLE = f"{UA}/src/ua_portable.rs"


def _t6(path):
    return ua_test(f"--features vectors --test pqz_pool_request -- --exact {path}")


TASKS["6"] = [
    (
        "issue-skips-same-seed",
        [(_ISSUE, "if crate::keccak256(&kem_pk) != *registered {", "if false {")],
        _t6("issue_refused_kempkhash_of_other_seed"),
        "another seed's kemPkHash",
    ),
    (
        "issue-bundle-skips-openkemhash",
        [(_REQ, "if b.scope != 1 && b.open_kem_hash != Some(r.open_kem_hash) {", "if false {")],
        _t6("issue_refused_bundle_off_record"),
        "failed: openKemHash",
    ),
    (
        "issue-ignores-agreement",
        [(_REQ, "reads_agreed.then_some(()).ok_or(Error::Argument)", "{\n    let _ = reads_agreed;\n    Ok(())\n}")],
        _t6("issue_refused_nodes_disagree"),
        "reads that disagree",
    ),
    (
        "payer-skips-token",
        [(_REQ, "if self.token != t.token {", "if false {")],
        _t6("payer_refuses_other_token"),
        "another token",
    ),
    (
        "note-only-allows-hidden-payout",
        [
            (
                _REQ,
                "let b = self.bundle.as_ref().ok_or(Error::Argument)?;",
                "let Some(b) = self.bundle.as_ref() else {\n            return Ok(());\n        };",
            )
        ],
        _t6("note_only_request_refused_for_hidden_payout"),
        "note-only for a hidden payout",
    ),
    (
        "request-signed-before-check",
        [
            (
                _ISSUE,
                "        let (ua, chain_uid, token) = self.pool();\n        if (r.ua, r.family,",
                "        let early = signed(key, r);\n"
                "        let (ua, chain_uid, token) = self.pool();\n        if (r.ua, r.family,",
            ),
            # re-anchored after B6 (its own-seed check sits between the shown terms and the signature)
            (_ISSUE, "        }\n        signed(key, r)\n    }\n", "        }\n        early\n    }\n"),
        ],
        _t6("published_request_ak_of_other_seed_not_signed"),
        "nothing signed",
    ),
    (
        "request-digest-omits-kempkhash",
        [(_PORTABLE, "            &self.kem_pk_hash,\n            &word(self.k as u64),", "            &word(self.k as u64),")],
        _t6("request_digest_rows_zero_and_nonzero_word"),
        "the row's hashStruct",
    ),
    (
        "issue-signs-any-kempkhash",
        [
            (
                _ISSUE,
                "        if r.a_k != a_k {\n            return Err(Error::Argument);\n        }\n"
                "        if r.kem_pk_hash != [0; 32] && r.kem_pk_hash != *registered {",
                "        if r.a_k != a_k {\n            return Err(Error::Argument);\n        }\n        if false {",
            )
        ],
        _t6("issue_refuses_any_other_kempkhash"),
        "another kemPkHash word",
    ),
    (
        "issue-seq-unchecked",
        [
            (
                _ISSUE,
                "        if r.seq != count {\n            return Err(Error::Argument);\n        }\n        self.sign(",
                "        let _ = count;\n        self.sign(",
            )
        ],
        _t6("issue_refused_seq_not_current_count"),
        "seq not the count",
    ),
    (
        "payer-skips-openkemhash",
        [(_REQ, "if b.scope != 1 && b.open_kem_hash != Some(open) {", "if false {")],
        _t6("payer_refuses_bundle_field"),
        "failed: openKemHash",
    ),
    (
        "address-matrix-from-caller",
        [
            (
                _REQ,
                "    if (t.set, t.matrix) != (set, m) {\n        return Err(Error::PqzSetMismatch);\n    }\n    Ok((set, m))",
                "    let _ = (set, m);\n    Ok((t.set, t.matrix))",
            )
        ],
        _t6("address_at_the_psid_instance"),
        "the other matrix named",
    ),
]
