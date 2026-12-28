# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 12: an msig member's part (VS-0050, VS-0051, VS-0055)."""

_I = f"{SVC}/src/msig.rs"
_K = f"{SVC}/src/key.rs"
_C = f"{SVC}/src/checks.rs"


def _m(name, old, new, test, path=_I):
    return (name, [(path, old, new)], svc("lean_msig", test), test)


TASKS["12"] = [
    _m(
        "member-signs-the-verdict-digest-directly",
        "        member_digest(self.ua, purpose_pqz_verdict(), verdict)\n",
        "        verdict\n",
        "member_answers_with_its_part_and_index",
    ),
    _m(
        "member-purpose-is-pqz-verdict",
        "        let sig = self.0.sign_ua(&purpose_member().0, &md.0);\n",
        "        let sig = self.0.sign_ua(&crate::purpose_pqz_verdict().0, &md.0);\n",
        "mldsa65_members_part_verifies_under_the_registrys_rule",
        _K,
    ),
    _m(
        "native-member-purpose-is-pqz-verdict",
        "        purpose: purpose_member(),\n",
        "        purpose: purpose_pqz_verdict(),\n",
        "member_part_digest_equals_the_registrys_member_digest",
    ),
    _m(
        "member-domain-of-the-checking-generation",
        "                generation.unwrap_or(cfg.registry_generation),\n                cfg.chain_id,\n                at.unwrap_or(cfg.registry),\n",
        "                generation.and(None).unwrap_or(cfg.registry_generation),\n                cfg.chain_id,\n"
        "                at.and(None).unwrap_or(cfg.registry),\n",
        "generation_1_msig_through_generation_2_signs_in_generation_1s_domain",
    ),
    _m(
        "part-index-fixed-0",
        "            let index = m.index;\n",
        "            let index = 0;\n",
        "member_answers_with_its_part_and_index",
        _C,
    ),
    _m(
        "msig-row-deleted",
        "            if verifier != self.ua {\n                continue;\n            }\n",
        "",
        "msig_row_read_by_two_members_row_stays_both_parts_published",
        f"{SVC}/src/mailbox.rs",
    ),
    _m(
        "pq-verdict-purpose-is-member",
        "            .sign_ua(&crate::purpose_pqz_verdict().0, &digest.0)\n",
        "            .sign_ua(&purpose_member().0, &digest.0)\n",
        "mldsa65_member_part_is_no_verdict_and_a_verdict_no_member_part",
        _K,
    ),
]
