# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task E3 (PFS-0031): the auditor's reader tells the landed proof of a link by the hash its record keeps."""

AUDIT = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
LINK = "clients/ua-rs/src/facade/pqz_pool/link.rs"
# the audit over the scripted pool: its tests are built with `vectors` alone
PQZ_SDK = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
CASES = "each_item_is_taken_as_its_source_and_its_hash_say"
UNREAD = "each_unread_case_shown_as_unread"
REPLACED = "a_replacement_reads_the_link_and_is_shown_as_one"
VERDICT = "                Ok(statement) if verdicts.contains(&(statement, *hash)) => {\n"

TASKS["E3"] = [
    (
        "an-equal-hash-reported-without-the-statement",
        [(AUDIT, VERDICT, "                Ok(statement) if verdicts.iter().any(|v| v.1 == *hash) => {\n")],
        sdk(PQZ_SDK, CASES),
        CASES,
    ),
    (
        "a-verdict-over-another-proof",
        [(AUDIT, VERDICT, "                Ok(statement) if verdicts.iter().any(|v| v.0 == statement) => {\n")],
        sdk(PQZ_SDK, CASES),
        CASES,
    ),
    (
        "a-verdict-of-another-contract",
        [(AUDIT, "logs.iter().filter(|l| l.address == token);", "logs.iter().filter(|_| true);")],
        sdk(PQZ_SDK, UNREAD),
        "not the landed verdict",
    ),
    (
        "an-asked-item-with-another-hash-verified",
        [(AUDIT, "(from != Source::Given && !landed)", "false")],
        sdk(PQZ_SDK, CASES),
        CASES,
    ),
    (
        "a-replacement-refused-by-its-hash",
        [(AUDIT, "(from != Source::Given && !landed)", "!landed")],
        sdk(PQZ_SDK, REPLACED),
        REPLACED,
    ),
    (
        "a-replacement-shown-as-the-landed-one",
        [(AUDIT, "                let replacement = !landed;\n", "                let replacement = false;\n")],
        sdk(PQZ_SDK, CASES),
        CASES,
    ),
    (
        "a-replacement-over-landed-evidence",
        [(AUDIT, "        at.sort_by_key(|(e, _)| !e.landed(&hash));\n", "        at.reverse();\n")],
        sdk(PQZ_SDK, REPLACED),
        REPLACED,
    ),
    (
        "a-link-without-a-hash-read",
        [
            (
                AUDIT,
                "        if self.f.space.scope.is_some() && l.proofHash.is_zero() {\n",
                "        if false && l.proofHash.is_zero() {\n",
            )
        ],
        sdk(PQZ_SDK, UNREAD),
        UNREAD,
    ),
    (
        "a-page-without-a-hash-taken",
        [(LINK, "        if offchain && *proof_hash == [0; 32] {\n", "        if false && *proof_hash == [0; 32] {\n")],
        ua("--test pqz_pool_link", "a_links_proof_hash_and_its_statement"),
        "a_links_proof_hash_and_its_statement",
    ),
    (
        "a-link-taken-without-verification",
        [(LINK, "        verified(14, &stmt, proof)?;\n        let n = self.proven_link(&ct)", "        let n = self.proven_link(&ct)")],
        ua("--test no_oracle", "link_crafted_uv_no_proof_refused"),
        "link_crafted_uv_no_proof_refused",
    ),
]
