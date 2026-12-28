# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task E2 (PFS-0030, PFS-0031): the link record's decoders and the form of the kept evidence."""

AUDIT = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
LINK = "clients/ua-rs/src/facade/pqz_pool/link.rs"
RECORDS = "clients/scaas-sdk/src/confidential/pqz_pool/records.rs"
# the audit over the scripted pool: its tests are built with `vectors` alone
PQZ_SDK = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"

TASKS["E2"] = [
    (
        "an-older-export-imported",
        [(AUDIT, "    if head.v != V {\n", "    if head.v > V {\n")],
        sdk(PQZ_SDK, "export_import_round_trip"),
        "AuditExportVersion",
    ),
    (
        "the-links-field-ignored",
        [(AUDIT, "        if e.nullifier_key != *key || (", "        if (")],
        sdk(PQZ_SDK, "each_item_is_taken_as_its_source_and_its_hash_say"),
        "each_item_is_taken_as_its_source_and_its_hash_say",
    ),
    (
        "landed-read-from-the-landing-place",
        [
            (
                AUDIT,
                "        crate::text::unhex(&self.proof).is_ok_and(|p| scaas_ua::keccak256(&p) == *hash)\n",
                "        self.at.is_some() && *hash != [0; 32]\n",
            )
        ],
        sdk(PQZ_SDK, "a_replacement_reads_the_link_and_is_shown_as_one"),
        "a_replacement_reads_the_link_and_is_shown_as_one",
    ),
    (
        "the-verifiers-epoch-refused",
        [(LINK, "        only_low(landed, 13)?;\n", "        only_low(landed, 9)?;\n")],
        ua("--test pqz_pool_link", "link_located_by_nullifier_key"),
        "link_located_by_nullifier_key",
    ),
    (
        "a-byte-above-the-epoch",
        [(LINK, "        only_low(landed, 13)?;\n", "        only_low(landed, 14)?;\n")],
        ua("--test pqz_pool_link", "link_located_by_nullifier_key"),
        "a byte above the record's fields",
    ),
    (
        "spend-record-one-width-short",
        [
            (
                RECORDS,
                '            List::Spends => ("s", SPEND / 32),\n',
                '            List::Spends => ("s", SPEND / 32 - 2),\n',
            )
        ],
        sdk(PQZ_SDK, "a_list_keeps_its_records_whole"),
        "a_list_keeps_its_records_whole",
    ),
    (
        "a-taxed-payout-read-as-another",
        [
            (
                AUDIT,
                "        if spend_event(s.spendEvent)? == SpendEvent::TaxedStepB {\n",
                "        if spend_event(s.spendEvent)? == SpendEvent::TaxedStepB && s.key.is_zero() {\n",
            )
        ],
        sdk(PQZ_SDK, "a_taxed_payout_is_read_by_its_record_in_every_form"),
        "a_taxed_payout_is_read_by_its_record_in_every_form",
    ),
    (
        "the-epoch-words-at-the-finalized-tag",
        [
            (
                AUDIT,
                "        let words = read_one(&pool, fin, PURPOSE, |at| {\n",
                "        let words = read_one(&pool, BlockChoice::Finalized, PURPOSE, |at| {\n",
            )
        ],
        sdk(PQZ_SDK, "audit_epochs_read_without_a_finalized_tag"),
        "audit_epochs_read_without_a_finalized_tag",
    ),
    (
        "a-blob-that-does-not-parse-told-as-no-copy",
        [
            (
                AUDIT,
                "        None => Err(PqzAnonAuditAmount::Refused),\n",
                "        None => Err(PqzAnonAuditAmount::Absent),\n",
            )
        ],
        sdk(PQZ_SDK, "a_blob_that_does_not_parse_is_refused_not_absent"),
        "a deposit's Refused",
    ),
]
