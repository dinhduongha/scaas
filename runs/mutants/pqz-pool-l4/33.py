# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 33: the auditor's calls, one guard removed a mutant.
_AU = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
_PG = "clients/scaas-sdk/src/confidential/pqz_pool/pages.rs"
_FT = "BlockChoice::Finalized"
_AW = "audit::world_tests"


def _t33(name, of="audit::world_tests"):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    return sdk_test(f"--offline --lib confidential::pqz_pool::{of}::{name}", f), name


def _m33(name, edits, test, of="audit::world_tests"):
    run, says = _t33(test, of)
    return (name, edits, run, says)


TASKS["33"] = [
    _m33(
        "audit-scan-own-key-derived",
        [(_PG, "if guarded && space.exposed() {", "if false && guarded && space.exposed() {")],
        "audit_scan_own_key_token_refused",
    ),
    _m33(
        "own-key-refused-after-the-pages",
        [
            (_PG, "if guarded && space.exposed() {", "if false && guarded && space.exposed() {"),
            (
                _AU,
                "    let block = st.pos.at.ok_or(SdkError::Internal)?.number;\n",
                "    if f.space.exposed() {\n        return Err(SdkError::PqzOpeningUnsupported);\n    }\n"
                "    let block = st.pos.at.ok_or(SdkError::Internal)?.number;\n",
            ),
        ],
        "audit_scan_own_key_token_refused",
    ),
    _m33(
        "own-key-refused-to-a-wallet",
        [(_PG, "if guarded && space.exposed() {", "if (guarded || true) && space.exposed() {")],
        "audit_scan_own_key_token_refused",
    ),
    _m33(
        "audit-scan-taxed-blob-to-the-untaxed-reader",
        [(_AU, "== SpendEvent::TaxedStepB {", "== SpendEvent::Ragequit {")],
        "a_taxed_payout_is_read_by_its_record_in_every_form",
    ),
    _m33(
        "unread-case-shown-as-zero",
        [
            (
                _AU,
                "=> {\n                            PqzAnonAuditLink::HistoryUnavailable\n",
                "=> {\n                            PqzAnonAuditLink::Deposit { deposit_no: 0, replacement: false }\n",
            )
        ],
        "each_unread_case_shown_as_unread",
    ),
    _m33(
        "batched-call-blamed",
        [(_AU, "verdicts.contains(&(statement, *hash))", "verdicts.len() < 2")],
        "each_unread_case_shown_as_unread",
    ),
    _m33(
        "audit-reads-keyed-by-link",
        [
            (
                _PG,
                "            for l in recs.iter().map(|s| &s.link).filter(|l| l.linked) {",
                "            for l in recs.iter().map(|s| &s.link).filter(|l| l.linked && f.auditors.contains(&self.ua)) {",
            )
        ],
        "auditor_reads_equal_a_wallets_page_reads",
    ),
    _m33(
        "another-auditors-link-read",
        [(_AU, "(*a == self.w.who.ua).then(||", "(*a != [0; 32]).then(||")],
        "a_link_not_this_auditors_or_not_landed",
    ),
    _m33(
        "owed-link-taken-as-landed",
        [(_AU, "        if !l.linked {\n", "        if l.linked && l.blob.is_zero() {\n")],
        "a_link_not_this_auditors_or_not_landed",
    ),
    _m33(
        "kept-evidence-asked-again",
        [(_AU, "            had.insert(k, e.clone());\n", "            had.insert([0; 32], e.clone());\n")],
        "auditor_reads_a_linked_withdraw",
    ),
    _m33(
        "evidence-kept-unverified",
        [
            (
                _AU,
                "        why = Unread::Mismatched;\n        // the hash alone",
                "        return Ok((Link::Unread(Unread::Mismatched), Some(e)));\n        // the hash alone",
            ),
            (
                _AU,
                "Unread::Mismatched) => PqzAnonAuditLink::Mismatched,",
                "Unread::Mismatched) => return Ok((PqzAnonAuditLink::Mismatched, e)),",
            ),
        ],
        "exported_evidence_is_verified_then_kept",
    ),
    _m33(
        "import-reads-the-history",
        [(_AU, "audit(&sdk, &req, Some(&given)).await", "{ let _ = given; audit(&sdk, &req, None).await }")],
        "exported_evidence_is_verified_then_kept",
    ),
    *(
        _m33(f"{n}-at-the-finalized-tag", [(f, a, b)], f"{t}_without_a_finalized_tag", of)
        for n, f, a, b, of, t in (
            (
                "scan",
                _PG,
                ".read_at_block_from(fin, ",
                ".read_at_block_from(BlockChoice::Finalized, ",
                "scan::tests",
                "scan",
            ),
            (
                "issuance",
                _PG,
                "read_at_block(last, PURPOSE",
                "read_at_block(BlockChoice::Finalized, PURPOSE",
                "receive::tests",
                "issuance_read",
            ),
            *(
                (
                    f"audit-{w}",
                    _AU,
                    f"let {w} = read_one({p}, fin,",
                    f"let {w} = read_one({p}, {_FT},",
                    _AW,
                    f"audit_{t}_read",
                )
                for w, p, t in (
                    ("logs", "pool", "history"),
                    ("landed", "pool", "history"),
                    ("words", "&pool", "epochs"),
                )
            ),
        )
    ),
]
