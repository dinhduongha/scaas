# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 33: the auditor's calls, one guard removed a mutant.
_AU = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
_PG = "clients/scaas-sdk/src/confidential/pqz_pool/pages.rs"


def _t33(name):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    return sdk_test(f"--offline --lib confidential::pqz_pool::audit::world_tests::{name}", f), name


def _m33(name, edits, test):
    run, says = _t33(test)
    return (name, edits, run, says)


TASKS["33"] = [
    _m33(
        "own-key-derived-unaccepted",
        [(_PG, "if auditor && space.exposed() {", "if false && auditor && space.exposed() {")],
        "own_key_without_an_opening_refused_whole",
    ),
    _m33(
        "own-key-refused-after-the-pages",
        [
            (_PG, "if auditor && space.exposed() {", "if false && auditor && space.exposed() {"),
            (
                _AU,
                "    let block = st.pos.at.ok_or(SdkError::Internal)?.number;\n",
                "    if f.space.exposed() {\n        return Err(SdkError::PqzOpeningUnsupported);\n    }\n"
                "    let block = st.pos.at.ok_or(SdkError::Internal)?.number;\n",
            ),
        ],
        "own_key_without_an_opening_refused_whole",
    ),
    _m33(
        "own-key-refused-to-a-wallet",
        [(_PG, "if auditor && space.exposed() {", "if (auditor || true) && space.exposed() {")],
        "own_key_without_an_opening_refused_whole",
    ),
    _m33(
        "taxed-amount-read-as-untaxed",
        [(_AU, "== SpendEvent::TaxedStepB {", "== SpendEvent::Ragequit {")],
        "taxed_payout_amount_not_read",
    ),
    _m33(
        "unread-case-shown-as-zero",
        [
            (
                _AU,
                "Unread::HistoryUnavailable => PqzAnonAuditLink::HistoryUnavailable,",
                "Unread::HistoryUnavailable => PqzAnonAuditLink::Deposit { deposit_no: 0 },",
            )
        ],
        "each_unread_case_shown_as_unread",
    ),
    _m33(
        "batched-call-blamed",
        [(_AU, "direct && i == 0", "direct || i > 0")],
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
        [(_AU, "            had.insert(k);\n", "")],
        "auditor_reads_a_linked_withdraw",
    ),
    _m33(
        "evidence-kept-unverified",
        [
            (
                _AU,
                "                            Link::Unread(u) => why = u,\n",
                "                            Link::Unread(_) => return Ok((PqzAnonAuditLink::Mismatched, Some(e))),\n",
            )
        ],
        "exported_evidence_is_verified_then_kept",
    ),
    _m33(
        "import-reads-the-history",
        [(_AU, "audit(&sdk, &req, Some(given)).await", "{ let _ = given; audit(&sdk, &req, None).await }")],
        "exported_evidence_is_verified_then_kept",
    ),
]
