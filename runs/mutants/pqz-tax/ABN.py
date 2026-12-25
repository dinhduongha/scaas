# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The node's part of the auditor-by-sender plan's Task 3 (3P, 3Z) and the role-holder level plan's Task RH4."""

_FLAGS = 'pos(&row.fields, "auditorCheck")\n        .and_then(|i| vals[i].as_uint())'
_MISSING = 'src.ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,'
_OLD_SHAPE = (
    'src.or_else(|| p.contains("auditorUA").then(|| ZERO.get_or_init(|| json!(format!("{:#x}", B256::ZERO)))))'
    '.ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,'
)
_OLD = [
    (f"{NODE}/typed.rs", _MISSING, _OLD_SHAPE),
    (
        f"{NODE}/typed.rs",
        "    let mut vals: Vec<Val> = Vec::new();\n    for (ty, n) in &row.fields {",
        "    static ZERO: std::sync::OnceLock<Value> = std::sync::OnceLock::new();\n"
        "    let mut vals: Vec<Val> = Vec::new();\n    for (ty, n) in &row.fields {",
    ),
]
TASKS["ABN"] = [
    ("3p-old-shape-pqz-job-accepted", _OLD, node("auditor_job_shape_pqz"), "auditor_job_shape_pqz"),
    ("3z-old-shape-zether-job-accepted", _OLD, node("auditor_job_shape_zether"), "auditor_job_shape_zether"),
    (
        "3p-not-assigned-made-final",
        [(f"{NODE}/guard.rs", '["AuditorNotListed(", "AuditorNotAssigned("]', '["AuditorNotListed("]')],
        node("auditor_payment_verdicts_pqz"),
        "AuditorNotAssigned(",
    ),
    (
        "3p-a-version-above-the-current-made-final",
        [(f"{NODE}/guard.rs", "return if signed < current {", "return if signed != current {")],
        node("auditor_payment_verdicts_pqz"),
        "AUDITOR_KEY_MOVED",
    ),
    (
        "3p-the-shared-auditor-asked",
        [(f"{NODE}/guard.rs", "match names_auditor(w) {", "match names_auditor(w).filter(|_| false) {")],
        node("auditor_checks_ask_for_the_named_auditor"),
        "auditor_checks_ask_for_the_named_auditor",
    ),
    (
        "3p-index-keeps-a-reorganised-event",
        [
            (
                f"{NODE}/store/sqlite.rs",
                '"DELETE FROM auditor_event WHERE chain_key = ? AND contract = ? AND block >= ?"',
                '"DELETE FROM auditor_event WHERE chain_key = ? AND contract = ? AND block > ? + 9"',
            )
        ],
        node("auditor_index_answers_after_changes_and_a_reorg"),
        "auditor_index_answers_after_changes_and_a_reorg",
    ),
    (
        "3p-index-an-entry-without-an-auditor-given-one",
        [(f"{NODE}/indexer.rs", "if f.bit(32) {", "if f.bit(31) {")],
        node("auditor_index_reads_the_entries_records"),
        "entry 3 has no auditor",
    ),
    (
        "rh4-out-of-range-level-undecoded",
        [
            (
                f"{NODE}/abi.rs",
                "        error RoleHolderLevelInvalid(uint8 level);",
                "        error RoleHolderLevelInvalid(uint16 level);",
            )
        ],
        node("error_signatures_are_the_contracts"),
        "IGovernance::RoleHolderLevelInvalid",
    ),
    (
        "rh4-consumption-check-skipped",
        [
            (
                f"{NODE}/guard.rs",
                "        Ok(true) => return Verdict::Consumed(None),\n        Ok(false) => {}",
                "        Ok(_) => {}",
            )
        ],
        node("role_holder_level_verdicts"),
        "role_holder_level_verdicts",
    ),
]
