# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10: the notes and their labels.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::scan::tests::{name}", _V)
TASKS["10"] = [
    (
        'scan-drops-head-only-lists',
        [(_D + 'asp.rs', 'window.contains(r) || head.contains(r)', 'window.contains(r)')],
        _t('head_only_list_kept_for_the_proof_alone'),
        'assertion `left == right` failed',
    ),
    (
        'excluded-note-dropped',
        [(_D + 'scan.rs', '_ if label == LabelState::Excluded => (S::Excluded, Some(depositors)),', '_ if label == LabelState::Excluded => return Ok(None),')],
        _t('incremental_read_at_one_block'),
        'on an `Err` value: Empty',
    ),
    (
        'label-check-skipped',
        [(_D + 'scan.rs', '        if excluded {\n            return Ok(LabelState::Excluded);', '        if excluded && f.association == NAMED_ASP {\n            return Ok(LabelState::Excluded);')],
        _t('incremental_read_at_one_block'),
        'on an `Err` value: Empty',
    ),
    (
        'asp-list-bound-one-over',
        # the text's length is held to the same bound before it is decoded: one guard alone changes no answer for a `0x` text
        [
            (_D + 'asp.rs', 'bytes.len() as u64 > limit', 'bytes.len() as u64 > limit.saturating_add(1)'),
            (_D + 'asp.rs', '<= handed.limit.saturating_add(1)', '<= handed.limit.saturating_add(2)'),
        ],
        _t('asp_lists_checked_against_the_window'),
        'assertion `left == right` failed',
    ),
    (
        'asp-root-not-checked-on-chain',
        [(_D + 'asp.rs', '.filter(|(a, _)| current(&a.root))', '.filter(|(a, _)| !a.labels.is_empty())')],
        _t('asp_lists_checked_against_the_window'),
        'assertion `left == right` failed',
    ),
    (
        'later-version-not-tried',
        [(_D + 'scan.rs', 'w.tries((0, same), |v| !tried.contains(v), &mut o)', 'w.tries((0, same), |v| !tried.contains(v) && tried.is_empty(), &mut o)')],
        _t('each_kem_version_tried'),
        'assertion `left == right` failed',
    ),
    (
        'changed-record-not-tried',
        [(_D + 'scan.rs', 'w.tries((same, now.len()), |_| true, &mut o)', 'w.tries((same, now.len()), |v| !tried.contains(v), &mut o)')],
        _t('changed_words_tried_again_from_there'),
        'assertion `left == right` failed',
    ),
    (
        'used-number-not-kept',
        [(_D + 'scan.rs', '*t = k.max(*t);', '*t = k.min(*t);')],
        _t('delivered_note_found_and_shown'),
        'Name::Used',
    ),
]
