# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8: the kept read, carried on and begun again.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::scan::tests::{name}", _V)
TASKS["8"] = [
    (
        'cache-survives-reorg',
        [(_D + 'pages.rs', 'if short || !f.canonical {', 'if short {')],
        _t('reorged_delivery_read_again'),
        "the other chain's delivery",
    ),
    (
        'completion-log-skipped',
        [(_D + 'pages.rs', 'let named = done.iter().copied().filter(|n| !landed(n));', 'let named = done.iter().copied().filter(|n| !landed(n) && *n == u64::MAX);')],
        _t('incremental_read_at_one_block'),
        'incremental_read_at_one_block',
    ),
    (
        'exclusion-epoch-not-compared',
        [(_D + 'pages.rs', 'let excluded = pos.epoch != Some(f.epoch);', 'let excluded = pos.epoch.is_none();')],
        _t('incremental_read_at_one_block'),
        'assertion `left == right` failed',
    ),
    (
        'notes-root-not-compared',
        [(_D + 'pages.rs', '    if root != json!(hex(f.root.as_slice())) {\n        return Ok(false);\n', '    if root != json!(hex(f.root.as_slice())) && f.leaves == 0 {\n        return Ok(false);\n')],
        _t('inconsistent_pages_discarded_and_failed_over'),
        'assertion `left == right` failed',
    ),
    (
        'sweep-every-second-day',
        [(_D + 'pages.rs', 'pos.swept.saturating_add(SWEEP)', 'pos.swept.saturating_add(2 * SWEEP)')],
        _t('pending_pages_swept_once_a_day'),
        'assertion `left == right` failed',
    ),
    (
        'kept-read-of-another-policy-used',
        [(_D + 'kept.rs', '.all(|by| pool.accepts(by, PURPOSE))', '.all(|by| pool.accepts(by, PURPOSE) || !by.agreed)')],
        _t('kept_reads_of_another_policy_not_used'),
        "nothing shown on one node's word",
    ),
    (
        'stopped-read-keeps-nothing',
        [(_D + 'scan.rs', '            kept.commit(&on.at, &st, None, vec![], BTreeSet::new())\n                .await?;\n', '')],
        _t('a_stopped_read_keeps_its_place'),
        'read twice',
    ),
]
