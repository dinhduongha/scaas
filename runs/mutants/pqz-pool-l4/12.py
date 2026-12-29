# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12: the notes held apart, and the import.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::scan::tests::{name}", _V)
TASKS["12"] = [
    (
        'unrequested-swept',
        [(_D + 'scan.rs', 'apart: (!requested).then_some(PqzAnonApart::Unrequested)', 'apart: (!requested && k.is_none()).then_some(PqzAnonApart::Unrequested)')],
        _t('unrequested_note_held_apart'),
        'assertion `left == right` failed',
    ),
    (
        'restored-history-taken-as-whole',
        [(_D + 'scan.rs', 'Ok(whole.then(|| of.collect()))', 'Ok(Some(of.collect()).filter(|_| whole || !whole))')],
        _t('unrequested_note_held_apart'),
        'assertion `left == right` failed',
    ),
    (
        'duplicate-nullifier-shown',
        [(_D + 'scan.rs', '                if twice {\n', '                if twice && n.k.is_none() {\n')],
        _t('duplicate_nullifier_note_kept_apart'),
        'assertion `left == right` failed',
    ),
    (
        'refused-opening-kept',
        [(_D + 'scan.rs', 'if new && !(refused && import) {', 'if new {')],
        _t('import_of_a_revoked_note_refused'),
        'Name::Entry',
    ),
    (
        'imported-opening-deleted',
        [(_D + 'scan.rs', '            mark: POOL_ENTRY_REOPENABLE,\n        });', '            mark: POOL_ENTRY_IMPORTED,\n        });')],
        _t('replacement_at_a_reused_position'),
        'replacement_at_a_reused_position',
    ),
    (
        'opening-unbounded',
        [(_D + 'scan.rs', 't.len() <= OPENING_MAX', 't.len() <= OPENING_MAX + 1')],
        _t('import_refused_locally'),
        'assertion `left == right` failed',
    ),
    (
        'import-of-another-note-given',
        [(_D + 'scan.rs', '        .find(|n| shown_id(&n.id) == at)\n', '        .find(|n| shown_id(&n.id).0 == at.0)\n')],
        _t('pending_imports_complete_in_reverse_order'),
        'assertion `left == right` failed',
    ),
]
