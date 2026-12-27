# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11: the lines.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::scan::tests::{name}", _V)
TASKS["11"] = [
    (
        'line-stops-at-zero-change',
        [(_D + 'lines.rs', '        while l.end == End::Live {\n', '        while l.end == End::Live && l.notes.last().is_none_or(|n| n.v.as_deref() != Some("0")) {\n')],
        _t('obligation_kept_at_zero_change'),
        'assertion `left == right` failed',
    ),
    (
        'spent-note-shown',
        [(_D + 'lines.rs', '            let Some(s) = self.spend(&nf)? else { break };', '            let Some(s) = self.spend(&nf)?.filter(|_| l.received.is_none()) else { break };')],
        _t('payee_restore_finds_the_change_after_a_withdraw'),
        'assertion `left == right` failed',
    ),
    (
        'obligation-ends-with-the-line',
        [(_D + 'scan.rs', '            End::Ragequit if !owes => return Ok(None),', '            End::Ragequit => return Ok(None),')],
        _t('obligation_kept_at_zero_change'),
        'obligation_kept_at_zero_change',
    ),
    (
        'incoming-tier-sums-a-balance',
        [
            (
                _D + 'scan.rs',
                'match incoming || matches!(l.end, End::Ragequit | End::Waiting) {',
                'match matches!(l.end, End::Ragequit | End::Waiting) {',
            )
        ],
        _t('view_tiers_show_no_balance'),
        'assertion `left == right` failed',
    ),
    (
        'full-tier-spendable',
        [(_D + 'scan.rs', '                    _ => S::Watched,', '                    _ => S::Spendable,')],
        _t('view_tiers_show_no_balance'),
        'assertion `left == right` failed',
    ),
    (
        'unverified-amount-as-known',
        [(_D + 'scan.rs', 'Some(w) if !s.w_verified =>', 'Some(w) if !s.w_verified && w.is_empty() =>')],
        _t('hidden_own_deposit_unknown_and_its_spends_unverified'),
        'assertion `left == right` failed',
    ),
    (
        'revocable-note-spendable',
        [(_D + 'scan.rs', '            _ if f.creator && !own => (S::Revocable, None),\n', '')],
        _t('creator_and_payee_after_a_hidden_spend_of_a_passed_note'),
        'assertion `left == right` failed',
    ),
    (
        'unpassed-note-revocable',
        [(_D + 'scan.rs', 'is_some_and(|(_, n)| !n.beta)', 'is_some_and(|(_, n)| !n.beta && n.k == 0)')],
        _t('outgoing_and_unpassed'),
        'assertion `left == right` failed',
    ),
]
