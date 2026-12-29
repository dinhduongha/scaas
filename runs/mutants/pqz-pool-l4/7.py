# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7: the pool's reads, whole and at one final block.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::scan::tests::{name}", _V)
TASKS["7"] = [
    (
        'fetch-only-own-pointers',
        [(_D + 'pages.rs', '            .filter(|(_, d)| d.source == HIDDEN)\n', '            .filter(|(_, d)| d.source == HIDDEN && d.depositor.0 == self.ua)\n')],
        _t('two_wallets_with_different_matches_make_equal_reads'),
        'two_wallets_with_different_matches_make_equal_reads',
    ),
    (
        'scan-at-head',
        [(_D + 'pages.rs', 'read_at_block_from(fin,', 'read_at_block_from(BlockChoice::Latest,')],
        _t('two_wallets_with_different_matches_make_equal_reads'),
        'assertion `left == right` failed',
    ),
    (
        'pointer-bound-one-over',
        [(_D + 'pages.rs', 'let code = code_within(pool, at, ptr, most).await?;\n    match', 'let code = code_within(pool, at, ptr, most + 1).await?;\n    match')],
        _t('pointer_one_byte_over_refused_and_failed_over'),
        'assertion `left == right` failed',
    ),
    (
        'failover-drops-what-was-read',
        [(_D + 'scan.rs', '                Stop::Failed(e) => {\n', '                Stop::Failed(e) => {\n                    st = State { pos: super::pages::Pos { asked: st.pos.asked.clone(), ..was.pos.clone() }, ..was.clone() };\n')],
        _t('a_node_lost_at_any_request_hands_over'),
        'no page of the first node was ever kept',
    ),
]
