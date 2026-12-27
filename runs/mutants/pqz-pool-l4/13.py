# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 13 to 16's receiving calls: a request's gate and address number, the dedications, the publication, the published request,
# the first receive, and the request of a view handle. The engine is both pools' (`receive.rs`): what it decides for the Zether
# pool is in runs/mutants/zether-pool-l4/{12,13,I,L}.py.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_E = "clients/scaas-sdk/src/confidential/receive.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _m(name, file, old, new, test, why=None):
    return (name, [(file, old, new)], sdk_test(f"--lib pqz_pool::receive::tests::{test}", _V), why or test)


_FIRST = 'first_receive_steps_and_a_dedicated_version_1'
_ONE = 'a_version_is_dedicated_to_one_pool_over_all_chains'
_RESTORED = 'a_restored_wallet_waits_for_its_confirmation'
_K = 'the_next_address_number_is_above_every_one_seen'
_POINT = 'dedication_point_read_from_own_ua_log_after_restore'
_READ = 'published_request_read_and_verified'
_LATE = 'late_dedication_republishes_after_its_record'
_VIEW = 'a_view_handle_issues_only_for_what_its_key_carries'
_KEY = 'a_hidden_payout_names_the_current_key'
_A_K = 'request_a_k_differs_per_hash_matrix'

TASKS["13"] = [
    # the gate
    _m('request-skips-the-gate', _E, "        F::may_issue(&list, &me.pair, version)?;\n", "", _RESTORED),
    _m('issue-before-the-confirmation', _D + "request.rs", "Tier::Spend => self.confirmed && known(&version),", "Tier::Spend => true,", _RESTORED),
    _m('confirm-accepts-1025', _D + "request.rs", "if entries.len() > POOL_VIEW_DEDICATIONS_MAX {", "if entries.len() > POOL_VIEW_DEDICATIONS_MAX + 1 {", _RESTORED, "1,025"),
    _m('confirm-takes-an-unlisted-version', _D + "request.rs", "if !on.contains(&e.version) || !of_handle", "if !of_handle", _RESTORED, "a version its chain does not list"),
    _m('confirm-takes-a-contradiction', _D + "request.rs", " || others.any(|o| o.against(e)) {", " || others.any(|_| false) {", _RESTORED, "two versions of one pool"),
    _m('dedication-compares-token-only', _D + "request.rs", "let same = held == Some(p);", "let same = held.is_some_and(|h| h.1 == p.1);", _ONE),
    _m('two-pairs-under-one-version', _D + "receive.rs", "Some(_) => Err(SdkError::KemVersionDedicated),", "Some(l) => list.publish(p.version, l.first().copied(), p.listed),", _ONE, "two pools"),
    _m('version-of-another-pool-issues', _D + "request.rs", "        (own && free)\n", "        own\n", _ONE),
    _m('pool-under-another-version-issues', _D + "request.rs", "        (own && free)\n", "        free\n", _ONE),
    _m('used-version-dedicated', _D + "receive.rs", "p.version, Some(*pool), p.listed)", "p.version, Some(*pool), false)", _ONE),
    _m('version-1-of-another-pool-published', _D + "request.rs", "            None => held.is_some(),\n", "            None => false,\n", _FIRST),
    _m('plan-of-the-other-pool-submitted', _E, "    if r.family != F::FAMILY {", "    if false {", _FIRST, "the same steps"),
    _m('key-of-another-seed-issues', _E, "        if own(version)? != *hash {", "        if own(version)? != *hash && false {", _A_K, "KemKeyNotOwn"),
    # the address number
    _m('number-already-issued-taken', _D + "receive.rs", "    if k < next {\n", "    if k == 0 {\n", _K),
    _m('own-requests-forgotten', _D + "receive.rs", "        n => issued(n),\n", "        _ => None,\n", _K),
    _m('scanned-number-forgotten', _D + "receive.rs", "        Name::Used { version, k } => Some((*version, *k)),\n", "        Name::Used { .. } => None,\n", _K),
    _m('published-numbers-not-counted', _D + "receive.rs", "seen.chain(published.iter().copied())", "seen", _K),
    _m('only-the-last-request-counted', _E, "if F::EVERY_REQUEST { REQUESTS_MAX } else { 1 }", "1", _K),
    _m('number-not-kept', _D + "receive.rs", "    if take {\n", "    if false {\n", _K),
    # the payout bundle
    _m('no-key-offers-none', _D + "pages.rs", "        if offers && own.is_none() {", "        if false {", _KEY, "PayoutBundleNotCurrent"),
    _m('hidden-payout-dropped', _D + "receive.rs", "    let bundle = t.bundle()?;\n", "    let bundle = t.bundle()?.filter(|_| false);\n", _KEY),
    _m('hidden-payout-of-a-published-request', _E, "    if req.hidden_payout && call != C::Request {", "    if false {", _KEY),
    # the display
    _m('dedication-log-unfiltered', _D + "receive.rs", "        .topic1(B256::from(ua))\n", "", _POINT),
    _m('missing-logs-refuse', _D + "receive.rs", "pool.logs_back(filter, u64::MAX).await.unwrap_or_default();", "pool.logs_back(filter, u64::MAX).await.unwrap();", _POINT, "called `Result::unwrap()`"),
    _m('earlier-names-a-dedicated-version', _D + "receive.rs", "before.filter(shared).copied()", "before.copied()", _POINT),
    # a published request
    _m('pending-shown-as-published', _E, "published: f.latest(),", "published: f.latest().or(pending.first().map(|p| p.version)),", _READ),
    _m('second-address-word-not-read', _E, "    if family != 1 {\n", "    if family == 0 {\n", _READ),
    _m('republication-sent-before-the-record-landed', _E, "    if !here.versions.contains_key(&o.waits_for) {", "    if here.versions.is_empty() {", _LATE),
    _m('key-unnamed-by-default', _E, "                kem_pk_hash: match req.unnamed_key {", "                kem_pk_hash: match !req.unnamed_key {", _LATE),
    # a view handle
    _m('request-skips-the-carried-entry-check', _D + "receive.rs", "    list.before_reads(state.tier, &pool, version)?;\n", "", _VIEW, "read before it refused"),
    _m('view-request-without-the-check', _D + "receive.rs", "    state.compared()?;\n    let r = view.request(", "    let r = view.request(", _VIEW, "ViewKeyCheckUnconfirmed"),
    _m('view-request-past-an-unknown-version', _D + "receive.rs", "    list.may_issue(state.tier, &pool, version, &f.order)?;\n", "    list.may_issue(state.tier, &pool, version, &[])?;\n", _VIEW),
    _m('view-request-without-version-1', _D + "receive.rs", ".filter(|_| f.versions.contains_key(&1))", ".filter(|_| true)", _VIEW, "AnonTierRefused"),
    _m('view-request-number-not-kept', _D + "receive.rs", "    index(view.handle(), &on.at, &f.requests, (version, Some(k)), true).await?;\n", "", _VIEW),
]
