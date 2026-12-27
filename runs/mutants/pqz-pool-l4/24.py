# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24: a job's request authorized off the node (PQP-0104). `uncounted-member-contribution-used` is RV's and L4 PR 1's, on `signing_list`.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _m(name, file, old, new, test, why=None):
    return (name, [(file, old, new)], sdk_test(f"--lib pqz_pool::{test}", _V), why or test)


TASKS["24"] = [
    _m(
        'handoff-proof-verified-before-the-bound',
        _D + "handoff.rs",
        '    if max.is_none_or(|m| h.proof.len() / 2 > m.saturating_add(1)) {',
        '    if max.is_none() {',
        'handoff::tests::a_handed_proof_that_fails_gets_no_signature_and_is_checked_once',
    ),
    _m(
        'verification-outcome-not-remembered',
        _D + "verifier.rs",
        '            self.0.insert(key, (!failed).then_some(held));\n',
        '            _ = (key, held);\n',
        'verifier::tests::handed_proof_bounded_then_verified_once',
    ),
    _m(
        'cache-ignores-statement',
        _D + "verifier.rs",
        '            scaas_ua::keccak256(statement),\n',
        '            scaas_ua::keccak256(&statement[..0]),\n',
        'verifier::tests::handed_proof_bounded_then_verified_once',
    ),
    _m(
        'handed-valid-until-replaced',
        _D + "handoff.rs",
        '    Ok(match last.filter(usable) {',
        '    Ok(match last.filter(|v| usable(v) && *v == 0) {',
        'handoff::tests::a_handed_valid_until_is_kept_within_the_limits',
    ),
    _m(
        'handed-valid-until-over-a-limit',
        _D + "handoff.rs",
        '            && *v <= head.saturating_add(caps.1)\n',
        '',
        'handoff::tests::a_handed_valid_until_is_kept_within_the_limits',
    ),
    _m(
        'handoff-of-another-verifier',
        _D + "handoff.rs",
        '    if (handed::<32>(&h.verifier)?, h.pqz_verifier_epoch) != (side.ua, side.epoch) {',
        '    if h.pqz_verifier_epoch != side.epoch {',
        'handoff::tests::handoff_naming_another_thing_refused',
    ),
    _m(
        'handoff-of-another-epoch',
        _D + "handoff.rs",
        '    if (handed::<32>(&h.verifier)?, h.pqz_verifier_epoch) != (side.ua, side.epoch) {',
        '    if handed::<32>(&h.verifier)? != side.ua {',
        'handoff::tests::handoff_naming_another_thing_refused',
    ),
    _m(
        'handoff-of-anothers-deposit',
        _D + "handoff.rs",
        '        .filter(|d| d.depositor.0 == ua && (d.source, d.status) == (HIDDEN, SUNK));',
        '        .filter(|d| (d.source, d.status) == (HIDDEN, SUNK));',
        'handoff::tests::handoff_naming_another_thing_refused',
    ),
    _m(
        'handoff-on-a-view-handle',
        _D + "handoff.rs",
        '    on.who.tier.may(Restricted::RequestAuth)?;\n',
        '',
        'handoff::tests::only_the_depositors_signer_authorizes',
    ),
]
