# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A payment from a PQZ balance built again on its nonce (OPL-0005, ABS-0007). The rules shared with Zether are its list's.
_P = "clients/scaas-sdk/src/confidential/pqz_debit.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _m(name, old, new, test):
    return (name, [(_P, old, new)], sdk_test(f"--test confidential_pqz {test}", _V), test)


TASKS["R"] = [
    _m(
        'rebuild-of-another-payment',
        'Ok(key.1.is_payment_tag(t, w)?)',
        'Ok(key.1.is_payment_tag(t, w)? || !t.is_empty())',
        'pqz_rebuild_is_the_refused_payment_only',
    ),
    _m(
        'rebuild-after-a-refused-proof',
        'reopened(&sdk, e, reads, same, |_| false).await?',
        'reopened(&sdk, e, reads, same, |_| true).await?',
        'pqz_rebuild_is_the_refused_payment_only',
    ),
    _m(
        'rebuild-of-another-amount',
        'Form::Single { to, amount } => Some(vec![(*to, amount.to_string())]),',
        'Form::Single { to, .. } => Some(vec![(*to, String::new())]),',
        'pqz_rebuild_is_the_refused_payment_only',
    ),
    _m(
        'changed-auditor-not-shown',
        'was.filter(|w| *w != hex(&named.ua))',
        'was.filter(|w| w.is_empty() && *w != hex(&named.ua))',
        'pqz_payment_rebuilt_for_the_auditor_of_now',
    ),
]
