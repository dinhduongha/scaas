# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A payment from a PQZ balance built again on its nonce (OPL-0005, ABS-0007). The rules shared with Zether are its list's.
_P = "clients/scaas-sdk/src/confidential/pqz_debit.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"


def _t(test):
    return sdk_test(f"--test confidential_pqz {test}", _V), test


def _m(name, old, new, test):
    return (name, [(_P, old, new)], *_t(test))


TASKS["R"] = [
    _m(
        'rebuild-of-another-payment',
        'let same = |t: &[u8]| key.is_payment_tag(t, w);',
        'let same = |t: &[u8]| Ok::<_, SdkError>(key.is_payment_tag(t, w)? || !t.is_empty());',
        'pqz_rebuild_is_the_refused_payment_only',
    ),
    # held twice: by `refused`, whose names of this family have no refused proof, and by `holds`; either alone holds it
    (
        'rebuild-after-a-refused-proof',
        [
            (_P, 'reopened(&sdk, e, reads, same, |_| false).await?', 'reopened(&sdk, e, reads, same, |_| true).await?'),
            (
                'clients/scaas-sdk/src/op/row.rs',
                "true => names(why, KEY_MOVED) || names(why, STATEMENT_MOVED),",
                "true => names(why, REJECTED) || names(why, KEY_MOVED) || names(why, STATEMENT_MOVED),",
            ),
        ],
        *_t('pqz_rebuild_is_the_refused_payment_only'),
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
