# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17: group custody: the attestation, the check, and what a cosigner keeps.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _m(name, file, old, new, test, why=None):
    return (name, [(file, old, new)], sdk_test(f"--lib pqz_pool::custody::tests::{test}", _V), why or test)


TASKS["17"] = [
    _m(
        'role3-checked-against-the-handed-attestation',
        _D + "custody.rs",
        '    let kept = kept_of(at, h, version).await?;\n',
        '    let mut kept = kept_of(at, h, version).await?;\n    kept.truncate(0);\n',
        'an_approved_version_is_kept_and_holds_the_request',
    ),
    _m(
        'no-kept-attestation-approves',
        _D + "custody.rs",
        '        None if v == json!("notVerified") => Ok(None),\n',
        '        None if v == json!("notVerified") => Ok(a.get("member").and_then(Value::as_str).map(str::to_owned)),\n',
        'an_approved_version_is_kept_and_holds_the_request',
    ),
    _m(
        'attest-leaks-argument',
        _D + "custody.rs",
        '    let mut out = h.call("poolCustodyAttest", &body, &keys).map_err(refused)?;',
        '    let mut out = h.call("poolCustodyAttest", &body, &keys)?;',
        'a_member_attests_what_its_seed_built_and_nothing_else',
    ),
    _m(
        'cust-role1-payee-unchecked',
        _D + "custody.rs",
        '                set(&mut q, "payee", (*p).clone())?;\n',
        '                _ = set(&mut json!({}), "payee", (*p).clone());\n                _ = &mut q;\n',
        'a_cosigner_reads_who_holds_a_deposit',
    ),
    _m(
        'unapproved-attestation-kept',
        _D + "custody.rs",
        '    let version = approve_version(g, record, a)?;\n',
        '    let version = approve_version(g, record, a).or_else(|_| number(record, "version"))?;\n',
        'an_approved_version_is_kept_and_holds_the_request',
    ),
    _m(
        'attestations-of-every-version-read',
        _D + "custody.rs",
        'key.starts_with(&prefix(version)));',
        'key.starts_with(prefix(version).split_at(4).0));',
        'an_approved_version_is_kept_and_holds_the_request',
    ),
]
