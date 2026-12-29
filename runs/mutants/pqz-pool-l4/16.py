# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 16: the view keys: an export's gate and its reads, an import's name and its check. The request on a view handle is Task 13's.
_D = "clients/scaas-sdk/src/confidential/pqz_pool/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _m(name, file, old, new, test, why=None):
    return (name, [(file, old, new)], sdk_test(f"--lib pqz_pool::{test}", _V), why or test)


TASKS["16"] = [
    _m(
        'tier-gate-after-the-check',
        _D + "viewkey.rs",
        '    state.tier.may_export(form)?;\n    state.compared()?;\n',
        '    state.compared()?;\n    state.tier.may_export(form)?;\n',
        'scan::tests::a_view_keys_export_waits_for_its_check_and_its_versions',
        'ViewKeyCheckUnconfirmed',
    ),
    _m(
        'export-skips-the-dedications-gate',
        _D + "viewkey.rs",
        '    if !d.confirmed || !read {',
        '    if !read {',
        'viewkey::tests::an_export_waits_for_the_list_and_every_listed_version',
    ),
    _m(
        'export-reads-before-the-gate',
        _D + "viewkey.rs",
        '    if !state.dedications.confirmed {',
        '    if !state.dedications.confirmed && !reads_versions(form) {',
        'scan::tests::a_view_keys_export_waits_for_its_check_and_its_versions',
    ),
    _m(
        'export-skips-the-version-read',
        _D + "viewkey.rs",
        '(true, Some(l)) => l.iter().all(',
        '(true, Some(l)) => l.is_empty() || l.iter().any(',
        'viewkey::tests::an_export_waits_for_the_list_and_every_listed_version',
    ),
    _m(
        'per-version-export-reads-the-list',
        _D + "viewkey.rs",
        '    !matches!(form, Tier::Version(_))\n',
        '    form != Tier::Spend\n',
        'scan::tests::view_keys_exported_imported_and_scanned_with',
    ),
    _m(
        'export-drops-the-known-versions',
        _D + "viewkey.rs",
        '            d.known.iter().copied().collect(),\n',
        '            d.known.iter().copied().filter(|v| *v == 0).collect(),\n',
        'viewkey::tests::the_bytes_are_the_vectors_and_leave_on_confirmed_terms_alone',
    ),
    _m(
        'export-notice-always-shown',
        _D + "viewkey.rs",
        'lines.extend((!registered).then_some(NONE_REGISTERED));',
        'lines.extend((!registered || !d.known.is_empty()).then_some(NONE_REGISTERED));',
        'viewkey::tests::an_export_waits_for_the_list_and_every_listed_version',
    ),
    _m(
        'bytes-for-another-check',
        _D + "viewkey.rs",
        '        Some(c) if c.eq_ignore_ascii_case(&out.check) => {',
        '        Some(c) if !c.is_empty() => {',
        'scan::tests::view_keys_exported_imported_and_scanned_with',
    ),
    _m(
        'view-handle-of-another-ua-exports',
        _D + "viewkey.rs",
        '            if same(s) != same(&v.scope) {',
        '            if same(s).1 != same(&v.scope).1 {',
        'scan::tests::a_view_keys_export_waits_for_its_check_and_its_versions',
    ),
    _m(
        'import-named-as-another-key',
        _D + "viewkey.rs",
        '    if state.tier != form {\n        return Err(SdkError::Argument);\n    }\n',
        '',
        'scan::tests::view_keys_exported_imported_and_scanned_with',
    ),
    _m(
        'import-before-the-notice',
        _D + "viewkey.rs",
        '        if !told {\n',
        '        if !told && scope.seed.is_empty() {\n',
        'scan::tests::view_keys_exported_imported_and_scanned_with',
    ),
    _m(
        'check-confirmation-not-kept',
        _D + "viewkey.rs",
        '    keep(&at, &v.h, of, name, &Compared { check }).await?;\n',
        '    _ = (&at, of, name, Compared { check });\n',
        'scan::tests::a_view_keys_export_waits_for_its_check_and_its_versions',
    ),
    _m(
        'another-check-confirms',
        _D + "viewkey.rs",
        '            Some((check, ok)) if check == value => {',
        '            Some((_, ok)) if *value != [0; 32] => {',
        'viewkey::tests::an_imported_handle_exports_nothing_until_its_check_was_compared',
    ),
    _m(
        'view-handle-confirm-keeps-entries',
        _D + "request.rs",
        '        if tier != Tier::Spend {\n            return Ok(out);\n        }\n',
        '',
        'viewkey::tests::an_imported_handle_exports_nothing_until_its_check_was_compared',
    ),
]
