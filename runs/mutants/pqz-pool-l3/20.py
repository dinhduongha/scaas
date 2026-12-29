# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 20 (PQP-0112, PQP-0114, PQP-0126): the relayed step 1's rebuilt PqzAuth, the digest a cosigner compares, the exclusion's
# chain word, a group's custody terms and the export's publish step, each killed by its named test, run alone (feature vectors),
# with that test's own failure text.
_R20 = f"{UA}/src/facade/pqz_pool/relayed.rs"


def _t20(target, name):
    return ua_test(f"--features vectors --test {target} -- --exact {name}")


TASKS["20"] = [
    (
        "envelope-skips-auth-rebuild",
        [(_R20, "    shown_is(step1_digest(domain, stmt, m)? == digest)?;\n", "    let _ = (step1_digest(domain, stmt, m), digest);\n")],
        _t20("pqz_pool_deposit", "envelope_not_signed_when_fields_rebuild_other_auth"),
        "other auth: batch",
    ),
    (
        "env-compares-the-record-digest",
        [(_R20, "attested(v, &domain.chain_uid, by)?.0,", "{\n            let (d, p, _) = attested(v, &domain.chain_uid, by)?;\n            super::custody::custody_deposit_typed_data(&d, p.as_ref())?.struct_hash()?\n        }")],
        _t20("pqz_pool_deposit", "group_envelope_signed_on_the_attested_deposit_digest"),
        "PolicyRefused",
    ),
    (
        "exclude-expect-skips-chainword",
        [(f"{UA}/src/wallet/pool/exclusion.rs", 'if word(td.message().get("chainUid"))? != ', 'if false && word(td.message().get("chainUid"))? != ')],
        _t20("pqz_pool_typed", "exclude_refused_on_changed_term"),
        "signed: chainUid",
    ),
    (
        "group-kem-version-default-signs",
        [(f"{UA}/src/wallet/pool/group_record.rs", "if !shown.custody_terms || group_of", "if group_of")],
        _t20("pqz_pool_typed", "group_kem_version_needs_custody_terms"),
        "the custody terms not shown",
    ),
    (
        "export-step-for-scope-0-only",
        [(f"{UA}/src/facade/pqz_pool/viewkey.rs", "publish_step: Some(PUBLISH_STEP)", "publish_step: (scope == 0).then_some(PUBLISH_STEP)")],
        _t20("pqz_pool_viewkey", "export_terms_name_the_publish_step_for_every_form"),
        "version/1",
    ),
]
