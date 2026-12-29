# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (PQP-0126's view keys: the wire form, the export after its confirmation, the import's checks, the entries and
# knownVersions; Task 4's review carry: the tier KEM key's store id): each mutant killed by its named test of
# tests/pqz_pool_viewkey.rs (feature vectors), run alone, with that test's own failure text.
_VK = f"{UA}/src/facade/pqz_pool/viewkey.rs"
_KEYS = f"{UA}/src/facade/pqz_pool/keys.rs"
_KEM = f"{UA}/src/wallet/kem.rs"


def _t3(path):
    return ua_test(f"--features vectors --test pqz_pool_viewkey -- --exact {path}")


TASKS["3"] = [
    (
        "import-skips-check",
        [(_VK, "    if check_of(body) != *check {\n        return Err(Error::Argument);\n    }\n", "")],
        _t3("import_stale_check_refused"),
        "stale/o",
    ),
    (
        "dedication-one-pool-per-version-per-chain",
        [
            (
                _VK,
                "|| *by_version.entry(e.version).or_insert(pool) != pool",
                "|| *by_version.entry((e.chain_uid, e.version)).or_insert(pool) != pool",
            )
        ],
        _t3("dedication_list_form"),
        "dedications/one-version-two-chains export",
    ),
    (
        "export-skips-confirmation",
        [
            (
                _VK,
                "        None => None,\n",
                "        None => {\n            b.extend_from_slice(&check);\n            Some(b)\n        }\n",
            )
        ],
        _t3("export_refused_unconfirmed"),
        "full/default: bytes before the confirmation",
    ),
    (
        "export-tier-unchecked",
        [(_VK, "    export_allowed(held, want)?;\n", "")],
        _t3("no_export_above_own_tier"),
        "full -> full",
    ),
    (
        "import-parses-before-length",
        [
            (
                _VK,
                "    if b.len() != length_of(b)? {\n        return Err(Error::Argument);\n    }\n"
                "    PARSES.with(|n| n.set(n.get() + 1));\n",
                "    PARSES.with(|n| n.set(n.get() + 1));\n"
                "    if b.len() != length_of(b)? {\n        return Err(Error::Argument);\n    }\n",
            )
        ],
        _t3("import_length_before_parse"),
        "short: parsed before the length",
    ),
    (
        "import-skips-kem-rebuild",
        [(_VK, "    if !covered {\n        return Err(Error::Argument);\n    }\n", "    let _ = covered;\n")],
        _t3("per_version_import_off_record_refused"),
        "not listed",
    ),
    (
        "dedication-count-1025",
        [
            (
                _VK,
                "    if entries.len() > POOL_VIEW_DEDICATIONS_MAX {",
                "    if entries.len() > POOL_VIEW_DEDICATIONS_MAX + 1 {",
            ),
            (_VK, "    if n > POOL_VIEW_DEDICATIONS_MAX {", "    if n > POOL_VIEW_DEDICATIONS_MAX + 1 {"),
        ],
        _t3("dedications_1024_accepted_1025_refused"),
        "1025 export",
    ),
    (
        "per-version-export-carries-root",
        [
            (
                _KEYS,
                "(_, Branch::IvkV(v)) => out.extend(payment_kem_seed(kem, v)?.iter()),",
                "(_, Branch::IvkV(_)) => out.extend(kem),",
            )
        ],
        _t3("view_key_fields_by_tier"),
        "version/258",
    ),
    (
        "known-versions-order-unchecked",
        [
            (
                _VK,
                "if kv.len() <= POOL_VIEW_KNOWN_VERSIONS_MAX && kv.is_sorted_by(|a, b| a < b) =>",
                "if kv.len() <= POOL_VIEW_KNOWN_VERSIONS_MAX =>",
            )
        ],
        _t3("known_versions_refusals"),
        "known/out-of-order import",
    ),
    (
        "known-versions-outside-check",
        [
            (
                _VK,
                "    let check = check_of(&b);\n",
                "    let check = check_of(&body(ask.tier, scope, &ua, version, &secret, ask.dedications, None)?);\n",
            )
        ],
        _t3("known_versions_rows"),
        "full/default",
    ),
    (
        # Task 4's review carry: the tier KEM key keyed by (ua, family, version) alone again
        "kem-store-id-shared",
        [
            (
                _KEM,
                "let id = KeyId::PaymentKemIn(h.origin(), family, version);",
                "let id = KeyId::PaymentKem(ua, family, version);",
            )
        ],
        _t3("imported_kem_key_is_its_own_seeds"),
        "shared v1",
    ),
    (
        # review fix round 1 (Important 1): the FIPS 203 self-test recorded under the shared id again, so another seed's
        # imported key of the same (ua, family, version) goes untested
        "kem-self-test-shared-id",
        [
            (
                _KEM,
                "    kem_pk: Vec<u8>,\n) -> Result<PaymentKemKey> {\n    secret.self_test(id, self_test)?;\n",
                "    kem_pk: Vec<u8>,\n) -> Result<PaymentKemKey> {\n    let _ = id;\n"
                "    secret.self_test(KeyId::PaymentKem(ua, family, version), self_test)?;\n",
            )
        ],
        _t3("imported_kem_key_self_tested"),
        "shared v1: no self-test",
    ),
]
