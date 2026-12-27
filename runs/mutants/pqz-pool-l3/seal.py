# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# PQP-0112's and OPL-0005's Changes of 2026-12-26 (written with L4): the sealed index of the caller's store, its names and the
# payment tag. One mutant per label, one per half of the index's type check, and the binding of each.
_READ = f"{UA}/src/facade/pqz_pool/read.rs"
_SEAL = f"{UA}/src/wallet/store_seal.rs"


def _ss(name):
    return ua_test(f"--test store_seal -- --exact {name}")


_LABELS = _ss("labels_alone_keep_the_families_apart")
_CROSS = _ss("pqz_index_and_record_never_cross")
_FORM = _ss("pqz_store_index_is_its_own_form")
_NAMES = _ss("pqz_store_names_are_the_seeds")
_TAG = _ss("pqz_payment_tag_known_to_its_key_alone")


def _aad(new):
    """Another associated data in both index calls."""
    at = "        let aad = record_aad(POOL_INDEX_RECORD, scope);\n        self.0\n            .leased(|l| store_seal::%s_index"
    return [(_READ, at % c, (at % c).replace("record_aad(POOL_INDEX_RECORD, scope)", new)) for c in ("seal", "open")]


TASKS["seal"] = [
    (
        "name-label-is-zethers",
        [(_READ, 'b"SCAAS-PQZ-POOL-STORE-NAME-V1"', 'b"SCAAS-ZAP-STORE-NAME-V1"')],
        _LABELS,
        "SCAAS-PQZ-POOL-STORE-NAME-V1",
    ),
    (
        "tag-label-is-zethers",
        [(f"{UA}/src/facade/pqz.rs", 'b"scaas/pqz/v1/payment-tag"', 'b"scaas/zether/v1/payment-tag"')],
        _LABELS,
        "scaas/pqz/v1/payment-tag",
    ),
    ("record-label-another", [(_READ, 'b"pqz-pool-record"', 'b"pqz-pool-recorc"')], _LABELS, "pqz-pool-record"),
    ("index-under-a-record-type", _aad("record_aad(0, scope)"), _CROSS, "type 0"),
    ("record-seal-takes-the-index-type", [(_READ, " || kind == POOL_INDEX_RECORD", "")], _CROSS, "type 255"),
    (
        "record-open-takes-the-index-type",
        [
            (
                _READ,
                "                if kind == POOL_INDEX_RECORD {\n                    return Err(Error::Argument);\n                }\n",
                "",
            )
        ],
        _CROSS,
        "type 255",
    ),
    (
        "index-without-its-scope",
        _aad("record_aad(POOL_INDEX_RECORD, &PqzPoolRecordScope::Ua)"),
        _FORM,
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "refusals-told-apart",
        [
            (
                _READ,
                "        self.0\n            .leased(|l| store_seal::open_index(&*l.record_key(scope)?, &aad, s))\n            .map_err(one_refusal)",
                "        self.0\n            .leased(|l| store_seal::open_index(&*l.record_key(scope)?, &aad, s))",
            )
        ],
        _FORM,
        "another wallet",
    ),
    (
        "name-without-its-pool",
        [(_SEAL, "&[label, chain_uid, token, of]", "&[label, of]")],
        _NAMES,
        "assertion `left != right` failed",
    ),
    (
        "name-without-its-item",
        [(_SEAL, "&[label, chain_uid, token, of]", "&[label, chain_uid, token]")],
        _NAMES,
        "assertion `left != right` failed",
    ),
    (
        "tag-without-a-fresh-prefix",
        [
            (
                _SEAL,
                "    let mut r = [0u8; 16];\n    OsRng.try_fill_bytes(&mut r).map_err(|_| Error::Rng)?;\n    tag(",
                "    let r = [0u8; 16];\n    tag(",
            )
        ],
        _TAG,
        "assertion `left != right` failed",
    ),
    ("tag-prefix-unbound", [(_SEAL, "&Zeroizing::new([&r[..], data].concat())", "data")], _TAG, "assertion `left != right` failed"),
]
