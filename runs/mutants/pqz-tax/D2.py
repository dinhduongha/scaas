# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks D2 to D5 (the group's end): the build read, the key cache, the openings, the envelope's KEM record. None of Task
D6's three (the refusals of the other signing routes, the caller's `bodyHash`) is in this list."""

_READ = "clients/ua-rs/src/facade/pqz/tax_read.rs"
_BUILD = "clients/ua-rs/src/facade/pqz/tax_build.rs"


def _tax(test):
    return ua(f"--offline --features vectors --test tax_build {test}")


TASKS["D2"] = [
    (
        "registration-proof-not-verified",
        [
            (
                _READ,
                "match verify_p(Form::Register.op(), &stmt, proof) {",
                "match verify_p(Form::Register.op(), &stmt, proof).or(Ok(())) {",
            )
        ],
        _tax("tax_registration_checked"),
        "a changed proof under its own hash",
    ),
    (
        "cache-without-the-proof-hash",
        [
            (
                _READ,
                "(e.version, e.ptr, e.pop_hash) == (k.version, k.ptr, k.pop_hash)",
                "(e.version, e.ptr) == (k.version, k.ptr)",
            )
        ],
        _tax("tax_key_cache"),
        "the proof's hash",
    ),
    (
        "cached-bytes-not-rehashed",
        [
            (
                _READ,
                "&& registration(r, ua, k.version, at, &e.key) == Some((e.message, e.pqz_key_hash))",
                "&& registration(r, ua, k.version, at, &e.key).is_some()",
            )
        ],
        _tax("tax_key_cache"),
        "the key",
    ),
    (
        "opening-keys-not-compared",
        [(_BUILD, "p.ua != f.ua && p.open_kem == f.open_kem", "p.ua != f.ua && false")],
        _tax("tax_equal_opening_keys"),
        "tax_equal_opening_keys",
    ),
    (
        "kem-record-not-verified",
        [
            (
                "clients/ua-rs/src/facade/tax_read.rs",
                ".map_err(|_| unverified)?;\n        kem_pk_check(r.kem_pk)",
                ".or(Ok::<(), TaxRefusal>(()))?;\n        kem_pk_check(r.kem_pk)",
            )
        ],
        _tax("tax_envelope_kem_record_checked"),
        "another holder's key under this record",
    ),
]
