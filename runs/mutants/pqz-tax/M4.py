# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The msig plan's M2 to M4 (the group's end): the record that admits a held key, the group's own credit, the backup, the reseal, the
rebuild (docs/superpowers/plans/2026-12-23-pqz-msig-opening.md)."""

_HELD = "clients/ua-rs/src/pqz3k/handle/held.rs"
_GROUP = "clients/ua-rs/src/wallet/pqz_group.rs"


def _held(test):
    return ua(f"--offline --features vectors --test pqz3k {test}")


TASKS["M4"] = [
    (
        "admitted-without-the-opening-key",
        [(_HELD, "&& r.open_kem_hash == keccak(&[&k.kem_pk]);", ";")],
        _held("held_handle_needs_its_record"),
        "held_handle_needs_its_record",
    ),
    (
        "own-credit-under-an-unproven-key",
        [(_HELD, "if !r.proof_stored {", "if false {")],
        _held("no_value_under_unadmitted_version"),
        "no_value_under_unadmitted_version",
    ),
    (
        "share-sealed-to-an-unchecked-kem-key",
        [
            (
                _GROUP,
                "stored_kem_key(ua, k.version, k.record)?.ok_or(Error::MemberKemRecord)?;",
                "stored_kem_key(ua, k.version, k.record)?.unwrap_or_else(|| k.record.kem_pk().to_vec());",
            )
        ],
        _held("reseal_refuses_unauthenticated_rebuilder"),
        "reseal_refuses_unauthenticated_rebuilder",
    ),
    (
        "resealed-where-the-key-was-never-used",
        [(_GROUP, "if !g.used_keys.contains(&name.pqz_key_hash) {", "if false {")],
        _held("share_read_on_its_registry"),
        "share_read_on_its_registry",
    ),
    (
        "rebuilt-with-another-opening-key",
        [(_HELD, "|| open_kem_hash.is_some_and(|h| *h != keccak(&[kem])) {", "{")],
        _held("rebuild_restores_the_key_of_its_record"),
        "rebuild_restores_the_key_of_its_record",
    ),
]
