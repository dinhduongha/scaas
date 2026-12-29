# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The msig plan's M7 and M8: an own part taken by its debit's proof, the containers a cosigner keeps, the record's proof and
the rotation's test at a cosigner (docs/superpowers/plans/2026-12-23-pqz-msig-opening.md)."""

_KEPT = "clients/ua-rs/src/pqz3k/handle/kept.rs"
_RECORD = "clients/ua-rs/src/pqz3k/handle/propose_record.rs"


def _m8(test):
    return ua(f"--offline --features vectors --test pqz3k {test}")


TASKS["M8"] = [
    (
        "own-part-proof-not-verified",
        [(_KEPT, "Ok(false) => Err(Refused::OwnPartUnproven),\n            Ok(true) =>", "Ok(_) =>")],
        _m8("own_part_proof_must_match"),
        "own_part_proof_must_match",
    ),
    (
        "own-part-bytes-not-compared",
        [(_KEPT, "&& pack(d.v_f) == own.pvf;", "&& pack(d.v_f).len() == own.pvf.len();")],
        _m8("own_part_proof_must_match"),
        "own_part_proof_must_match",
    ),
    (
        "container-dropped-when-its-own-debit-lands",
        [(_KEPT, "c.saturating_add(1) < a.last_debit", "c < a.last_debit")],
        _m8("cosigner_keeps_last_debit"),
        "cosigner_keeps_last_debit",
    ),
    (
        "record-proof-not-verified",
        [(_RECORD, "Ok(false) => Err(Refused::Proposal),\n            Ok(true) =>", "Ok(_) =>")],
        _m8("record_signed_on_verified_proof"),
        "record_signed_on_verified_proof",
    ),
    (
        "rotation-test-dropped-at-the-cosigner",
        [(_RECORD, "confirmed(s.version, &s.risks, confirmed_risks)?;", "let _ = confirmed_risks;")],
        _m8("rotation_refused_when_value_cannot_move"),
        "rotation_refused_when_value_cannot_move",
    ),
]
