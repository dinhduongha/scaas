# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The msig plan's M6: a group's debits, the leg seed of each cosigner and the cosigner's checks
(docs/superpowers/plans/2026-12-23-pqz-msig-opening.md)."""

_DEBIT = "clients/ua-rs/src/pqz3k/handle/propose_debit.rs"
_LEG = "clients/ua-rs/src/facade/pqz/opening.rs"
_GROUP = "clients/ua-rs/src/wallet/pqz_group.rs"
_LIES = "cosigner_refuses_each_lie_of_the_operator"


def _m6(test):
    return ua(f"--offline --features vectors --test pqz3k {test}")


TASKS["M6"] = [
    (
        "leg-seed-to-an-unchecked-kem-record",
        [
            (
                _GROUP,
                "let kem_pk = stored_kem_key(ua, k.version, k.record)?.ok_or(Error::MemberKemRecord)?;",
                "let _ = stored_kem_key(ua, k.version, k.record); "
                "let (KemRecord::Version { kem_pk, .. } | KemRecord::Registration { kem_pk, .. }) = k.record; "
                "let kem_pk = kem_pk.clone();",
            )
        ],
        _m6("leg_seed_sealed_per_cosigner_in_force"),
        "leg_seed_sealed_per_cosigner_in_force",
    ),
    (
        "proof-not-verified",
        [(_DEBIT, "if !proven.map_err(|_| Refused::Input(NOT_CHECKED))? {", "if proven.is_err() {")],
        _m6(_LIES),
        _LIES,
    ),
    (
        "statement-of-the-proposal",
        [
            (
                _DEBIT,
                "let stmt = rebuilt(&h, &kind, read.pk, &t, &d, given).ok_or_else(no)?;",
                "let _ = rebuilt(&h, &kind, read.pk, &t, &d, given); let stmt = x.stmt.clone();",
            ),
        ],
        _m6("cosigner_rebuilds_statement"),
        "cosigner_rebuilds_statement",
    ),
    (
        "v-t-not-compared",
        [
            (
                _LEG,
                "bool::from(same).then_some(amount)\n",
                "(i == 0 || bool::from(same)).then_some(amount)\n",
            )
        ],
        _m6(_LIES),
        _LIES,
    ),
    (
        "openings-not-compared",
        [(_LEG, "(own == openings).then_some(amount)", "(own.len() == openings.len()).then_some(amount)")],
        _m6(_LIES),
        _LIES,
    ),
]
