# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PD0: the two guards of the op 1 holder check before anything is cut from a blob
(docs/superpowers/plans/2026-12-22-pqz-taxed-payment.md)."""

_TEST = "pool_tax_unknown_blob_never_skips"
_RUN = ua(f"--offline --features vectors --test pqz3k {_TEST}")

TASKS["PD0"] = [
    (
        "offsets-not-checked",
        [("clients/ua-rs/src/pqz3k/handle.rs", "if offsets(&c.slot) != (U_OFF, V_OFF) {", "if false {")],
        _RUN,
        _TEST,
    ),
    (
        "length-not-compared",
        [
            (
                "clients/ua-rs/src/pqz3k.rs",
                "|| data.len() != 16 + 2 * l.pkp",
                "|| data.len() < 16 + 2 * l.pkp",
            )
        ],
        _RUN,
        _TEST,
    ),
]
