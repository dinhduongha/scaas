# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 6: the `OFFCHAIN` row, the entry and the verifier's kind (CLI-SDK-0009's Change of 2026-12-29)."""

_DEBIT = "a_debit_is_its_paths_row_and_its_verifiers_check"

TASKS["6"] = [
    (
        "offchain-debit-quoted-as-precompile",
        [(f"{SDK}/src/op/quote.rs", "        _ => &path,\n", "        _ => variants,\n")],
        sdk(_DEBIT),
        _DEBIT,
    ),
    (
        "verdict-check-left-out",
        [
            (
                f"{SDK}/src/op/gas.rs",
                "        Check::Of { gas, bytes } => Some((gas, bytes)),\n",
                "        Check::Of { bytes, .. } => Some((0, bytes)),\n",
            )
        ],
        sdk(_DEBIT),
        _DEBIT,
    ),
    (
        "msig-slots-not-counted",
        [
            (
                f"{POOL}/price.rs",
                "or_insert_with_key(|k| verify(k));",
                "or_insert_with_key(|k| verify(&k[..k.len().min(1)]));",
            )
        ],
        sdk(_DEBIT),
        _DEBIT,
    ),
    (
        "verdicts-check-on-a-roll-over",
        [
            (
                f"{SDK}/src/op/gas.rs",
                "        Check::None => Some((0, 0)),\n",
                "        Check::None => Some((50_000, 96)),\n",
            )
        ],
        sdk(_DEBIT),
        _DEBIT,
    ),
    (
        "submit-forgets-the-verdicts-bytes",
        [
            (
                f"{SDK}/src/op/gas.rs",
                "                Check::Of { bytes, .. } => bytes,\n",
                "                Check::Of { .. } => 0,\n",
            )
        ],
        sdk("a_burns_own_transaction_is_quoted_on_its_path"),
        "a_burns_own_transaction_is_quoted_on_its_path",
    ),
]
