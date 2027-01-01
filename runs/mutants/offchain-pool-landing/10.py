# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 10: the ragequit on an `OFFCHAIN` token, the depositor's own and the handed one (PQP-0143 point 1, PQP-0098)."""

_EXIT = "an_offchain_exit_is_asked_by_its_own_signature"
_UNFIT = "an_exit_no_list_of_signers_fits_is_refused_by_name"

TASKS["10"] = [
    (
        "ragequit-proven-before-the-fit",
        [
            (
                f"{POOL}/ragequit.rs",
                "    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n",
                "    let _ = fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by);\n",
            )
        ],
        sdk(_UNFIT),
        _UNFIT,
    ),
    (
        "ragequit-sign-without-verdict",
        [
            (
                f"{POOL}/ragequit.rs",
                "        (&x.by.0, None),\n        None,\n    )?;\n",
                "        (&x.by.0, None),\n        None,\n    )?\n    .filter(|_| !x.handed);\n",
            )
        ],
        sdk(_EXIT),
        "handed",
    ),
    (
        "ragequit-asked-by-another-ua",
        [(f"{POOL}/ragequit.rs", "        (&x.by.0, None),\n", "        (&[7; 32], None),\n")],
        sdk(_EXIT),
        "own",
    ),
]
