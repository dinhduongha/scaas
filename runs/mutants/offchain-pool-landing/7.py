# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 7: the hidden deposit's two steps on an `OFFCHAIN` token of its own key (PQP-0143 points 1 and 7, PQP-0091, PQP-0130)."""

_ONE = "an_offchain_step_one_is_accepted_shown_and_asked"
_STEP_ONE = sdk(_ONE, "--test confidential_pqz_pool")
_TWO = "an_offchain_step_two_is_asked_by_its_depositor"
_AGAIN = "an_expired_verdict_is_renewed_at_the_door"

TASKS["7"] = [
    (
        "deposit-sent-without-step-2-fit",
        [
            (
                f"{POOL}/hidden.rs",
                "    if matches!(later, Availability::Unavailable { .. }) {\n",
                "    if false && matches!(later, Availability::Unavailable { .. }) {\n",
            )
        ],
        _STEP_ONE,
        "the holder read for a deposit that has no step 2",
    ),
    (
        # the rule stands twice, before the holder is read and before the proof: switched off in both places
        "deposit-sent-without-step-2-fit-anywhere",
        [
            (
                f"{POOL}/hidden.rs",
                "    if matches!(later, Availability::Unavailable { .. }) {\n",
                "    if false && matches!(later, Availability::Unavailable { .. }) {\n",
            ),
            (
                f"{POOL}/price.rs",
                "    if matches!(later, Availability::Unavailable { .. }) {\n        return Err(SdkError::AnonDepositUnavailable);\n",
                "    if false && matches!(later, Availability::Unavailable { .. }) {\n        return Err(SdkError::AnonDepositUnavailable);\n",
            ),
        ],
        _STEP_ONE,
        "step 1 without its step 2",
    ),
    (
        "step-2-request-by-another-ua",
        [(f"{POOL}/complete.rs", "    let ua = on.who.ua;\n", "    let mut ua = on.who.ua;\n    ua[31] ^= 1;\n")],
        sdk(_TWO),
        _TWO,
    ),
    (
        "acceptance-not-asked-at-step-1",
        [
            (
                f"{SDK}/src/confidential/pqz_key.rs",
                "    match accept.is_some_and(of) {\n",
                "    match accept.is_some_and(of) || accept.is_none() {\n",
            )
        ],
        _STEP_ONE,
        "none",
    ),
    (
        "acceptance-of-another-chain",
        [
            (
                f"{SDK}/src/confidential/pqz_key.rs",
                "low(&a.chain_uid).is_some_and(|u| u == chain_uid)",
                "low(&a.chain_uid).is_some_and(|u| u == chain_uid || u != chain_uid)",
            )
        ],
        _STEP_ONE,
        "another chain's",
    ),
    (
        "acceptance-not-shown-at-step-1",
        [(f"{POOL}/hidden.rs", "        review.push(pqz_key::shown(a));\n", "        let _ = pqz_key::shown(a);\n")],
        _STEP_ONE,
        _ONE,
    ),
    (
        "deposit-of-a-key-not-held",
        [
            (
                f"{POOL}/pages.rs",
                "            held: space.scope.is_none() || space.exposed(),\n",
                "            held: true,\n",
            )
        ],
        sdk("pqz_signers_absent_is_named"),
        "pqz_signers_absent_is_named",
    ),
    (
        "registry-key-opens-the-credit",
        [
            (
                f"{SDK}/src/confidential/pqz_key.rs",
                "            (1, false) => Of::Registry(",
                "            (1 | 3, false) => Of::Registry(",
            )
        ],
        sdk(_TWO),
        _TWO,
    ),
    (
        "step-2-never-renewed",
        [
            (
                f"{POOL}/complete.rs",
                "    if let Some(op) = op.as_ref().filter(|_| !early) {\n",
                "    if let Some(op) = op.as_ref().filter(|_| !early && last == u64::MAX) {\n",
            )
        ],
        sdk(_AGAIN),
        _AGAIN,
    ),
    (
        "renewed-over-a-verdict-that-holds",
        [
            (
                f"{SDK}/src/op/submit.rs",
                "            verdict_holds: verdict_holds(sdk, &row).await?,\n",
                "            verdict_holds: false,\n",
            ),
            # the send looks again before it asks, and a request keeps the verdict it brought: with any one of the three left nothing is
            # asked twice
            (
                f"{SDK}/src/op/submit.rs",
                "    let asked = awaiting(&r) || !verdict_holds(sdk, &r).await?;\n",
                "    let asked = true;\n",
            ),
            (
                f"{POOL}/ask.rs",
                "        kept.lives.retain(|l| phase(l) != Phase::Over);\n",
                "        kept.lives.retain(|l| phase(l) != Phase::Over && l.goes_on());\n",
            ),
        ],
        sdk(_AGAIN),
        "asked again over a verdict in force",
    ),
]
