# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (the deposits). `complete-waits-sends-again` has no row: the SDK's answer of a step 2 that is out holds no operation to send, so
# the program has none; the test counts the posts.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_PUBLIC = cli_test("pqz_deposit_tests::a_public_pqz_deposit_pays_the_confirmed_terms")
_STEPS = cli_test("pqz_deposit_tests::a_hidden_pqz_deposit_is_asked_step_by_step")

TASKS["6"] = [
    (
        "deposit-confirm-after-submit",
        [
            (
                _MAIN,
                "            cx.confirm_op(&p, &quote).await?;\n            submitted(cx, p, quote).await\n        }\n"
                "        (Out::Withdraw(w), false) => {\n",
                "            let v = submitted(cx, p.clone(), quote.clone()).await?;\n"
                "            cx.confirm_op(&p, &quote).await?;\n            Ok(v)\n        }\n"
                "        (Out::Withdraw(w), false) => {\n",
            )
        ],
        _PUBLIC,
        "posted without a yes",
    ),
    (
        "deposit-terms-not-the-shown",
        [
            (
                _CALLS,
                "(r: PqzAnonDepositPublic) @op => sdk(cx)?.confidential().pqz_anon_deposit_public(r).await?;\n",
                "(r: PqzAnonDepositPublic) @op => {\n"
                "        let mut r = r;\n"
                "        if let Some(p) = r.payee.clone() {\n"
                "            let c = sdk(cx)?.confidential();\n"
                "            r.confirmed = Some(c.pqz_anon_payee_terms(r.chain.clone(), r.token.clone(), p).await?);\n"
                "        }\n"
                "        sdk(cx)?.confidential().pqz_anon_deposit_public(r).await?\n"
                "    };\n",
            )
        ],
        _PUBLIC,
        'right: "Argument"',
    ),
    (
        "complete-waiting-as-error",
        [
            (
                _CALLS,
                "        sdk(cx)?.confidential().pqz_anon_deposit_complete(req, deposit_no, valid_until_block, own_account, link).await?\n",
                "        let s = sdk(cx)?.confidential().pqz_anon_deposit_complete(req, deposit_no, valid_until_block, own_account, link).await?;\n"
                "        if matches!(s, PqzAnonStepTwo::Waits { .. }) {\n"
                "            return Err(Fail::cli(\"WriteNotLanded\", \"step 2\"));\n"
                "        }\n"
                "        s\n",
            )
        ],
        _STEPS,
        "WriteNotLanded",
    ),
    (
        "proposal-told-without-the-answer",
        [
            (
                _CALLS,
                'cx.ask(json!({"propose": {"chain": req.chain, "token": req.token, "denomination": req.denomination, "payee": req.confirmed,\n'
                '            "valid_until_block": req.valid_until_block}, "told": crate::BUILDER_TOLD}), "nothing was built")?;',
                "",
            )
        ],
        cli_test("pqz_group_tests::a_pqz_msigs_deposit_goes_from_its_builder_to_its_signers"),
        'right: "NotConfirmed"',
    ),
]
