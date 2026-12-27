# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (the deposits).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_PUBLIC = cli_test("deposit_tests::a_public_deposit_pays_the_confirmed_terms")

TASKS["6"] = [
    (
        "deposit-confirm-after-prepare-send",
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
                "(r: ZetherAnonDepositPublic) @op => sdk(cx)?.confidential().zether_anon_deposit_public(r).await?;\n",
                "(r: ZetherAnonDepositPublic) @op => {\n"
                "        let mut r = r;\n"
                "        if let Some(p) = r.payee.clone() {\n"
                "            let c = sdk(cx)?.confidential();\n"
                "            r.confirmed = Some(c.zether_anon_payee_terms(r.chain.clone(), r.token.clone(), p).await?);\n"
                "        }\n"
                "        sdk(cx)?.confidential().zether_anon_deposit_public(r).await?\n"
                "    };\n",
            )
        ],
        _PUBLIC,
        'right: "Argument"',
    ),
]
