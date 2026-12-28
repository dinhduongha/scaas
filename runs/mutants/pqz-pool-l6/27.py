# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 27: the own account sends every pool entry, and the gas check before the pages (CLI-SDK-0042). `refused-relayer-free-at-once` is
# the command-line lane's.
_S = "clients/scaas-sdk/src"
_D = f"{_S}/op/pool_door.rs"
_P = f"{_S}/confidential/pqz_pool"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib confidential::{name}", _V)


_PUBLIC = _t("pqz_pool::public::tests::a_signed_direct_entry_has_three_paths_or_none")
_FIGURE = _t("pqz_pool::public::tests::a_row_sent_by_its_payer_takes_its_own_figure")
_TIE = _t("pqz_pool::public::tests::an_own_account_review_names_the_other_side_from_the_rows_alone")
_TWO = _t("pqz_pool::complete::tests::a_step_two_goes_where_it_is_listed")
_HIDDEN = _t("pqz_pool::ask::tests::pqz_signers_absent_is_named")
_NEXT = _t("pqz_pool::tries::tests::caller_override_replaces_the_announced_terms")
_CASES = _t("pqz_pool::tries::tests::resend_answers_case_by_case")
_ALONE = _t("pool_deposit::tests::own_account_sends_a_public_deposit")
_BUILT = _t("pool_ragequit::tests::own_account_sends_a_ragequit")
_FIRST = _t("pqz_pool::tries::tests::a_first_spend_above_the_cap_is_refused_before_the_pages")
_EXIT = _t("pqz_pool::ragequit::world_tests::an_exit_above_the_cap_is_refused_before_the_pages")
_HALF = _t("pqz_pool::ragequit::world_tests::a_handed_exit_above_the_cap_is_refused_before_the_pages")
_OWED = _t("pqz_pool::owed::tests::what_is_owed_above_the_cap_is_refused_and_stays_owed")
_ANY = _t("pqz_pool::availability::tests::an_exit_of_an_unknown_depositor_is_told_over_all_kinds")
_TWO_CAP = _t("pqz_pool::complete::tests::a_step_two_above_the_cap_is_refused_and_stays_owed")

TASKS["27"] = [
    (
        # a chain profile with no gateway: the payer `Auto` names is taken as the choice
        "own-account-by-auto",
        [
            (
                f"{_S}/op/quote.rs",
                "                        if super::pool_door::chosen_alone(prepared.t.kind, &entry) =>\n",
                "                        if false && super::pool_door::chosen_alone(prepared.t.kind, &entry) =>\n",
            )
        ],
        _ALONE,
        "SubmitPathNone",
    ),
    (
        "own-account-after-none",
        [
            (
                f"{_S}/op/quote.rs",
                "                let payer = match path {\n                    SubmitPath::Gateway | SubmitPath::Auto { .. }\n",
                "                let payer = match path {\n"
                "                    SubmitPath::Auto { payer: Some(p) }\n"
                "                        if matches!(at, Some(Err(SdkError::SubmitPathNone))) =>\n"
                "                    {\n"
                "                        p\n"
                "                    }\n"
                "                    SubmitPath::Gateway | SubmitPath::Auto { .. }\n",
            )
        ],
        _PUBLIC,
        "SubmitPathNone",
    ),
    (
        "step-two-payer-unchosen",
        [(f"{_P}/hidden.rs", "r.payer.as_ref().filter(|_| two.is_some())", "r.payer.as_ref()")],
        _HIDDEN,
        "step 1 alone, and nothing for step 2",
    ),
    (
        "own-account-link-not-asked",
        [(_D, "        _ => Err(SdkError::ConfirmationMissing),\n", "        _ => Ok(()),\n")],
        _TWO,
        "ConfirmationMissing",
    ),
    (
        "own-account-link-after-scan",
        [
            (
                f"{_P}/complete.rs",
                "        let own = chosen(own_account.as_ref(), own_link.as_ref())?;\n",
                "        let _ = self.pqz_anon_availability(req.chain.clone(), req.token.clone()).await;\n"
                "        let own = chosen(own_account.as_ref(), own_link.as_ref())?;\n",
            )
        ],
        _TWO,
        "asked before any read",
    ),
    (
        "own-account-reads-an-announce",
        [
            (
                _D,
                "        Some(a) => r.by(Way::Own(a)),\n",
                "        Some(a) => {\n"
                '            let _ = fee0_gateways(sdk, chain, token, "pqz", entry).await;\n'
                "            r.by(Way::Own(a))\n"
                "        }\n",
            )
        ],
        _TWO,
        "no announce read",
    ),
    (
        "own-account-pays-a-fee",
        [(f"{_P}/hidden.rs", "    match of[0].is_some() && pays {\n", "    match false && pays {\n")],
        _HIDDEN,
        "a step 1 that pays a relayer",
    ),
    (
        "first-spend-at-relayer-zero",
        [
            (
                f"{_P}/spend.rs",
                "                relayer: addr20(&account.to_ascii_lowercase())?,\n",
                "                relayer: addr20(&account.to_ascii_lowercase()).map(|_| [0; 20])?,\n",
            )
        ],
        _NEXT,
        "0x0000000000000000000000000000000000000000",
    ),
    (
        "own-account-quote-only",
        [(_D, "    has_path(sdk, p, path)?;\n", "")],
        _BUILT,
        "Argument",
    ),
    (
        "proof-before-path-none",
        [
            (
                _D,
                '        None => r.with_listing(fee0_gateways(sdk, chain, token, "pqz", entry).await?),\n',
                "        None => {\n"
                '            let all = fee0_gateways(sdk, chain, token, "pqz", entry).await;\n'
                "            r.with_listing(all.unwrap_or_default())\n"
                "        }\n",
            )
        ],
        _TWO,
        "SubmitPathNone",
    ),
    (
        "own-account-resend-not-asked",
        [
            (
                _D,
                "    if !told || link.is_some() {\n        linked(Some(from), link)?;\n    }\n    Ok(Some(same))",
                "    let _ = (told, link);\n    Ok(Some(same))",
            )
        ],
        _FIGURE,
        "ConfirmationMissing",
    ),
    (
        "own-account-next-review-silent",
        [(_D, "        if !(first && matches!(from, Sender::Own(_)) && r.may_land()) {\n", "        if first {\n")],
        _NEXT,
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        "own-account-review-without-the-tie",
        [
            (
                _D,
                "    for r in super::state::rows(sdk).await? {\n        let here",
                "    for r in super::state::rows(sdk).await?.into_iter().take(0) {\n        let here",
            )
        ],
        _TIE,
        "right: 1",
    ),
    (
        "linked-resend-of-a-bound-row",
        [(_D, "            (ours || r.relayer.is_none(), ours || same)\n", "            (true, ours || same)\n")],
        _CASES,
        "a gateway's first spend",
    ),
    (
        "second-own-account-as-the-sender",
        [
            (
                f"{_S}/op/submit.rs",
                "                        pool_door::resent_by(&sdk, &row, payer, link.as_ref())?.unwrap_or(true)\n",
                "                        pool_door::resent_by(&sdk, &row, payer, link.as_ref())?.is_some() || true\n",
            )
        ],
        _FIGURE,
        "left:",
    ),
    (
        # beside the plan's names: an entry built for the own account is given to a gateway by its `resend`
        "own-account-entry-to-a-gateway",
        [(_D, "    if own_built(row) {\n", "    if false && own_built(row) {\n")],
        _CASES,
        "Argument",
    ),
    (
        # the only check a withdraw from the own account has: the carrier's own reading takes it as given
        "own-account-withdraw-not-asked",
        [
            (
                f"{_P}/spend.rs",
                "    own_confirmed(by)?;\n",
                "    let _ = by;\n",
            )
        ],
        _t("pqz_pool::spend::tests::a_withdraw_is_refused_before_its_proof"),
        "not shown the link",
    ),
    (
        "gas-after-scan-first-spend",
        [
            (
                f"{_P}/spend.rs",
                "    let word = reader_.withdraw_form().await?;\n",
                "    scan(&on, &r.scan, None).await?;\n    let word = reader_.withdraw_form().await?;\n",
            )
        ],
        _FIRST,
        "no page",
    ),
    (
        "gas-after-scan-ragequit",
        [
            (
                f"{_P}/ragequit.rs",
                "    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n    scan(on, r, None).await?;\n",
                "    scan(on, r, None).await?;\n    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n",
            )
        ],
        _EXIT,
        "hidden true, 1000000",
    ),
    (
        "gas-after-scan-ragequit-sign",
        [
            (
                f"{_P}/ragequit.rs",
                "    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n    scan(on, r, None).await?;\n",
                "    let early = by.is_none();\n"
                "    if early {\n"
                "        fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n"
                "    }\n"
                "    scan(on, r, None).await?;\n"
                "    if !early {\n"
                "        fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n"
                "    }\n",
            )
        ],
        _HALF,
        "GasAboveTxCap: the pages",
    ),
    (
        "gas-after-scan-ragequit-prove",
        [
            (
                f"{_P}/ragequit.rs",
                "    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n    scan(on, r, None).await?;\n",
                "    let early = by.is_some();\n"
                "    if early {\n"
                "        fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n"
                "    }\n"
                "    scan(on, r, None).await?;\n"
                "    if !early {\n"
                "        fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;\n"
                "    }\n",
            )
        ],
        _HALF,
        "1000000: no page",
    ),
    (
        "first-kind-answers-for-the-unknown-depositor",
        [(f"{_P}/availability.rs", "r if !unfit(&r) => said = r,", "r if !unfit(&r) => return r,")],
        _ANY,
        "without a row [130]",
    ),
    (
        "gas-after-notes-owed",
        [
            (
                f"{_P}/owed.rs",
                "        super::ask::listed(\n"
                "            sdk,\n"
                "            &r.chain,\n"
                "            fit.side.as_ref(),\n",
                "        if out.is_none() {\n"
                "            spent(&w, &nf).await?;\n"
                "        }\n"
                "        super::ask::listed(\n"
                "            sdk,\n"
                "            &r.chain,\n"
                "            fit.side.as_ref(),\n",
            )
        ],
        _OWED,
        "1000000",
    ),
    (
        "owed-dropped-on-gas",
        [
            (
                f"{_P}/owed.rs",
                "        fit.takes((sdk, &chain_profile), &modes, entry, fresh_slots(later))?;\n",
                "        if fit.takes((sdk, &chain_profile), &modes, entry, fresh_slots(later)).is_err() {\n"
                "            return Ok(PqzAnonOwed::Landed);\n"
                "        }\n",
            )
        ],
        _OWED,
        "GasAboveTxCap",
    ),
    (
        "gas-after-credit-step-two",
        [
            (
                f"{_P}/complete.rs",
                "    f.takes((sdk, &chain_profile), &t.modes(false), entry, 0)?;\n",
                "",
            ),
            (
                f"{_P}/complete.rs",
                '    let (note_in, leaf) = (of("noteIn")?, of("leaf")?);\n',
                "    f.takes((sdk, &chain_profile), &t.modes(false), entry, 0)?;\n"
                '    let (note_in, leaf) = (of("noteIn")?, of("leaf")?);\n',
            ),
        ],
        _TWO_CAP,
        "1000000",
    ),
    (
        "gas-before-landed",
        [
            (
                f"{_P}/complete.rs",
                "    match own.status {\n        LANDED => return Ok(PqzAnonStepTwo::Landed),\n",
                "    let here = At::of(sdk, &req.chain, &req.token)?;\n"
                "    let now = here.terms(BlockChoice::Latest).await?;\n"
                "    let f = super::availability::asked(sdk, &req.chain, here.token).await?;\n"
                "    f.takes((sdk, &chain_profile), &now.modes(false), Entry::DepositComplete, 0)?;\n"
                "    match own.status {\n"
                "        LANDED => return Ok(PqzAnonStepTwo::Landed),\n",
            )
        ],
        _TWO_CAP,
        "GasAboveTxCap",
    ),
    (
        "gas-margin-on-a-path",
        [
            (
                f"{_P}/availability.rs",
                "                    self.tx((sdk, c), entry, modes, bytes, slots)?\n"
                "                }\n"
                "            };\n",
                "                    self.tx((sdk, c), entry, modes, bytes, slots)?\n"
                "                }\n"
                "            };\n"
                "            let regular = crate::op::gas::with_margin(tx.regular);\n"
                "            let tx = Tx { regular, ..tx };\n",
            )
        ],
        _FIRST,
        "GasAboveTxCap",
    ),
]
