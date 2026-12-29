# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (requests, KEM versions, dedications) on the PQZ pool's calls. The registration's path holds both pools' switches and has its
# mutants in the Zether round's list (`runs/mutants/zether-pool-l6/5.py`, `register-*`); here is the PQZ switch alone.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"


def _rx(test):
    return cli_test(f"pqz_receive_tests::{test}")


TASKS["5"] = [
    (
        "first-receive-no-confirm",
        [
            (
                _MAIN,
                "        if let Err(f) = cx.ask(shown, no) {\n",
                "        let early = r.pool.submit(&c, r.plan.clone(), quote.clone(), terms.clone()).await?;\n"
                "        if let Some(op) = &early.op {\n            cx.settled(op).await;\n        }\n"
                "        if let Err(f) = cx.ask(shown, no) {\n",
            )
        ],
        _rx("a_first_pqz_receive_asks_before_its_kem_record"),
        "assertion failed: sent(&r).is_empty()",
    ),
    (
        "register-switch-default-in-cli",
        [
            (
                _CALLS,
                "=> { let v = sdk(cx)?.account().review_register(r).await?; let shown",
                "=> { let mut r = r; r.attrs.payment_kem.pqz_pool = false; let v = sdk(cx)?.account().review_register(r).await?; let shown",
            )
        ],
        cli_test("registration_tests::registration_switches_default_as_the_sdks"),
        'right: ["1", "2"]',
    ),
    (
        "republication-n-says-nothing-sent",
        [(_MAIN, "let no = match r.owed || !sent.is_empty() {", "let no = match r.owed && !sent.is_empty() {")],
        _rx("a_declined_pqz_republication_says_what_was_sent"),
        "nothing was signed or sent",
    ),
    (
        "republication-not-asked",
        [
            (
                _MAIN,
                "        if let Err(f) = cx.ask(shown, no) {\n",
                "        if !sent.is_empty() {\n            cx.g.yes = true;\n        }\n        if let Err(f) = cx.ask(shown, no) {\n",
            )
        ],
        _rx("a_declined_pqz_republication_says_what_was_sent"),
        'right: "NotConfirmed"',
    ),
    (
        "republication-n-warning-dropped",
        [(_MAIN, "    if pending {\n", "    if pending && of.is_none_or(|n| n.published.is_some()) {\n")],
        _rx("a_declined_pqz_republication_says_what_was_sent"),
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        "receive-submit-other-terms",
        [
            (
                _MAIN,
                ".submit(&c, r.plan.clone(), quote, terms.clone())",
                ".submit(&c, r.plan.clone(), quote, terms.iter().skip(1).cloned().collect())",
            )
        ],
        _rx("a_declined_pqz_republication_says_what_was_sent"),
        "ConfirmationMissing",
    ),
    (
        # a later step of this pool planned by the other's call
        "receive-next-of-the-other-pool",
        [(_MAIN, "Pool::Pqz => c.pqz_anon_receive_next(req, group).await,", "Pool::Pqz => c.zether_anon_receive_next(req, group).await,")],
        _rx("a_first_pqz_receive_asks_before_its_kem_record"),
        'right: "Ok"',
    ),
    (
        "receive-names-the-other-pools-next",
        [(_MAIN, '"`confidential pqz-anon-receive-next` plans', '"`confidential zether-anon-receive-next` plans')],
        _rx("a_pqz_step_that_did_not_land_is_refused"),
        '"next":"`confidential zether-anon-receive-next` plans',
    ),
    (
        "receive-submit-exits-before-its-send",
        [(_CALLS, "pqz_anon_receive_submit(plan.0, quote, terms).await?;\n        cx.received(did).await", "pqz_anon_receive_submit(plan.0, quote, terms).await?;\n        js(did)")],
        _rx("a_sessions_pqz_plan_is_its_own_pools"),
        "how its send went",
    ),
    (
        "receive-resume-reconfirms-itself",
        [
            (
                _CALLS,
                "let did = sdk(cx)?.confidential().pqz_anon_receive_resume(req, group).await?;\n        match did { Some(did) => cx.received(did).await, None => js(Value::Null) }",
                "let c = sdk(cx)?.confidential();\n"
                "        match c.pqz_anon_receive_resume(req.clone(), group.clone()).await {\n"
                "            Err(e) if e.code() == \"ConfirmationMissing\" => match c.pqz_anon_receive_next(req, group).await? {\n"
                "                Some(p) => {\n"
                "                    let q = c.pqz_anon_receive_quote(p.clone()).await?;\n"
                "                    let terms = p.terms();\n"
                "                    js(c.pqz_anon_receive_submit(p, q, terms).await?)\n"
                "                }\n"
                "                None => js(Value::Null),\n"
                "            },\n"
                "            r => js(r?),\n"
                "        }",
            )
        ],
        _rx("an_owed_pqz_step_is_asked_again_in_a_new_process"),
        'right: "ConfirmationMissing"',
    ),
    (
        "dedications-confirm-shows-a-count",
        [(_CALLS, '"key": req.key, "dedications": entries,', '"key": req.key, "dedications": entries.len(),')],
        _rx("a_restored_wallets_pqz_request_waits_for_its_dedications"),
        "right: 7",
    ),
]
