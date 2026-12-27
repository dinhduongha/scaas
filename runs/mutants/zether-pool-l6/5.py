# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (requests, KEM versions, dedications, the registration).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"


def _reg(test):
    return cli_test(f"registration_tests::{test}")


def _rx(test):
    return cli_test(f"receive_tests::{test}")


_REVIEW = "        let v = acc.review_register(r).await?;\n        cx.confirm(unsigned(&v))?;\n"
_SHOWN = 'map(|w| json!({"entry": w.entry, "review": review(&w.review), "gas"'
TASKS["5"] = [
    (
        "first-receive-no-confirm",
        [
            (
                _MAIN,
                "        if let Err(f) = cx.ask(shown, no) {\n",
                "        let early = c.zether_anon_receive_submit(r.plan.clone(), quote.clone(), terms.clone()).await?;\n"
                "        if let Some(op) = &early.op {\n            cx.settled(op).await;\n        }\n"
                "        if let Err(f) = cx.ask(shown, no) {\n",
            )
        ],
        _rx("a_first_receive_asks_before_its_kem_record"),
        "assertion failed: sent(&r).is_empty()",
    ),
    (
        "register-switch-default-off",
        [
            (
                _CALLS,
                "=> { let v = sdk(cx)?.account().review_register(r).await?; let shown",
                "=> { let mut r = r; r.attrs.payment_kem.zether_pool = false; let v = sdk(cx)?.account().review_register(r).await?; let shown",
            )
        ],
        _reg("registration_switches_default_as_the_sdks"),
        'right: ["1", "2"]',
    ),
    (
        "register-signs-before-confirm",
        [
            (
                _CALLS,
                _REVIEW + "        let ws = acc.prepare_register(v.clone()).await?;\n",
                "        let v = acc.review_register(r).await?;\n        let ws = acc.prepare_register(v.clone()).await?;\n"
                "        cx.confirm(unsigned(&v))?;\n",
            )
        ],
        _reg("registration_review_asks_before_it_signs"),
        "a signature was made",
    ),
    (
        "later-n-says-nothing-sent",
        [(_MAIN, "let no = match r.owed || !sent.is_empty() {", "let no = match r.owed && !sent.is_empty() {")],
        _rx("a_declined_republication_says_what_was_sent"),
        "nothing was signed or sent",
    ),
    (
        "register-later-n-loses-ops",
        [(_MAIN, 'return r.stop(cx, &id, "declined".into(), f);', "return Err(f);")],
        _reg("a_declined_registration_write_says_what_was_signed"),
        "no detail:",
    ),
    (
        "republication-n-warning-dropped",
        [(_MAIN, "of.is_some_and(|n| n.pending);", "of.is_some_and(|n| n.pending && n.published.is_some());")],
        _rx("a_declined_republication_says_what_was_sent"),
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        "register-review-not-the-sdks",
        [(_MAIN, _SHOWN, 'map(|w| json!({"entry": w.entry, "review": [{"name": "entry", "value": w.entry}], "gas"')],
        _reg("every_registration_write_is_shown_before_the_answer"),
        "no row args.attrs.paymentKems[0].version",
    ),
    (
        "register-signs-another-review",
        [
            (_CALLS, _REVIEW, "        let again = r.clone();\n" + _REVIEW),
            (
                _CALLS,
                "let ws = acc.prepare_register(v.clone()).await?;",
                "let ws = acc.prepare_register(acc.review_register(again).await?).await?;",
            ),
        ],
        _reg("registration_signs_the_value_it_showed"),
        "changed since it was shown",
    ),
    (
        "register-review-omits-a-write",
        [(_MAIN, "        ." + _SHOWN, '        .filter(|w| w.entry != "cacheExpandedKey")\n        .' + _SHOWN)],
        _reg("every_registration_write_is_shown_before_the_answer"),
        'right: ["cacheExpandedKey", "register"]',
    ),
    (
        "register-n-says-nothing-signed",
        [(_MAIN, 'cx.ask(shown, &format!("{entry} was not sent"))', "cx.confirm(shown)")],
        _reg("a_declined_registration_write_says_what_was_signed"),
        "nothing was signed or sent",
    ),
    (
        "register-n-counts-kem-unsigned",
        [(_MAIN, "let records = made.saturating_sub(pop);", "let records = made;")],
        _reg("a_declined_registration_write_says_what_was_signed"),
        "right: (1, 2)",
    ),
    (
        "register-session-handle-loses-context",
        [(_MAIN, "(w.id(), w.entry(), registration(cx, &w.id()))", "(w.id(), w.entry(), registration(cx, &w.entry()))")],
        _reg("a_sessions_registration_writes_keep_their_context"),
        "no detail:",
    ),
    (
        "register-session-quote-loses-context",
        [(_MAIN, "registration(cx, &id).and_then(", "registration(cx, \"\").and_then(")],
        _reg("a_sessions_registration_writes_keep_their_context"),
        "no detail:",
    ),
    (
        "register-fill-only-names-a-signature",
        [(_MAIN, "(0, _) if self.writes.iter().any(|(_, e, _)| carries(e)) => {", "(0, _) if !self.writes.is_empty() => {")],
        _reg("a_declined_registration_write_says_what_was_signed"),
        'right: "nothing was signed"',
    ),
    (
        "register-quotes-after-no-record",
        [(_MAIN, "Some(OpState::Landed { .. }) => true,", "Some(s) if *s != SIM_REFUSED => true,")],
        _reg("the_next_registration_write_waits_for_the_record"),
        "reg-reverted",
    ),
    (
        "receive-ends-ok-on-a-lost-write",
        [(_MAIN, "if !goes_on(&state, did.owed.is_none()) {", "if false {")],
        _rx("a_step_that_did_not_land_is_refused"),
        'right: "WriteNotLanded"',
    ),
    (
        "receive-last-in-flight-refused",
        [(_MAIN, "goes_on(&state, did.owed.is_none())", "goes_on(&state, false)")],
        _rx("a_declined_republication_says_what_was_sent"),
        'left: "WriteNotLanded"',
    ),
    (
        "receive-lost-request-not-warned",
        [(_MAIN, '"notice": notice(&terms, request)', '"notice": notice(&terms, false)')],
        _rx("a_step_that_did_not_land_is_refused"),
        '"notice":null',
    ),
    (
        "receive-submit-other-terms",
        [
            (
                _MAIN,
                ".zether_anon_receive_submit(r.plan.clone(), quote, terms.clone())",
                ".zether_anon_receive_submit(r.plan.clone(), quote, terms.iter().skip(1).cloned().collect())",
            )
        ],
        _rx("a_declined_republication_says_what_was_sent"),
        "ConfirmationMissing",
    ),
    (
        "receive-submit-exits-before-its-send",
        [(_CALLS, "receive_submit(plan.0, quote, terms).await?;\n        cx.received(did).await", "receive_submit(plan.0, quote, terms).await?;\n        js(did)")],
        _rx("a_sessions_receive_goes_on_by_its_own_confirmation"),
        "how its send went",
    ),
    (
        "receive-resume-reconfirms-itself",
        [
            (
                _CALLS,
                "let did = sdk(cx)?.confidential().zether_anon_receive_resume(req, group).await?;\n        match did { Some(did) => cx.received(did).await, None => js(Value::Null) }",
                "let c = sdk(cx)?.confidential();\n"
                "        match c.zether_anon_receive_resume(req.clone(), group.clone()).await {\n"
                "            Err(e) if e.code() == \"ConfirmationMissing\" => match c.zether_anon_receive_next(req, group).await? {\n"
                "                Some(p) => {\n"
                "                    let q = c.zether_anon_receive_quote(p.clone()).await?;\n"
                "                    let terms = p.terms();\n"
                "                    js(c.zether_anon_receive_submit(p, q, terms).await?)\n"
                "                }\n"
                "                None => js(Value::Null),\n"
                "            },\n"
                "            r => js(r?),\n"
                "        }",
            )
        ],
        _rx("an_owed_step_is_asked_again_in_a_new_process"),
        'right: "ConfirmationMissing"',
    ),
]
