# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 20 (the seller's, the tax account's and the payer's reads through the CLI). The two `-optional` rows are lane T's own beside
# the plan's six: a flag that is only defaulted when it is missing leaves the second page right.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_CREDITS = cli_test("credits_over_two_pages", "zether_tax")
_SENT = cli_test("payments_over_two_pages", "zether_tax")


def _flag(cmd, how):
    """The CLI fills in a flag of `cmd` by itself."""
    old = "    let (map, fds) = flex::flags(flags)?;\n"
    return [(_MAIN, old, old.replace("(map", "(mut map") + f'    if cmd == "confidential {cmd}" {{\n        {how};\n    }}\n')]


def _answer(cmd, how):
    """The CLI changes the answer `v` of `cmd` before it is written."""
    call = f"js(sdk(cx)?.confidential().{cmd}(r).await?)"
    return [(_CALLS, call, f"js({{ let mut v = json!(sdk(cx)?.confidential().{cmd}(r).await?); {how} v }})")]


TASKS["20"] = [
    (
        "credits-handled-defaulted",
        _flag("zether-tax-credits", 'map.insert("handled".into(), "0".into())'),
        _CREDITS,
        "the second page",
    ),
    (
        "credits-handled-optional",
        _flag("zether-tax-credits", 'map.entry("handled").or_insert_with(|| "0".into())'),
        _CREDITS,
        "no count is defaulted",
    ),
    (
        "credit-reference-none-as-empty",
        _answer(
            "zether_tax_credits",
            'for c in v["credits"].as_array_mut().into_iter().flatten()'
            ' { if c["reference"].is_null() { c["reference"] = json!({}); } }',
        ),
        _CREDITS,
        "a reference where none opened",
    ),
    (
        "credits-refused-not-printed",
        _answer("zether_tax_credits", 'v["refused"] = json!([]);'),
        _CREDITS,
        "named by its position",
    ),
    (
        "match-follow-up-read",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().zether_tax_match(credit, meant).await?)",
                "{ let v = sdk(cx)?.confidential().zether_tax_match(credit, meant).await?;"
                f' let _ = sdk(cx)?.wallet().balances("0x{"11" * 20}".into(), "local".into()).await; js(v) }}',
            )
        ],
        cli_test("one_payment_read_by_each_receiver", "zether_tax"),
        "a match asks nothing",
    ),
    (
        "sent-from-defaulted",
        _flag("zether-tax-sent", 'map.insert("from".into(), "0".into())'),
        _SENT,
        "the second page",
    ),
    (
        "sent-from-optional",
        _flag("zether-tax-sent", 'map.entry("from").or_insert_with(|| "0".into())'),
        _SENT,
        "no count is defaulted",
    ),
    (
        "sent-reference-unavailable-as-none",
        _answer(
            "zether_tax_sent",
            'for p in v["payments"].as_array_mut().into_iter().flatten()'
            ' { for k in ["payee_reference", "tax_reference"]'
            ' { if p[k] == "Unavailable" { p[k] = "NoEnvelope".into(); } } }',
        ),
        _SENT,
        "one that does not open again",
    ),
]
