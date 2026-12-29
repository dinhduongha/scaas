# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 31: a withdraw over its attempts, one guard removed a mutant; the rules alone are in list 27.
_SP = "clients/scaas-sdk/src/confidential/pqz_pool/spend.rs"
_TR = "clients/scaas-sdk/src/confidential/pqz_pool/tries.rs"
_DOOR = "clients/scaas-sdk/src/op/pool_door.rs"


def _m31(name, file, old, new, test):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    run = sdk_test(f"--offline --lib confidential::pqz_pool::tries::tests::{test}", f)
    return (name, [(file, old, new)], run, test)


_BOTH = "first_relayer_refuses_second_build_bound_to_the_second_both_live"
_OVER = "caller_override_replaces_the_announced_terms"
_WAITS = "waiting_reason_shown_never_terminal"
_Q = "chosen_change_kept_and_revised"
_STALE = "a_stale_attempt_is_not_sent"
_ALONE = "a_bound_entry_is_self_relayed_by_its_own_account_alone"
_DEAD = "an_attempt_prepared_before_a_job_died_is_not_sent"
TASKS["31"] = [
    _m31(
        "self-relay-without-confirmation",
        _SP,
        "        Some(PqzAnonCarrier::Own { linked: false, .. }) => Err(SdkError::ConfirmationMissing),\n",
        "",
        _OVER,
    ),
    _m31("override-ignored", _SP, "                    fee: units(&r.fee)?,\n", "                    fee: list[0].fees.fee,\n", _OVER),
    # the announced fee: the struct's own `fee` field shows it as well, so the line beside it alone is no mutant
    _m31("earlier-attempt-not-shown", _SP, "        earlier(sdk, t, &p).await?;\n", "        let _ = t;\n", _BOTH),
    _m31(
        "relayer-bound-entry-self-relayed",
        _DOOR,
        "            r.door.is_none() && r.relayer.is_none_or(|a| a == from)\n",
        "            r.door.is_none() && r.relayer.is_none_or(|a| a == from || true)\n",
        _ALONE,
    ),
    _m31(
        "earlier-attempt-shown-dead",
        _TR,
        "        _ => End::Live,\n    }\n}\n\nimpl Tries",
        "        _ => End::Expired,\n    }\n}\n\nimpl Tries",
        _WAITS,
    ),
    _m31("dead-is-not-kept", _TR, "                state::put(sdk, &row).await?;\n", "", _WAITS),
    _m31("dead-builds-again", _TR, "match !dead && over(", "match (!dead || true) && over(", _DEAD),
    _m31(
        "revision-not-kept",
        _SP,
        "        (c.ask.amount, c.ask.change) = (new.w.to_string(), new.q.map(|q| q.to_string()));\n",
        "        let _ = new;\n",
        _Q,
    ),
    _m31(
        "submit-takes-an-added-attempt",
        _TR,
        "    match u32::try_from(same.count()) == Ok(row.n) {\n",
        "    match u32::try_from(same.count()).is_ok() {\n",
        _STALE,
    ),
    _m31("submit-past-the-last-block", _TR, "head(&pool).await?.0 > until", "head(&pool).await?.0 == until", _STALE),
    _m31(
        "submit-of-an-ended-operation",
        _TR,
        "        Tries::read(sdk, &row.group).await?.open()?;\n",
        "",
        _Q,
    ),
]
