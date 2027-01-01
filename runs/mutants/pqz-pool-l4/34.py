# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 34: a request put behind what opens or proves, once a class; and what a preview may leave.
_P34 = "clients/scaas-sdk/src/confidential/pqz_pool/"


def _m34(name, file, old, new, test, module="trace"):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    run = sdk_test(f"--offline --lib confidential::pqz_pool::{module}::{test}", f)
    return (name, [(_P34 + file, old, new)], run, test)


# one read of the head, asked only where the proof was made
_ASK = "    crate::op::head(&evm(sdk, {chain})?.2).await?;\n"
# `step_one` assembles public words alone; what opens and proves is the call before this line
_BUILT = '    let (note_in, leaf) = (of("noteIn")?, of("leaf")?);\n'
TASKS["34"] = [
    _m34(
        "one-request-after-a-successful-proof-withdraw",
        "spend.rs",
        "    let built = prove(sdk, h, d.call, std::mem::take(&mut d.body)).await?;\n",
        "    let built = prove(sdk, h, d.call, std::mem::take(&mut d.body)).await?;\n    crate::op::head(&evm(sdk, &d.r.scan.chain)?.2).await?;\n",
        "pool_withdraw_prepare_requests_equal_for_every_outcome",
    ),
    _m34(
        "one-request-after-a-successful-proof-step-b",
        "owed.rs",
        "    let built = prove(sdk, h, call, body).await?;\n",
        "    let built = prove(sdk, h, call, body).await?;\n" + _ASK.format(chain="&r.chain"),
        "pool_step_b_prepare_requests_equal_for_every_outcome",
    ),
    _m34(
        "one-request-after-a-successful-proof-ragequit",
        "ragequit.rs",
        "    exit(Exit {\n        f,\n        key: r.key,\n        by: (ua, kind),\n        reads,\n        stmt: of",
        _ASK.format(chain="&r.scan.chain")
        + "    exit(Exit {\n        f,\n        key: r.key,\n        by: (ua, kind),\n        reads,\n        stmt: of",
        "pool_ragequit_prepare_requests_equal_for_every_outcome",
    ),
    _m34(
        "one-request-after-a-successful-proof-step-two",
        "complete.rs",
        _BUILT,
        "    crate::op::head(&pool).await?;\n" + _BUILT,
        "pool_step_two_prepare_requests_equal_for_every_outcome",
    ),
    _m34(
        "no-event-of-an-exclusion",
        "scan.rs",
        "                changes.push((*i, PqzAnonNoteChange::Excluded));\n",
        "",
        "incremental_read_at_one_block",
        "scan::tests",
    ),
    _m34(
        "draft-written-at-prepare",
        "spend.rs",
        "    let kept = p.t.pqz_keep.set(keep).is_ok();\n",
        """    let put = sdk.store.put_if("draft".into(), None, vec![0], crate::vault::StorePolicy::default());
    put.await.map_err(|_| SdkError::Internal)?;
    let kept = p.t.pqz_keep.set(keep).is_ok();
""",
        "cancelled_pool_preview_leaves_nothing",
        "tries::tests",
    ),
]
