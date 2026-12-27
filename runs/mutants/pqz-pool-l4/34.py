# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 34: a request put behind what opens or proves, once a class; and what a preview may leave.
_P34 = "clients/scaas-sdk/src/confidential/pqz_pool/"


def _m34(name, file, old, new, test, module="trace"):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    run = sdk_test(f"--offline --lib confidential::pqz_pool::{module}::{test}", f)
    return (name, [(_P34 + file, old, new)], run, test)


# one read of the head, asked only where the proof was made
_ASK = "    crate::op::head(&evm(sdk, {chain})?.2).await?;\n"
_READS = """    let reads = Op::reads(sdk, &req.chain, "pqz", &signer, None)
        .await?
        .with_quote(sdk, &req.chain, &signer, at.token)
        .await?
        .with_listing(list);
    super::public::room(sdk, 1).await?;
    // --- no read from here (CLI-SDK-0010) ---
"""
_OPEN = "    let (words, key) = w.step_one(no).await?;\n"
TASKS["34"] = [
    _m34(
        "one-request-after-a-successful-proof-withdraw",
        "spend.rs",
        "    let built = prove(sdk, h, call, body).await?;\n",
        "    let built = prove(sdk, h, call, body).await?;\n" + _ASK.format(chain="&r.scan.chain"),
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
        "    exit(Exit {\n        f,\n        key: r.key,\n        kind,\n        reads,\n        op: of",
        _ASK.format(chain="&r.scan.chain")
        + "    exit(Exit {\n        f,\n        key: r.key,\n        kind,\n        reads,\n        op: of",
        "pool_ragequit_prepare_requests_equal_for_every_outcome",
    ),
    _m34(
        "step-two-reads-behind-the-opening",
        "complete.rs",
        _READS + _OPEN,
        _OPEN + _READS,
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
