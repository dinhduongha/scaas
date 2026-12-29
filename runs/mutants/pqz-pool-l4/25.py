# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25: the state Committed (OPL-0005 (b)), the authenticated request and a store's carrier (PQP-0096, VS-0032).
_A = "clients/scaas-sdk/src/confidential/pqz_pool/ask.rs"
_C = "clients/scaas-sdk/src/confidential/pqz_pool/carrier.rs"
_V = "clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs"
_S = "clients/scaas-sdk/src/op/state.rs"
_U = "clients/scaas-sdk/src/op/submit.rs"
_N = "clients/scaas-rpc/src/node.rs"
_P = "clients/scaas-profile/src/export.rs"


def _t25(name, file, old, new, test, says=None):
    return (name, [(file, old, new)], sdk_test(f"--lib {test}"), says or test)


TASKS["25"] = [
    _t25(
        "at-request-written-pending",
        _S,
        'c.and_then(Value::as_str) == Some("at-request")',
        'c.and_then(Value::as_str) == Some("")',
        "at_request_row_written_committed_before_the_request_leaves",
        "written before it leaves",
    ),
    _t25(
        "committed-row-droppable",
        _S,
        "            && !self.at_request()\n",
        "",
        "drop_unsent_refuses_a_committed_row",
    ),
    _t25(
        "request-leaves-before-its-row",
        _U,
        "    keep_asked(sdk, a.kept()?, [&mut *r, &mut *row], read).await?;\n    let mut v = a.round(sdk).await;",
        "    let mut v = a.round(sdk).await;",
        "at_request_row_written_committed_before_the_request_leaves",
    ),
    _t25(
        "kept-requests-not-read-back",
        _A,
        "Some(k) => serde_json::from_value(k.clone()).map_err(|_| SdkError::Internal)?,",
        "Some(_) => Kept::default(),",
        "committed_resume_asks_the_same_request",
        "the same request, its row with it",
    ),
    _t25(
        "signed-form-over-a-hint",
        _C,
        '|| hint != Some("0x")',
        "|| hint.is_none()",
        "signed_form_row_carries_signed_form_over_empty_acc_hint",
    ),
    _t25(
        "store-row-of-an-abi-signer-in-json",
        _V,
        "Encoding::Abi => (pqz_request_row_abi(&row)?, verify::Encoding::Abi),",
        "Encoding::Abi => (row.to_string().into_bytes(), verify::Encoding::Json),",
        "a_webauthn_signer_is_counted_and_asked_in_abi",
    ),
    _t25(
        "carrier-takes-the-rows-id",
        _C,
        "let id = pqz_request_id(&request)?;",
        "let id = pqz_request_id(&request).map(|_| scaas_ua::keccak256(row))?;",
        "carrier_recomputes_the_id",
    ),
    _t25(
        "carrier-trusts-the-rows-copies",
        _C,
        "if !copied || !here {",
        "if !here || (!copied && r.v != 1) {",
        "carrier_recomputes_the_id",
        "verifier copy",
    ),
    _t25(
        "carrier-carries-another-token",
        _C,
        "if !copied || !here {",
        "if !copied || (!here && token.is_empty()) {",
        "carrier_recomputes_the_id",
        ": token",
    ),
    _t25(
        "carrier-carries-a-past-epoch",
        _C,
        " || epoch != Some(side.epoch.into())",
        " || epoch.is_none()",
        "carrier_recomputes_the_id",
        ": epoch",
    ),
    _t25(
        "carrier-signed-form-of-a-pool-entry",
        _C,
        'if r.signed_form.is_some() && class(entry)? != Renewal::Own("pqzAuth") {',
        "if r.signed_form.is_some() && class(entry).is_err() {",
        "carrier_recomputes_the_id",
    ),
    _t25(
        "result-used-against-the-chains-word",
        _V,
        "Ok(ok.then(|| signed(v, &sig)))",
        "Ok((ok || !v.is_null()).then(|| signed(v, &sig)))",
        "carrier_trusts_a_result_only_after_its_checks",
        "the chain refuses",
    ),
    _t25(
        "carrier-uses-a-verdict-about-to-end",
        _C,
        "== Phase::Over {\n            return Err(SdkError::VerdictRefused);",
        "== Phase::Over && head == 0 {\n            return Err(SdkError::VerdictRefused);",
        "carrier_trusts_a_result_only_after_its_checks",
        "too late",
    ),
    _t25(
        "job-without-the-proved-fee",
        _C,
        "statement.get(8 * 32..9 * 32)",
        "statement.get(9 * 32..10 * 32).map(|_| &[0u8; 32][..])",
        "step1_request_in_json_and_abi_carried_as_the_named_job",
    ),
    _t25(
        "duplicate-digest-read-as-a-refusal",
        _N,
        '(None | Some("DUPLICATE_DIGEST"), Some(uid)) => Ok(uid),',
        "(None, Some(uid)) => Ok(uid),",
        "carrier_follows_the_duplicate_digest_uid",
    ),
    (
        "export-drops-a-committed-row",
        [(_P, '!committed && field(v, "attached").is_none()', '(!committed || true) && field(v, "attached").is_none()')],
        sdk_test("--test user_profile export_carries_no_pending_row", "user-profile,test-hooks"),
        "export_carries_no_pending_row",
    ),
]
