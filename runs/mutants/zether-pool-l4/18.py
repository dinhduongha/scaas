# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 18 (the wallet's door; ZAP-0059, ZAP-0077, ZAP-0089 to ZAP-0091): each mutant breaks one rule of where a pool entry
# goes, what it pays there or what a gateway's answer may change, and is killed by the assertion that names it.
_D = "clients/scaas-sdk/src/op/pool_door.rs"
_S = "clients/scaas-sdk/src/op/submit.rs"
_R = "clients/scaas-rpc/src/node.rs"
_DT = "--lib op::tests::pool_door_tests"


def _rpc(args):
    return f"cd clients/scaas-rpc && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --all-features {args}"


TASKS["18"] = [
    (
        # a relayer-bound entry posted to every gateway of the list
        "door-relayer-bound-fans-out",
        [
            (
                _D,
                "            let i = gateway_of(sdk, &row.chain, source, &token, &row.entry, (relayer, fee)).await?;\n"
                "            Ok(vec![i])",
                "            gateway_of(sdk, &row.chain, source, &token, &row.entry, (relayer, fee)).await?;\n"
                "            Ok(announces(sdk, &row.chain, None).await?.into_iter().map(|(i, _)| i).collect())",
            )
        ],
        sdk_test(f"{_DT}::relayer_bound_entry_posted_to_its_gateway_alone", POOL),
        "one post, to its own gateway",
    ),
    (
        # a job read `dead` ends the row
        "door-status-ends-row",
        [
            (
                _D,
                "        out.push((i, s.ok().flatten()));",
                "        let s = s.ok().flatten();\n"
                "        if s.as_ref().is_some_and(|s| s.state == \"dead\") {\n"
                "            let ended = Row { state: \"consumed\".into(), ..row.clone() };\n"
                "            super::state::put(sdk, &ended).await?;\n"
                "        }\n"
                "        out.push((i, s));",
            )
        ],
        sdk_test(f"{_DT}::job_status_ends_no_row", POOL),
        "the row is untouched",
    ),
    (
        # the row's id taken from the gateway's answer
        "door-intent-id-from-gateway",
        [
            (
                _R,
                'intent_id: v["intent_id"].as_str().map(crate::error::endpoint_text),\n        };',
                'intent_id: v["intent_id"].as_str().map(|x| {\n'
                "                *ANSWERED.lock().unwrap() = x.into();\n"
                "                crate::error::endpoint_text(x)\n            }),\n        };",
            ),
            (
                _R,
                "fn intent_form(",
                "pub static ANSWERED: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());\n\nfn intent_form(",
            ),
            (
                _S,
                "    move_floor(sdk, &row, detail);\n",
                "    if pool_door::pool_entry(&row.kind, &row.entry).is_some() {\n"
                "        row.digest = scaas_rpc::node::ANSWERED.lock().unwrap().clone();\n    }\n"
                "    move_floor(sdk, &row, detail);\n",
            ),
        ],
        sdk_test(f"{_DT}::fee0_entry_fans_out_to_the_gateways_that_list_it", POOL),
        "not the answered id",
    ),
    (
        # the public withdraw's minimum taken for both
        "fee-min-withdraw-for-both",
        [(_D, "t.fee_min.withdraw_hidden.filter(", "t.fee_min.withdraw.filter(")],
        sdk_test(f"{_DT}::fee_minimum_selected_by_entry", POOL),
        "the hidden withdraw",
    ),
    (
        # a hidden deposit held to the configured fee where its beneficiary is unset
        "door-hidden-fee-as-configured",
        [(_D, "let fee = if unset { 0 } else { confidential_fee };", "let fee = confidential_fee;")],
        sdk_test(f"{_DT}::hidden_deposit_gateway_by_its_effective_fee", POOL),
        "the effective inner fee",
    ),
    (
        # a fee-0 entry posted to a gateway that does not list it
        "door-fee0-to-an-unlisting-gateway",
        [(_D, "t.fee0_entries.iter().any(|x| x == entry)", "!t.fee0_entries.is_empty() || entry.is_empty()")],
        sdk_test(f"{_DT}::fee0_entry_fans_out_to_the_gateways_that_list_it", POOL),
        "the gateways that list it",
    ),
    (
        # an entry whose signed payee is another's taken
        "door-payee-unchecked",
        [(_D, "if !as_confirmed(e, m, door.relayer, door.fee) {", "if bound(e, m).is_none() {")],
        sdk_test(f"{_DT}::relayer_bound_entry_names_its_gateway", POOL),
        'right: "Argument"',
    ),
    (
        # a hidden-amount withdraw charged where the gateway names no recipient (review finding 2)
        "door-hidden-unset-recipient-charged",
        [(_D, "t.fee_min.withdraw_hidden.filter(|m| !unset || *m == 0)", "t.fee_min.withdraw_hidden")],
        sdk_test(f"{_DT}::hidden_deposit_gateway_by_its_effective_fee", POOL),
        "a hidden-amount withdraw with no recipient",
    ),
    (
        # an entry whose gateway left the list written all the same (review finding 3)
        "door-gone-gateway-admitted",
        [(_D, "            gateway_of(sdk, &chain, &door.source, &token, &entry, paid).await?;\n", "")],
        sdk_test(f"{_DT}::relayer_bound_entry_names_its_gateway", POOL),
        'right: "SubmitPathNone"',
    ),
    (
        # the withdraw's payee read elsewhere than in its statement (review finding 1)
        "door-withdraw-payee-pointer",
        [(_D, '"/w/relayer"', '"/w/recipient"')],
        sdk_test(f"{_DT}::withdraw_path_by_its_statement", POOL),
        "mtxPoolWithdraw",
    ),
    (
        # an unread announce fails the status (review finding 5)
        "door-status-fails-on-an-unread-announce",
        [(_D, "            return Ok(vec![(i, None)]);", "            return Err(SdkError::SubmitPathNone);")],
        sdk_test(f"{_DT}::job_status_ends_no_row", POOL),
        "SubmitPathNone",
    ),
    (
        # a standalone registry write posted to the gateways' registration route
        "standalone-write-posted-to-ua-register",
        [
            (_R, "    async fn fan(", "    pub async fn fan("),
            (
                _D,
                "    let payer = payer.ok_or(SdkError::SubmitPathNone)?;",
                "    let Some(payer) = payer else {\n"
                "        let b = serde_json::to_vec(args).unwrap_or_default();\n"
                '        let _ = client(sdk, chain)?.fan(scaas_rpc::Fanout::All, "/v1/ua/register", b).await;\n'
                "        return Err(SdkError::SubmitPathNone);\n    };",
            ),
        ],
        sdk_test(f"{_DT}::standalone_registry_write_has_no_gateway_route", POOL),
        "zero posts",
    ),
    (
        # a published request sent to the bound registry, not to the UA's holder
        "standalone-request-to-the-bound-registry",
        [("clients/scaas-sdk/src/line.rs", ' | "setPaymentRequest"', "")],
        sdk_test(f"{_DT}::standalone_registry_write_has_no_gateway_route", POOL),
        "setPaymentRequest: to the holder",
    ),
    (
        # a withdraw's id read off the reduced `ctx`
        "door-id-is-the-reduced-ctx",
        [(_D, 'of("statementDigest")', 'of("ctx")')],
        sdk_test(f"{_DT}::pool_intent_id_is_the_vectors_digest", POOL),
        "withdraw",
    ),
    (
        # an announced relayer that is no native id taken
        "door-relayer-not-native-taken",
        [(_R, "if id[..12] != [0; 12] {", "if id[..12] == [0xff; 12] {")],
        _rpc("--test node pool_announce_refuses_a_malformed_object"),
        "an id that is no native one",
    ),
    (
        # another job's status read as this one's
        "door-status-of-another-job",
        [(_R, "if of.is_some_and(|x| x.eq_ignore_ascii_case(intent_id)) =>", "if of.is_some() =>")],
        _rpc("--test node intent_status_read_with_its_reason"),
        "unwrap_err()",
    ),
]
