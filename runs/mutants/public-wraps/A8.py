# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A8's mutants (plan 2026-12-04-public-wraps: the SDK's read and action, PWR-0015, PWR-0013, PWR-0005), loaded by
runs/2026-12-04-public-wraps-mutants.py: the spec's M36, M37 (without its AUDITOR_BLIND_TO_POOL form, plan B2), M40 (its
SDK half) and M45. Each runs scaas-sdk's `tests/public_wraps.rs` on the fake chain; its expected text is the killing test's
failure header. M36's relay forms (a relay job handed over, the step-down applied to a relay) have no SDK code to mutate:
the relay-fee send is not built (docs/clients/scaas-sdk.md, the public wraps paragraph). UNAUDITED tooling."""

PW = "clients/scaas-sdk/src/wallet/public_wraps.rs"
CMD = '"$CAPPED" cargo test --locked --manifest-path clients/scaas-sdk/Cargo.toml --test public_wraps'


def dies(test):
    return f"---- {test} stdout ----"


MUTANTS = [
    # M36
    ("PW-A8-1-address-check-dropped",
     [(PW, "if a != [0; 20] && a != want {", "if false && a != want {")],
     CMD, dies("an_answer_that_is_not_the_public_address_is_refused")),
    ("PW-A8-2-places-permuted",
     [(PW, "[(0, k.d0), (2, k.d2), (6, k.d6)]", "[(0, k.d2), (2, k.d0), (6, k.d6)]")],
     CMD, dies("public_wraps_returns_the_named_places")),
    ("PW-A8-3-send-on-complete",
     [(PW, "                        Call::Revert(d) => Some(match answer(&d) {",
       "                        Call::Revert(d) if answer(&d) == Answer::Complete && sends.is_empty() => None,\n"
       "                        Call::Revert(d) => Some(match answer(&d) {")],
     CMD, dies("nothing_is_sent_when_the_simulation_is_complete")),
    ("PW-A8-4-first-read-places-returned",
     [(PW, "return Ok(finish(&r.places, kind, &made, &m, sends));",
       "return Ok(finish(&first, kind, &made, &m, sends));")],
     CMD, dies("the_second_read_returns_wraps_completed_before_the_simulation")),
    ("PW-A8-5-second-read-at-the-final-block",
     [(PW, "        places: places(pool, &at, factory, u).await?,",
       "        places: pool.read_at_block(BlockChoice::Finalized, Purpose::Plain, |a| async move "
       "{ places(pool, &a, factory, u).await }).await.map_err(|_| bad(&at, \"x\"))?.value,")],
     CMD, dies("the_second_read_is_at_the_simulations_block")),
    ("PW-A8-6-step-down-dropped",
     [(PW, "    for _ in 0..STEPS {", "    for _ in 0..0 {")],
     CMD, dies("the_step_down_lowers_by_one_reserve_on_out_of_gas_or_an_empty_revert")),
    ("PW-A8-7-step-down-unbounded",
     [(PW, "const STEPS: usize = 3;", "const STEPS: usize = 30;")],
     CMD, dies("the_step_down_is_bounded_and_a_named_revert_takes_no_step")),
    ("PW-A8-8-step-down-on-a-named-revert",
     [(PW, "        if c != Call::OutOfGas {", "        if matches!(c, Call::Ok(_)) {")],
     CMD, dies("the_step_down_is_bounded_and_a_named_revert_takes_no_step")),
    ("PW-A8-9-empty-revert-not-out-of-gas",
     [(PW, "Err(ReadError::Revert { data, .. }) if data.is_empty() => Ok(Call::OutOfGas),",
       "Err(ReadError::Revert { data, .. }) if false && data.is_empty() => Ok(Call::OutOfGas),")],
     CMD, dies("the_step_down_lowers_by_one_reserve_on_out_of_gas_or_an_empty_revert")),
    # M37
    ("PW-A8-10-label-not-from-the-creator",
     [(PW, "label: (r.creator == padded(factory))", "label: (r.creator != [1; 32])")],
     CMD, dies("a_look_alike_is_not_labelled_public_wrap")),
    ("PW-A8-11-release-deprecated-never",
     [(PW, "    if r.deprecated {", "    if false {")],
     CMD, dies("release_deprecated_and_rate_mismatch_are_warned")),
    ("PW-A8-12-rate-mismatch-never",
     [(PW, "    if !rate_ok {", "    if false {")],
     CMD, dies("release_deprecated_and_rate_mismatch_are_warned")),
    ("PW-A8-13-no-precompile-unconfirmed",
     [(PW, '        "SelfTestFailed" => Answer::ConfirmPrecompile,',
       '        "SelfTestFailed" => p(NotPossible::NoPrecompile),')],
     CMD, dies("self_test_failed_pqz_is_confirmed_at_ample_gas")),
    ("PW-A8-14-fee-on-top-a-warning",
     [(PW, "            return Err(SdkError::UnderlyingFeeOnTop);", "            let _ = SdkError::UnderlyingFeeOnTop;")],
     CMD, dies("a_fee_on_top_is_refused_and_nothing_is_built")),
    # M40 (SDK half)
    ("PW-A8-15-limit-from-estimate",
     [(PW, "Some(Figure::whole(r.limit, GasSources::both(GasFrom::App))),", "None,")],
     CMD, dies("three_in_one_send_at_the_direct_send_limit")),
    # M45
    ("PW-A8-16-no-key-kind-unconfirmed",
     [(PW, "Answer::ConfirmKeyKind(k) if no_key_kind(pool, &cp, k, cap).await? => {",
       "Answer::ConfirmKeyKind(_) => {")],
     CMD, dies("no_key_kind_is_confirmed_by_the_registry")),
    ("PW-A8-17-default-by-one-node",
     [(PW, "                let s = pool\n                    .read_at_block(final_block(&cp), Purpose::Plain, |at| {\n"
           "                        seen(pool, at, factory, u, gas)\n                    })\n                    .await?\n"
           "                    .value;",
       "                let s = one_block(pool, |at| seen(pool, at, factory, u, gas)).await?;")],
     CMD, dies("under_majority_one_node_does_not_turn_the_default")),
    ("PW-A8-18-transport-failure-read-as-zether",
     [(PW, "let pqz = match call(pool, &at, factory.into(), &data, Address::ZERO, gas).await? {",
       "let pqz = match call(pool, &at, factory.into(), &data, Address::ZERO, gas).await.unwrap_or(Call::OutOfGas) {")],
     CMD, dies("a_transport_failure_gives_no_default_kind")),
    ("PW-A8-19-default-by-another-d",
     [(PW, ".any(|(x, a)| *x == d && *a != [0; 20]);", ".any(|(_, a)| *a != [0; 20]);")],
     CMD, dies("the_pair_is_zether_6_when_only_pqz_d0_exists_and_a_release_waits")),
    ("PW-A8-20-pqz-on-kind-disabled",
     [(PW, "        Ok(()) => (WrapKind::Pqz, d, \"a PQZ public wrap can be made now\".into()),",
       "        Ok(()) => (WrapKind::Pqz, d, \"a PQZ public wrap can be made now\".into()),\n"
       "        Err(x) if named(x).is_some_and(|(n, _)| n == \"KindDisabled\") => (WrapKind::Pqz, d, String::new()),")],
     CMD, dies("the_default_kind_is_zether_on_every_other_answer")),
    ("PW-A8-21-deciding-call-without-gas",
     [(PW, "        .with_input(Bytes::from(data.to_vec()))\n        .with_gas_limit(gas);",
       "        .with_input(Bytes::from(data.to_vec()));\n    let _ = gas;")],
     CMD, dies("two_honest_endpoints_with_different_caps_agree")),
]
