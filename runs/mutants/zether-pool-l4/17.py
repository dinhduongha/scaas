# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17 (quotes over the pool's gas rows: ZAP-0078 "Quotes", "The row's key"; ZAP-0080's columns). The quote's gateways and the
# announces read side by side (plan #pool-quote-gateways) come with the merge of zether-pool-l4-b.
_G = "clients/scaas-sdk/src/confidential/pool_gas.rs"
_O = "clients/scaas-sdk/src/op/gas.rs"
_Q = "clients/scaas-sdk/src/op/quote.rs"
_CF = "clients/scaas-sdk/src/config.rs"
_T = "--lib confidential::pool_gas::tests"
_VAR = sdk_test(f"{_T}::variant_of_each_entry", POOL)
_FIG = sdk_test(f"{_T}::figure_of_the_variant_that_runs", POOL)
_REF = sdk_test(f"{_T}::reference_pool_rows_are_variants_that_run", POOL)
_OT = "--lib op::tests"
_ROW = sdk_test(f"{_OT}::a_pool_entry_is_quoted_at_the_row_of_its_variant", POOL)
_READ = sdk_test(f"{_OT}::a_pool_quote_reads_no_recipient", POOL)
_SELF = sdk_test(f"{_OT}::no_row_no_figure_self_relay_is_gas_unquoted", POOL)
_GATE = sdk_test(f"{_OT}::no_row_no_figure_gateway_quote_is_unquoted", POOL)
TASKS["17"] = [
    ("gas-state-left-out-of-block-cap", [(_Q, "above_caps(&sdk.limits, &chain_profile, regular, whole, gas, limit)?;", "above_caps(&sdk.limits, &chain_profile, regular, regular, gas, limit)?;")], _ROW, "the block 1 below"),
    ("gas-regular-cap-not-held", [(_Q, "regular_cap(limits, chain_profile).is_some_and(|c| regular > c) || whole > total", "whole > total")], _ROW, "the regular cap 1 below"),
    ("gas-recipient-read-for-first-credit", [(_Q, "                let entry = prepared.entry();\n", "                let entry = prepared.entry();\n                if variants.is_some_and(|v| v.len() > 1) {\n                    let to = Address::from(prepared.t.entry_contract());\n                    evm(&sdk, &prepared.chain())?.2.code(to).await.map_err(sim)?;\n                }\n")], _READ, "a_pool_quote_reads_no_recipient"),
    ("gas-variants-not-taken-by-the-quote", [(_Q, "variants.map_or(&[], Vec::as_slice)", "&[]")], _ROW, "GasUnquoted"),
    ("gas-pool-row-read-as-a-used-lane", [(_Q, "let fresh = variants.is_some()\n", "let fresh = false\n")], _READ, "a_pool_quote_reads_no_recipient"),
    ("gas-estimate-request-on-missing-row", [(_Q, "    } else if relayed {\n        return Err(SdkError::GasUnquoted);", "    } else if relayed && data.is_empty() {\n        return Err(SdkError::GasUnquoted);")], _SELF, "no_row_no_figure_self_relay_is_gas_unquoted"),
    ("gas-gateway-refused-without-a-row", [(_Q, "                let gateway = || SubmitQuote {", "                if figure.is_none() {\n                    return Err(SdkError::GasUnquoted);\n                }\n                let gateway = || SubmitQuote {")], _GATE, "no_row_no_figure_gateway_quote_is_unquoted"),
    ("gas-variant-ignored", [(_O, ".filter(|b| b.key() == (entry, kind, fresh) && b.variant.as_deref() == op.variant)\n            .collect", ".filter(|b| b.key() == (entry, kind, fresh) && (b.variant.as_deref() == op.variant || true))\n            .collect")], _FIG, "figure_of_the_variant_that_runs"),
    ("gas-cheapest-on-unreadable-column", [(_O, "out.gas = out.gas.max(f.gas);", "out.gas = out.gas.min(f.gas);")], _FIG, "the dearest total"),
    ("gas-regular-of-the-first-alone", [(_O, "            out.regular = out.regular.max(f.regular);\n", "")], _FIG, "the dearest regular part"),
    ("gas-unbounded-state-quoted", [(_O, "    let Some(mut out) = at(Some(first), app)? else {\n        return Ok(None);\n    };", "    let mut out = match at(Some(first), app)? {\n        Some(f) => f,\n        None => match rest.iter().find_map(|v| at(Some(v), None).ok().flatten()) {\n            Some(f) => f,\n            None => return Ok(None),\n        },\n    };")], _FIG, "a cheaper state's row alone"),
    ("gas-one-counter-for-both-trees", [(_G, "let label = match (association, p.deposit_count) {", "let label = match (association, p.next_index) {")], _VAR, "the note tree's alone"),
    ("gas-disclosure-mode-ignored", [(_G, 'if p.compact { "compact" } else { "bundle" }', 'if p.compact && false { "compact" } else { "bundle" }')], _VAR, "compact"),
    ("gas-association-ignored", [(_G, ".get(usize::from(p.association))", ".get(usize::from(p.association / 4))")], _VAR, "both trees' first"),
    ("gas-creator-memo-ignored", [(_G, '(true, true) => "delivery-memo"', '(true, true) => "delivery"')], _VAR, "the creator's memo"),
    ("gas-link-ignored", [(_G, 'if on { "link" } else { "no-link" }', 'if on && false { "link" } else { "no-link" }')], _VAR, "its ZETHER leg with the link"),
    ("gas-unknown-proof-system-taken", [(_G, "                    .get(usize::from(p.proof_system))\n                    .ok_or(SdkError::Argument)?;", "                    .get(usize::from(p.proof_system))\n                    .unwrap_or(&\"plonk\");")], _VAR, "variant_of_each_entry"),
    ("gas-table-variant-twice", [(_CF, "o.key() == row.key() && o.variant == row.variant", "o.key() == row.key() && o.variant == row.variant && row.variant.is_none()")], _REF, "reference_pool_rows_are_variants_that_run"),
]
