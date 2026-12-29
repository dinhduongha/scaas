# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 36b, the rows of the PQZ multi transfers and of the taxed payment (CLI-SDK-0009's second Change, "Rows"): each quoted, the
# holder's check twice, a taxed payment over the sum its fit makes; a token verifier's signatures in the fit.
_G36 = "clients/scaas-sdk/src/op/gas.rs"
_Q36 = "clients/scaas-sdk/src/op/quote.rs"
_P36 = "clients/scaas-sdk/src/op/prepared.rs"
_F36 = "clients/scaas-sdk/src/tax/fit.rs"
_T36 = "clients/scaas-sdk/gas/reference/PqzToken.json"
_GEN36 = "clients/scaas-sdk/gas/generate.py"
_SOL36 = "smartcontracts/evm/test/gas/SdkGasPoolPqzTax.t.sol"
_LAST = "op::gas::tests::the_pqz_debits_measured_last_are_quoted"
_EXACT = "op::gas::tests::a_multi_transfers_figure_is_its_measurement_at_each_count"
_L36 = "clients/scaas-sdk/src/line.rs"
_ONCE = "op::tests::p256verify_is_asked_once_a_chain"
_P256 = "op::gas::tests::a_p256_check_without_its_precompile_is_quoted_by_its_solidity_row"
_OWN = "account::register::tests::a_registrations_p256_check_is_quoted_by_the_chains_path"
_COVER = "op::gas::tests::reference_table_covers_every_quotable_key"
_WHOLE = "tax::fit::tests::tax_fit_is_a_transactions"
_FORMS = "tax_quote_is_over_the_forms_rows"
_F36B = SDK_FEATURES + ",zether-anon,user-profile"


def _m36b(name, file, old, new, test):
    return (name, [(file, old, new)], sdk_test(f"--offline --lib {test}", _F36B + ",vectors,test-hooks"), test.rsplit("::", 1)[1])


def _paid36(name, file, old, new):
    return (name, [(file, old, new)], sdk_test(f"--offline --test confidential_tax {_FORMS}", _F36B), _FORMS)


def _gen36(name, old, new, expect):
    return (name, [(_GEN36, old, new)], "python3 clients/scaas-sdk/gas/test_generate.py", expect)


def _slot36(name, old, new):
    cmd = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/gas/SdkGasPoolPqzTax.t.sol --match-test LandsOnNewSlots"
    return (name, [(_SOL36, old, new)], cmd, "slots in use before it")


TASKS["36b"] = [
    _m36b("one-check-counted", _G36, "Some(false) => (gas.saturating_mul(2), bytes.saturating_mul(2))", "Some(false) => (gas, bytes.saturating_mul(2))", _LAST),
    _m36b("a-transfers-statement-left-out", _G36, "        \"mtxConfidentialTransfer\"\n        | \"mtxConfidentialTransferCompact\"\n", "        \"mtxConfidentialTransferCompact\"\n", _LAST),
    _m36b("a-taxed-payments-statement-left-out", _G36, "        | \"mtxUnshieldUnwrap\"\n        | \"mtxConfidentialPayWithTax\" => Some(false),\n", "        | \"mtxUnshieldUnwrap\" => Some(false),\n", _LAST),
    _m36b("the-two-figures-of-a-sum-exchanged", _G36, "Some(((regular, total), from)) => Some(((*total, *regular), from.clone())),", "Some(((regular, total), from)) => Some(((*regular, *total), from.clone())),", _LAST),
    _m36b("an-entry-left-on-the-unmeasured-list", _P36, "    (\"mtxRollOverSigned\", &[\"pqz\"]),\n", "    (\"mtxRollOverSigned\", &[\"pqz\"]),\n    (\"mtxConfidentialTransfer\", &[\"pqz\"]),\n", _COVER),
    _m36b("a-forms-row-missing", _T36, "\"entry\": \"mtxPoolPayWithTax\",\n      \"kind\": \"pqz.110\"", "\"entry\": \"mtxPoolPayWithTax\",\n      \"kind\": \"pqz.112\"", _COVER),
    _m36b("a-verdicts-checks-left-out-of-the-fit", _F36, "            let v = v.saturating_add(self.verdict.0);\n", "", _WHOLE),
    _m36b("a-verdicts-bytes-left-out-of-the-fit", _F36, ".saturating_add(self.verdict.1)", "", _WHOLE),
    _paid36("the-sum-not-kept-for-the-quote", _P36, ".ok_or(SdkError::Internal)?.sum = sum;", ".ok_or(SdkError::Internal)?.sum = sum.filter(|_| false);"),
    _paid36("the-sum-not-read-by-the-quote", _Q36, "offline.and_then(|o| o.sum.as_ref())", "offline.and_then(|o| o.sum.as_ref()).filter(|_| false)"),
    _gen36("a-form-not-measured-passes", "                raise SystemExit(f\"no measurement for {pre}fresh_{tag}\")\n", "                continue\n", "AssertionError"),
    _gen36("the-first-variant-for-the-worst", "            x = max(m[k] for k in keys)\n            return {\"gas\": ceil1000(x), \"measured\": x, \"source\": f\"{src}#{','.join(keys)}\"}\n\n        split", "            x = m[keys[-1]]\n            return {\"gas\": ceil1000(x), \"measured\": x, \"source\": f\"{src}#{','.join(keys)}\"}\n\n        split", "AssertionError"),
    _slot36("the-spend-logs-word-in-use", "        _fullLog();\n", ""),
    _slot36("the-obligations-word-in-use", "        if (hiddenFee) a.wMemo = 0;\n", ""),
    # a row a band of the legs
    _m36b("the-first-band-for-every-count", _G36, "bands.iter().position(reaches).unwrap_or(0)", "bands.iter().position(reaches).unwrap_or(0) * 0", _EXACT),
    _m36b("the-last-band-for-every-count", _G36, "bands.iter().position(reaches).unwrap_or(0)", "bands.iter().rposition(reaches).unwrap_or(0)", _EXACT),
    _m36b("a-bands-line-below-its-first-point", _G36, "n.max(first)", "n.max(first.min(0))", _EXACT),
    _gen36("a-bands-row-under-its-own-name", "        row[\"entry\"] = name\n", "", "AssertionError"),
    # a check on the registry's cached key
    _gen36("a-cached-check-without-its-path", "_sig_bytes\"], \"path\": path})", "_sig_bytes\"]})", "AssertionError"),
    _gen36("a-cached-check-not-measured-passes", "                raise SystemExit(f\"no measurement {d}\")\n", "                continue\n", "AssertionError"),
    # a P-256 check without P256VERIFY
    _m36b("the-probes-answer-ignored", _L36, "        if *asked.await? {\n", "        if *asked.await? || true {\n", _ONCE),
    _m36b("a-failed-probe-kept", _L36, "pool.call_tx(tx, at).await.map_err(sim)?;", "pool.call_tx(tx, at).await.unwrap_or_default();", _ONCE),
    _m36b("the-precompiles-row-off-the-precompile", _G36, "(0, true) => Some(crate::config::GAS_SOLIDITY_PATH),", "(0, true) => None,", _P256),
    _m36b("a-registrations-own-check-by-the-precompiles-row", _G36, "Some(k) if !precompiled.contains(&k) && ", "Some(k) if false && !precompiled.contains(&k) && ", _OWN),
    _gen36("a-band-first-measured-elsewhere-passes", "first != 2 * tops[key]", "first < tops[key]", "AssertionError"),
]
