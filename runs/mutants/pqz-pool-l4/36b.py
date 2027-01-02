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
_READ = "op::tests::pq_verify_path_is_read_per_kind"
_PATHS = "op::gas::tests::a_chains_own_row_answers_on_the_path_read"
_SLOT = "account::register::tests::a_slot_without_a_verify_row_by_its_registration"
_ZRES = "confidential::zether_tax::tests::ztax_resend_keeps_its_own_figure"
_S36 = "clients/scaas-sdk/src/op/submit.rs"
_RESENT = "a_taxed_payments_resend_keeps_its_own_figure"
_P256 = "op::gas::tests::a_p256_check_without_its_precompile_is_quoted_by_its_solidity_row"
_OWN = "account::register::tests::a_registrys_own_check_is_quoted_by_its_verifiers_path"
_COVER = "op::gas::tests::reference_table_covers_every_quotable_key"
_WHOLE = "tax::fit::tests::tax_fit_is_a_transactions"
_FORMS = "tax_quote_is_over_the_forms_rows"
_F36B = SDK_FEATURES + ",zether-anon,user-profile"
# POOL_FEATURES: fewer of them, for rows of the gas table's own tests where every one is more than the build's 3 GB
_M36B = os.environ.get("POOL_FEATURES", _F36B + ",vectors,test-hooks")


def _m36b(name, file, old, new, test):
    return (name, [(file, old, new)], sdk_test(f"--offline --lib {test}", _M36B), test.rsplit("::", 1)[1])


def _paid36(name, file, old, new, test=_FORMS):
    return (name, [(file, old, new)], sdk_test(f"--offline --test confidential_tax {test}", _F36B), test)


def _gen36(name, old, new, expect):
    return (name, [(_GEN36, old, new)], "python3 clients/scaas-sdk/gas/test_generate.py", expect)


def _slot36(name, old, new):
    cmd = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/gas/SdkGasPoolPqzTax.t.sol --match-test LandsOnNewSlots"
    return (name, [(_SOL36, old, new)], cmd, "slots in use before it")


TASKS["36b"] = [
    _m36b("one-check-counted", _G36, "Some(_) => (gas.saturating_mul(2), bytes.saturating_mul(2))", "Some(_) => (gas, bytes.saturating_mul(2))", _LAST),
    _m36b("a-transfers-statement-left-out", _G36, "        \"mtxConfidentialTransfer\"\n        | \"mtxConfidentialTransferCompact\"\n", "        \"mtxConfidentialTransferCompact\"\n", _LAST),
    _m36b("a-taxed-payments-statement-left-out", _G36, "        | \"mtxConfidentialPayWithTax\"\n        | \"mtxConfidentialTransferSecondAuditor\"\n", "        | \"mtxConfidentialTransferSecondAuditor\"\n", _LAST),
    _m36b("the-two-figures-of-a-sum-exchanged", _G36, "Some(((regular, total), from)) => Some(((*total, *regular), from.clone())),", "Some(((regular, total), from)) => Some(((*regular, *total), from.clone())),", _LAST),
    _m36b("an-entry-left-on-the-unmeasured-list", _P36, "    (\"mtxEnrolAuditorUA\", &[\"gov_router\"]),\n];", "    (\"mtxEnrolAuditorUA\", &[\"gov_router\"]),\n    (\"mtxConfidentialTransfer\", &[\"pqz\"]),\n];", _COVER),
    _m36b("a-forms-row-missing", _T36, "\"entry\": \"mtxPoolPayWithTax\",\n      \"kind\": \"pqz.110\",\n      \"fresh\": true,\n      \"gas\": 53211000,", "\"entry\": \"mtxPoolPayWithTax\",\n      \"kind\": \"pqz.112\",\n      \"fresh\": true,\n      \"gas\": 53211000,", _COVER),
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
    # a P-256 check whose verifier runs Solidity; a chain's own rows by path
    _m36b("any-word-of-a-p256-verifier-a-precompile", _L36, "true => p == Address::with_last_byte(1),", "true => p != Address::ZERO,", _READ),
    _m36b("a-row-of-the-other-path-answers", _G36, "|| p.is_none() && !exact", "|| !exact", _PATHS),
    _m36b("a-slots-registration-by-the-precompiles-row", _G36, "                let kind = kind_on_path(chain, \"register\", &kind, precompiled);\n", "", _SLOT),
    _paid36("a-resend-without-its-sum", _S36, "row.sum.as_ref(),", "row.sum.as_ref().filter(|_| false),", _RESENT),
    _m36b("a-resend-without-its-form", _S36, "variants: own_variants(&prepared.t),", "variants: vec![],", _ZRES),
    _m36b("the-precompiles-row-off-the-precompile", _G36, "(0, true) => Some(crate::config::GAS_SOLIDITY_PATH),", "(0, true) => None,", _P256),
    _m36b("a-registrations-own-check-by-the-precompiles-row", _G36, "twin_row(kind).filter(|k| !precompiled.contains(k))", "twin_row(kind).filter(|_| false)", _OWN),
    _m36b("mldsa87s-registry-writes-by-the-precompiles-row", _G36, "0x0134 => Some(CACHE_PATH),", "0x0134 => None,", _OWN),
    _gen36("a-band-first-measured-elsewhere-passes", "first != 2 * tops[key]", "first < tops[key]", "AssertionError"),
]
