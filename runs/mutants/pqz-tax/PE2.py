# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks PE1 to PE3, the operation: the one confirmation, what is kept between the steps, the scan of a landed payment. Run in the
namespace of ../../2026-12-22-pqz-tax-mutants.py."""

_AT = "clients/scaas-sdk/src/confidential/pqz_pool"
_PAY = f"{_AT}/tax_pay.rs"


def _op(test):
    # the scripted pool of the lib tests needs the vectors' feature
    return sdk("--lib -- " + test).replace(f"pqz-set-{SET},admin", f"pqz-set-{SET},admin,zether-anon,vectors,test-hooks")


TASKS["PE2"] = [
    (
        "step-b-without-its-own-quote",
        [(_PAY, "        reads.quoted_over(Some(sum))\n", "        reads.quoted_over(Some(sum)).and(reads.quoted_over(None))\n")],
        _op("pool_tax_step_b_is_quoted_over_its_forms_rows"),
        "GasUnquoted",
    ),
    (
        "msig-verifier-without-its-own-check",
        [
            (
                f"{_AT}/availability.rs",
                "                k => t.msig(k),\n            };\n            of.map(|((g, _), _)| g)\n",
                "                k => return k.iter().map(|k| t.signature(crate::op::gas::slot_signer(*k)).map(|v| v.0 .0)).sum(),\n"
                "            };\n            of.map(|((g, _), _)| g)\n",
            )
        ],
        _op("a_verdict_is_priced_as_the_registry_checks_it"),
        "1 of 1 EOA",
    ),
    (
        "keys-read-again-at-step-b",
        [(_PAY, "(&mut slot, kept), r.terms.is_some(), stale)", "(&mut slot, None), true, stale)")],
        _op("pool_tax_one_confirmation"),
        "no read names a party",
    ),
    (
        "silent-rebuild-after-a-new-read",
        [(_PAY, "    if same {\n", "    if same || step.is_some() {\n")],
        _op("pool_tax_key_replaced_between_steps"),
        "pool_tax_key_replaced_between_steps",
    ),
    (
        "replaced-key-not-compared",
        [(_PAY, "is_some_and(|now| now != v)", "is_some_and(|now| now < v)")],
        _op("pool_tax_key_replaced_between_steps"),
        "TaxReadUnconfirmed",
    ),
    (
        "one-deposit-not-confirmed",
        [(_PAY, "if review.one_deposit && !one_deposit {", "if review.one_deposit && !one_deposit && review.fields.is_empty() {")],
        _op("pool_tax_one_confirmation"),
        "ConfirmationMissing",
    ),
    (
        "untaxed-step-b-unasked",
        [(f"{_AT}/owed.rs", "            if c.taxed {\n", "            if c.taxed && c.op.is_empty() {\n")],
        _op("pool_tax_never_untaxed_silently"),
        "ConfirmationMissing",
    ),
    (
        "unknown-origin-not-said",
        [(f"{_AT}/owed.rs", "    if unknown {\n", "    if unknown && until == 0 {\n")],
        _op("pool_tax_plain_step_b_of_an_unknown_origin_says_so"),
        "no record: true",
    ),
    (
        "own-plain-row-taken-for-none",
        [(f"{_AT}/owed.rs", "                unknown = false;\n", "                unknown = a.row.op.is_empty() || unknown;\n")],
        _op("pool_tax_plain_step_b_of_an_unknown_origin_says_so"),
        "no record: false",
    ),
    (
        "own-account-pays-a-fee",
        [(_PAY, "        Some(_) => Err(SdkError::Argument),\n        None => Ok(()),", "        _ => Ok(()),")],
        _op("pool_tax_refused_before_a_proof"),
        "a hidden fee",
    ),
    (
        "step-a-says-taxed",
        [(f"{_AT}/tries.rs", "    pub taxed: bool,", "    #[serde(skip)]\n    pub taxed: bool,")],
        _op("pool_tax_never_untaxed_silently"),
        "ConfirmationMissing",
    ),
    (
        "step-a-expiry-of-its-own",
        [(_PAY, "        valid_blocks: r.valid_blocks,\n        second_auditor: second.map(", "        valid_blocks: r.valid_blocks + 7,\n        second_auditor: second.map(")],
        _op("pool_tax_step_a_same_as_untaxed"),
        "validUntilBlock",
    ),
    (
        "agreement-not-asked",
        [(_PAY, "        (&r.read_with, r.read_agreed),", "        (&r.read_with, false),")],
        _op("pool_tax_key_reads_discovered_node"),
        "TAX_READ_UNVERIFIED",
    ),
    (
        "ways-out-not-shown",
        [(_PAY, "        Ok(tax::lines(fits, v, modes.second))", "        Ok(tax::lines(fits, v, modes.second).into_iter().take(0).collect())")],
        _op("pool_tax_warns_of_the_ways_out_before_step_a"),
        "pool_tax_warns_of_the_ways_out_before_step_a",
    ),
    (
        "attempt-that-spent-nothing-named-as-paid",
        [("clients/scaas-sdk/src/confidential/pqz_tax.rs", "over && !x.spends_note() && ", "over && ")],
        _op("pool_tax_paid_names_the_landed_attempt_alone"),
        "a pool attempt: true",
    ),
    (
        "confirmed-relayer-given-a-second-step-b",
        [(_PAY, "(None, Some(s)) => s.by.again(&tried)?,", "(None, Some(s)) => s.by.clone(),")],
        _op("pool_tax_step_b_not_given_twice_to_one_relayer"),
        "pool_tax_step_b_not_given_twice_to_one_relayer",
    ),
    (
        "shared-reference-row-named-as-the-paid-operations",
        [(_PAY, '"warning.reference",', '"warning.paid",')],
        _op("pool_tax_warnings_have_names_of_their_own"),
        "warning.paid",
    ),
]
TASKS["PE3"] = [
    (
        "taxed-blob-read-as-op-1-by-an-earlier-entry",
        [(f"{_AT}/pages.rs", "![STEP_A, LINK, TAXED_STEP_B].contains", "![TAXED_STEP_B].contains")],
        _op("pool_tax_read_trace_payer_equals_nonpayer"),
        "pool_tax_read_trace_payer_equals_nonpayer",
    ),
    (
        "count-of-today-at-step-b",
        [(_PAY, "step.as_ref().and_then(|s| s.deposits.clone())", "step.as_ref().and_then(|_| None::<Candidates>)")],
        _op("pool_tax_feasible_set_warning"),
        "pool_tax_feasible_set_warning",
    ),
    (
        "change-warned-for-the-public-payout-alone",
        [(f"{_AT}/ragequit.rs", "    if x.f.st.held.spends.iter().any(made) {", "    if !hidden && x.f.st.held.spends.iter().any(made) {")],
        _op("pool_tax_ragequit_change_warns"),
        "hidden payout: true",
    ),
    (
        "change-of-a-public-withdraw-warned",
        [(f"{_AT}/ragequit.rs", "(n.kind != 2 && !n.outBlob.is_zero())", "n.kind != 2")],
        _op("pool_tax_ragequit_change_warns"),
        "hidden payout: false",
    ),
]
