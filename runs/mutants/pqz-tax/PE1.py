# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks PE1 to PE3, the rules built apart from the pool's operation: the fit of every transaction, the lines on the ways
out, the auditor of the landing, a landed payout's reads. Run in the namespace of ../../2026-12-22-pqz-tax-mutants.py."""

_POOL = "clients/scaas-sdk/src/confidential/pqz_pool/tax.rs"


def _pool(test):
    return sdk(f"--lib -- {test}")


TASKS["PE1"] = [
    (
        "auditor-of-the-landing-not-compared",
        [(_POOL, "(kept.auditor_epoch == landed_epoch)", "(kept.auditor_epoch <= landed_epoch)")],
        _pool("pool_tax_auditor_replaced_before_landing"),
        "pool_tax_auditor_replaced_before_landing",
    ),
    (
        "link-not-priced",
        [(_POOL, "[Some(o.step_a), o.link]", "[Some(o.step_a), o.link.and(None)]")],
        _pool("pool_tax_fit_link"),
        "pool_tax_fit_link",
    ),
    (
        "unmeasured-form-sent",
        [(_POOL, "if t.cost(f)?.is_none() {", "if t.cost(f)?.is_none() && block == 0 {")],
        _pool("pool_tax_fit_before_step_a"),
        "pool_tax_fit_before_step_a",
    ),
    (
        "unknown-event-read-as-a-step-b",
        [(_POOL, "        5 => SpendEvent::StepB,", "        5 | 7.. => SpendEvent::StepB,")],
        _pool("pool_scan_unknown_spend_event_refused"),
        "pool_scan_unknown_spend_event_refused",
    ),
    (
        "fee-blobs-reads-left-out",
        [(_POOL, "if (r.other != [0; 20]) != fee.is_some() {", "if r.other == [0; 20] && fee.is_some() {")],
        _pool("pool_tax_reads_of_a_page"),
        "pool_tax_reads_of_a_page",
    ),
]
