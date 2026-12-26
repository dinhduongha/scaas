# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The scan and the recovery of taxed pool payments in the SDK (Task P12): requests that say nothing of the wallet, the late note, the
release, the landed predicate."""

READ = "clients/scaas-sdk/src/confidential/pool_read.rs"


def sdk(name):
    """One SDK unit test of the taxed pool payment."""
    return (
        f"cd clients/scaas-sdk && {CAPPED.replace('../../../', '../../')}cargo test --locked --features zether,zether-anon,admin,app-core "
        f"--lib -- --exact confidential::pool_tax::tests::{name}"
    )


TASKS["P12"] = [
    (
        "a-recipient-asked-once",
        [
            (
                READ,
                "        let asked: Vec<(W, u64)> = taxed().flat_map(|t| t.sealed()).flatten().collect();\n",
                "        let asked: std::collections::BTreeSet<(W, u64)> = taxed().flat_map(|t| t.sealed()).flatten().collect();\n",
            )
        ],
        sdk("zpool_tax_recovery_pages_only"),
        "FAILED",
    ),
    (
        "no-key-asked-of-the-tax-account",
        [
            (
                READ,
                "taxed().flat_map(|t| t.sealed()).flatten().collect();",
                "taxed().flat_map(|t| t.sealed().into_iter().take(1)).flatten().collect();",
            )
        ],
        sdk("zpool_tax_recovery_trace_equal"),
        "FAILED",
    ),
    (
        "a-replay-from-the-checkpoint",
        [
            (
                "clients/scaas-sdk/src/confidential/pool_notes.rs",
                "(Sources::default(), matches!(ask, Some(Ask::Replay)))",
                "(Sources::default(), false)",
            )
        ],
        sdk("zpool_tax_late_note_below_checkpoint"),
        "FAILED",
    ),
    (
        "any-release-read",
        [(READ, "    if !RELEASES.contains(&release(&rec)) {", "    if false && !RELEASES.contains(&release(&rec)) {")],
        sdk("zpool_tax_old_release_refused"),
        "FAILED",
    ),
    (
        "landed-without-the-tax-record",
        [
            (
                READ,
                "    let parts = [record, tax.as_flattened(), envelopes].map(scaas_ua::keccak256);",
                "    let parts = [record, &[][..], &[][..]].map(scaas_ua::keccak256);",
            )
        ],
        sdk("zpool_tax_landed_predicate"),
        "FAILED",
    ),
    (
        "the-first-leg-alone-audited",
        [
            (
                "clients/scaas-sdk/src/confidential/pool_audit.rs",
                "c.legs.into_iter().map(leg)",
                "c.legs.into_iter().take(1).map(leg)",
            )
        ],
        sdk("zpool_tax_audit_every_leg"),
        "FAILED",
    ),
]
