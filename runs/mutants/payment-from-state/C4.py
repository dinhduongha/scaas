# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task C4 (PFS-0024): the references of administrative acts, from state. The pause word is read through the view alone, and no event
is read for a reference, so the spec's first two mutants change the view's reader instead."""

RECORDS = "clients/scaas-sdk/src/admin/records.rs"
AUDIT = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
POOL_READ = "clients/scaas-sdk/src/confidential/pool_read.rs"
WRAPS = "clients/scaas-sdk/src/wallet/public_wraps.rs"
NODE_ABI = "scaas-node/src/abi.rs"
SDK_ADMIN = "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin"
# the audit over the scripted pool: its tests are built with `vectors` alone
SDK_WORLD = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
ZETHER_SDK = "vault,account,wallet,zether,zether-anon"
LATEST = "the_latest_reference_is_read_from_state"

TASKS["C4"] = [
    (
        "the-pauses-act-read-as-a-freezes",
        [(RECORDS, "&[AdminAct::Pause, AdminAct::Unpause]", "&[AdminAct::Freeze, AdminAct::Unfreeze]")],
        cargo("scaas-sdk", SDK_ADMIN, "--test governance_delay", LATEST),
        LATEST,
    ),
    (
        "the-reference-of-an-ended-freeze-dropped",
        [(RECORDS, "                ref_id: given(&r.r#ref),\n", "                ref_id: given(&r.recordId),\n")],
        cargo("scaas-sdk", SDK_ADMIN, "--test governance_delay", LATEST),
        LATEST,
    ),
    (
        "a-disabled-leg-without-its-reason-as-zeros",
        [
            (
                WRAPS,
                "        disable_reason: (r.disable_reason != [0; 32]).then(|| hex(&r.disable_reason)),\n",
                "        disable_reason: Some(hex(&r.disable_reason)),\n",
            )
        ],
        cargo("scaas-sdk", "vault,account,wallet", "--test public_wraps", ""),
        "FAILED",
    ),
    (
        "the-exclusions-reference-not-read",
        [(POOL_READ, "                exclude_ref: (x != [0; 32]).then_some(x),\n", "                exclude_ref: None,\n")],
        sdk(ZETHER_SDK, "an_exclusion_has_its_reference"),
        "an_exclusion_has_its_reference",
    ),
    (
        "the-nodes-copy-of-another-interface",
        [(NODE_ABI, "function operatorRefOf(bytes32 account)", "function operatorRefOf(bytes account)")],
        f"cd scaas-node && CARGO_INCREMENTAL=0 {CAPPED}cargo test --locked --lib -- regulated_interface_id",
        "regulated_interface_id_is_the_xor_of_its_functions",
    ),
    (
        "an-unknown-regulated-token-served-as-a-plain-one",
        [("scaas-node/src/dex/venue.rs", "if REGULATED_KINDS.contains(&kind) {", "if false && REGULATED_KINDS.contains(&kind) {")],
        f"cd scaas-node && CARGO_INCREMENTAL=0 {CAPPED}cargo test --locked --lib -- an_unknown_regulated_interface",
        "an_unknown_regulated_interface_is_refused_by_name",
    ),
    (
        "a-pqz-exclusion-without-its-reference",
        [(AUDIT, "(!d.excludeRef.is_zero()).then(|| hex(d.excludeRef.as_slice()))", "None")],
        sdk(SDK_WORLD, "auditor_reads_a_linked_withdraw"),
        "auditor_reads_a_linked_withdraw",
    ),
]
