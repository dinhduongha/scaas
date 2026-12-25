# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The auditor by sender at ua-rs's door (docs/superpowers/plans/2026-12-24-auditor-by-sender.md, Task 5): the entry's recorded
auditor, and the payment's named one against its key."""

STATE = f"{ZP}/src/state.rs"
NAMES = ua("facade_zether_state", "an_entry_that_names_no_auditor_or_two_is_refused")
EPOCHS = ua("facade_zether_state", "auditor_handles_read_their_own_epoch_only")

TASKS["T5"] = [
    (
        "current-auditor-for-the-recorded",
        [(STATE, "return auditor_key_at(v, epoch, field", "return auditor_key_at(v, field_u64(&modes, \"auditorEpoch\")?, field")],
        EPOCHS,
        "FAILED",
    ),
    (
        "epoch-0-for-the-recorded",
        [(STATE, "return auditor_key_at(v, epoch, field", "return auditor_key_at(v, 0, field")],
        EPOCHS,
        "FAILED",
    ),
    (
        "both-words-absent-accepted",
        [(STATE, "} else if shared == listed {", "} else if shared && listed {")],
        NAMES,
        "FAILED",
    ),
    (
        "contradictory-record-accepted",
        [(STATE, "        if shared || listed {", "        if false {")],
        NAMES,
        "FAILED",
    ),
    (
        "auditor-ua-not-its-keys",
        [(f"{ZP}/src/api.rs", "if a.ua != ua_of::<C>(y_aud) {", "if false {")],
        ua("facade_zether_state", "a_payment_binds_the_auditor_it_names"),
        "FAILED",
    ),
]
