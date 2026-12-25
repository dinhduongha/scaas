# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The msig plan's M5: a group's credits, its rollover's proposal and the cosigner's checks
(docs/superpowers/plans/2026-12-23-pqz-msig-opening.md)."""

_ROLL = "clients/ua-rs/src/pqz3k/handle/roll.rs"
_PROPOSE = "clients/ua-rs/src/pqz3k/handle/propose.rs"
_HANDLE = "clients/ua-rs/src/pqz3k/handle.rs"


def _m5(test):
    return ua(f"--offline --features vectors --test pqz3k {test}")


TASKS["M5"] = [
    (
        "rolled-without-its-own-check",
        [(_ROLL, "if !(good || slot_trivial(&e.slot) || slot_marked(&e.slot)) {", "if false && !good {")],
        _m5("roll_proposed_from_own_outcomes"),
        "roll_proposed_from_own_outcomes",
    ),
    (
        "current-auditor-for-every-entry",
        [(_HANDLE, "_ if a.epoch == 0 => Some(a.current),", "_ if a.epoch < 2 => Some(a.current),")],
        _m5("auditor_of_the_entry"),
        "auditor_of_the_entry",
    ),
    (
        "auditor-read-at-the-head",
        [
            (
                _HANDLE,
                ".filter(|_| c.reads.finalized && c.reads.strict_majority)",
                ".filter(|_| c.reads.strict_majority)",
            )
        ],
        _m5("auditor_of_the_entry"),
        "auditor_of_the_entry",
    ),
    (
        "proposal-of-a-member-not-listed",
        [(_PROPOSE, "|| listed(&g.in_force()?, &c.sender_ua);", "|| g.in_force().map(|_| ());")],
        _m5("cosigner_recomputes_entries_hash"),
        "cosigner_recomputes_entries_hash",
    ),
    (
        "entries-hash-of-the-proposal",
        [
            (
                _PROPOSE,
                "if *v != want {",
                'if { let mut w = want.clone(); w["message"]["entriesHash"] = v["message"]["entriesHash"].clone(); *v != w } {',
            )
        ],
        _m5("cosigner_recomputes_entries_hash"),
        "cosigner_recomputes_entries_hash",
    ),
]
