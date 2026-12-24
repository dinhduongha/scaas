# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 16 (PQP-0112, PQP-0092, controller call 11; R2-1, X5-3): poolScan's and the kept entries' new security checks, each
# killed by its named test of tests/pqz_pool_scan.rs, run alone (feature vectors), with that test's own failure text.
_R16 = f"{UA}/src/facade/pqz_pool/read.rs"
_K16 = f"{UA}/src/facade/pqz_pool/kept.rs"


def _t16(name):
    return ua_test(f"--features vectors --test pqz_pool_scan -- --exact {name}")


TASKS["16"] = [
    (
        "scan-skips-leaf-rebuild",
        [(_R16, "        Ok(if leaf == *word {\n", "        Ok(if true {\n")],
        _t16("scan_drops_a_note_whose_leaf_does_not_rebuild"),
        "another leaf there: dropped, nothing kept",
    ),
    (
        "scan-incoming-returns-nullifier",
        [(_R16, "            match (incoming, at) {\n", "            match (false, at) {\n")],
        _t16("scan_incoming_handle_returns_no_nullifier"),
        "no nullifier on an incoming handle",
    ),
    (
        "box-key-one-branch-for-all-tiers",
        [
            (
                _K16,
                "            &*self.box_key(self.held())?,\n            &iv,\n            &aad(t),\n            &e.plain(),\n",
                "            &*self.box_key(Branch::Pool)?,\n            &iv,\n            &aad(t),\n            &e.plain(),\n",
            )
        ],
        _t16("kept_box_of_another_handle_refused"),
        # the full handle cannot derive the spend branch's box key: its scan fails at the first unwrap
        "on an `Err` value",
    ),
    (
        "box-recheck-ignores-leaf-count",
        [(_R16, "        if u64::from(at) >= self.next_index {\n", "        if false {\n")],
        _t16("kept_entry_past_the_canonical_end_unmatched"),
        "leaf count at it, no leaf word",
    ),
    (
        "box-recheck-ignores-deposit-count",
        [(_R16, "        if e.deposit_no >= self.deposit_count {\n", "        if false {\n")],
        _t16("kept_entry_past_the_canonical_end_unmatched"),
        "deposit count at or below it",
    ),
    (
        "box-recheck-record-leaf-index-unchecked",
        [(_R16, "                if !sink || !kept_at {\n", "                if !sink {\n")],
        _t16("kept_entry_rechecked_after_replay"),
        "another leaf index in the record",
    ),
]
