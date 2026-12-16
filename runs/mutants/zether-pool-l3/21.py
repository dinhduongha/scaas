# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21 (ZAP-0074's poolScan and poolImport, ZAP-0054's import of a replacement opening): each killed by its test of
# tests/zether_pool_scan.rs over state.json (feature vectors: the seal of a note for another owner word).
_S = f"{UA}/src/wallet/pool/scan.rs"
_V = f"{UA}/src/wallet/pool/view.rs"
_D = f"{UA}/src/wallet/pool/delivery.rs"
_T21 = ua_test("--features vectors --test zether_pool_scan")
_INCOMING = "        if self.tier != 2 {\n            return Ok(None);\n        }\n"
_LEAF = "    if note.leaf(&owner).ok() != Some(*leaf) {"
TASKS["21"] = [
    ("scan-nullifier-on-incoming", [(_V, _INCOMING, "")], _T21, "the incoming handle has none"),
    ("scan-accept-without-leaf-equality", [(_D, _LEAF, "    if false {")], _T21, "scan_drops_an_opening_that_does_not_rebuild"),
    ("imp-leaf-unchecked", [(_D, _LEAF, "    if false {")], _T21, "import_refuses_an_opening_that_does_not_rebuild"),
    ("imp-other-pool-accepted", [(_S, "        if (r.chain_uid, r.token) != self.pool() {", "        if false {")],
     _T21, "replacement_openings_valid_wrong_spent_duplicate"),
    (
        # the kept entries neither shown nor rechecked against the pages
        "scan-kept-entry-not-rechecked",
        [(_S, "        let read = self.kept_read(&named, entries,", "        let read = self.kept_read(&[], entries,")],
        _T21,
        "replaced_leaf_drops_the_old_entry",
    ),
    (
        # an entry at the import's position counts as a duplicate before its leaf is compared
        "imp-duplicate-before-recheck",
        [
            (
                _S,
                "        if !held.notes.iter().any(|n| n.position == r.leaf_index) {",
                "        if !self.open_entries(entries)?.iter().any(|e| e.position == r.leaf_index) {",
            )
        ],
        _T21,
        "not called a duplicate",
    ),
    (
        "imp-returns-position-and-v-only",
        [
            (
                _S,
                "            note: self.note_out(r.leaf_index, &note, Some(r.kem_version), creator)?,",
                "            note: ScanNote { label: [0; 32], passed: false, k: 0,"
                " ..self.note_out(r.leaf_index, &note, Some(r.kem_version), creator)? },",
            )
        ],
        _T21,
        "import_returns_label_passed_k",
    ),
    ("imp-nullifier-on-incoming", [(_V, _INCOMING, "")], _T21, "import_returns_nullifier_on_spend_and_full_only"),
    (
        "scan-version-of-first-tried",
        [
            (
                _S,
                "                    .push(self.note_out(d.leaf_index, &note, Some(version), creator)?);",
                "                    .push(self.note_out(d.leaf_index, &note, Some(versions[0]), creator)?);",
            )
        ],
        _T21,
        "scan_returns_the_opening_version",
    ),
    (
        # a note found by its record and by a kept entry shown twice
        "scan-not-merged-by-position",
        [(_S, "            if out.notes.iter().any(|n| n.position == d.leaf_index) {", "            if false {")],
        _T21,
        "the imported entry and the record: one note",
    ),
]
# The payer's resend (R3-1, R4-2, R5-1; spec fix B-26 / C-3): tests/zether_pool_scan.rs over state.json and, for an
# in-pool transfer's change, tests/zether_pool_withdraw.rs (a proved transfer under the test proving keys).
_T21W = ua_test("--features vectors --test zether_pool_withdraw resend_of_an_in_pool_change")
TASKS["21"] += [
    (
        # the resend only from an entry: no rebuild from the seed
        "resend-needs-the-entry",
        [(_S, "                let src = match source {", "                let src = match 0u8 {")],
        _T21,
        "resend_rebuilt_without_an_entry_imports",
    ),
    (
        "resend-rebuild-leaf-unchecked",
        [(_S, "                leaf_checked(deposit, &req.a_k, &leaf)?", "                deposit")],
        _T21,
        "another value",
    ),
    (
        # the paid request not checked again: its kemPkHash recomputed from its kemPk before the payer's checks
        "resend-rebuild-request-unchecked",
        [
            (
                _S,
                "        let req = request_check(request, &self.chain_uid, &self.token)?;",
                "        let mut unchecked = request.clone();\n"
                '        let pk = crate::wallet::eip712::from_hex(request["kemPk"].as_str().unwrap_or_default())'
                ".unwrap_or_default();\n"
                '        unchecked["kemPkHash"] = json!(crate::wallet::eip712::to_hex(&crate::keccak256(&pk)));\n'
                "        let req = request_check(&unchecked, &self.chain_uid, &self.token)?;",
            )
        ],
        _T21,
        "a request changed in one byte",
    ),
    (
        "resend-entry-leaf-unchecked",
        [(_S, "                    if built == leaf && chosen.is_none() {", "                    if chosen.is_none() {")],
        _T21,
        "label_built_twice_reports_the_unlanded_entry_by_its_name",
    ),
    (
        "resend-stale-named-by-label",
        [(_S, "                        stale.push((x.note.label, built));", "                        stale.push((x.note.label, [0; 32]));")],
        _T21,
        "the unlanded build by its own name",
    ),
    (
        "resend-owner-unchecked",
        [
            (
                _S,
                "                    if x.mark != POOL_MARK_OUTGOING || x.owner != req.a_k {",
                "                    if x.mark != POOL_MARK_OUTGOING {",
            )
        ],
        _T21,
        "the entry with the request of another address",
    ),
    (
        "resend-change-leaf-unchecked",
        [(_S, "                leaf_checked(change, &req.a_k, &leaf)?", "                change")],
        _T21W,
        "the losing attempt's opening",
    ),
]
