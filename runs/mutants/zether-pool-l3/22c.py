# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22's addition of 2026-12-22 (ZAP-0074's Change of that day): a line continued from its sealed entry alone, the leaf
# words named by index, the live note's nullifier (tests/zether_pool_recover.rs, over state.json).
_R = f"{UA}/src/wallet/pool/recover.rs"


def _T(t):
    return ua_test(f"--features vectors --test zether_pool_recover {t}")


_B = _T("recover_named_words_bounds")
_E = _T("recover_continues_from_entry_alone")
_COUNT = "        if self.words.len() > self.entries.len() + self.spends.len() {\n            return Err(Error::Argument);\n        }\n"
_BEYOND = "        let refused = |r: &PoolSpendRecord| {\n"
TASKS["22c"] = [
    (
        # a head below a later root of its label (another note of that label, held before) taken for that root
        "rec-head-below-a-later-root-taken",
        [(_R, "Some(h.e.note.label) == line.label && h.e.position >= n.at", "Some(h.e.note.label) == line.label")],
        _T("head_below_a_later_root_of_its_label_not_taken"),
        "the received line at",
    ),
    (
        # a root entry (its line has no spend) taken without its position's word compared
        "rec-entry-recheck-skipped",
        [
            (
                _R,
                "                match recheck(input, e)? {\n",
                "                let head = e.mark == POOL_MARK_HEAD || e.mark == POOL_MARK_HEAD_UNKNOWN;\n"
                "                match if head { recheck(input, e)? } else { Checked::Live } {\n",
            )
        ],
        _T("recover_entry_without_spend_rechecked"),
        "recover_entry_without_spend_rechecked",
    ),
    ("rec-page-word-for-double-index", [(_R, " || word_at(&self.pages, *i).is_some()", "")], _B, "an index the page covers"),
    ("rec-index-named-twice", [(_R, " || !seen.insert(*i)", " || !(seen.insert(*i) || true)")], _B, "an index named twice"),
    ("rec-named-word-not-reduced", [(_R, "            canonical(w)?;\n", "            let _ = canonical(w);\n")], _B, "a word not below r"),
    ("rec-named-index-past-the-tree", [(_R, "if *i >= self.pages.next_index || ", "if ")], _B, "an index at the leaf count"),
    ("rec-change-past-the-tree", [(_R, "kind != 2 && ci >= self.pages.next_index", "kind != 2 && ci == u64::MAX")], _B, "a change at the leaf count"),
    (
        "rec-word-count-after-words",
        [(_R, _COUNT, ""), (_R, _BEYOND, _COUNT + _BEYOND)],
        _B,
        "a word read",
    ),
    (
        "rec-no-entry-without-spend",
        [
            (
                _R,
                "            Rest::New(mark) if line.spends.is_empty() => {\n",
                "            Rest::New(_) if line.spends.is_empty() => return Ok(()),\n            Rest::New(mark) if false => {\n",
            )
        ],
        _E,
        "recover_continues_from_entry_alone",
    ),
    (
        "rec-continuation-root-from-own-position",
        [(_R, "                root: h.root(),\n", "                root: h.root().or(Some(h.e.position)),\n")],
        _T("recover_continuation_names_line_by_label"),
        "recover_continuation_names_line_by_label",
    ),
    (
        # a head no root reached returned as handed, as before the Change
        "rec-head-alone-not-advanced",
        [(_R, "            if h.used || !h.live {\n                continue;\n", "            if h.used || !h.live || h.known() {\n                continue;\n")],
        _E,
        "recover_continues_from_entry_alone",
    ),
    (
        "rec-root-entry-beside-its-head",
        [(_R, "            !heads.iter().any(later)\n", "            !heads.iter().any(later) || true\n")],
        _E,
        "one line per live note",
    ),
    (
        "rec-live-nullifier-withheld",
        [(_R, "        line.nullifier = Reader::nullifier(self, &n.note, n.at, input.creator)?;\n", "        line.nullifier = None;\n")],
        _T("recover_live_nullifier_is_the_later_spend"),
        "recover_live_nullifier_is_the_later_spend",
    ),
    (
        "rec-live-value-of-the-start",
        [(_R, "            if n.known {\n                line.live_v", "            if n.known && line.spends.is_empty() {\n                line.live_v")],
        _T("recover_partition_equals_the_whole_run"),
        "recover_partition_equals_the_whole_run",
    ),
    (
        "rec-undetermined-continued-as-own",
        [(_R, "let undetermined = h.at_root() && start.ours && !self.spent(input, &start)?;", "let undetermined = false;")],
        _T("recover_undetermined_settled_by_later_run"),
        "recover_undetermined_settled_by_later_run",
    ),
    (
        "rec-superseded-head-of-unknown-value-kept",
        [(_R, "            if h.at_root() && out.lines.iter().any(|l| l.root == h.root()) {", "            if false {")],
        _T("recover_undetermined_settled_by_later_run"),
        "recover_undetermined_settled_by_later_run",
    ),
]
