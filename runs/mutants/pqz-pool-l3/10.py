# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (PQP-0115's public tree calls; PQP-0007, PQP-0037, PQP-0038): each mutant killed by its named test of
# tests/pqz_pool_tree.rs, run alone (feature vectors: the hash budget of the ASP calls), with that test's own failure text.
# The two dense builds fill an ASP list's gaps leaf by leaf (the second for a followed path alone): the budget of one
# record stops them after 97 hashes, never the 2^32 of the gap.
_TREE = f"{UA}/src/facade/pqz_pool/tree.rs"
_LEVEL = "            let level = (self.next.trailing_zeros()).min((position - self.next).ilog2()) as usize;\n"
_SPARSE = "(self.next.trailing_zeros()).min((position - self.next).ilog2()) as usize"
_BUDGET = "the tree call is over its hash budget"


def _t10(name):
    return ua_test(f"--features vectors --test pqz_pool_tree -- --exact {name}")


TASKS["10"] = [
    (
        "tree-sibling-side-swapped",
        [
            (
                _TREE,
                "        if right {\n            self.node(sibling, cur)",
                "        if !right {\n            self.node(sibling, cur)",
            )
        ],
        _t10("membership_path_verifies_against_root"),
        "the path verifies",
    ),
    (
        "tree-accepts-first-invalid-index",
        [(_TREE, "        if end > LEAVES {\n", "        if end > LEAVES + 1 {\n")],
        _t10("index_bounds"),
        "the first invalid index accepted",
    ),
    (
        # a log read as if it rose with depositNo: an entry behind an earlier one is lost
        "assoc-ignores-completion-order",
        [
            (
                _TREE,
                "                    if !c.excluded {\n",
                "                    if !c.excluded && seen.last() == Some(&n) {\n",
            )
        ],
        _t10("association_root_after_out_of_order_completions"),
        "the root after the completions",
    ),
    (
        "asp-allows-duplicate",
        [
            (
                _TREE,
                "            if position < run.next {\n                return Err(Error::Argument);\n",
                "            if position < run.next {\n                continue;\n",
            )
        ],
        _t10("asp_list_duplicate_position_refused"),
        "a duplicate position accepted",
    ),
    (
        "assoc-step-ignored",
        [
            (
                _TREE,
                "            AssocStep::Two => AssocState::Stored {\n                next: 0,\n                nodes: vec![],\n            },\n",
                "            AssocStep::Two => AssocState::Frontier(TreeState::empty()),\n",
            )
        ],
        _t10("association_root_per_assoc_step"),
        "the association root",
    ),
    (
        "exclusion-path-form-any",
        [
            (
                _TREE,
                "            (AssocStep::Two, None) => Ok(vec![]),\n            _ => Err(Error::Argument),\n",
                "            (_, p) => Ok(p.map(|p| p.siblings.to_vec()).unwrap_or_default()),\n",
            )
        ],
        _t10("exclusion_path_form_per_step"),
        "the other form accepted",
    ),
    (
        "tree-carry-ignored",
        [
            (
                _TREE,
                "        if from.next > LEAVES || from",
                "        let from = &TreeState { frontier: vec![], next: from.next & 0 };\n        if from.next > LEAVES || from",
            )
        ],
        _t10("run_split_in_two_equals_whole"),
        "two runs are not the whole run",
    ),
    (
        "tree-asp-dense",
        [(_TREE, _LEVEL, "            let level = 0;\n")],
        _t10("asp_root_at_the_last_position"),
        _BUDGET,
    ),
    (
        "tree-asp-path-dense",
        [(_TREE, _LEVEL, f"            let level = if self.follow.is_some() {{ 0 }} else {{ {_SPARSE} }};\n")],
        _t10("asp_path_at_the_last_position"),
        _BUDGET,
    ),
    (
        "root-known-any",
        [
            (
                _TREE,
                "    known.contains(root).then_some(())",
                "    (!known.is_empty()).then_some(())",
            )
        ],
        _t10("asp_list_not_rebuilding_root_refused"),
        "a record left out",
    ),
    (
        "assoc-excluded-completion-written",
        [(_TREE, "                    if !c.excluded {\n", "                    if c.deposit_no < u32::MAX {\n")],
        _t10("association_root_per_assoc_step"),
        "the association root",
    ),
    (
        "follow-missing-sibling-taken",
        [(_TREE, "            if s.is_some() != complete {\n", "            if s.is_some() && !complete {\n")],
        _t10("membership_path_verifies_against_root"),
        "a sibling behind the run missing",
    ),
    (
        "exclusion-path-root-unchecked",
        [
            (
                _TREE,
                "                    && self.path_root(p)? == *root;\n",
                "                    && self.path_root(p)? != EMPTY;\n",
            )
        ],
        _t10("exclusion_path_form_per_step"),
        "another root",
    ),
]
