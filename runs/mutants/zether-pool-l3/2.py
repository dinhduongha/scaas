# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 2 (the public tree calls, ZAP-0076): each mutant killed by its row of tests/zether_pool_tree.rs.
_POOL = "clients/zether-prover/pool/src/tree.rs"
_FAC = f"{UA}/src/facade/zether_pool/tree.rs"
_T = ua_test("--no-default-features --features wallet,zether,mlock --test zether_pool_tree")
TASKS["2"] = [
    (
        "tree-exclusion-not-zeroed",
        [(_POOL, "self.insert(if excluded { Fr::zero() } else { assoc_leaf(l) })", "self.insert(assoc_leaf(l))")],
        _T,
        "association_rows",
    ),
    (
        "tree-canonical-check-dropped",
        [(_POOL, "fr_from_be32(w).ok_or(Refused::NotAField)", "Ok(Fr::from_be_bytes_mod_order(w))")],
        _T,
        "tree_call_refuses_noncanonical",
    ),
    (
        "tree-list-bound-dropped",
        [(_FAC, "    if pages.len() > RUN_MAX_PAGES\n", "    if false && pages.len() > RUN_MAX_PAGES\n")],
        _T,
        "tree_lists_are_bounded",
    ),
    (
        "tree-asp-path-by-deposit-order",
        [(_POOL, "target = Some(*pos);", "target = Some(level.len() as u32);")],
        _T,
        "asp_rows",
    ),
    (
        "tree-asp-duplicate-position-accepted",
        [(_POOL, "if level.windows(2).any(|w| w[0].0 == w[1].0) {", "if false {")],
        _T,
        "asp_rows_with_their_outcome",
    ),
    (
        "tree-asp-dense",
        [
            (
                _POOL,
                "        let mut sib = [[0u8; 32]; DEPTH];\n",
                "        let top = level.last().map_or(0, |e| e.0);\n"
                "        let mut dense: Vec<(u64, Fr)> = Vec::new();\n"
                "        let mut k = 0;\n"
                "        for p in 0..=top {\n"
                "            if level.get(k).map(|e| e.0) == Some(p) {\n"
                "                dense.push(level[k]);\n"
                "                k += 1;\n"
                "            } else {\n"
                "                dense.push((p, Fr::zero()));\n"
                "            }\n"
                "        }\n"
                "        level = dense;\n"
                "        let mut sib = [[0u8; 32]; DEPTH];\n",
            )
        ],
        _T,
        "asp_root_at_the_last_position",
    ),
    (
        # a followed path answered without folding it to the run's root
        "tree-path-not-folded",
        [(_POOL, "            if cur != self.root {\n", "            if false {\n")],
        _T,
        "changed_carried_sibling_refused",
    ),
]
