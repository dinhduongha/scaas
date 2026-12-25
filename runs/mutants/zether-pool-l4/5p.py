# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5, the profile backend (CLI-UPR-0019's paged index of pool record names; plan "Profile storage tests for both L4
# plans"): pool names indexed in part sdk's flat list, eviction on split and the child hash check skipped, killed by the
# boundary, reopen and substitution tests; the untouched root omitted at a split's publication and at the re-seal, each
# killed by pool_roots_survive_split_and_reseal.
_P = "clients/scaas-profile/src/store/pool.rs"
_PUBLISH = "            if !moved {\n                m.pool.insert(tree.name().into(), head.clone());\n"


def profile_test(args):
    """A `scaas-profile` test command (feature `test-hooks`), from the worktree root, through scripts/capped."""
    return f"cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features test-hooks {args}"


TASKS["5p"] = [
    (
        "pool-names-in-flat-list",
        [
            (
                _P,
                _PUBLISH,
                _PUBLISH.replace(
                    "if !moved {\n", "if !moved {\n                m.items.insert(name.to_string(), 1);\n"
                ),
            )
        ],
        profile_test("--test pool pool_records_cross_manifest_limit"),
        "pool entry 65536: part sdk's list is not the pool's",
    ),
    (
        "pool-split-evicts",
        [(_P, "    for (n, r) in page.leaf.items {\n", "    for (n, r) in page.leaf.items.into_iter().skip(1) {\n")],
        profile_test("--test pool pool_split_interrupted_reopens_previous_tree"),
        "zether names after the retried split",
    ),
    (
        "pool-child-hash-unchecked",
        [(_P, "        if Head::of(rev, &bytes) != *at {\n", "        if rev != at.rev {\n")],
        profile_test("--test pool pool_pages_missing_stale_substituted"),
        "a substituted page of the same identity and revision",
    ),
    (
        "pool-root-dropped-at-publication",
        [
            (
                _P,
                _PUBLISH,
                _PUBLISH.replace(
                    "m.pool.insert(tree.name().into(), head.clone());",
                    "m.pool = BTreeMap::from([(tree.name().to_string(), head.clone())]);",
                ),
            )
        ],
        profile_test("--test pool pool_roots_survive_split_and_reseal"),
        "root after the split's publication",
    ),
    (
        "pool-root-dropped-at-reseal",
        [
            (
                _P,
                "                n.pool.insert(tree.name().into(), head);\n",
                "                n.pool = BTreeMap::from([(tree.name().to_string(), head)]);\n",
            )
        ],
        profile_test("--test pool pool_roots_survive_split_and_reseal"),
        "names after the re-seal",
    ),
]
