# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Part B's B1 (published requests; Codex rows 14, 8, 9, verified in the first STATUS.md): the new checks, each mutant killed by
# its named test, run alone, with that test's own failure text.
_UP = f"{UA}/src/ua_portable.rs"
_PUB = f"{UA}/src/wallet/pool/published.rs"
_NEST = ua_test("--test nested -- --exact overlapping_ranges_refused_under_a_memory_bound")


def _tp(test):
    return ua_test(f"--features vectors --test pqz_pool_published -- --exact {test}")


TASKS["b1"] = [
    # row 14: the copy budget of both decoders
    ("decode-copies-unbounded", [(_UP, "        budget.set(budget.get().checked_sub(len)?);\n", "")], _NEST, "decode_member_sigs: peak"),
    ("replay-copies-unbounded", [(_UP, "            budget = budget.checked_sub(len)?;\n", "")], _NEST, "replayed_member_sig: peak"),
    # row 8: the members resolved from the reads
    ("members-not-resolved", [(_PUB, "    let members = |id: Word| member(id).map(|m| (m.kind, m.key_data));\n", "    let members = |_: Word| None;\n")], _tp("msig_with_a_derived_or_nested_member_verified"), "a derived member"),
    # row 9: a step takes only the link it can check, from the state its carry names
    ("walk-version-unchecked", [(_PUB, "        if got != v {\n", "        if got != v && got == 0 {\n")], _tp("msig_of_300_updates_read_in_steps"), "next's pointer"),
    ("carry-state-unchecked", [(_PUB, "            if k.current != (key_ptr, c) || Some(k.lowest) != lowest {\n", "            if Some(k.lowest) != lowest {\n")], _tp("msig_of_300_updates_read_in_steps"), "current's pointer"),
]
