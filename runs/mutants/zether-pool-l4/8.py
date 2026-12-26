# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (`NAMED_ASP` lists; ZAP-0026, ZAP-0056): each mutant breaks one bound of a list or one state of a label and is
# killed by the assertion that names it.
_A = "clients/scaas-sdk/src/confidential/pool_asp.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_NT = "--lib confidential::pool_notes::tests::asp"
TASKS["8"] = [
    (
        # a list over the caller's limit parsed
        "asp-limit-unchecked",
        [(_A, 'bytes.len() as u64 > limit ||', 'false ||'), (_N, 'handed.limit.saturating_add(1)', 'u64::MAX')],
        sdk_test(f"{_NT}::malformed_lists_refused", POOL),
        'over the limit',
    ),
    (
        # a list of no posted root taken
        "asp-root-not-in-window-accepted",
        [(_N, '.filter(|(l, _)| current(&l.root));', '.filter(|(l, _)| current(&l.root) || true);')],
        sdk_test(f"{_NT}::malformed_lists_refused", POOL),
        'a root not posted',
    ),
    (
        # a position named twice skipped, not refused
        "asp-duplicate-accepted",
        [(_A, '    let (root, _) = asp_tree(', '    let mut seen = BTreeSet::new();\n    let entries: Vec<AspEntry> =\n        entries.into_iter().filter(|e| seen.insert(e.position)).collect();\n    let (root, _) = asp_tree(')],
        sdk_test(f"{_NT}::malformed_lists_refused", POOL),
        'a position twice',
    ),
    (
        # a length that is no whole number of records taken
        "asp-length-unchecked",
        [(_A, ' || !bytes.len().is_multiple_of(RECORD)', ''), (_A, '.chunks(RECORD)\n        .map(', '.chunks(RECORD)\n        .filter(|c| c.len() == RECORD)\n        .map(')],
        sdk_test(f"{_NT}::malformed_lists_refused", POOL),
        'a byte more',
    ),
    (
        # only the newest root's list read
        "asp-newest-only",
        [(_A, 'for (i, root) in window.iter().enumerate() {', 'for (i, root) in window.iter().take(1).enumerate() {')],
        sdk_test(f"{_NT}::label_classified_over_the_window", POOL),
        'newest omits it',
    ),
    (
        # a note only an older root proves shown as any other
        "asp-older-root-not-at-risk",
        [(_A, 'return if i == 0 {', 'return if i < 30 {')],
        sdk_test(f"{_NT}::label_classified_over_the_window", POOL),
        'newest omits it',
    ),
    (
        # a list not held read as an exclusion
        "asp-missing-list-as-exclusion",
        [(_A, 'None => all = false,', 'None => {}')],
        sdk_test(f"{_NT}::label_classified_over_the_window", POOL),
        'older omits it, newest malformed',
    ),
    (
        # the lists of a scan forgotten by the next
        "asp-lists-not-kept",
        [(_N, '            st.write(n, STANDARD_NO_PAD.encode(&b));\n', '            let _ = n;\n')],
        sdk_test(f"{_NT}::label_classified_over_the_window", POOL),
        'from the kept lists',
    ),
    (
        # a list of a head root refused
        "asp-head-list-refused",
        [(_N, 'p.asp.contains(root) || head.contains(root)', 'p.asp.contains(root) && !head.is_empty()')],
        sdk_test(f"{_NT}::list_of_a_head_root_kept_for_proving_alone", POOL),
        '[1]',
    ),
    (
        # a note's state read off the head's window
        "asp-head-list-for-a-state",
        [(_N, 'classify(&w, &p.asp, &held)', 'classify(&w, &head_window, &held)')],
        sdk_test(f"{_NT}::list_of_a_head_root_kept_for_proving_alone", POOL),
        'the final window alone',
    ),
    (
        # the head's window read only for a caller that hands lists
        "asp-head-read-only-with-lists",
        [(_N, '        NAMED_ASP => asp_window_at_head(', '        NAMED_ASP if r.asp.as_ref().is_some_and(|a| a.lists.is_empty()) => asp_window_at_head(')],
        sdk_test(f"{_NT}::label_classified_over_the_window", POOL),
        'the requests tell the lists',
    ),
]
