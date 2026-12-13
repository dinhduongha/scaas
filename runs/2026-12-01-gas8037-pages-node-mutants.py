# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T3 (ARCH-POS-33, owner 2026-11-30, a20fa55e8): the node side of `addPathList` in pages (the `typed.rs` row's
caps and position check, `tree_set`'s page rules as `PqChatTree._landPage` checks them, the C37 order, the landed-page
read). Each mutant breaks one part, killed by the node's lib tests through scripts/capped (runs/mutants_lib.py on
scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from HEAD refused):
python3 runs/2026-12-01-gas8037-pages-node-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

T = "scaas-node/src/typed.rs"
S = "scaas-node/src/tree_set.rs"
U = "scaas-node/src/submit.rs"
CMD = "cd scaas-node && CAPPED_MEM=3G ../scripts/capped cargo test --locked --lib -- typed:: tree_set:: submit::tests"
BOUNDS = "pqchat_tree_bounds_are_the_contract"
ALONE = "a_page_alone"
MUTANTS = [
    (
        "a page's ctHashes up to the list's cap",
        [(T, '    ("addPathList", "/ctHashes", PATH_PAGE),\n', '    ("addPathList", "/ctHashes", TREE_CTS_MAX),\n')],
        CMD,
        BOUNDS,
    ),
    (
        "a page's ctTargets up to the list's cap",
        [(T, '    ("addPathList", "/ctTargets", PATH_PAGE),\n', '    ("addPathList", "/ctTargets", TREE_CTS_MAX),\n')],
        CMD,
        BOUNDS,
    ),
    (
        "pageHashes up to the list's cap",
        [
            (
                T,
                '    ("addPathList", "/pageHashes", TREE_PAGES_MAX),\n',
                '    ("addPathList", "/pageHashes", TREE_CTS_MAX),\n',
            )
        ],
        CMD,
        BOUNDS,
    ),
    (
        "a page before the last of any size",
        [(T, "if page >= pages || (page + 1 < pages && n != PATH_PAGE) {", "if page >= pages {")],
        CMD,
        BOUNDS,
    ),
    (
        "page one past the page hashes",
        [
            (
                T,
                "if page >= pages || (page + 1 < pages && n != PATH_PAGE) {",
                "if page > pages || (page + 1 < pages && n != PATH_PAGE) {",
            )
        ],
        CMD,
        BOUNDS,
    ),
    (
        "page hashes not checked against ctListHash",
        [(S, ".filter(|h| h.len() == n && hash_pages(h) == r.list_hash)", ".filter(|h| h.len() == n)")],
        CMD,
        ALONE,
    ),
    (
        "a page of any size",
        [(S, "if arr(t).len() != k || arr(h).len() != k {", "if arr(t).len() != arr(h).len() {")],
        CMD,
        ALONE,
    ),
    (
        "a page not checked against its own hash",
        [(S, "if page_hash(t, h) != Some(hashes[p]) {", "if page_hash(t, h).is_none() {")],
        CMD,
        ALONE,
    ),
    (
        "a page already in state relayed again",
        [(S, "if p < latest.pages {", "if p < latest.pages && false {")],
        CMD,
        ALONE,
    ),
    (
        "a page sent before the one before it",
        [(S, "if p > latest.pages {", "if p > latest.pages && false {")],
        CMD,
        ALONE,
    ),
    (
        "a list over one page sent whole",
        [(S, "return match s.cts > PATH_PAGE {", "return match false {")],
        CMD,
        "c37_order_to_the_end",
    ),
    (
        "the next page before the one before is final",
        [
            (
                S,
                '            if fin.pages < p {\n                return Step::Wait(format!("list page {} is not final"',
                '            if false {\n                return Step::Wait(format!("list page {} is not final"',
            )
        ],
        CMD,
        "c37_order_to_the_end",
    ),
    (
        "the landed pages read as one",
        [
            (
                U,
                "Ok(v) => crate::tree_set::pages_of(v.ctTargets.len()),",
                "Ok(v) => usize::from(!v.ctTargets.is_empty()),",
            )
        ],
        CMD,
        "a_paged_list_lands_page_by_page_on_a_fake_chain",
    ),
    (
        "a ciphertext before its page not waited for",
        [(S, "if end > ct_hashes.len() {", "if end > r.cts {")],
        CMD,
        ALONE,
    ),
    ("a ciphertext past ctCount not refused", [(S, "if end > r.cts {\n", "if end > r.cts && false {\n")], CMD, ALONE),
    (
        "the list missing only with no page",
        [
            (
                S,
                "let n = pages_of(r.cts).saturating_sub(have.pages);",
                "let n = usize::from(r.cts > 0 && have.pages == 0);",
            )
        ],
        CMD,
        ALONE,
    ),
]

if __name__ == "__main__":
    main("pages-node", MUTANTS, prefix="2026-12-01-gas8037")
