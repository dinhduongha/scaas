# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 10: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# Task 10: every cheat parameterized over the circuitIds it applies to (ZAP-9: 8·hidden + 4·creator + 2·association +
# link; controller calls 124, 129); a mutant is killed when its cheat is accepted at every one of them (the test names
# the circuits that accepted it, the expected text below lists them all)
AT = {
    "all": list(range(16)),
    "hidden": list(range(8, 16)),
    "linked": list(range(1, 16, 2)),
    "lineage": [0, 1, 2, 3, 8, 9, 10, 11],
    "hidden-lineage": [8, 9, 10, 11],
    "creator": [4, 5, 6, 7, 12, 13, 14, 15],
    "association": [2, 3, 6, 7, 10, 11, 14, 15],
}


def w10(name, edits, test, at, label=None):
    """A Task 10 mutant, killed by its cheat in tests/variants.rs at every circuitId of `at`."""
    return (name, edits, f"{R_POOL} --test variants {test}", f"{label or test} accepted at {AT[at]}")


def edits_of(task, name):
    return next(m[1] for m in TASKS[task] if m[0] == name)


MASK = "        let mask = h.hash2(&mut c, tag::WMEMO, nsec, change_leaf)?;\n"
TASKS["10"] = [
    w10(
        "h-drop-w-copy",
        [
            (
                WD,
                "        let row = committing_gate(&mut c, w)?;\n",
                "        let wf = c.create_variable(value)?;\n        let row = committing_gate(&mut c, wf)?;\n",
            )
        ],
        "cheat_committed_w_wire",
        "hidden",
    ),
    w10(
        "h-wmemo-free-nsec",
        [
            (
                WD,
                MASK,
                "        let nv = c.witness(nsec)?;\n        let ns = c.create_variable(cheat.wmemo_nsec.unwrap_or(nv))?;\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, ns, change_leaf)?;\n",
            )
        ],
        "cheat_wmemo_nsec",
        "hidden",
    ),
    w10(
        "h-wmemo-free-leaf",
        [
            (
                WD,
                MASK,
                "        let lv = c.witness(change_leaf)?;\n"
                "        let cl2 = c.create_variable(cheat.wmemo_leaf.unwrap_or(lv))?;\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, nsec, cl2)?;\n",
            )
        ],
        "cheat_wmemo_change_leaf",
        "hidden",
    ),
    w10(
        "h-wmemo-free-w",
        [
            (
                WD,
                "        let memo = c.add(w, mask)?;\n",
                "        let wv = c.witness(w)?;\n        let wf = c.create_variable(cheat.wmemo_w.unwrap_or(wv))?;\n"
                "        let memo = c.add(wf, mask)?;\n",
            )
        ],
        "cheat_wmemo_w",
        "hidden",
    ),
    w10("h-drop-w-range", [(WD, "    gadgets::range64(&mut c, w)?;\n", "")], "cheat_w_range", "all"),
    w10(
        "h-drop-label-copy",
        [
            (
                WD,
                "        let row = committing_gate(&mut c, label)?;\n",
                "        let lf = c.create_variable(value)?;\n        let row = committing_gate(&mut c, lf)?;\n",
            )
        ],
        "cheat_committed_label_wire",
        "linked",
    ),
    # the key chain (ZAP-73; Codex L0 R-8): Task 8's w-drop-ak / -ivk / -owner and Task 9's cr-drop-* are these
    # mutations, their cheats parameterized here over all 16
    w10("h-drop-ak", [(WD, *DROP_AK)], "cheat_h_ak", "all"),
    w10("h-drop-ivk", [(WD, *DROP_IVK)], "cheat_h_ivk", "all"),
    w10("h-drop-owner", [(WD, *DROP_OWNER)], "cheat_h_owner", "all"),
    w10("h-drop-nf-nk", edits_of("8", "w-drop-nf-nk"), "cheat_h_nf_nk", "lineage"),
    w10(
        "h-wmemo-nsec-free-nk",
        [
            (
                WD,
                MASK,
                "        let ns = if var.creator {\n            nsec\n        } else {\n"
                "            c.create_variable(cheat.wmemo_nsec.unwrap_or(wit.nk))?\n        };\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, ns, change_leaf)?;\n",
            )
        ],
        "cheat_wmemo_nk",
        "hidden-lineage",
    ),
]
# Task 8's and Task 9's mutants at the circuits their cheats now run at (Fable FZ-6; Task 9's flag mutants as its pairs)
for name, test, at in [
    ("w-drop-bitcheck", "cheat_path_bit_two", "all"),
    ("w-drop-index-pack", "cheat_index_free", "all"),
    ("w-drop-poolid", "cheat_nf_no_pool_id", "all"),
    ("w-drop-range-change", "cheat_change_range", "all"),
    ("w-drop-fee", "cheat_fee_not_in_change", "all"),
    ("w-drop-root", "cheat_root", "all"),
    ("w-free-change-value", "cheat_change_value", "all"),
    ("w-free-change-label", "cheat_change_label", "all"),
    ("w-free-note-v", "cheat_note_v", "all"),
    ("w-drop-range-fee", "cheat_fee_range", "all"),
    ("w-drop-change-owner", "cheat_change_owner", "lineage"),
    ("w-drop-assoc-label", "cheat_assoc_label", "association"),
    ("w-drop-assoc-root", "cheat_assoc_root", "association"),
]:
    TASKS["10"].append(w10(name, edits_of("8", name), test, at))
for name, test, label in [
    ("cr-tag-detached", "cheat_tag_flag_detached", None),
    ("cr-drop-x-passed+bool-passed2", "cheat_x_times_passed", "x = passed = 1"),
    ("cr-drop-bool-passed+bool-passed2", "cheat_passed_two", None),
    ("cr-drop-bool-x+bool-passed2", "cheat_x_two", None),
    ("cr-drop-x-passed+bool-x", "cheat_x_times_passed", "passed = 1, x = -1"),
    ("cr-drop-rho-next", "cheat_rho_next", None),
    ("cr-drop-owner2", "cheat_owner2_at_x0", None),
    ("cr-tag-arith", "cheat_tag_select", None),
    ("cr-nf-nk", "cheat_nf_from_nk", None),
]:
    TASKS["10"].append(w10(name, edits_of("9", name), test, "creator", label))
