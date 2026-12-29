# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 7: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["7"] = [
    (
        "dep-drop-leaf",
        [(DEP, "    c.enforce_equal(cm, leaf)?;\n", "    let _ = (cm, leaf);\n")],
        f"{R_POOL} --test deposit cheat_leaf",
        "cheat_leaf",
    ),
    (
        "dep-drop-cp-copy",
        [
            (
                DEP,
                "    let row = committing_gate(&mut c, v)?;\n",
                "    let fresh = c.create_variable(value)?;\n    let row = committing_gate(&mut c, fresh)?;\n",
            )
        ],
        f"{R_POOL} --test deposit cheat_committed_v_wire",
        "cheat_committed_v_wire",
    ),
    (
        "dep-drop-selector-gate",
        [(DEP, "    gadgets::selector_exercise(&mut c)?;\n", "")],
        f"{R_POOL} --test deposit selector_commitments_live",
        "is the identity",
    ),
    (
        # the leaf's label a free wire, not the public label (Fable FZ-4)
        "dep-free-label",
        [
            (
                DEP,
                "    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;\n",
                "    let ll = c.create_variable(match cheat {\n        Some(Cheat::LeafLabel(x)) => x,\n"
                "        _ => pub_.label,\n    })?;\n    let cm = gadgets::leaf(&mut c, &mut h, v, ll, p)?;\n",
            )
        ],
        f"{R_POOL} --test deposit cheat_dep_label",
        "cheat_dep_label",
    ),
    (
        # the reference verifier alone does not absorb the external cCp before beta: its challenges leave the
        # prover's and cp_point_bound's accepting half fails (the honest proof refused). This verifier-side kill is
        # the intended one (controller call 23): the refusing half does not depend on the absorb (condition 1's
        # batch term refuses a changed cCp); condition 3 is tested by cp_absorbed_before_beta / cp-absorb-after-beta.
        "plonk-skip-cp-absorb",
        [
            (
                f"{PLONK}/verifier.rs",
                "    ccp.iter().for_each(|c| t.g1(c));\n    let beta = t.challenge();\n",
                "    let beta = t.challenge();\n",
            )
        ],
        f"{R_POOL} --test deposit cp_point_bound",
        "honest deposit proof refused",
    ),
]
