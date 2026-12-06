# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 9: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

def w9(name, edits, test, expect=None):
    """A Task 9 mutant (CREATOR), killed by its cheat in tests/creator.rs."""
    return (name, [(WD, o, n) for o, n in edits], f"{R_POOL} --test creator {test}", expect or test)


# the key chain's single-edge mutants, shared by Task 8 (LINEAGE, circuits 0 and 2) and Task 9 (CREATOR, 4 and 6)
DROP_AK = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-ak")
DROP_IVK = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-ivk")
DROP_OWNER = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-owner")

# CREATOR's flag constraints: any three of {passed, x, passed2 bits; x·passed = 0} imply the fourth, so each single drop
# is an equivalent mutant; each mutant drops a pair, killed by the cheat that meets the two kept (Codex V-10)
BOOL_P = ("        let passed = gadgets::bit(&mut c, ", "        let passed = c.create_variable(")
BOOL_X = ("        let x = gadgets::bit(&mut c, ", "        let x = c.create_variable(")
BOOL_P2 = ("        c.enforce_bool(passed2)?;\n", "")
X_P = ("        c.mul_gate(x, passed, zero)?;\n", "")
TASKS["9"] = [
    w9("cr-drop-ak", [DROP_AK], "cheat_c_ak"),
    w9("cr-drop-ivk", [DROP_IVK], "cheat_c_ivk"),
    w9("cr-drop-owner", [DROP_OWNER], "cheat_c_owner"),
    w9(
        # the change leaf's select on a free wire, not passed2 (Codex W-13)
        "cr-tag-detached",
        [
            (
                "            h.hash2_select(&mut c, passed2, tag::PAIR, tag::PASSED, owner2, rho2)?\n",
                "            let p2v = c.witness(passed2)?;\n"
                "            let t2 = c.create_variable(cheat.tag_passed2.unwrap_or(p2v))?;\n"
                "            h.hash2_select(&mut c, t2, tag::PAIR, tag::PASSED, owner2, rho2)?\n",
            )
        ],
        "cheat_tag_flag_detached",
    ),
    w9("cr-drop-x-passed+bool-passed2", [X_P, BOOL_P2], "cheat_x_times_passed", "x = passed = 1"),
    w9("cr-drop-bool-passed+bool-passed2", [BOOL_P, BOOL_P2], "cheat_passed_two"),
    w9("cr-drop-bool-x+bool-passed2", [BOOL_X, BOOL_P2], "cheat_x_two"),
    w9("cr-drop-x-passed+bool-x", [X_P, BOOL_X], "cheat_x_times_passed", "passed = 1, x = -1"),
    w9(
        "cr-drop-rho-next",
        [
            (
                "            let rho2 = gadgets::select(&mut c, passed, rho2_free, rho_nx)?;\n",
                "            let _ = rho_nx;\n            let rho2 = rho2_free;\n",
            )
        ],
        "cheat_rho_next",
    ),
    w9(
        "cr-drop-owner2",
        [("            let owner2 = gadgets::select(&mut c, x, a, a2)?;\n", "            let owner2 = a2;\n")],
        "cheat_owner2_at_x0",
    ),
    w9(
        # the spent note's tag `PAIR + 4·t` of a value `t` off the `passed` wire (on the wire the form equals the select);
        # a required extra (controller call 21)
        "cr-tag-arith",
        [
            (
                "        Some((passed, _, _)) => h.hash2_select(&mut c, passed, tag::PAIR, tag::PASSED, a, rho)?,\n",
                "        Some(_) => {\n            let t = c.create_variable(cheat.tag_passed.unwrap_or(Fr::from(wit.passed)))?;\n"
                "            h.hash2_select(&mut c, t, tag::PAIR, tag::PASSED, a, rho)?\n        }\n",
            )
        ],
        "cheat_tag_select",
    ),
    w9("cr-nf-nk", [("    let nsec = if var.creator { rho } else { nk };\n", "    let nsec = nk;\n")], "cheat_nf_from_nk"),
]
