# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The `command` field of a session's refused step (CLI-CMD-0001). Run by `runs/2026-12-09-zether-pool-l6-mutants.py`.
_MAIN = f"{CLI}/src/main.rs"
_STEP = cli_test("a_refused_step_names_its_command")
TASKS["command"] = [
    ("step-kept-for-the-next-line", [(_MAIN, "        *step = None;\n", "")], _STEP, 'left: Some("keystore is-uuid4")'),
    (
        "step-unknown-words-repeated",
        [(_MAIN, "        *step = named.filter(|c| calls::describe(c).is_some());\n", "        *step = named;\n")],
        _STEP,
        'left: Some("keystore typed")',
    ),
]
