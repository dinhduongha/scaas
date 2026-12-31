# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CSF, LIG, RF

T = LIG + " --lib secret_tests"

# L0 review group 1: witness Debug redacted, witness and builder wiped (Codex C-2, C-3, R-1, R-2, E-4; Fable R-1)
MUTANTS = [
    (
        "rv1-keys-debug-derived",
        [
            (RF, "#[derive(Clone)]\npub struct Keys {", "#[derive(Clone, Debug)]\npub struct Keys {"),
            (RF, "secret!(\n    Keys,\n", "secret!(\n"),
        ],
        T,
        "Keys printed a secret",
    ),
    ("rv1-keys-ask-kept", [(RF, "        ask.wipe();\n", "")], T, "a word survived the wipe"),
    ("rv1-builder-rows-kept", [(CSF, "        X::wipe_rows(&mut self.vals);\n", "")], T, "a witness row survived"),
    ("rv1-builder-ring-x-kept", [(CSF, "            r.x.wipe();\n", "")], T, "a ring form's value survived"),
]
